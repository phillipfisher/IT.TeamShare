import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { randomInt } from "node:crypto";
import { equalBytes, fromHex, hash, sign as signDetached, toHex, verify } from "@teamshare/crypto";
import {
  PeerLink,
  announce,
  openSocket,
  type HyperDHT,
  type PeerSocket,
  type WireMessage,
  type WireReport,
} from "@teamshare/native-network";
import { encode, type Manifest } from "@teamshare/protocol";
import type { ChunkStore } from "@teamshare/storage";
import { InputError, isValidId, nowSec, type Clock } from "./util.js";

type DhtKeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };

/** Agent membership controls: open by default, optional allowlist and blocklist (hex keys). */
export interface Membership {
  mode: "open" | "allowlist";
  allow: Set<string>;
  block: Set<string>;
}

export const openMembership = (): Membership => ({
  mode: "open",
  allow: new Set(),
  block: new Set(),
});

export function memberAllowed(m: Membership, key: Uint8Array | string): boolean {
  const k = typeof key === "string" ? key : toHex(key);
  if (m.block.has(k)) return false;
  return m.mode === "open" || m.allow.has(k);
}

export interface SeederStats {
  connections: number;
  requests: number;
  bytesServed: number;
  reports: number;
}

/** Hash-unchecked chunk fetches from one peer; the caller verifies every byte. */
export interface PeerFetcher {
  fetch(id: Uint8Array): Promise<Uint8Array | null>;
  close(): void;
}

/** Opens a fetch channel to an Agent (by DHT public key hex) for replica verification. */
export interface ReplicaSource {
  open(agentKey: string): Promise<PeerFetcher>;
}

export interface SeederOptions {
  dht: HyperDHT;
  keyPair: DhtKeyPair;
  creator: Uint8Array;
  store: ChunkStore;
  /** chunk id hex -> committed, active publication holding it; anything else is never served. */
  resolve: (chunkId: string) => string | undefined;
  /** manifest object id hex -> signed manifest bytes of a committed, active publication. */
  manifest?: (hash: string) => Uint8Array | undefined;
  membership: Membership;
  /** Root-signed delegations/revocations pushed on connect (and on `setTrust`). */
  trust?: { delegations: Uint8Array[]; revocations: Uint8Array[] };
  /** Inventory reports from Agents: candidates for verification, never replica counts. */
  onReport?: (agentKey: string, report: WireReport) => void;
  region?: string;
  announce?: boolean;
  announceIntervalMs?: number;
  requestTimeoutMs?: number;
  connectTimeoutMs?: number;
  maxLinks?: number;
}

/**
 * The Publisher side of the Agent peer protocol (`PeerLink`, role "publisher") over HyperDHT
 * (Noise-authenticated). It pushes trust objects and the signed assignment, answers manifest
 * `want`s, serves `get` only for chunks of committed, active publications, and hands Agent
 * reports to `onReport`. Publishers only seed Agents; they never serve routine viewers and never
 * send reports themselves, so Agents never count them as replicas.
 */
export class Seeder implements ReplicaSource {
  readonly stats: SeederStats = { connections: 0, requests: 0, bytesServed: 0, reports: 0 };
  readonly publicKey: Uint8Array;
  private readonly peers = new Map<string, Set<PeerLink>>();
  private readonly creatorHex: string;
  private assignment: Uint8Array | null = null;
  private trust: { delegations: Uint8Array[]; revocations: Uint8Array[] };
  private server: ReturnType<HyperDHT["createServer"]> | null = null;
  private timer: NodeJS.Timeout | null = null;
  private closed = false;

  private constructor(private readonly o: SeederOptions) {
    this.publicKey = o.keyPair.publicKey;
    this.creatorHex = toHex(o.creator);
    this.trust = o.trust ?? { delegations: [], revocations: [] };
  }

  static async start(o: SeederOptions): Promise<Seeder> {
    const s = new Seeder(o);
    const server = o.dht.createServer({ firewall: (pk: Uint8Array) => !s.admit(toHex(pk)) });
    server.on("connection", (socket: PeerSocket) => void s.attach(socket));
    await server.listen(o.keyPair);
    s.server = server;
    if (o.announce !== false) {
      await s.announceNow();
      s.timer = setInterval(() => void s.announceNow(), o.announceIntervalMs ?? 600_000);
      s.timer.unref();
    }
    return s;
  }

  private announceNow(): Promise<void> {
    if (this.closed) return Promise.resolve();
    return announce(this.o.dht, this.o.creator, this.o.keyPair).catch(() => undefined);
  }

  private admit(key: string): boolean {
    if (this.closed || !memberAllowed(this.o.membership, key)) return false;
    const n = this.peers.get(key)?.size ?? 0;
    if (n > 0) return n < 2;
    return this.peers.size < (this.o.maxLinks ?? 1000);
  }

  private attach(socket: PeerSocket): PeerLink | null {
    const key = toHex(socket.remotePublicKey);
    socket.on("error", () => undefined);
    if (!this.admit(key)) {
      socket.destroy();
      return null;
    }
    this.stats.connections++;
    const link = new PeerLink(socket, {
      role: "publisher",
      region: this.o.region ?? "publisher",
      requestTimeoutMs: this.o.requestTimeoutMs ?? 10_000,
      onMessage: (l, m) => this.onMessage(l, m),
      onClose: (l) => {
        const set = this.peers.get(key);
        set?.delete(l);
        if (set?.size === 0) this.peers.delete(key);
      },
    });
    let set = this.peers.get(key);
    if (!set) this.peers.set(key, (set = new Set()));
    set.add(link);
    void link.ready.then((ok) => {
      if (!ok) return;
      if (this.trust.delegations.length || this.trust.revocations.length)
        link.send({ t: "trust", creator: this.o.creator, ...this.trust });
      if (this.assignment) link.send({ t: "assignment", bytes: this.assignment });
    });
    return link;
  }

  private async onMessage(link: PeerLink, msg: WireMessage): Promise<void> {
    if (!memberAllowed(this.o.membership, link.remoteKey)) {
      link.close();
      return;
    }
    switch (msg.t) {
      case "get": {
        this.stats.requests++;
        const id = toHex(msg.id);
        const pub = this.o.resolve(id);
        const data = pub ? await this.o.store.get(this.creatorHex, pub, id) : null;
        if (data) this.stats.bytesServed += data.length;
        link.send({ t: "data", rid: msg.rid, data });
        return;
      }
      case "want": {
        const bytes = this.o.manifest?.(toHex(msg.hash));
        if (bytes) link.send({ t: "manifest", bytes });
        return;
      }
      case "report":
        // Only Agents report replicas; reports about other creators are not ours to judge.
        if (link.remoteRole !== "agent" || toHex(msg.creator) !== this.creatorHex) return;
        this.stats.reports++;
        this.o.onReport?.(link.remoteKey, msg.report);
        return;
      default:
        // The Publisher is authoritative: assignments, manifests and trust from peers are ignored.
        return;
    }
  }

  private readyLinks(): PeerLink[] {
    const out: PeerLink[] = [];
    for (const set of this.peers.values())
      for (const l of set) if (!l.closed && l.remoteRole) out.push(l);
    return out;
  }

  /** Number of peers with an open, negotiated link. */
  get linkCount(): number {
    return new Set(this.readyLinks().map((l) => l.remoteKey)).size;
  }

  /** Pushes a new signed assignment to connected peers (no-op when unchanged). */
  setAssignment(bytes: Uint8Array): void {
    if (this.assignment && equalBytes(this.assignment, bytes)) return;
    this.assignment = bytes;
    for (const l of this.readyLinks()) l.send({ t: "assignment", bytes });
  }

  /** Replaces and pushes the trust objects (no-op when unchanged). */
  setTrust(delegations: Uint8Array[], revocations: Uint8Array[]): void {
    const same = (a: Uint8Array[], b: Uint8Array[]) =>
      a.length === b.length && a.every((x, i) => equalBytes(x, b[i] as Uint8Array));
    if (same(this.trust.delegations, delegations) && same(this.trust.revocations, revocations))
      return;
    this.trust = { delegations, revocations };
    for (const l of this.readyLinks())
      l.send({ t: "trust", creator: this.o.creator, delegations, revocations });
  }

  /** Closes links of peers the (changed) membership rules no longer allow. */
  enforceMembership(): void {
    for (const [key, set] of this.peers)
      if (!memberAllowed(this.o.membership, key)) for (const l of set) l.close();
  }

  /** Uses an existing link to the Agent or dials it; refuses peers that are not Agents. */
  async open(agentKey: string): Promise<PeerFetcher> {
    if (this.closed) throw new Error("seeder closed");
    if (!memberAllowed(this.o.membership, agentKey)) throw new Error("agent not allowed");
    let link: PeerLink | null = null;
    for (const l of this.peers.get(agentKey) ?? []) {
      if (!l.closed && (l.remoteRole || (await l.ready))) {
        link = l;
        break;
      }
    }
    if (!link) {
      const socket = await openSocket(
        this.o.dht,
        fromHex(agentKey),
        this.o.keyPair,
        this.o.connectTimeoutMs ?? 10_000,
      );
      link = this.attach(socket);
      if (!link || !(await link.ready)) throw new Error("agent link failed");
    }
    if (link.remoteRole !== "agent") throw new Error("peer is not an agent");
    const l = link;
    return { fetch: (id) => l.request(id), close: () => undefined };
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.timer) clearInterval(this.timer);
    for (const set of this.peers.values()) for (const l of set) l.close();
    this.peers.clear();
    await this.server?.close().catch(() => undefined);
  }
}

/** chunk id (hex) -> publication, for the committed, active manifests. */
export function chunkIndex(manifests: Iterable<Manifest>): Map<string, string> {
  const m = new Map<string, string>();
  for (const man of manifests) for (const c of man.chunks) m.set(toHex(c), man.publication);
  return m;
}

// ---------------------------------------------------------------- agent claims and verification

export const AGENT_CLAIM_DOMAIN = "teamshare/v1/agent-claim";
export const CLAIM_SKEW_SECONDS = 300;
/** Wire reports whose `reportedAt` is further than this from the server clock are ignored. */
export const AGENT_REPORT_SKEW_SECONDS = 300;
export const MAX_CLAIM_PUBLICATIONS = 10_000;

export interface AgentClaim {
  agentKey: string;
  creator: string;
  publications: string[];
  ts: number;
  sig: string;
}

const claimMessage = (c: Omit<AgentClaim, "sig">): Uint8Array =>
  encode({
    agentKey: fromHex(c.agentKey),
    creator: fromHex(c.creator),
    publications: c.publications,
    ts: c.ts,
  });

/** Agents sign inventory claims with their DHT identity (Ed25519, libsodium key format). */
export function signAgentClaim(c: Omit<AgentClaim, "sig">, secretKey: Uint8Array): AgentClaim {
  return {
    ...c,
    sig: toHex(signDetached(AGENT_CLAIM_DOMAIN, claimMessage(c), secretKey)),
  };
}

export function checkAgentClaim(c: AgentClaim, creatorHex: string, now: number): void {
  if (typeof c !== "object" || c === null) throw new InputError("bad claim");
  if (typeof c.agentKey !== "string" || !/^[0-9a-f]{64}$/.test(c.agentKey))
    throw new InputError("bad agentKey");
  if (c.creator !== creatorHex) throw new InputError("claim is for another creator");
  if (!Array.isArray(c.publications) || c.publications.length > MAX_CLAIM_PUBLICATIONS)
    throw new InputError("bad publications");
  if (!c.publications.every(isValidId)) throw new InputError("bad publication id");
  if (!Number.isSafeInteger(c.ts) || Math.abs(now - c.ts) > CLAIM_SKEW_SECONDS)
    throw new InputError("stale or future claim");
  if (typeof c.sig !== "string" || !/^[0-9a-f]{128}$/.test(c.sig))
    throw new InputError("bad signature");
  if (!verify(AGENT_CLAIM_DOMAIN, claimMessage(c), fromHex(c.sig), fromHex(c.agentKey)))
    throw new InputError("claim signature invalid");
}

/**
 * Counts *independently verified* swarm replicas. A claim or report alone never counts: the
 * server fetches chunks from the Agent over the peer protocol and hash-checks each one itself.
 * Verifications expire (`ttlSeconds`) so stale replicas stop counting.
 */
export class ReplicaVerifier {
  private lastTs = new Map<string, number>();

  private constructor(
    private readonly db: DatabaseSync,
    private readonly clock: Clock,
    readonly ttlSeconds: number,
    private readonly excluded: Set<string>,
  ) {}

  static async open(
    dir: string,
    opts: { clock?: Clock; ttlSeconds?: number; exclude?: Uint8Array[] } = {},
  ): Promise<ReplicaVerifier> {
    await mkdir(dir, { recursive: true });
    const db = new DatabaseSync(join(dir, "replicas.sqlite"));
    db.exec(`PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS replicas (agent TEXT NOT NULL, publication TEXT NOT NULL,
        verifiedAt INTEGER NOT NULL, PRIMARY KEY (agent, publication));`);
    return new ReplicaVerifier(
      db,
      opts.clock ?? nowSec,
      opts.ttlSeconds ?? 86_400,
      new Set((opts.exclude ?? []).map(toHex)),
    );
  }

  close(): void {
    this.db.close();
  }

  /** Replay protection on top of the freshness window: timestamps must increase per agent. */
  acceptClaimTimestamp(agentKey: string, ts: number): void {
    const last = this.lastTs.get(agentKey) ?? 0;
    if (ts <= last) throw new InputError("replayed claim");
    this.lastTs.set(agentKey, ts);
  }

  /**
   * Fetches `sample` chunks (all when undefined) of `m` from the agent through `source` and
   * records a verified replica only if every requested chunk arrives and matches its object id.
   * An unreachable agent changes nothing (its earlier verification ages out via the TTL).
   */
  async verify(
    source: ReplicaSource,
    agentKey: string,
    m: Manifest,
    opts: { sample?: number } = {},
  ): Promise<boolean> {
    if (this.excluded.has(agentKey)) return false;
    const indices = pickIndices(m.chunks.length, opts.sample);
    let peer: PeerFetcher;
    try {
      peer = await source.open(agentKey);
    } catch {
      return false;
    }
    try {
      for (const i of indices) {
        const id = m.chunks[i] as Uint8Array;
        const got = await peer.fetch(id);
        if (!got || !equalBytes(hash(got), id)) return this.forget(agentKey, m.publication);
      }
    } catch {
      return this.forget(agentKey, m.publication);
    } finally {
      peer.close();
    }
    this.db
      .prepare("INSERT OR REPLACE INTO replicas (agent, publication, verifiedAt) VALUES (?,?,?)")
      .run(agentKey, m.publication, this.clock());
    return true;
  }

  /** True when the agent's copy of `publication` was verified within `maxAgeSeconds`. */
  verifiedWithin(agent: string, publication: string, maxAgeSeconds: number): boolean {
    const row = this.db
      .prepare("SELECT verifiedAt FROM replicas WHERE agent=? AND publication=?")
      .get(agent, publication) as { verifiedAt: number } | undefined;
    const age = Math.min(maxAgeSeconds, this.ttlSeconds);
    return !!row && Number(row.verifiedAt) > this.clock() - age;
  }

  /** Publications currently counted for `agent`. */
  publicationsOf(agent: string): string[] {
    return (
      this.db
        .prepare("SELECT publication FROM replicas WHERE agent=? AND verifiedAt > ?")
        .all(agent, this.clock() - this.ttlSeconds) as { publication: string }[]
    ).map((r) => r.publication);
  }

  forget(agent: string, publication: string): false {
    this.db.prepare("DELETE FROM replicas WHERE agent=? AND publication=?").run(agent, publication);
    return false;
  }

  forgetAgent(agent: string): void {
    this.db.prepare("DELETE FROM replicas WHERE agent=?").run(agent);
  }

  forgetPublication(publication: string): void {
    this.db.prepare("DELETE FROM replicas WHERE publication=?").run(publication);
  }

  count(publication: string): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS n FROM replicas WHERE publication=? AND verifiedAt > ?")
      .get(publication, this.clock() - this.ttlSeconds) as { n: number };
    return Number(row.n);
  }

  agents(): string[] {
    return (
      this.db
        .prepare("SELECT DISTINCT agent FROM replicas WHERE verifiedAt > ?")
        .all(this.clock() - this.ttlSeconds) as { agent: string }[]
    ).map((r) => r.agent);
  }
}

/** First, last and uniformly random interior chunks (unpredictable to the Agent). */
function pickIndices(n: number, sample?: number): number[] {
  if (sample === undefined || sample >= n) return [...Array(n).keys()];
  const set = new Set<number>([0, n - 1]);
  while (set.size < Math.max(2, sample)) set.add(randomInt(n));
  return [...set].sort((a, b) => a - b);
}
