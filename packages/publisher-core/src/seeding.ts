import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { randomInt } from "node:crypto";
import { fromHex, sign as signDetached, toHex, verify } from "@teamshare/crypto";
import {
  announce,
  connectChunkClient,
  serveChunks,
  type HyperDHT,
  type ServedStats,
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

/**
 * Seeds committed chunks to Agents over HyperDHT (Noise-authenticated). `resolve` maps a chunk
 * id to the committed publication that holds it; anything else (uncommitted, deleted) is not
 * served. Publishers only seed Agents; they never serve routine viewers.
 */
export class Seeder {
  private constructor(
    private readonly handle: { stats: ServedStats; close(): Promise<void> },
    readonly publicKey: Uint8Array,
  ) {}

  static async start(opts: {
    dht: HyperDHT;
    keyPair: DhtKeyPair;
    creator: Uint8Array;
    store: ChunkStore;
    resolve: (chunkId: string) => string | undefined;
    membership: Membership;
    announce?: boolean;
  }): Promise<Seeder> {
    const creatorHex = toHex(opts.creator);
    const handle = await serveChunks(
      opts.dht,
      opts.keyPair,
      {
        get: async (id) => {
          const pub = opts.resolve(id);
          return pub ? opts.store.get(creatorHex, pub, id) : null;
        },
      },
      (pk) => memberAllowed(opts.membership, pk),
    );
    if (opts.announce !== false) {
      await announce(opts.dht, opts.creator, opts.keyPair).catch(() => undefined);
    }
    return new Seeder(handle, opts.keyPair.publicKey);
  }

  get stats(): ServedStats {
    return this.handle.stats;
  }

  close(): Promise<void> {
    return this.handle.close();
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
 * Counts *independently verified* swarm replicas. A claim alone never counts: the server
 * connects to the Agent over HyperDHT and fetches chunks, each hash-verified by the client.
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
   * Fetches `sample` chunks (all when undefined) of `m` from the agent and records a verified
   * replica only if every requested chunk arrives and matches its hash.
   */
  async verify(
    dht: HyperDHT,
    agentKey: string,
    m: Manifest,
    opts: { sample?: number; timeoutMs?: number } = {},
  ): Promise<boolean> {
    if (this.excluded.has(agentKey)) return false;
    const indices = pickIndices(m.chunks.length, opts.sample);
    let client;
    try {
      client = await connectChunkClient(dht, fromHex(agentKey), opts.timeoutMs ?? 10_000);
    } catch {
      return false;
    }
    try {
      for (const i of indices) {
        const got = await client.fetch(m.chunks[i] as Uint8Array);
        if (!got) return this.forget(agentKey, m.publication);
      }
    } catch {
      return this.forget(agentKey, m.publication);
    } finally {
      client.close();
    }
    this.db
      .prepare("INSERT OR REPLACE INTO replicas (agent, publication, verifiedAt) VALUES (?,?,?)")
      .run(agentKey, m.publication, this.clock());
    return true;
  }

  private forget(agent: string, publication: string): false {
    this.db.prepare("DELETE FROM replicas WHERE agent=? AND publication=?").run(agent, publication);
    return false;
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
