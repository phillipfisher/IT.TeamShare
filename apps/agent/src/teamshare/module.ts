import { mkdir, readdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { equalBytes, fromHex, hash, toHex, type KeyPair } from "@teamshare/crypto";
import {
  checkManifestShape,
  decodeSigned,
  encodeSigned,
  objectId,
  TrustStore,
  verifySignature,
  type Delegation,
  type Manifest,
  type Revocation,
  type Signed,
} from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  PeerLink,
  announce,
  createDht,
  discover,
  openSocket,
  type HyperDHT,
  type PeerSocket,
  type WireMessage,
  type WireReport,
} from "@teamshare/native-network";
import {
  AgentAllocations,
  AllocationError,
  AssignmentBook,
  AssignmentError,
  DEFAULT_SCHEDULER_PARAMS,
  Holdings,
  UptimeEstimator,
  chunkBytes,
  chunkCount,
  decodeAssignment,
  encodeAssignment,
  planRound,
  poolOf,
  selfReport,
  type AcceptResult,
  type CreatorStatus,
  type CurrentAssignment,
  type FetchAction,
  type PeerReport,
  type Plan,
  type Pool,
  type PublicationPolicy,
  type ScheduleWindow,
  type SchedulerParams,
} from "@teamshare/replication";
import { repair, type ObjectSource, type ObjectStore } from "@teamshare/distributed-engine";
import { startWebRtcAgent, type WebRtcAgent } from "@teamshare/webrtc-gateway";
import { parseBytes, type TeamShareConfig } from "../config.js";
import { writeFileAtomic } from "../fsutil.js";
import { parseInvitation } from "../invitation.js";
import type { Logger } from "../log.js";
import {
  HttpError,
  type AgentModule,
  type ControlRequest,
  type ControlRoute,
  type ModuleContext,
} from "../module.js";
import { loadState, saveState, type CreatorRecord, type ModuleState } from "./state.js";

const HEX32 = /^[0-9a-f]{64}$/;
const STRIKE_LIMIT = 3;
const BAN_MS = 10 * 60_000;
const WANT_RETRY_MS = 2_000;
const MAX_SOURCES = 12;
const MAX_TRUST_OBJECTS = 256;
const UPTIME_SAMPLE_MS = 60_000;

/** Allocations that can temporarily accept any holding, used only to rebuild Holdings from disk. */
class RestorableAllocations extends AgentAllocations {
  lenient = false;
  override limit(creator: string, pool: Pool): number {
    return this.lenient ? Number.MAX_SAFE_INTEGER : super.limit(creator, pool);
  }
}

interface ManifestRec {
  id: string;
  signed: Signed<Manifest>;
  bytes: Uint8Array;
}

interface Peer {
  key: string;
  link: PeerLink | null;
  initiator: "self" | "remote";
  connecting: boolean;
  role: "agent" | "publisher" | null;
  region: string;
  /** Latest inventory claim per creator, timestamped on receipt. */
  reports: Map<string, PeerReport>;
  /** `${creator}\n${publication}` -> last time a sampled claim was hash-verified by us. */
  verified: Map<string, number>;
  strikes: number;
  bannedUntil: number;
  lastSeen: number;
  lastUptimeSample: number;
}

export interface TransferStats {
  fetchedChunks: number;
  fetchedBytes: number;
  rejectedChunks: number;
  servedChunks: number;
  servedBytes: number;
  browserServedBytes: number;
  verifications: number;
  failedVerifications: number;
}

export interface EnrollRequest {
  invitation: unknown;
  storageBytes: number | string;
  liveBytes?: number | string;
  /** Explicit volunteer consent is required (spec: opt-in per creator). */
  consent: boolean;
}

export interface TeamShareOptions {
  /** Wall clock in milliseconds; injectable for tests. */
  clock?: () => number;
  rng?: () => number;
}

export type ManifestResult = "accepted" | "unchanged" | "unreferenced" | "not-enrolled";

/** Simple token bucket shared by native and browser serving. Rate 0 = unlimited. */
class TokenBucket {
  private tokens: number;
  private last = Date.now();
  constructor(private readonly rate: number) {
    this.tokens = rate;
  }
  async take(n: number): Promise<void> {
    if (this.rate === 0) return;
    const now = Date.now();
    this.tokens = Math.min(this.rate, this.tokens + ((now - this.last) / 1000) * this.rate);
    this.last = now;
    this.tokens -= n;
    if (this.tokens < 0) await sleep((-this.tokens / this.rate) * 1000);
  }
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const pubKey = (c: string, p: string): string => `${c}\n${p}`;

function shuffle<T>(xs: T[], rng: () => number): T[] {
  for (let i = xs.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [xs[i], xs[j]] = [xs[j] as T, xs[i] as T];
  }
  return xs;
}

/**
 * The TeamShare Agent module: enrollment, per-creator allocations, signed assignments, the
 * replication scheduler loop with hash-verified fetches over HyperDHT, chunk serving to Agents and
 * browsers, peer reports, membership controls and graceful reclamation.
 */
export class TeamShareModule implements AgentModule {
  readonly id = "teamshare";
  readonly stats: TransferStats = {
    fetchedChunks: 0,
    fetchedBytes: 0,
    rejectedChunks: 0,
    servedChunks: 0,
    servedBytes: 0,
    browserServedBytes: 0,
    verifications: 0,
    failedVerifications: 0,
  };

  private ctx!: ModuleContext;
  private log!: Logger;
  private identity!: KeyPair;
  private state!: ModuleState;
  private chunkStore!: ChunkStore;
  private allocations!: RestorableAllocations;
  private holdingsMap!: Holdings;
  private book = new AssignmentBook();
  private trusts = new Map<string, TrustStore>();
  /** Clock override used while restoring persisted assignments and trust at their accept time. */
  private trustClock: number | null = null;
  private manifests = new Map<string, Map<string, ManifestRec>>();
  private chunkIndex = new Map<string, Set<string>>();
  /** Which manifest the held chunk indices of a publication refer to. */
  private heldManifest = new Map<string, string>();
  private peers = new Map<string, Peer>();
  private uptime = new UptimeEstimator();
  private demand = new Map<string, number[]>();
  private wants = new Map<string, number>();
  private announced = new Set<string>();
  private lastPlan: Plan | null = null;
  private lastRoundAt = 0;
  private roundCount = 0;
  private dht: HyperDHT | null = null;
  private server: { close(): Promise<void> } | null = null;
  private webrtc = new Map<string, { agent: WebRtcAgent | null; error: string | null }>();
  private bucket: TokenBucket;
  private timers = new Map<string, NodeJS.Timeout>();
  private lock: Promise<unknown> = Promise.resolve();
  private saving: Promise<void> = Promise.resolve();
  private kickPending = false;
  private roundRunning = false;
  private verifying: Promise<void> | null = null;
  private running = false;
  private stopping = false;
  private readonly params: SchedulerParams;
  private readonly clock: () => number;
  private readonly rng: () => number;

  constructor(
    readonly config: TeamShareConfig,
    opts: TeamShareOptions = {},
  ) {
    this.params = { ...DEFAULT_SCHEDULER_PARAMS, ...config.scheduler };
    this.clock = opts.clock ?? Date.now;
    this.rng = opts.rng ?? Math.random;
    this.bucket = new TokenBucket(config.uploadBytesPerSecond);
  }

  private nowSec(): number {
    return this.clock() / 1000;
  }

  private get agentId(): string {
    return this.ctx.agentId;
  }

  /** Local holdings (read-only use; exposed for status and tests). */
  get holdings(): Holdings {
    return this.holdingsMap;
  }

  get store(): ChunkStore {
    return this.chunkStore;
  }

  // ---------------------------------------------------------------- lifecycle

  async start(ctx: ModuleContext): Promise<void> {
    if (this.running) return;
    if (ctx.network.bootstrap.length === 0)
      throw new Error(
        "network.bootstrap is empty: configure the TeamShare bootstrap nodes (independent network by default)",
      );
    this.ctx = ctx;
    this.log = ctx.log;
    this.identity = ctx.identity;
    this.stopping = false;
    this.state = await loadState(ctx.dataDir);
    this.chunkStore = await ChunkStore.open(
      join(ctx.dataDir, "chunks"),
      this.config.storageBytes + this.config.liveBytes,
    );
    try {
      await this.restore();
      const dht = createDht(ctx.network, ctx.identity);
      this.dht = dht;
      const server = dht.createServer({ firewall: (pk: Uint8Array) => this.firewall(toHex(pk)) });
      server.on("connection", (socket: PeerSocket) => this.attach(socket, "remote"));
      await server.listen(ctx.identity);
      this.server = server;
    } catch (e) {
      await this.dht?.destroy().catch(() => undefined);
      this.dht = null;
      this.chunkStore.close();
      throw e;
    }
    this.running = true;
    this.log.info("teamshare started", {
      creators: Object.keys(this.state.creators).length,
      heldBytes: this.holdingsMap.totalUsed(),
    });
    this.loop("discovery", this.config.discoveryIntervalMs, () => this.discoveryTick(), 0);
    this.loop("announce", this.config.announceIntervalMs, () => this.announceTick(), 0);
    this.loop("verify", this.config.verifyIntervalMs, () => this.verifyTick());
    this.loop("integrity", this.config.integrityScanIntervalMs, () =>
      this.integrityScan().then(() => undefined),
    );
    this.scheduleRound(this.config.minRoundDelayMs);
  }

  async stop(): Promise<void> {
    if (!this.running) return;
    this.stopping = true;
    this.running = false;
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
    for (const w of this.webrtc.values()) w.agent?.close();
    this.webrtc.clear();
    for (const p of this.peers.values()) p.link?.close();
    await this.lock.catch(() => undefined);
    await this.verifying?.catch(() => undefined);
    await this.server?.close().catch(() => undefined);
    await this.dht?.destroy().catch(() => undefined);
    this.server = null;
    this.dht = null;
    this.peers.clear();
    await this.persist();
    this.chunkStore.close();
    this.log.info("teamshare stopped");
  }

  /** Runs `fn` repeatedly every `ms` (first run after `first` ms), never overlapping itself. */
  private loop(name: string, ms: number, fn: () => Promise<void>, first = ms): void {
    const tick = (): void => {
      if (this.stopping) return;
      void fn()
        .catch((e: Error) => this.log.warn(`${name} failed`, { err: e.message }))
        .finally(() => {
          if (!this.stopping) this.timers.set(name, setTimeout(tick, ms));
        });
    };
    this.timers.set(name, setTimeout(tick, first));
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.lock.then(fn, fn);
    this.lock = run.catch(() => undefined);
    return run;
  }

  private persist(): Promise<void> {
    this.saving = this.saving
      .then(() => saveState(this.ctx.dataDir, this.state))
      .catch((e: Error) => this.log.error("state save failed", { err: e.message }));
    return this.saving;
  }

  // ---------------------------------------------------------------- restore

  private trustFor(creator: string): TrustStore {
    let t = this.trusts.get(creator);
    if (!t) {
      t = new TrustStore(fromHex(creator), () => this.trustClock ?? Math.floor(this.nowSec()));
      this.trusts.set(creator, t);
    }
    return t;
  }

  private async restore(): Promise<void> {
    const t = this.config;
    this.allocations = new RestorableAllocations({
      storageBytes: t.storageBytes,
      liveBytes: t.liveBytes,
      graceSeconds: t.graceSeconds,
    });
    this.holdingsMap = new Holdings(this.allocations);
    if (this.state.paused) this.allocations.pause();
    try {
      this.allocations.setSchedule(this.state.schedule);
    } catch (e) {
      this.log.warn("ignoring invalid persisted schedule", { err: (e as Error).message });
      this.state.schedule = [];
    }
    const now = this.nowSec();
    for (const [c, rec] of Object.entries(this.state.creators)) {
      const trust = this.trustFor(c);
      for (const r of rec.revocations)
        this.tryTrust(() =>
          trust.addRevocation(decodeSigned<Revocation>(fromHex(r), "revocation")),
        );
      for (const d of rec.delegations)
        this.tryTrust(() =>
          trust.addDelegation(decodeSigned<Delegation>(fromHex(d), "delegation")),
        );
      this.book.addCreator(trust);
      try {
        this.allocations.setCreator(c, rec, now);
      } catch (e) {
        // The module allocation was lowered in config: keep membership, shrink gracefully.
        this.log.warn("creator allocation exceeds module allocation; shrinking to 0", {
          creator: c,
          err: (e as Error).message,
        });
        rec.storageBytes = 0;
        rec.liveBytes = 0;
        this.allocations.setCreator(c, rec, now);
      }
      if (rec.assignment) {
        this.trustClock = rec.assignment.acceptedAt;
        try {
          this.book.accept(
            decodeAssignment(fromHex(rec.assignment.bytes)),
            rec.assignment.acceptedAt,
          );
        } catch (e) {
          this.log.warn("dropping persisted assignment", { creator: c, err: (e as Error).message });
          rec.assignment = null;
        } finally {
          this.trustClock = null;
        }
      }
    }
    await this.loadManifests();
    // Rebuild holdings from the chunk store (the store index is the durable truth).
    this.allocations.lenient = true;
    try {
      for (const c of Object.keys(this.state.creators)) {
        const cur = this.book.get(c, now);
        const recs = [...(this.manifests.get(c)?.values() ?? [])];
        const ref = new Set(cur?.assignment.policies.map((p) => toHex(p.manifestHash)) ?? []);
        recs.sort((a, b) => Number(ref.has(b.id)) - Number(ref.has(a.id)));
        for (const m of recs) {
          const pub = m.signed.body.publication;
          if (this.heldManifest.has(pubKey(c, pub))) continue;
          if (this.chunkStore.list(c, pub).length === 0) continue;
          this.heldManifest.set(pubKey(c, pub), m.id);
          this.syncFromStore(c, m, null);
        }
      }
    } finally {
      this.allocations.lenient = false;
    }
    for (const [c, rec] of Object.entries(this.state.creators)) {
      const since = rec.shrinkDeadline !== null ? rec.shrinkDeadline - t.graceSeconds : now;
      this.allocations.setCreator(c, rec, since, this.holdingsMap);
      if (rec.state === "reclaiming") {
        const at = rec.reclaimDeadline !== null ? rec.reclaimDeadline - t.graceSeconds : now;
        this.allocations.removeCreator(c, at, "graceful");
      }
      this.syncRecord(c);
    }
    this.gcManifests();
    await this.persist();
  }

  private tryTrust(fn: () => void): boolean {
    try {
      fn();
      return true;
    } catch (e) {
      this.log.debug("trust object rejected", { err: (e as Error).message });
      return false;
    }
  }

  private async loadManifests(): Promise<void> {
    const root = join(this.ctx.dataDir, "manifests");
    for (const c of Object.keys(this.state.creators)) {
      let files: string[];
      try {
        files = await readdir(join(root, c));
      } catch {
        continue;
      }
      for (const f of files) {
        const id = f.replace(/\.cbor$/, "");
        if (!HEX32.test(id)) continue;
        try {
          const bytes = new Uint8Array(await readFile(join(root, c, f)));
          const signed = decodeSigned<Manifest>(bytes, "manifest");
          if (toHex(objectId(signed)) !== id || !verifySignature(signed))
            throw new Error("manifest file does not match its id/signature");
          checkManifestShape(signed.body);
          this.addManifest(c, { id, signed, bytes });
        } catch (e) {
          this.log.warn("ignoring bad manifest file", {
            creator: c,
            id,
            err: (e as Error).message,
          });
        }
      }
    }
  }

  /** Adds chunks of a publication already present in the store to holdings. */
  private syncFromStore(c: string, m: ManifestRec, only: number[] | null): void {
    const body = m.signed.body;
    const pool = poolOf(body.kind);
    const idx = only ?? body.chunks.map((_, i) => i);
    for (const i of idx) {
      const id = body.chunks[i];
      if (!id || !this.chunkStore.has(c, body.publication, toHex(id))) continue;
      try {
        this.holdingsMap.add(c, body.publication, pool, i, chunkBytes(body, i));
      } catch (e) {
        if (!(e instanceof AllocationError)) throw e;
        break;
      }
    }
  }

  private syncRecord(c: string): void {
    const a = this.allocations.get(c);
    const rec = this.state.creators[c];
    if (!a || !rec) return;
    rec.storageBytes = a.storageBytes;
    rec.liveBytes = a.liveBytes;
    rec.state = a.state;
    rec.reclaimDeadline = a.reclaimDeadline;
    rec.shrinkDeadline = a.shrinkDeadline;
  }

  // ---------------------------------------------------------------- manifests

  private addManifest(c: string, m: ManifestRec): void {
    let map = this.manifests.get(c);
    if (!map) this.manifests.set(c, (map = new Map()));
    map.set(m.id, m);
    const key = pubKey(c, m.signed.body.publication);
    for (const ch of m.signed.body.chunks) {
      const h = toHex(ch);
      let s = this.chunkIndex.get(h);
      if (!s) this.chunkIndex.set(h, (s = new Set()));
      s.add(key);
    }
  }

  private removeManifest(c: string, id: string): void {
    const m = this.manifests.get(c)?.get(id);
    if (!m) return;
    this.manifests.get(c)?.delete(id);
    const key = pubKey(c, m.signed.body.publication);
    const stillUsed = [...(this.manifests.get(c)?.values() ?? [])].some(
      (x) => x.signed.body.publication === m.signed.body.publication,
    );
    if (!stillUsed)
      for (const ch of m.signed.body.chunks) {
        const h = toHex(ch);
        const s = this.chunkIndex.get(h);
        s?.delete(key);
        if (s?.size === 0) this.chunkIndex.delete(h);
      }
    void rm(join(this.ctx.dataDir, "manifests", c, `${id}.cbor`), { force: true });
  }

  /** Keeps only manifests referenced by the current policy or describing held chunks. */
  private gcManifests(): void {
    const now = this.nowSec();
    for (const [c, map] of this.manifests) {
      const keep = new Set(
        this.book.get(c, now)?.assignment.policies.map((p) => toHex(p.manifestHash)),
      );
      for (const [k, id] of this.heldManifest) if (k.startsWith(`${c}\n`)) keep.add(id);
      for (const id of [...map.keys()]) if (!keep.has(id)) this.removeManifest(c, id);
      if (map.size === 0) this.manifests.delete(c);
    }
  }

  private manifestById(c: string, id: string): ManifestRec | undefined {
    return this.manifests.get(c)?.get(id);
  }

  private policyManifest(c: string, policy: PublicationPolicy): ManifestRec | undefined {
    return this.manifestById(c, toHex(policy.manifestHash));
  }

  /**
   * Accepts a signed manifest only when it is referenced by the creator's current signed assignment,
   * signed by a key delegated to publish, well-formed and consistent with the policy.
   */
  async importManifest(bytes: Uint8Array): Promise<ManifestResult> {
    let signed: Signed<Manifest>;
    let c: string;
    try {
      signed = decodeSigned<Manifest>(bytes, "manifest");
      c = toHex(signed.body.creator);
    } catch (e) {
      throw new HttpError(400, "bad-manifest", (e as Error).message);
    }
    const trust = this.trusts.get(c);
    if (!this.state.creators[c] || !trust) return "not-enrolled";
    const idBytes = objectId(signed);
    const id = toHex(idBytes);
    if (this.manifests.get(c)?.has(id)) return "unchanged";
    const policy = this.book
      .get(c, this.nowSec())
      ?.assignment.policies.find((p) => equalBytes(p.manifestHash, idBytes));
    if (!policy) return "unreferenced";
    if (!verifySignature(signed)) throw new HttpError(400, "bad-signature");
    if (
      !trust.authorizes(signed.signer, "server", "publish") &&
      !trust.authorizes(signed.signer, "desktop", "publish")
    )
      throw new HttpError(403, "unauthorized", "manifest signer is not delegated to publish");
    const m = signed.body;
    try {
      checkManifestShape(m);
    } catch (e) {
      throw new HttpError(400, "bad-manifest", (e as Error).message);
    }
    if (
      m.publication !== policy.publication ||
      m.kind !== policy.kind ||
      m.size !== policy.size ||
      m.chunkSize !== policy.chunkSize ||
      m.chunks.length !== chunkCount(policy)
    )
      throw new HttpError(400, "policy-mismatch", "manifest does not match its assignment policy");
    if ((this.manifests.get(c)?.size ?? 0) >= this.config.maxManifestsPerCreator)
      throw new HttpError(429, "too-many-manifests");
    const canonical = encodeSigned(signed);
    await mkdir(join(this.ctx.dataDir, "manifests", c), { recursive: true });
    await writeFileAtomic(join(this.ctx.dataDir, "manifests", c, `${id}.cbor`), canonical);
    this.addManifest(c, { id, signed, bytes: canonical });
    this.log.debug("manifest accepted", { creator: c, publication: m.publication });
    this.kick();
    return "accepted";
  }

  // ---------------------------------------------------------------- trust & assignments

  /** Applies root-signed delegations/revocations for an enrolled creator. Returns objects added. */
  applyTrust(c: string, delegations: Uint8Array[], revocations: Uint8Array[]): number {
    const rec = this.state.creators[c];
    if (!rec) return 0;
    const trust = this.trustFor(c);
    let added = 0;
    for (const r of revocations) {
      const hex = toHex(r);
      if (rec.revocations.includes(hex) || rec.revocations.length >= MAX_TRUST_OBJECTS) continue;
      if (this.tryTrust(() => trust.addRevocation(decodeSigned<Revocation>(r, "revocation")))) {
        rec.revocations.push(hex);
        added++;
      }
    }
    for (const d of delegations) {
      const hex = toHex(d);
      if (rec.delegations.includes(hex) || rec.delegations.length >= MAX_TRUST_OBJECTS) continue;
      if (this.tryTrust(() => trust.addDelegation(decodeSigned<Delegation>(d, "delegation")))) {
        rec.delegations.push(hex);
        added++;
      }
    }
    if (added > 0) {
      // A revoked assignment signer no longer governs replication; keep data, drop the policy.
      const signed = this.book.signed(c);
      if (signed && !trust.authorizes(signed.signer, "server", "assign")) {
        this.log.warn("current assignment signer revoked; discarding policy", { creator: c });
        this.book.removeCreator(c);
        this.book.addCreator(trust);
        rec.assignment = null;
      }
      void this.persist();
    }
    return added;
  }

  /** Verifies and adopts a signed assignment, then relays it to connected Agents. */
  importAssignment(bytes: Uint8Array, from?: string): AcceptResult | "not-enrolled" {
    const signed = decodeAssignment(bytes);
    const c = toHex(signed.body.creator);
    const rec = this.state.creators[c];
    if (!rec || this.state.blocked.includes(c)) return "not-enrolled";
    const now = this.nowSec();
    const res = this.book.accept(signed, now);
    if (res === "accepted" || res === "conflict-replaced") {
      const canonical = encodeAssignment(signed);
      rec.assignment = { bytes: toHex(canonical), acceptedAt: Math.floor(now) };
      void this.persist();
      this.log.info("assignment accepted", {
        creator: c,
        seq: signed.body.seq,
        policies: signed.body.policies.length,
        result: res,
      });
      for (const p of this.peers.values())
        if (p.key !== from && p.role === "agent")
          p.link?.send({ t: "assignment", bytes: canonical });
      this.requestManifests();
      this.kick();
    }
    return res;
  }

  /** Asks connected peers for referenced manifests we do not have yet (rate-limited per hash). */
  private requestManifests(): void {
    const now = Date.now();
    let sent = 0;
    for (const c of this.allocations.creators()) {
      const cur = this.book.get(c, this.nowSec());
      for (const p of cur?.assignment.policies ?? []) {
        const id = toHex(p.manifestHash);
        if (this.manifestById(c, id) || now - (this.wants.get(id) ?? 0) < WANT_RETRY_MS) continue;
        this.wants.set(id, now);
        for (const peer of this.peers.values())
          peer.link?.send({ t: "want", hash: p.manifestHash });
        if (++sent >= 64) return;
      }
    }
  }

  // ---------------------------------------------------------------- networking

  private isBanned(key: string): boolean {
    const p = this.peers.get(key);
    return !!p && p.bannedUntil > Date.now();
  }

  /** HyperDHT firewall: true rejects the connection. */
  private firewall(key: string): boolean {
    if (this.stopping || key === this.agentId || this.isBanned(key)) return true;
    const connected = [...this.peers.values()].filter((p) => p.link).length;
    return connected >= this.config.maxPeers && !this.peers.get(key)?.link;
  }

  private peer(key: string): Peer {
    let p = this.peers.get(key);
    if (!p) {
      p = {
        key,
        link: null,
        initiator: "remote",
        connecting: false,
        role: null,
        region: "unknown",
        reports: new Map(),
        verified: new Map(),
        strikes: 0,
        bannedUntil: 0,
        lastSeen: 0,
        lastUptimeSample: 0,
      };
      this.peers.set(key, p);
    }
    return p;
  }

  private async ensureConnected(key: Uint8Array): Promise<void> {
    const hex = toHex(key);
    if (!this.dht || this.stopping || hex === this.agentId || this.isBanned(hex)) return;
    const p = this.peer(hex);
    if (p.link || p.connecting) return;
    if ([...this.peers.values()].filter((x) => x.link).length >= this.config.maxPeers) return;
    p.connecting = true;
    try {
      const socket = await openSocket(this.dht, key, this.identity, this.config.connectTimeoutMs);
      this.attach(socket, "self");
    } catch (e) {
      this.log.debug("connect failed", { peer: hex.slice(0, 16), err: (e as Error).message });
    } finally {
      p.connecting = false;
    }
  }

  private attach(socket: PeerSocket, initiator: "self" | "remote"): void {
    const key = toHex(socket.remotePublicKey);
    socket.on("error", () => undefined);
    if (this.stopping || this.isBanned(key) || key === this.agentId) {
      socket.destroy();
      return;
    }
    const p = this.peer(key);
    if (p.link && !p.link.closed) {
      // Simultaneous dials: both sides keep the connection initiated by the smaller key.
      const existing = p.initiator === "self" ? this.agentId : key;
      const incoming = initiator === "self" ? this.agentId : key;
      if (existing < incoming) {
        socket.destroy();
        return;
      }
      const old = p.link;
      p.link = null;
      old.close();
    }
    const link = new PeerLink(socket, {
      role: "agent",
      region: this.ctx.region,
      requestTimeoutMs: this.config.requestTimeoutMs,
      onMessage: (l, m) => this.onMessage(p, l, m),
      onClose: (l) => {
        if (p.link === l) p.link = null;
        if (p.link === null) {
          // Preservation first: claims of a disconnected peer never justify a release.
          p.reports.clear();
          p.verified.clear();
        }
      },
      onError: (_l, e) =>
        this.log.debug("peer link error", { peer: key.slice(0, 16), err: e.message }),
    });
    p.link = link;
    p.initiator = initiator;
    void link.ready.then((ok) => {
      if (ok && p.link === link) this.onLinkReady(p, link);
    });
  }

  private onLinkReady(p: Peer, link: PeerLink): void {
    p.role = link.remoteRole;
    p.region = link.remoteRegion;
    p.lastSeen = Date.now();
    for (const c of this.allocations.creators()) {
      const rec = this.state.creators[c];
      if (rec && (rec.delegations.length || rec.revocations.length))
        link.send({
          t: "trust",
          creator: fromHex(c),
          delegations: rec.delegations.map(fromHex),
          revocations: rec.revocations.map(fromHex),
        });
      const signed = this.book.signed(c);
      if (signed) link.send({ t: "assignment", bytes: encodeAssignment(signed) });
    }
    // Publishers receive reports too: they treat them only as candidates for their own checks.
    for (const w of this.wireReports()) link.send(w);
    this.wants.clear();
    this.requestManifests();
    this.kick();
  }

  private async onMessage(p: Peer, link: PeerLink, msg: WireMessage): Promise<void> {
    p.lastSeen = Date.now();
    switch (msg.t) {
      case "get": {
        const data = await this.serve(toHex(msg.id), false);
        link.send({ t: "data", rid: msg.rid, data });
        return;
      }
      case "report": {
        if (p.role !== "agent") return;
        const c = toHex(msg.creator);
        if (!this.allocations.get(c)) return;
        p.reports.set(c, {
          ...msg.report,
          agent: p.key,
          creator: c,
          reportedAt: this.nowSec(),
          verifiedAt: null,
        });
        return;
      }
      case "assignment":
        try {
          this.importAssignment(msg.bytes, p.key);
        } catch (e) {
          if (!(e instanceof AssignmentError)) throw e;
          this.log.debug("assignment rejected", { peer: p.key.slice(0, 16), err: e.message });
        }
        return;
      case "manifest":
        try {
          await this.importManifest(msg.bytes);
        } catch (e) {
          this.log.debug("manifest rejected", {
            peer: p.key.slice(0, 16),
            err: (e as Error).message,
          });
        }
        return;
      case "want": {
        const id = toHex(msg.hash);
        for (const map of this.manifests.values()) {
          const m = map.get(id);
          if (m) {
            link.send({ t: "manifest", bytes: m.bytes });
            return;
          }
        }
        return;
      }
      case "trust":
        this.applyTrust(toHex(msg.creator), msg.delegations, msg.revocations);
        return;
      default:
        return;
    }
  }

  /** Looks up a chunk by object id across held publications; null while not participating. */
  private async serve(idHex: string, browser: boolean): Promise<Uint8Array | null> {
    if (this.stopping || !this.allocations.isParticipating(this.nowSec())) return null;
    for (const key of this.chunkIndex.get(idHex) ?? []) {
      const [c, pub] = key.split("\n") as [string, string];
      if (!this.chunkStore.has(c, pub, idHex)) continue;
      const data = await this.chunkStore.get(c, pub, idHex);
      if (!data) {
        // The store evicted a corrupted chunk: forget it so the scheduler repairs it.
        this.resyncPublication(c, pub);
        this.kick();
        continue;
      }
      await this.bucket.take(data.length);
      this.stats.servedChunks++;
      this.stats.servedBytes += data.length;
      if (browser) {
        this.stats.browserServedBytes += data.length;
        this.recordDemand(c, pub);
      }
      return data;
    }
    return null;
  }

  private recordDemand(c: string, pub: string): void {
    const k = pubKey(c, pub);
    const cutoff = this.nowSec() - this.config.demandWindowSeconds;
    const list = (this.demand.get(k) ?? []).filter((t) => t >= cutoff);
    if (list.length < 100_000) list.push(this.nowSec());
    this.demand.set(k, list);
  }

  private demandOf(c: string, pub: string): number {
    const cutoff = this.nowSec() - this.config.demandWindowSeconds;
    return (this.demand.get(pubKey(c, pub)) ?? []).filter((t) => t >= cutoff).length;
  }

  private strike(p: Peer, reason: string): void {
    p.strikes++;
    p.reports.clear();
    p.verified.clear();
    this.log.warn("peer misbehaved", { peer: p.key.slice(0, 16), reason, strikes: p.strikes });
    if (p.strikes >= STRIKE_LIMIT) {
      p.bannedUntil = Date.now() + BAN_MS;
      p.link?.close();
      this.log.warn("peer banned", { peer: p.key.slice(0, 16) });
    }
  }

  private activeCreators(): string[] {
    return this.allocations.creators().filter((c) => this.allocations.get(c)?.state === "active");
  }

  private async discoveryTick(): Promise<void> {
    const dht = this.dht;
    if (!dht) return;
    const keys = new Map<string, Uint8Array>();
    for (const c of this.allocations.creators()) {
      const pk = this.state.creators[c]?.publisherKey;
      if (pk) keys.set(pk, fromHex(pk));
    }
    // Discovery runs for reclaiming creators too: graceful release needs fresh peer views.
    await Promise.all(
      this.allocations.creators().map(async (c) => {
        try {
          for (const k of await discover(dht, fromHex(c))) keys.set(toHex(k), k);
        } catch (e) {
          this.log.debug("discovery failed", { creator: c, err: (e as Error).message });
        }
      }),
    );
    await Promise.all([...keys.values()].map((k) => this.ensureConnected(k)));
    await this.ensureWebRtc();
  }

  private async announceTick(): Promise<void> {
    const dht = this.dht;
    if (!dht) return;
    for (const c of this.activeCreators()) {
      if (this.stopping) return;
      await announce(dht, fromHex(c), this.identity).catch((e: Error) =>
        this.log.debug("announce failed", { creator: c, err: e.message }),
      );
    }
  }

  private async ensureWebRtc(): Promise<void> {
    const urls = new Set(this.config.webrtc.signalingUrls);
    for (const c of this.activeCreators())
      for (const u of this.state.creators[c]?.signalingUrls ?? []) urls.add(u);
    for (const url of urls) {
      const cur = this.webrtc.get(url);
      if (cur?.agent || this.stopping) continue;
      try {
        const agent = await startWebRtcAgent({
          signalingUrl: url,
          identity: this.identity,
          source: { get: (id) => this.serve(id, true) },
          iceServers: this.config.webrtc.iceServers,
          maxPeers: this.config.webrtc.maxPeers,
        });
        if (this.stopping) agent.close();
        else this.webrtc.set(url, { agent, error: null });
      } catch (e) {
        this.webrtc.set(url, { agent: null, error: (e as Error).message });
        this.log.warn("signaling registration failed", { url, err: (e as Error).message });
      }
    }
  }

  // ---------------------------------------------------------------- reports & verification

  private wireReports(): WireMessage[] {
    const now = this.nowSec();
    const self = { id: this.agentId, region: this.ctx.region };
    const out: WireMessage[] = [];
    const creators = new Set([...this.allocations.creators(), ...this.holdingsMap.creators()]);
    for (const c of creators) {
      if (!this.allocations.get(c)) continue;
      const pending = this.lastPlan?.creators.find((s) => s.creator === c)?.pendingRelease ?? [];
      const r = selfReport(self, c, this.allocations, this.holdingsMap, now, pending);
      const policies = new Map(
        (this.book.get(c, now)?.assignment.policies ?? []).map((p) => [p.publication, p]),
      );
      const report: WireReport = {
        region: r.region,
        reportedAt: Math.floor(now),
        allocationBytes: r.allocationBytes,
        freeBytes: r.freeBytes,
        freeLiveBytes: r.freeLiveBytes,
        accepting: r.accepting,
        holdings: r.holdings.map((h) => {
          const pol = policies.get(h.publication);
          const full = pol && h.chunks !== "all" && h.chunks.length >= chunkCount(pol);
          return { publication: h.publication, chunks: full ? "all" : h.chunks };
        }),
        releasing: r.releasing,
      };
      out.push({ t: "report", creator: fromHex(c), report });
    }
    return out;
  }

  private broadcastReports(): void {
    const msgs = this.wireReports();
    for (const p of this.peers.values())
      if (p.role && p.link && !p.link.closed) for (const m of msgs) p.link.send(m);
  }

  /** Peer claims as the scheduler sees them: only publications we verified recently count. */
  private peerReports(now: number): PeerReport[] {
    const out: PeerReport[] = [];
    for (const p of this.peers.values()) {
      if (p.role !== "agent" || this.isBanned(p.key)) continue;
      for (const r of p.reports.values()) {
        const policies = new Set(
          (this.book.get(r.creator, now)?.assignment.policies ?? []).map((x) => x.publication),
        );
        let verifiedAt: number | null = null;
        const holdings = r.holdings.filter((h) => {
          if (!policies.has(h.publication)) return true;
          const t = p.verified.get(pubKey(r.creator, h.publication));
          if (t === undefined || now - t > this.params.verifyFreshSeconds) return false;
          verifiedAt = verifiedAt === null ? t : Math.min(verifiedAt, t);
          return true;
        });
        out.push({ ...r, holdings, verifiedAt });
      }
    }
    return out;
  }

  private verifyTick(): Promise<void> {
    const run = this.verifyClaims().finally(() => {
      this.verifying = null;
    });
    this.verifying = run;
    return run;
  }

  /**
   * Spot-checks peers' claims by fetching random claimed chunks and hash-verifying them. Wrong bytes
   * are a strike; a missing chunk only withdraws verification. This is weaker than the Phase 7
   * storage challenges (a peer could proxy), which is documented.
   */
  private async verifyClaims(): Promise<void> {
    const now = this.nowSec();
    const refresh = this.params.verifyFreshSeconds / 2;
    for (const p of [...this.peers.values()]) {
      if (this.stopping) return;
      const link = p.link;
      if (p.role !== "agent" || !link || link.closed || this.isBanned(p.key)) continue;
      let budget = 4;
      for (const r of [...p.reports.values()]) {
        const cur = this.book.get(r.creator, now);
        if (!cur) continue;
        for (const h of shuffle([...r.holdings], this.rng)) {
          if (budget <= 0 || r.releasing.includes(h.publication)) continue;
          const policy = cur.assignment.policies.find((x) => x.publication === h.publication);
          const m = policy && this.policyManifest(r.creator, policy);
          if (!policy || !m) continue;
          const key = pubKey(r.creator, h.publication);
          const t = p.verified.get(key);
          if (t !== undefined && now - t < refresh) continue;
          budget--;
          const claimed = h.chunks === "all" ? [...m.signed.body.chunks.keys()] : h.chunks;
          const sample = shuffle([...claimed], this.rng).slice(0, this.config.verifySamples);
          let ok = true;
          let bad = false;
          for (const i of sample) {
            const id = m.signed.body.chunks[i];
            if (!id) {
              bad = true;
              break;
            }
            let b: Uint8Array | null;
            try {
              b = await link.request(id);
            } catch {
              ok = false;
              break; // inconclusive (timeout or closed)
            }
            if (b === null) {
              ok = false;
              if (r.accepting) p.verified.delete(key);
              break;
            }
            if (!equalBytes(hash(b), id)) {
              bad = true;
              break;
            }
          }
          this.stats.verifications++;
          if (bad) {
            this.stats.failedVerifications++;
            this.stats.rejectedChunks++;
            this.strike(p, "claimed chunk failed verification");
            break;
          }
          if (ok) p.verified.set(key, this.nowSec());
        }
      }
    }
  }

  // ---------------------------------------------------------------- scheduler round

  private scheduleRound(ms: number): void {
    if (this.stopping) return;
    const prev = this.timers.get("round");
    if (prev) clearTimeout(prev);
    this.timers.set(
      "round",
      setTimeout(() => {
        void this.runRound()
          .catch((e: Error) => {
            this.log.error("round failed", { err: e.message });
            return null;
          })
          .then((plan) => {
            const c = this.config;
            const next = this.kickPending
              ? c.minRoundDelayMs
              : Math.min(
                  c.maxRoundDelayMs,
                  Math.max(c.minRoundDelayMs, (plan?.nextScanSeconds ?? 60) * 1000),
                );
            this.kickPending = false;
            this.scheduleRound(next);
          });
      }, ms),
    );
  }

  /** Requests an early round (after the minimum delay), e.g. after new assignments or peers. */
  kick(): void {
    if (!this.running) return;
    if (this.roundRunning) this.kickPending = true;
    else this.scheduleRound(this.config.minRoundDelayMs);
  }

  /** One scheduler round: plan, release, fetch (hash-verified), then advertise. */
  runRound(): Promise<Plan> {
    return this.exclusive(async () => {
      this.roundRunning = true;
      try {
        return await this.round();
      } finally {
        this.roundRunning = false;
      }
    });
  }

  private async round(): Promise<Plan> {
    const now = this.nowSec();
    this.roundCount++;
    this.lastRoundAt = now;
    await this.dropSuperseded(now);
    for (const p of this.peers.values()) {
      if (p.role !== "agent" || Date.now() - p.lastUptimeSample < UPTIME_SAMPLE_MS) continue;
      p.lastUptimeSample = Date.now();
      this.uptime.observe(p.key, now, !!p.link && !p.link.closed);
    }
    const assignments = new Map<string, CurrentAssignment>();
    for (const c of this.allocations.creators()) {
      const cur = this.book.get(c, now);
      if (cur) assignments.set(c, cur);
    }
    const plan = planRound({
      self: { id: this.agentId, region: this.ctx.region },
      now,
      assignments,
      allocations: this.allocations,
      holdings: this.holdingsMap,
      reports: this.peerReports(now),
      uptime: this.uptime,
      demand: (c, p) => this.demandOf(c, p),
      rng: this.rng,
      params: this.params,
      announcedReleases: this.announced,
    });
    this.lastPlan = plan;
    this.announced = new Set(
      plan.creators.flatMap((s) => s.pendingRelease.map((pub) => pubKey(s.creator, pub))),
    );

    for (const d of plan.drop) {
      await this.dropPublication(d.creator, d.publication);
      this.log.info("released publication", {
        creator: d.creator,
        publication: d.publication,
        reason: d.reason,
      });
    }
    for (const c of this.allocations.creators()) {
      const a = this.allocations.get(c);
      if (!a) continue;
      if (a.state === "reclaiming" && this.holdingsMap.publications(c).size === 0) {
        this.allocations.finishRemoval(c);
        await this.forgetCreator(c);
        this.log.info("creator removal finished", { creator: c });
        continue;
      }
      if (
        a.shrinkDeadline !== null &&
        this.holdingsMap.used(c, "storage") <= a.storageBytes &&
        this.holdingsMap.used(c, "live") <= a.liveBytes
      )
        this.allocations.clearShrink(c);
      this.syncRecord(c);
    }
    // Not a member any more (e.g. purged) but holdings remained: handled by "not-member" drops.
    this.requestManifests();
    if (plan.participating)
      for (const f of plan.fetch) {
        if (this.stopping || !this.allocations.isParticipating(this.nowSec())) break;
        await this.executeFetch(f);
      }
    this.gcManifests();
    this.broadcastReports();
    await this.persist();
    return plan;
  }

  /** Held copies whose policy now points at a different manifest are stale chunk sets. */
  private async dropSuperseded(now: number): Promise<void> {
    for (const [k, id] of [...this.heldManifest]) {
      const [c, pub] = k.split("\n") as [string, string];
      const policy = this.book.get(c, now)?.assignment.policies.find((p) => p.publication === pub);
      if (policy && toHex(policy.manifestHash) !== id) {
        this.log.info("publication re-published; releasing old copy", {
          creator: c,
          publication: pub,
        });
        await this.dropPublication(c, pub);
      }
    }
  }

  private async dropPublication(c: string, pub: string): Promise<void> {
    this.holdingsMap.remove(c, pub);
    this.heldManifest.delete(pubKey(c, pub));
    await this.chunkStore.deletePublication(c, pub);
  }

  private resyncPublication(c: string, pub: string): void {
    const m = this.manifestById(c, this.heldManifest.get(pubKey(c, pub)) ?? "");
    if (!m) return;
    const gone = [...this.holdingsMap.chunks(c, pub)].filter((i) => {
      const id = m.signed.body.chunks[i];
      return !id || !this.chunkStore.has(c, pub, toHex(id));
    });
    if (gone.length) this.holdingsMap.remove(c, pub, gone);
    if (this.holdingsMap.chunks(c, pub).size === 0) this.heldManifest.delete(pubKey(c, pub));
  }

  private sourcesFor(c: string, pub: string): ObjectSource[] {
    const claimed: Peer[] = [];
    const publishers: Peer[] = [];
    const rest: Peer[] = [];
    for (const p of this.peers.values()) {
      if (!p.link || p.link.closed || !p.role || this.isBanned(p.key)) continue;
      if (p.role === "publisher") publishers.push(p);
      else if (p.reports.get(c)?.holdings.some((h) => h.publication === pub)) claimed.push(p);
      else rest.push(p);
    }
    const ordered = [
      ...shuffle(claimed, this.rng),
      ...shuffle(publishers, this.rng),
      ...shuffle(rest, this.rng),
    ].slice(0, MAX_SOURCES);
    return ordered.map((p) => ({
      name: p.key,
      fetch: async (id: Uint8Array) => {
        if (this.stopping || !this.allocations.isParticipating(this.nowSec()))
          throw new Error("not participating");
        const link = p.link;
        if (!link || link.closed) throw new Error("peer disconnected");
        const b = await link.request(id);
        if (b && !equalBytes(hash(b), id)) {
          this.stats.rejectedChunks++;
          this.strike(p, "served a chunk that failed hash verification");
        }
        return b;
      },
    }));
  }

  private async executeFetch(f: FetchAction): Promise<void> {
    const c = f.creator;
    const policy = this.book
      .get(c, this.nowSec())
      ?.assignment.policies.find((p) => p.publication === f.publication);
    const m = policy && this.policyManifest(c, policy);
    if (!policy || !m) {
      this.log.debug("fetch deferred: manifest not yet available", {
        creator: c,
        publication: f.publication,
      });
      return;
    }
    const key = pubKey(c, f.publication);
    const held = this.heldManifest.get(key);
    if (held !== undefined && held !== m.id) return; // superseded copy still being released
    this.heldManifest.set(key, m.id);
    const body = m.signed.body;
    // Chunks the store already has (e.g. after a crash before holdings were saved) count first.
    this.syncFromStore(c, m, f.chunks);
    const have = this.holdingsMap.chunks(c, f.publication);
    const byId = new Map<string, number[]>();
    for (const i of f.chunks) {
      const id = body.chunks[i];
      if (!id || have.has(i)) continue;
      const h = toHex(id);
      byId.set(h, [...(byId.get(h) ?? []), i]);
    }
    if (byId.size === 0) return;
    const holdings = this.holdingsMap;
    const chunkStore = this.chunkStore;
    const stats = this.stats;
    const adapter: ObjectStore = {
      has: (ns, col, id) => chunkStore.has(ns, col, id),
      get: (ns, col, id) => chunkStore.get(ns, col, id),
      missing: (ns, col, wanted) => chunkStore.missing(ns, col, wanted),
      async put(ns, col, bytes) {
        const id = toHex(hash(bytes));
        const idx = byId.get(id) ?? [];
        const added: number[] = [];
        try {
          for (const i of idx) {
            holdings.add(ns, col, f.pool, i, chunkBytes(body, i));
            added.push(i);
          }
          const out = await chunkStore.put(ns, col, bytes);
          stats.fetchedChunks++;
          stats.fetchedBytes += bytes.length;
          return out;
        } catch (e) {
          holdings.remove(ns, col, added);
          if (e instanceof AllocationError && e.code === "quota") {
            const q = new Error(e.message);
            q.name = "QuotaError"; // repair() stops cleanly on quota exhaustion
            throw q;
          }
          throw e;
        }
      },
    };
    const report = await repair(
      adapter,
      { namespace: c, collection: f.publication, objects: [...byId.keys()].map(fromHex) },
      this.sourcesFor(c, f.publication),
      { concurrency: this.config.fetchConcurrency },
    );
    if (this.holdingsMap.chunks(c, f.publication).size === 0) this.heldManifest.delete(key);
    this.log.info("fetch", {
      creator: c,
      publication: f.publication,
      reason: f.reason,
      wanted: report.wanted,
      repaired: report.repaired,
      unavailable: report.unavailable.length,
      rejectedFrom: Object.keys(report.rejectedFrom).length,
      quotaExceeded: report.quotaExceeded,
    });
  }

  /** Re-verifies every stored chunk; corrupted or missing chunks leave holdings and get repaired. */
  integrityScan(): Promise<{ checked: number; corrupted: number; missing: number }> {
    return this.exclusive(async () => {
      const r = await this.chunkStore.scan();
      if (r.corrupted.length || r.missing.length) {
        for (const k of [...this.heldManifest.keys()]) {
          const [c, pub] = k.split("\n") as [string, string];
          this.resyncPublication(c, pub);
        }
        this.log.warn("integrity scan found damaged chunks", {
          corrupted: r.corrupted.length,
          missing: r.missing.length,
        });
        this.kick();
      }
      return { checked: r.checked, corrupted: r.corrupted.length, missing: r.missing.length };
    });
  }

  /** Forces an immediate claim-verification pass (tests and diagnostics). */
  verifyNow(): Promise<void> {
    return this.verifying ?? this.verifyTick();
  }

  // ---------------------------------------------------------------- membership & controls

  private requireCreator(c: string): CreatorRecord {
    if (!HEX32.test(c)) throw new HttpError(400, "bad-creator");
    const rec = this.state.creators[c];
    if (!rec) throw new HttpError(404, "not-enrolled");
    return rec;
  }

  /** Enroll (or update) a creator from an invitation with explicit consent and manual allocations. */
  async enroll(req: EnrollRequest): Promise<{ creator: string; signed: boolean }> {
    if (req.consent !== true) throw new HttpError(400, "consent-required");
    let inv;
    let signed: boolean;
    try {
      ({ invitation: inv, signed } = parseInvitation(req.invitation));
    } catch (e) {
      throw new HttpError(400, "bad-invitation", (e as Error).message);
    }
    const c = inv.creator;
    if (this.state.blocked.includes(c)) throw new HttpError(403, "blocked");
    let storageBytes: number;
    let liveBytes: number;
    try {
      storageBytes = parseBytes(req.storageBytes);
      liveBytes = parseBytes(req.liveBytes ?? 0);
    } catch (e) {
      throw new HttpError(400, "bad-allocation", (e as Error).message);
    }
    const existing = this.state.creators[c];
    if (inv.origin !== undefined) {
      const pinned = this.state.pins[inv.origin];
      if (pinned !== undefined && pinned !== c)
        throw new HttpError(
          409,
          "origin-pinned",
          "this website is pinned to a different creator key",
        );
      if (existing?.origin && existing.origin !== inv.origin)
        throw new HttpError(409, "creator-origin-mismatch", "creator is pinned to another website");
    }
    const now = this.nowSec();
    try {
      this.allocations.setCreator(c, { storageBytes, liveBytes }, now, this.holdingsMap);
    } catch (e) {
      throw new HttpError(400, "allocation", (e as Error).message);
    }
    const rec: CreatorRecord = existing ?? {
      name: inv.name,
      origin: null,
      publisherKey: null,
      signalingUrls: [],
      enrolledAt: Math.floor(now),
      storageBytes,
      liveBytes,
      state: "active",
      reclaimDeadline: null,
      shrinkDeadline: null,
      delegations: [],
      revocations: [],
      assignment: null,
    };
    rec.name = inv.name;
    rec.origin = inv.origin ?? rec.origin;
    rec.publisherKey = inv.publisherKey ?? rec.publisherKey;
    rec.signalingUrls = inv.signalingUrls ?? rec.signalingUrls;
    this.state.creators[c] = rec;
    if (inv.origin !== undefined) this.state.pins[inv.origin] = c;
    this.syncRecord(c);
    const trust = this.trustFor(c);
    this.book.addCreator(trust);
    this.applyTrust(c, (inv.delegations ?? []).map(fromHex), (inv.revocations ?? []).map(fromHex));
    await this.persist();
    this.log.info("creator enrolled", {
      creator: c,
      name: inv.name,
      storageBytes,
      liveBytes,
      signed,
    });
    if (this.running) {
      void this.announceTick().catch(() => undefined);
      void this.discoveryTick().catch(() => undefined);
      for (const p of this.peers.values()) if (p.link && p.role) this.onLinkReady(p, p.link);
      this.kick();
    }
    return { creator: c, signed };
  }

  /** Change a creator's manual allocation. Shrinking below use releases gracefully. */
  async setAllocation(
    c: string,
    limits: { storageBytes: number; liveBytes: number },
  ): Promise<void> {
    this.requireCreator(c);
    const a = this.allocations.get(c);
    if (!a || a.state !== "active") throw new HttpError(409, "not-active");
    try {
      this.allocations.setCreator(c, limits, this.nowSec(), this.holdingsMap);
    } catch (e) {
      throw new HttpError(400, "allocation", (e as Error).message);
    }
    this.syncRecord(c);
    await this.persist();
    this.kick();
  }

  /**
   * Leave a creator. "graceful" releases copies only once fresh verified replacements exist or the
   * grace period ends; "immediate" purges now (the volunteer's hard override).
   */
  async leave(c: string, mode: "graceful" | "immediate" = "graceful"): Promise<void> {
    this.requireCreator(c);
    if (mode === "graceful") {
      this.allocations.removeCreator(c, this.nowSec(), "graceful");
      this.syncRecord(c);
      await this.persist();
      this.kick();
      return;
    }
    await this.exclusive(async () => {
      this.allocations.removeCreator(c, this.nowSec(), "immediate");
      for (const pub of this.holdingsMap.publications(c).keys()) await this.dropPublication(c, pub);
      await this.chunkStore.purgeCreator(c);
      await this.forgetCreator(c);
    });
    this.log.info("creator purged", { creator: c });
  }

  private async forgetCreator(c: string): Promise<void> {
    for (const k of [...this.heldManifest.keys()])
      if (k.startsWith(`${c}\n`)) this.heldManifest.delete(k);
    for (const id of [...(this.manifests.get(c)?.keys() ?? [])]) this.removeManifest(c, id);
    this.manifests.delete(c);
    await rm(join(this.ctx.dataDir, "manifests", c), { recursive: true, force: true });
    this.book.removeCreator(c);
    this.trusts.delete(c);
    for (const p of this.peers.values()) p.reports.delete(c);
    delete this.state.creators[c];
    await this.persist();
  }

  /** Purge a creator now and refuse future enrollment, assignments and manifests from it. */
  async block(c: string): Promise<void> {
    if (!HEX32.test(c)) throw new HttpError(400, "bad-creator");
    if (this.state.creators[c]) await this.leave(c, "immediate");
    if (!this.state.blocked.includes(c)) this.state.blocked.push(c);
    await this.persist();
  }

  async unblock(c: string): Promise<void> {
    this.state.blocked = this.state.blocked.filter((x) => x !== c);
    await this.persist();
  }

  async pause(): Promise<void> {
    this.allocations.pause();
    this.state.paused = true;
    await this.persist();
    this.broadcastReports();
  }

  async resume(): Promise<void> {
    this.allocations.resume();
    this.state.paused = false;
    await this.persist();
    this.kick();
  }

  async setSchedule(windows: ScheduleWindow[]): Promise<void> {
    const ok = (w: unknown): w is ScheduleWindow => {
      const x = w as ScheduleWindow;
      return (
        typeof w === "object" &&
        w !== null &&
        Array.isArray(x.days) &&
        typeof x.startMinute === "number" &&
        typeof x.endMinute === "number"
      );
    };
    if (!Array.isArray(windows) || windows.length > 64 || !windows.every(ok))
      throw new HttpError(400, "bad-schedule", "windows must be {days, startMinute, endMinute}");
    windows = windows.map((w) => ({
      days: [...w.days],
      startMinute: w.startMinute,
      endMinute: w.endMinute,
    }));
    try {
      this.allocations.setSchedule(windows);
    } catch (e) {
      throw new HttpError(400, "bad-schedule", (e as Error).message);
    }
    this.state.schedule = windows;
    await this.persist();
    this.kick();
  }

  // ---------------------------------------------------------------- status & routes

  status(): unknown {
    const now = this.nowSec();
    const plan = this.lastPlan;
    return {
      paused: this.allocations.paused,
      participating: this.allocations.isParticipating(now),
      schedule: this.state.schedule,
      blocked: this.state.blocked,
      module: {
        storageBytes: this.config.storageBytes,
        liveBytes: this.config.liveBytes,
        usedBytes: this.holdingsMap.totalUsed(),
        storeBytes: this.chunkStore.usedBytes,
      },
      creators: Object.entries(this.state.creators).map(([c, rec]) => {
        const cur = this.book.get(c, now);
        const st: CreatorStatus | undefined = plan?.creators.find((s) => s.creator === c);
        return {
          creator: c,
          name: rec.name,
          origin: rec.origin,
          publisherKey: rec.publisherKey,
          state: rec.state,
          allocation: { storageBytes: rec.storageBytes, liveBytes: rec.liveBytes },
          used: {
            storage: this.holdingsMap.used(c, "storage"),
            live: this.holdingsMap.used(c, "live"),
          },
          reclaimDeadline: rec.reclaimDeadline,
          shrinkDeadline: rec.shrinkDeadline,
          publications: [...this.holdingsMap.publications(c)].map(([pub, h]) => ({
            publication: pub,
            pool: h.pool,
            chunks: h.chunks.size,
          })),
          assignment: cur
            ? {
                seq: cur.assignment.seq,
                expires: cur.assignment.expires,
                expired: cur.expired,
                policies: cur.assignment.policies.length,
                tombstones: cur.assignment.tombstones.length,
              }
            : null,
          manifests: this.manifests.get(c)?.size ?? 0,
          health: st
            ? {
                worstReplicas: st.worstReplicas,
                averageReplicas: st.averageReplicas,
                underReplicated: st.underReplicated,
                belowDesired: st.belowDesired,
                insufficientCapacity: st.insufficientCapacity,
                shortBytes: st.shortBytes,
                pendingRelease: st.pendingRelease,
                policyExpired: st.policyExpired,
                freshReports: st.freshReports,
                staleReports: st.staleReports,
                rejectedReports: st.rejectedReports,
              }
            : null,
        };
      }),
      peers: [...this.peers.values()].map((p) => ({
        key: p.key,
        connected: !!p.link && !p.link.closed,
        role: p.role,
        region: p.region,
        strikes: p.strikes,
        banned: this.isBanned(p.key),
        creators: [...p.reports.keys()],
      })),
      transfer: { ...this.stats },
      rounds: {
        count: this.roundCount,
        lastAt: this.lastRoundAt,
        nextScanSeconds: plan?.nextScanSeconds ?? null,
        fetches: plan?.fetch.length ?? 0,
        drops: plan?.drop.length ?? 0,
      },
      webrtc: [...this.webrtc].map(([url, w]) => ({
        url,
        registered: !!w.agent,
        error: w.error,
        stats: w.agent ? { ...w.agent.stats } : null,
      })),
    };
  }

  routes(): ControlRoute[] {
    const body = (r: ControlRequest): Record<string, unknown> => {
      if (r.body === null || r.body === undefined) return {};
      if (typeof r.body !== "object" || Array.isArray(r.body))
        throw new HttpError(400, "bad-body", "JSON object expected");
      return r.body as Record<string, unknown>;
    };
    const creator = (r: ControlRequest): string => {
      const c = r.params.creator ?? "";
      this.requireCreator(c);
      return c;
    };
    const hexBytes = (v: unknown, name: string): Uint8Array => {
      if (typeof v !== "string" || !/^([0-9a-f]{2})+$/.test(v))
        throw new HttpError(400, "bad-body", `${name} must be hex`);
      return fromHex(v);
    };
    const bytesOf = (v: unknown, name: string): number => {
      try {
        return parseBytes(v);
      } catch {
        throw new HttpError(400, "bad-body", `${name} must be a byte size`);
      }
    };
    return [
      { method: "GET", path: "/status", handler: () => this.status() },
      {
        method: "GET",
        path: "/creators",
        handler: () => (this.status() as { creators: unknown }).creators,
      },
      { method: "GET", path: "/peers", handler: () => (this.status() as { peers: unknown }).peers },
      {
        method: "POST",
        path: "/enroll",
        handler: (r) => {
          const b = body(r);
          return this.enroll({
            invitation: b.invitation,
            storageBytes: b.storageBytes as number | string,
            liveBytes: (b.liveBytes ?? 0) as number | string,
            consent: b.consent === true,
          });
        },
      },
      {
        method: "PUT",
        path: "/creators/:creator/allocation",
        handler: async (r) => {
          const c = creator(r);
          const b = body(r);
          const cur = this.allocations.get(c);
          await this.setAllocation(c, {
            storageBytes: bytesOf(b.storageBytes ?? cur?.storageBytes, "storageBytes"),
            liveBytes: bytesOf(b.liveBytes ?? cur?.liveBytes, "liveBytes"),
          });
          return { ok: true };
        },
      },
      {
        method: "POST",
        path: "/creators/:creator/leave",
        handler: async (r) => {
          const mode = body(r).mode ?? "graceful";
          if (mode !== "graceful" && mode !== "immediate")
            throw new HttpError(400, "bad-body", "mode must be graceful|immediate");
          await this.leave(creator(r), mode);
          return { ok: true };
        },
      },
      {
        method: "POST",
        path: "/creators/:creator/block",
        handler: async (r) => {
          await this.block(r.params.creator ?? "");
          return { ok: true };
        },
      },
      {
        method: "DELETE",
        path: "/blocked/:creator",
        handler: async (r) => {
          await this.unblock(r.params.creator ?? "");
          return { ok: true };
        },
      },
      {
        method: "POST",
        path: "/pause",
        handler: async () => {
          await this.pause();
          return { ok: true };
        },
      },
      {
        method: "POST",
        path: "/resume",
        handler: async () => {
          await this.resume();
          return { ok: true };
        },
      },
      {
        method: "PUT",
        path: "/schedule",
        handler: async (r) => {
          const w = body(r).windows;
          if (!Array.isArray(w)) throw new HttpError(400, "bad-body", "windows must be a list");
          await this.setSchedule(w as ScheduleWindow[]);
          return { ok: true };
        },
      },
      {
        method: "POST",
        path: "/assignments",
        handler: (r) => {
          try {
            return { result: this.importAssignment(hexBytes(body(r).assignment, "assignment")) };
          } catch (e) {
            if (e instanceof AssignmentError) throw new HttpError(400, "bad-assignment", e.message);
            throw e;
          }
        },
      },
      {
        method: "POST",
        path: "/manifests",
        handler: async (r) => ({
          result: await this.importManifest(hexBytes(body(r).manifest, "manifest")),
        }),
      },
      {
        method: "POST",
        path: "/scan",
        handler: () => this.integrityScan(),
      },
    ];
  }
}
