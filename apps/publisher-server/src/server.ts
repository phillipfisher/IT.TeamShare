import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { statfs, readFile, mkdir } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import { toHex, type KeyPair } from "@teamshare/crypto";
import type { Tools } from "@teamshare/media";
import type { HyperDHT, WireReport } from "@teamshare/native-network";
import { MAX_CHUNK_SIZE, encodeSigned } from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  AGENT_REPORT_SKEW_SECONDS,
  AssignmentIssuer,
  CatalogWriter,
  ConflictError,
  HttpHandoffNotifier,
  InputError,
  JobQueue,
  JobRunner,
  KeyStore,
  PackageReceiver,
  ReplicaVerifier,
  RetryableError,
  Seeder,
  assessReadiness,
  atomicWriteFile,
  checkAgentClaim,
  checkMeta,
  checkReplicationSettings,
  createPipeline,
  decideKeyRelease,
  discardJobOutput,
  handoffPayload,
  isReleased,
  isValidId,
  localCommitter,
  memberAllowed,
  nowSec,
  openMembership,
  publicView,
  resolveImportPath,
  toB64,
  verifyServerCopy,
  type AccessPolicy,
  type AgentClaim,
  type BeginPackageRequest,
  type Clock,
  type Job,
  type JobSpec,
  type Membership,
  type PublicationRecord,
  type PublicationStatus,
  type ReleaseMode,
  type ReplicationSettings,
  type ServerCopyReport,
} from "@teamshare/publisher-core";
import { AuthError, type Authenticator, type Principal } from "./auth.js";
import {
  CSRF_COOKIE,
  Csrf,
  HttpStatusError,
  RateLimiter,
  readBody,
  readJson,
  requestOrigin,
  securityHeaders,
  sendBytes,
  sendJson,
} from "./http.js";
import { TrustManager, parseTrustBody, type TrustLists } from "./trust.js";
import { UploadStore } from "./uploads.js";

type DhtKeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };

export interface PublisherServerOptions {
  dataDir: string;
  /** Creator root public key (the root secret stays offline). */
  creator: Uint8Array;
  /** Delegated server key (role server, scopes catalog/publish/assign). */
  signer: KeyPair;
  /** Encoded signed delegations / revocations issued by the creator root. */
  delegations: Uint8Array[];
  revocations?: Uint8Array[];
  /**
   * Re-reads operator-managed trust sources (e.g. `TEAMSHARE_DELEGATIONS_FILE`) for
   * `POST /api/trust/reload`. Runtime additions are persisted in `dataDir/trust.json`.
   */
  reloadTrust?: () => Promise<TrustLists>;
  authenticator: Authenticator;
  /** The origin the dashboard is served from, e.g. https://publisher.example.org. */
  publicOrigin: string;
  /** Additional origins allowed to perform cookie-authenticated mutations. */
  allowedOrigins?: string[];
  /** Website origins allowed to call POST /api/keys/:publication with credentials (CORS). */
  keyReleaseOrigins?: string[];
  csrfSecret: Uint8Array;
  /** Key-encryption key for private publication keys at rest. */
  kek?: Uint8Array;
  /** Server-side import root; imports are disabled when unset. */
  importRoot?: string;
  dht?: HyperDHT;
  dhtKeyPair?: DhtKeyPair;
  tools?: Tools;
  chunkSize?: number;
  quotaBytes: number;
  maxUploadBytes: number;
  storageLowBytes?: number;
  retryDelaySeconds?: number;
  serverCopyRecheckSeconds?: number;
  /** Chunks sampled per replica verification (default 8: first, last and random others). */
  replicaSample?: number;
  /** How long one verification counts (default 86400 s). */
  replicaTtlSeconds?: number;
  /** A reported replica is re-verified once its verification is older than this (default 3600 s). */
  replicaRecheckSeconds?: number;
  /** Minimum delay between verification attempts for one agent and publication (default 15 s). */
  replicaRetryMs?: number;
  handoff?: HttpHandoffNotifier;
  clock?: Clock;
  host?: string;
  port?: number;
  tickMs?: number;
  requestsPerMinute?: number;
  keyReleasesPerMinute?: number;
  log?: (msg: string) => void;
}

const ID = "([A-Za-z0-9_-]{1,128})";
const PUBLIC_DIR = fileURLToPath(new URL("../public/", import.meta.url));
const STATIC: Record<string, [string, string]> = {
  "/dashboard/": ["index.html", "text/html; charset=utf-8"],
  "/dashboard/dashboard.js": ["dashboard.js", "text/javascript; charset=utf-8"],
  "/dashboard/dashboard.css": ["dashboard.css", "text/css; charset=utf-8"],
};

interface CreateJobBody {
  source?: { uploadId?: unknown; importPath?: unknown };
  kind?: unknown;
  title?: unknown;
  private?: unknown;
  targetBytes?: unknown;
  maxRenditions?: unknown;
  segmentSeconds?: unknown;
  release?: unknown;
  publishAt?: unknown;
  access?: unknown;
  externalRef?: unknown;
  idempotencyKey?: unknown;
}

const optInt = (v: unknown, name: string, min: number, max: number): number | undefined => {
  if (v === undefined || v === null) return undefined;
  if (!Number.isSafeInteger(v) || (v as number) < min || (v as number) > max)
    throw new InputError(`${name} must be an integer in [${min}, ${max}]`);
  return v as number;
};

/** The TeamShare Publisher Server: authoritative catalog, complete server copy, job API. */
export class PublisherServer {
  readonly catalog: CatalogWriter;
  readonly store: ChunkStore;
  readonly keys: KeyStore;
  readonly queue: JobQueue;
  readonly runner: JobRunner;
  readonly receiver: PackageReceiver;
  readonly assignments: AssignmentIssuer;
  readonly replicas: ReplicaVerifier;
  readonly uploads: UploadStore;
  readonly membership: Membership;
  readonly trust: TrustManager;
  seeder: Seeder | null = null;
  private closing = false;
  private seederStart: Promise<void> | null = null;
  url = "";

  private http: Server | null = null;
  private csrf: Csrf;
  private clock: Clock;
  private mutationOrigins: Set<string>;
  private keyOrigins: Set<string>;
  private serverCopies = new Map<string, ServerCopyReport>();
  private copyChecks = new Map<string, Promise<ServerCopyReport>>();
  private chunkToPub = new Map<string, string>();
  private manifestToPub = new Map<string, string>();
  private verifyAttempts = new Map<string, number>();
  private verifications: Promise<void> = Promise.resolve();
  private pendingVerifications = 0;
  private ticker: NodeJS.Timeout | null = null;
  private limiter: RateLimiter;
  private keyLimiter: RateLimiter;
  private agentLimiter = new RateLimiter(1, 5_000);
  private staticCache = new Map<string, Buffer>();
  private log: (m: string) => void;

  private constructor(
    readonly o: PublisherServerOptions,
    parts: {
      catalog: CatalogWriter;
      store: ChunkStore;
      keys: KeyStore;
      queue: JobQueue;
      receiver: PackageReceiver;
      assignments: AssignmentIssuer;
      replicas: ReplicaVerifier;
      uploads: UploadStore;
      membership: Membership;
      trust: TrustManager;
    },
  ) {
    this.catalog = parts.catalog;
    this.store = parts.store;
    this.keys = parts.keys;
    this.queue = parts.queue;
    this.receiver = parts.receiver;
    this.assignments = parts.assignments;
    this.replicas = parts.replicas;
    this.uploads = parts.uploads;
    this.membership = parts.membership;
    this.trust = parts.trust;
    this.clock = o.clock ?? nowSec;
    this.log = o.log ?? (() => undefined);
    this.csrf = new Csrf(o.csrfSecret);
    const pub = new URL(o.publicOrigin).origin;
    this.mutationOrigins = new Set([
      pub,
      ...(o.allowedOrigins ?? []).map((x) => new URL(x).origin),
    ]);
    this.keyOrigins = new Set([pub, ...(o.keyReleaseOrigins ?? []).map((x) => new URL(x).origin)]);
    this.limiter = new RateLimiter(o.requestsPerMinute ?? 1200, 60_000);
    this.keyLimiter = new RateLimiter(o.keyReleasesPerMinute ?? 120, 60_000);
    const workDir = join(o.dataDir, "work");
    const creator = o.creator;
    const pipeline = createPipeline({
      creator,
      signer: o.signer,
      store: this.store,
      keys: this.keys,
      workDir,
      committer: localCommitter({
        catalog: this.catalog,
        store: this.store,
        keys: this.keys,
        clock: this.clock,
        seed: async (p) => {
          this.serverCopies.delete(p);
          await this.serverCopy(p);
        },
      }),
      clock: this.clock,
      ...(o.tools ? { tools: o.tools } : {}),
      ...(o.chunkSize ? { chunkSize: o.chunkSize } : {}),
    });
    this.runner = new JobRunner(this.queue, pipeline, {
      retryDelaySeconds: o.retryDelaySeconds ?? 30,
      pollMs: 250,
      onCancelled: async (j) => {
        await discardJobOutput(j, { store: this.store, keys: this.keys, workDir, creator });
        await this.removeUploadOf(j);
      },
      onFinished: (j) => {
        if (j.status === "done") void this.removeUploadOf(j);
        if (this.o.handoff) void this.o.handoff.notify(handoffPayload(j));
      },
    });
    this.catalog.onChange(() => {
      this.rebuildIndex();
      void this.pushAssignment();
    });
    this.rebuildIndex();
  }

  static async start(o: PublisherServerOptions): Promise<PublisherServer> {
    const clock = o.clock ?? nowSec;
    await mkdir(o.dataDir, { recursive: true });
    const trust = await TrustManager.open(
      o.creator,
      { delegations: o.delegations, revocations: o.revocations ?? [] },
      join(o.dataDir, "trust.json"),
      clock,
      o.log,
    );
    const catalog = await CatalogWriter.open(
      join(o.dataDir, "catalog"),
      trust.store,
      o.signer,
      clock,
    );
    try {
      const store = await ChunkStore.open(join(o.dataDir, "chunks"), o.quotaBytes);
      const keys = await KeyStore.open(join(o.dataDir, "keys"), o.kek);
      const queue = await JobQueue.open(join(o.dataDir, "jobs"), clock);
      const receiver = await PackageReceiver.open(
        join(o.dataDir, "packages"),
        catalog,
        store,
        keys,
        clock,
      );
      const assignments = await AssignmentIssuer.open(
        join(o.dataDir, "assignments"),
        catalog,
        o.signer,
        { clock },
      );
      const replicas = await ReplicaVerifier.open(join(o.dataDir, "replicas"), {
        clock,
        ...(o.replicaTtlSeconds !== undefined ? { ttlSeconds: o.replicaTtlSeconds } : {}),
        ...(o.dhtKeyPair ? { exclude: [o.dhtKeyPair.publicKey] } : {}),
      });
      const uploads = new UploadStore(join(o.dataDir, "uploads"), o.maxUploadBytes);
      await uploads.init();
      const membership = await loadMembership(join(o.dataDir, "membership.json"));
      const s = new PublisherServer(o, {
        catalog,
        store,
        keys,
        queue,
        receiver,
        assignments,
        replicas,
        uploads,
        membership,
        trust,
      });
      await s.listen();
      return s;
    } catch (e) {
      await catalog.close();
      throw e;
    }
  }

  private async listen(): Promise<void> {
    if (this.o.dht && this.o.dhtKeyPair) {
      // Agent seeding starts in the background: an unreachable DHT must not delay the API.
      const { dht, dhtKeyPair } = this.o;
      this.seederStart = Seeder.start({
        dht,
        keyPair: dhtKeyPair,
        creator: this.o.creator,
        store: this.store,
        resolve: (id) => this.chunkToPub.get(id),
        manifest: (h) => {
          const pub = this.manifestToPub.get(h);
          return pub ? this.catalog.manifestBytes(pub) : undefined;
        },
        membership: this.membership,
        trust: { delegations: this.trust.delegations, revocations: this.trust.revocations },
        onReport: (agent, report) => this.agentReport(agent, report),
      }).then(
        async (s) => {
          if (this.closing) return void (await s.close());
          this.seeder = s;
          s.setTrust(this.trust.delegations, this.trust.revocations);
          await this.pushAssignment();
        },
        (e: unknown) => this.log(`agent seeding unavailable: ${(e as Error).message}`),
      );
    }
    this.http = createServer((req, res) => void this.handle(req, res));
    this.http.requestTimeout = 0;
    this.http.headersTimeout = 30_000;
    await new Promise<void>((r) =>
      this.http?.listen(this.o.port ?? 0, this.o.host ?? "127.0.0.1", r),
    );
    const a = this.http.address() as AddressInfo;
    const host = a.family === "IPv6" ? `[${a.address}]` : a.address;
    this.url = `http://${host}:${a.port}`;
    this.runner.start();
    this.ticker = setInterval(
      () => void this.tick().catch(() => undefined),
      this.o.tickMs ?? 5_000,
    );
    this.ticker.unref();
  }

  async close(): Promise<void> {
    this.closing = true;
    if (this.ticker) clearInterval(this.ticker);
    await new Promise<void>((r) => {
      if (!this.http) return r();
      this.http.close(() => r());
      this.http.closeAllConnections();
    });
    await this.runner.stop();
    await this.verifications.catch(() => undefined);
    await this.seederStart;
    await this.seeder?.close().catch(() => undefined);
    this.receiver.close();
    this.replicas.close();
    this.queue.close();
    this.keys.close();
    this.store.close();
    await this.catalog.close();
  }

  private rebuildIndex(): void {
    const m = new Map<string, string>();
    const man = new Map<string, string>();
    for (const r of this.catalog.records()) {
      if (r.status !== "active") continue;
      man.set(r.manifestHash, r.publication);
      for (const c of this.catalog.chunkIds(r.publication)) m.set(c, r.publication);
    }
    this.chunkToPub = m;
    this.manifestToPub = man;
  }

  private async removeUploadOf(j: Job): Promise<void> {
    if (resolve(dirname(j.spec.source)) !== resolve(this.uploads.dir)) return;
    const id = basename(j.spec.source).replace(/\.part$/, "");
    if (isValidId(id)) await this.uploads.remove(id);
  }

  /** Cached complete-copy verification (re-hashes every chunk; rechecked when stale). */
  async serverCopy(publication: string, maxAge?: number): Promise<ServerCopyReport | null> {
    const rec = this.catalog.record(publication);
    const m = this.catalog.manifest(publication);
    if (!rec || rec.status !== "active" || !m) return null;
    const cached = this.serverCopies.get(publication);
    const age = maxAge ?? this.o.serverCopyRecheckSeconds ?? 300;
    if (cached && this.clock() - cached.verifiedAt <= age) return cached;
    let p = this.copyChecks.get(publication);
    if (!p) {
      p = verifyServerCopy(this.store, toHex(this.o.creator), m, this.clock()).finally(() =>
        this.copyChecks.delete(publication),
      );
      this.copyChecks.set(publication, p);
    }
    const report = await p;
    this.serverCopies.set(publication, report);
    return report;
  }

  async publicationStatus(publication: string): Promise<PublicationStatus | null> {
    const rec = this.catalog.record(publication);
    if (!rec) return null;
    const copy = rec.status === "active" ? await this.serverCopy(publication) : null;
    return {
      publication,
      committed: rec.status === "active",
      manifestHash: rec.manifestHash,
      serverCopy: {
        complete: copy?.complete ?? false,
        verifiedAt: copy?.verifiedAt ?? 0,
        missing: copy?.missing.length ?? rec.chunkCount,
      },
      verifiedReplicas: this.replicas.count(publication),
    };
  }

  /** Latches releases: schedule reached, or readiness achieved for "ready" publications. */
  async tick(): Promise<void> {
    await this.pushAssignment();
    const now = this.clock();
    for (const r of this.catalog.records()) {
      if (r.status !== "active" || r.releasedAt !== null) continue;
      if (isReleased(r, now)) {
        this.catalog.markReleased(
          r.publication,
          r.release === "scheduled" ? (r.publishAt ?? now) : now,
        );
      } else if (r.release === "ready") {
        const copy = await this.serverCopy(r.publication);
        const ready =
          (copy?.complete ?? false) &&
          this.replicas.count(r.publication) >= this.assignments.settings.minReplicas;
        if (ready) this.catalog.markReleased(r.publication, now);
      }
    }
  }

  /** Pushes the current signed assignment to connected Agents (re-issued when it changed). */
  private async pushAssignment(): Promise<void> {
    const s = this.seeder;
    if (!s || this.closing) return;
    try {
      s.setAssignment(await this.assignments.currentBytes());
    } catch (e) {
      this.log(`assignment push failed: ${(e as Error).message}`);
    }
  }

  /**
   * An Agent's wire report (identity = its Noise key). Fresh full-replica claims of active
   * publications become verification candidates; withdrawn or releasing claims stop counting at
   * once. A report never raises a count by itself.
   */
  private agentReport(agent: string, r: WireReport): void {
    if (!memberAllowed(this.membership, agent)) return;
    if (Math.abs(this.clock() - r.reportedAt) > AGENT_REPORT_SKEW_SECONDS) return;
    const releasing = new Set(r.releasing);
    const held = new Set<string>();
    for (const h of r.holdings) {
      if (releasing.has(h.publication)) continue;
      const rec = this.catalog.record(h.publication);
      if (rec?.status !== "active") continue;
      if (h.chunks !== "all") {
        const n = new Set(h.chunks.filter((i) => i < rec.chunkCount)).size;
        if (n < rec.chunkCount) continue;
      }
      held.add(h.publication);
    }
    for (const pub of this.replicas.publicationsOf(agent))
      if (!held.has(pub)) this.replicas.forget(agent, pub);
    for (const pub of held) this.queueVerification(agent, pub, false);
  }

  /** Queues an independent wire-protocol verification of `agent`'s copy of `publication`. */
  private queueVerification(agent: string, publication: string, force: boolean): boolean {
    const source = this.seeder;
    const rec = this.catalog.record(publication);
    const man = rec?.status === "active" ? this.catalog.manifest(publication) : undefined;
    if (!source || !man || this.pendingVerifications >= 1000) return false;
    const key = `${agent}\n${publication}`;
    const recheck = this.o.replicaRecheckSeconds ?? 3600;
    if (!force && this.replicas.verifiedWithin(agent, publication, recheck)) return false;
    const last = this.verifyAttempts.get(key) ?? 0;
    if (Date.now() - last < (this.o.replicaRetryMs ?? 15_000)) return false;
    this.verifyAttempts.set(key, Date.now());
    if (this.verifyAttempts.size > 100_000) this.verifyAttempts.clear();
    this.pendingVerifications++;
    this.verifications = this.verifications
      .then(async () => {
        if (this.closing || !memberAllowed(this.membership, agent)) return;
        if (this.catalog.record(publication)?.status !== "active") return;
        const ok = await this.replicas.verify(source, agent, man, {
          sample: this.o.replicaSample ?? 8,
        });
        this.log(`replica ${ok ? "verified" : "not verified"}: ${publication} @ ${agent}`);
      })
      .catch(() => undefined)
      .finally(() => {
        this.pendingVerifications--;
      });
    return true;
  }

  /** Resolves when queued Agent replica verifications have finished (tests, CLI). */
  async flushVerifications(): Promise<void> {
    while (this.pendingVerifications > 0) await this.verifications;
  }

  // ------------------------------------------------------------------ request handling

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    securityHeaders(res, this.o.publicOrigin.startsWith("https:"));
    try {
      const ip = req.socket.remoteAddress ?? "?";
      if (!this.limiter.take(ip)) throw new HttpStatusError(429, "rate limited");
      await this.route(req, res);
    } catch (e) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      const [status, msg] = errorStatus(e);
      if (status >= 500) this.log(`error ${req.method} ${req.url}: ${(e as Error).stack ?? e}`);
      if (status === 401) res.setHeader("www-authenticate", 'Bearer realm="teamshare"');
      sendJson(res, status, { error: msg });
      if (status === 413) req.resume();
    }
  }

  private async principal(
    req: IncomingMessage,
    need: "any" | "publish" | "admin",
  ): Promise<Principal> {
    const p = await this.o.authenticator.authenticate(req);
    if (!p) throw new AuthError("authentication required");
    if (need === "publish" && !p.canPublish)
      throw new HttpStatusError(403, "publish role required");
    if (need === "admin" && !p.isAdmin) throw new HttpStatusError(403, "admin role required");
    return p;
  }

  /** Cookie-authenticated mutations need an allowed Origin and a valid double-submit token. */
  private guardMutation(req: IncomingMessage, p: Principal): void {
    const origin = requestOrigin(req);
    if (p.via === "cookie") {
      if (!origin || !this.mutationOrigins.has(origin))
        throw new HttpStatusError(403, "origin not allowed");
      this.csrf.check(req, p.id);
    } else if (origin !== null && !this.mutationOrigins.has(origin)) {
      throw new HttpStatusError(403, "origin not allowed");
    }
  }

  private async mutator(req: IncomingMessage, need: "publish" | "admin"): Promise<Principal> {
    const p = await this.principal(req, need);
    this.guardMutation(req, p);
    return p;
  }

  private publicCors(res: ServerResponse): void {
    res.setHeader("access-control-allow-origin", "*");
    res.setHeader("cross-origin-resource-policy", "cross-origin");
  }

  private async route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname;
    const method = req.method ?? "GET";
    let m: RegExpExecArray | null;

    if (method === "GET" && path === "/healthz") return sendJson(res, 200, { ok: true });
    if (method === "GET" && (path === "/" || path === "/dashboard")) {
      res.writeHead(302, { location: "/dashboard/" }).end();
      return;
    }
    const st = STATIC[path];
    if (method === "GET" && st) return this.serveStatic(res, st[0], st[1]);

    // ---- public, unauthenticated
    if (method === "GET" && path === "/api/trust") {
      this.publicCors(res);
      return sendJson(res, 200, {
        root: toHex(this.o.creator),
        delegations: this.trust.delegations.map(toB64),
        revocations: this.trust.revocations.map(toB64),
      });
    }
    if (method === "POST" && path === "/api/trust") {
      const p = await this.mutator(req, "admin");
      return sendJson(res, 200, await this.updateTrust(parseTrustBody(await readJson(req)), p));
    }
    if (method === "POST" && path === "/api/trust/reload") {
      const p = await this.mutator(req, "admin");
      if (!this.o.reloadTrust) throw new ConflictError("no trust files configured");
      return sendJson(res, 200, await this.updateTrust(await this.o.reloadTrust(), p));
    }
    if (method === "GET" && path === "/api/catalog") {
      this.publicCors(res);
      const since = Number(url.searchParams.get("since") ?? "0");
      if (!Number.isSafeInteger(since) || since < 0) throw new InputError("bad since");
      const entries = this.catalog.entries(since).slice(0, 1000);
      const head = this.catalog.head;
      return sendJson(res, 200, {
        creator: toHex(this.o.creator),
        head: { seq: head.seq, hash: toHex(head.hash) },
        entries: entries.map((e) => ({ seq: e.seq, entry: toB64(e.bytes) })),
      });
    }
    if (method === "GET" && path === "/api/catalog/checkpoint") {
      this.publicCors(res);
      return sendBytes(
        res,
        200,
        encodeSigned(this.catalog.checkpoint()),
        "application/cbor",
        "no-cache",
      );
    }
    if (method === "GET" && path === "/api/publications") {
      this.publicCors(res);
      const now = this.clock();
      return sendJson(res, 200, {
        publications: this.catalog
          .records()
          .filter((r) => r.status === "active")
          .map((r) => publicView(r, now)),
      });
    }
    if (method === "GET" && (m = new RegExp(`^/api/publications/${ID}$`).exec(path))) {
      this.publicCors(res);
      const rec = this.catalog.record(m[1] as string);
      if (!rec || rec.status !== "active") throw new HttpStatusError(404, "not found");
      return sendJson(res, 200, publicView(rec, this.clock()));
    }
    if (method === "GET" && (m = new RegExp(`^/api/manifests/${ID}$`).exec(path))) {
      this.publicCors(res);
      const rec = this.catalog.record(m[1] as string);
      const bytes =
        rec?.status === "active" ? this.catalog.manifestBytes(rec.publication) : undefined;
      if (!bytes) throw new HttpStatusError(404, "not found");
      return sendBytes(res, 200, bytes, "application/cbor", "no-cache");
    }
    if (method === "GET" && path === "/api/assignments") {
      return sendBytes(res, 200, await this.assignments.currentBytes(), "application/cbor");
    }
    if (method === "POST" && path === "/api/agents/inventory") return this.agentInventory(req, res);

    // ---- key release (viewer JWT; CORS with credentials for allowed website origins)
    if ((m = new RegExp(`^/api/keys/${ID}$`).exec(path))) {
      return this.keyRelease(req, res, method, m[1] as string);
    }

    // ---- session / dashboard
    if (method === "GET" && path === "/api/session") {
      const p = await this.principal(req, "any");
      const token = this.csrf.issue(p.id);
      const secure = this.o.publicOrigin.startsWith("https:") ? "; Secure" : "";
      res.setHeader(
        "set-cookie",
        `${CSRF_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict${secure}`,
      );
      return sendJson(res, 200, {
        user: { id: p.id, display: p.display, roles: p.roles },
        canPublish: p.canPublish,
        isAdmin: p.isAdmin,
        csrf: token,
        expiresAt: p.expiresAt,
      });
    }
    if (method === "GET" && path === "/api/dashboard") {
      await this.principal(req, "publish");
      return sendJson(res, 200, await this.dashboard());
    }
    if (path === "/api/policy") {
      if (method === "GET") {
        await this.principal(req, "publish");
        return sendJson(res, 200, this.policy());
      }
      if (method === "PUT") {
        await this.mutator(req, "admin");
        return sendJson(res, 200, await this.setPolicy(await readJson(req)));
      }
    }

    // ---- publication status / tombstone
    if (method === "GET" && (m = new RegExp(`^/api/publications/${ID}/status$`).exec(path))) {
      await this.principal(req, "publish");
      const s = await this.publicationStatus(m[1] as string);
      if (!s) throw new HttpStatusError(404, "not found");
      return sendJson(res, 200, s);
    }
    if (method === "POST" && (m = new RegExp(`^/api/publications/${ID}/tombstone$`).exec(path))) {
      await this.mutator(req, "admin");
      return sendJson(res, 200, await this.tombstone(m[1] as string));
    }

    // ---- jobs
    if (path === "/api/jobs") {
      if (method === "POST") {
        const p = await this.mutator(req, "publish");
        return this.createJob(req, res, p);
      }
      if (method === "GET") {
        const p = await this.principal(req, "publish");
        const jobs = this.queue.list().filter((j) => p.isAdmin || j.owner === p.id);
        return sendJson(res, 200, { jobs: jobs.map(jobView) });
      }
    }
    if ((m = new RegExp(`^/api/jobs/${ID}(/cancel)?$`).exec(path))) {
      const cancel = m[2] !== undefined;
      if ((cancel && method !== "POST") || (!cancel && method !== "GET"))
        throw new HttpStatusError(405, "method not allowed");
      const p = cancel ? await this.mutator(req, "publish") : await this.principal(req, "publish");
      const job = this.queue.get(m[1] as string);
      if (!job || (!p.isAdmin && job.owner !== p.id)) throw new HttpStatusError(404, "not found");
      return sendJson(res, 200, jobView(cancel ? this.runner.cancel(job.id) : job));
    }

    // ---- resumable source uploads
    if (method === "POST" && path === "/api/uploads") {
      const p = await this.mutator(req, "publish");
      const b = await readJson<{ name?: unknown; size?: unknown }>(req);
      return sendJson(res, 201, await this.uploads.create(p.id, b.name, b.size));
    }
    if ((m = new RegExp(`^/api/uploads/${ID}$`).exec(path))) {
      const p =
        method === "GET"
          ? await this.principal(req, "publish")
          : await this.mutator(req, "publish");
      const info = await this.uploads.info(m[1] as string);
      if (!info || (info.owner !== p.id && !p.isAdmin)) throw new HttpStatusError(404, "not found");
      if (method === "GET") return sendJson(res, 200, await this.uploads.status(info.id));
      if (method === "PUT") {
        const offset = Number(url.searchParams.get("offset"));
        return sendJson(res, 200, await this.uploads.append(info.id, offset, req));
      }
      if (method === "DELETE") {
        await this.uploads.remove(info.id);
        return sendJson(res, 200, { deleted: true });
      }
    }

    // ---- desktop package transfer (resumable, chunk-level, hash-verified)
    if (method === "POST" && path === "/api/packages") {
      const p = await this.mutator(req, "publish");
      const body = await readJson<BeginPackageRequest>(req, 8 << 20);
      return sendJson(res, 200, this.receiver.begin(body, p.id));
    }
    if ((m = new RegExp(`^/api/packages/${ID}(?:/chunks/(\\d{1,9})|/(commit))?$`).exec(path))) {
      const pub = m[1] as string;
      if (method === "GET" && m[2] === undefined && m[3] === undefined) {
        await this.principal(req, "publish");
        const s = this.receiver.status(pub);
        if (!s) throw new HttpStatusError(404, "not found");
        return sendJson(res, 200, s);
      }
      if (method === "PUT" && m[2] !== undefined) {
        await this.mutator(req, "publish");
        const bytes = await readBody(req, MAX_CHUNK_SIZE + 64);
        await this.receiver.putChunk(pub, Number(m[2]), bytes);
        return sendJson(res, 200, { stored: Number(m[2]) });
      }
      if (method === "POST" && m[3] !== undefined) {
        await this.mutator(req, "publish");
        const rec = await this.receiver.commit(pub);
        this.serverCopies.delete(pub);
        await this.serverCopy(pub);
        await this.tick();
        return sendJson(res, 200, rec);
      }
    }

    if (path.startsWith("/api/")) throw new HttpStatusError(404, "not found");
    throw new HttpStatusError(404, "not found");
  }

  private async serveStatic(res: ServerResponse, file: string, type: string): Promise<void> {
    let b = this.staticCache.get(file);
    if (!b) {
      b = await readFile(join(PUBLIC_DIR, file));
      this.staticCache.set(file, b);
    }
    sendBytes(res, 200, b, type, "no-cache");
  }

  private async keyRelease(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    publication: string,
  ): Promise<void> {
    const origin = requestOrigin(req);
    if (origin !== null && !this.keyOrigins.has(origin))
      throw new HttpStatusError(403, "origin not allowed");
    if (origin !== null) {
      res.setHeader("access-control-allow-origin", origin);
      res.setHeader("access-control-allow-credentials", "true");
      res.setHeader("vary", "Origin");
    }
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-methods": "POST",
        "access-control-allow-headers": "content-type, authorization",
        "access-control-max-age": "600",
      });
      res.end();
      return;
    }
    if (method !== "POST") throw new HttpStatusError(405, "method not allowed");
    if (!this.keyLimiter.take(req.socket.remoteAddress ?? "?"))
      throw new HttpStatusError(429, "rate limited");
    const p = await this.principal(req, "any");
    const d = decideKeyRelease(this.catalog.record(publication), this.keys, p, this.clock());
    if (!d.ok) throw new HttpStatusError(d.status, d.reason);
    this.log(`key released: publication=${publication} user=${p.id}`);
    sendJson(res, 200, { key: d.key, keyEpoch: d.keyEpoch });
  }

  private async agentInventory(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const claim = await readJson<AgentClaim>(req, 2 << 20);
    checkAgentClaim(claim, toHex(this.o.creator), this.clock());
    if (!memberAllowed(this.membership, claim.agentKey))
      throw new HttpStatusError(403, "agent not allowed");
    this.replicas.acceptClaimTimestamp(claim.agentKey, claim.ts);
    if (!this.agentLimiter.take(claim.agentKey)) throw new HttpStatusError(429, "rate limited");
    if (!this.seeder) throw new HttpStatusError(503, "replica verification unavailable (no DHT)");
    // Same path as wire reports: a claim is only a candidate for the server's own verification.
    let queued = 0;
    for (const pub of claim.publications.slice(0, 64))
      if (this.queueVerification(claim.agentKey, pub, true)) queued++;
    sendJson(res, 202, { queued });
  }

  /**
   * Verifies and persists root-signed delegations/revocations, applies them to the catalog
   * writer's trust at once and pushes the full trust lists to connected Agents.
   */
  private async updateTrust(lists: TrustLists, p: Principal): Promise<unknown> {
    const added = await this.trust.add(lists);
    if (added.delegations || added.revocations) {
      this.seeder?.setTrust(this.trust.delegations, this.trust.revocations);
      this.log(
        `trust updated by ${p.id}: +${added.delegations} delegations, +${added.revocations} revocations`,
      );
    }
    return {
      added,
      root: toHex(this.o.creator),
      delegations: this.trust.delegations.map(toB64),
      revocations: this.trust.revocations.map(toB64),
    };
  }

  private async tombstone(publication: string): Promise<unknown> {
    const rec = this.catalog.record(publication);
    if (!rec) throw new HttpStatusError(404, "not found");
    if (rec.status === "tombstoned") throw new ConflictError("already deleted");
    const entry = this.catalog.tombstone(publication);
    this.keys.delete(publication);
    await this.store.deletePublication(toHex(this.o.creator), publication);
    this.replicas.forgetPublication(publication);
    this.serverCopies.delete(publication);
    return { publication, seq: entry.body.seq };
  }

  private async createJob(req: IncomingMessage, res: ServerResponse, p: Principal): Promise<void> {
    const b = await readJson<CreateJobBody>(req);
    const kind = b.kind ?? "vod";
    if (kind !== "vod" && kind !== "file") throw new InputError("kind must be vod or file");
    let source: string;
    let sourceName: string;
    const src = b.source ?? {};
    const idem = req.headers["idempotency-key"] ?? b.idempotencyKey;
    if (idem !== undefined && !isValidId(idem)) throw new InputError("bad idempotency key");
    // A retried create for a finished upload job must not fail because the upload was consumed.
    const prior = idem !== undefined ? this.queue.findByIdempotencyKey(p.id, idem) : undefined;
    if (prior && src.uploadId !== undefined && isValidId(src.uploadId)) {
      if (prior.spec.source !== this.uploads.partPath(src.uploadId))
        throw new ConflictError("idempotency key reused with a different request");
      return sendJson(res, 200, jobView(prior));
    }
    if (src.uploadId !== undefined && src.importPath === undefined) {
      if (!isValidId(src.uploadId)) throw new InputError("bad upload id");
      const up = await this.uploads.status(src.uploadId);
      if (!up || (up.owner !== p.id && !p.isAdmin))
        throw new HttpStatusError(404, "unknown upload");
      if (!up.complete) throw new ConflictError("upload incomplete");
      source = this.uploads.partPath(up.id);
      sourceName = up.name;
    } else if (src.importPath !== undefined && src.uploadId === undefined) {
      if (!this.o.importRoot) throw new HttpStatusError(403, "server-side imports are disabled");
      source = await resolveImportPath(this.o.importRoot, src.importPath);
      sourceName = basename(source);
    } else {
      throw new InputError("source must be {uploadId} or {importPath}");
    }
    const meta = checkMeta({
      title: typeof b.title === "string" ? b.title : sourceName,
      release: (b.release ?? "immediate") as ReleaseMode,
      publishAt: (b.publishAt ?? null) as number | null,
      access: (b.access ?? {}) as AccessPolicy,
      origin: "server",
    });
    if (b.private !== undefined && typeof b.private !== "boolean")
      throw new InputError("private must be boolean");
    if (
      b.externalRef !== undefined &&
      (typeof b.externalRef !== "string" || !/^[A-Za-z0-9._:-]{1,200}$/.test(b.externalRef))
    )
      throw new InputError("invalid externalRef");
    const targetBytes = optInt(b.targetBytes, "targetBytes", 1, Number.MAX_SAFE_INTEGER);
    const maxRenditions = optInt(b.maxRenditions, "maxRenditions", 1, 8);
    const segmentSeconds = optInt(b.segmentSeconds, "segmentSeconds", 1, 30);
    const spec: JobSpec = {
      kind,
      source,
      sourceName,
      title: meta.title,
      private: b.private === true,
      release: meta.release,
      publishAt: meta.publishAt,
      access: meta.access,
      ...(targetBytes !== undefined ? { targetBytes } : {}),
      ...(maxRenditions !== undefined ? { maxRenditions } : {}),
      ...(segmentSeconds !== undefined ? { segmentSeconds } : {}),
      ...(typeof b.externalRef === "string" ? { externalRef: b.externalRef } : {}),
    };
    const job = this.queue.create(spec, p.id, (idem as string | undefined) ?? null);
    this.runner.kick();
    sendJson(res, 201, jobView(job));
  }

  private policy(): { replication: ReplicationSettings; membership: MembershipJson } {
    return { replication: this.assignments.settings, membership: membershipJson(this.membership) };
  }

  private async setPolicy(b: {
    replication?: ReplicationSettings;
    membership?: MembershipJson;
  }): Promise<unknown> {
    if (b.replication !== undefined) {
      await this.assignments.setSettings(checkReplicationSettings(b.replication));
      await this.pushAssignment();
    }
    if (b.membership !== undefined) {
      const mm = checkMembership(b.membership);
      this.membership.mode = mm.mode;
      this.membership.allow = new Set(mm.allow);
      this.membership.block = new Set(mm.block);
      await atomicWriteFile(join(this.o.dataDir, "membership.json"), JSON.stringify(mm));
      this.seeder?.enforceMembership();
      for (const a of this.replicas.agents())
        if (!memberAllowed(this.membership, a)) this.replicas.forgetAgent(a);
    }
    return this.policy();
  }

  async dashboard(): Promise<unknown> {
    const now = this.clock();
    const used = this.store.usedBytes;
    const fs = await statfs(this.o.dataDir).catch(() => null);
    const diskFree = fs ? Number(fs.bavail) * Number(fs.bsize) : null;
    const low = this.o.storageLowBytes ?? 5 * 2 ** 30;
    const warnings: string[] = [];
    if (this.o.quotaBytes - used < low || (diskFree !== null && diskFree < low))
      warnings.push("storage-low");
    if (!this.seeder) warnings.push("seeding-disabled");
    const settings = this.assignments.settings;
    const pubs = [];
    for (const r of this.catalog.records()) {
      if (r.status !== "active") continue;
      const copy = await this.serverCopy(r.publication);
      const verifiedReplicas = this.replicas.count(r.publication);
      const rd = assessReadiness(r, {
        serverCopyComplete: copy?.complete ?? false,
        verifiedReplicas,
        minReplicas: settings.minReplicas,
        now,
      });
      pubs.push({
        ...publicView(r, now),
        access: r.access,
        origin: r.origin,
        serverCopy: { complete: copy?.complete ?? false, verifiedAt: copy?.verifiedAt ?? 0 },
        verifiedReplicas,
        ready: rd.ready,
        warnings: rd.warnings,
      });
    }
    const jobs: Record<string, number> = {};
    for (const j of this.queue.list()) jobs[j.status] = (jobs[j.status] ?? 0) + 1;
    return {
      creator: toHex(this.o.creator),
      serverKey: toHex(this.o.signer.publicKey),
      dhtKey: this.o.dhtKeyPair ? toHex(this.o.dhtKeyPair.publicKey) : null,
      storage: { usedBytes: used, quotaBytes: this.o.quotaBytes, diskFreeBytes: diskFree },
      jobs,
      seeding: this.seeder ? { ...this.seeder.stats, links: this.seeder.linkCount } : null,
      agents: this.replicas.agents().length,
      catalogSeq: this.catalog.head.seq,
      settings,
      warnings,
      publications: pubs,
    };
  }
}

interface MembershipJson {
  mode: Membership["mode"];
  allow: string[];
  block: string[];
}

const membershipJson = (m: Membership): MembershipJson => ({
  mode: m.mode,
  allow: [...m.allow],
  block: [...m.block],
});

function checkMembership(v: unknown): MembershipJson {
  const m = v as Partial<MembershipJson> | null;
  const keys = (a: unknown): string[] => {
    if (!Array.isArray(a) || a.length > 10_000) throw new InputError("bad key list");
    if (!a.every((k) => typeof k === "string" && /^[0-9a-f]{64}$/.test(k)))
      throw new InputError("keys must be 64 lowercase hex characters");
    return a as string[];
  };
  if (!m || (m.mode !== "open" && m.mode !== "allowlist")) throw new InputError("bad mode");
  return { mode: m.mode, allow: keys(m.allow ?? []), block: keys(m.block ?? []) };
}

async function loadMembership(file: string): Promise<Membership> {
  try {
    const j = checkMembership(JSON.parse(await readFile(file, "utf8")));
    return { mode: j.mode, allow: new Set(j.allow), block: new Set(j.block) };
  } catch {
    return openMembership();
  }
}

/** The client-facing job view: hides server paths and internal pipeline state. */
export function jobView(j: Job): unknown {
  const spec: Partial<JobSpec> = { ...j.spec };
  delete spec.source;
  return {
    id: j.id,
    owner: j.owner,
    status: j.status,
    stage: j.stage,
    progress: j.progress,
    error: j.error,
    attempts: j.attempts,
    createdAt: j.createdAt,
    updatedAt: j.updatedAt,
    spec,
    state: {
      publication: j.state.publication ?? null,
      manifestHash: j.state.manifestHash ?? null,
      catalogSeq: j.state.catalogSeq ?? null,
      warnings: j.state.warnings ?? [],
      estimatedBytes: j.state.estimatedBytes ?? null,
    },
    handoff: handoffPayload(j),
  };
}

function errorStatus(e: unknown): [number, string] {
  if (e instanceof AuthError) return [401, e.message];
  if (e instanceof HttpStatusError) return [e.status, e.message];
  if (e instanceof InputError) return [400, e.message];
  if (e instanceof ConflictError) return [409, e.message];
  if (e instanceof RetryableError) return [503, e.message];
  return [500, "internal error"];
}

export type { PublicationRecord };
