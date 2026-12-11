import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fromHex, generateKeyPair, toHex, type KeyPair } from "@teamshare/crypto";
import type { Tools } from "@teamshare/media";
import type { HyperDHT } from "@teamshare/native-network";
import { decodeSigned, objectId, type Manifest } from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  DEFAULT_CLEANUP_POLICY,
  assertNotSource,
  evaluateCleanup,
  type CleanupDecision,
  type CleanupPolicy,
} from "./cleanup.js";
import type { PublicationMeta } from "./catalog.js";
import { JobQueue, JobRunner, type Job, type JobSpec } from "./jobs.js";
import { KeyStore } from "./keys.js";
import type { CredentialStore } from "./pkce.js";
import {
  createPipeline,
  discardJobOutput,
  jobDir,
  metaFromJob,
  readJobManifest,
  type Committer,
} from "./pipeline.js";
import { Seeder, openMembership, type Membership } from "./seeding.js";
import { fetchPublicationStatus, uploadPackage, type ServerClient } from "./transfer.js";
import { InputError, RetryableError, atomicWriteFile, nowSec, type Clock } from "./util.js";

function withoutOrigin(m: PublicationMeta): Omit<PublicationMeta, "origin"> {
  const out: Partial<PublicationMeta> = { ...m };
  delete out.origin;
  return out as Omit<PublicationMeta, "origin">;
}

const PROFILE_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

export function profileDir(baseDir: string, name: string): string {
  if (!PROFILE_RE.test(name)) throw new InputError("invalid profile name");
  return join(baseDir, "profiles", name);
}

/** The desktop operational key: generated locally, delegated by the creator root (offline). */
export async function loadOrCreateDesktopKey(dir: string): Promise<KeyPair> {
  const file = join(dir, "desktop-key.json");
  try {
    const j = JSON.parse(await readFile(file, "utf8")) as { publicKey: string; secretKey: string };
    return { publicKey: fromHex(j.publicKey), secretKey: fromHex(j.secretKey) };
  } catch {
    const kp = generateKeyPair();
    await atomicWriteFile(
      file,
      JSON.stringify({ publicKey: toHex(kp.publicKey), secretKey: toHex(kp.secretKey) }),
      0o600,
    );
    return kp;
  }
}

export interface DesktopOptions {
  baseDir: string;
  profile: string;
  creator: Uint8Array;
  serverUrl: string;
  credentials: CredentialStore;
  /** Defaults to a key generated and kept in the profile directory. */
  signer?: KeyPair;
  cleanup?: CleanupPolicy;
  tools?: Tools;
  chunkSize?: number;
  quotaBytes?: number;
  retryDelaySeconds?: number;
  clock?: Clock;
  onEncodeStart?: (jobId: string) => void;
}

/**
 * One isolated desktop creator profile: its own key, credential, chunk store, key store and
 * sequential job queue. Preparation (probe/encode/package/sign) works offline; upload and
 * commit wait for the server; seeding starts only after the server committed the publication.
 */
export class DesktopPublisher {
  readonly runner: JobRunner;
  private seeder: Seeder | null = null;

  private constructor(
    readonly dir: string,
    readonly signer: KeyPair,
    readonly store: ChunkStore,
    readonly keys: KeyStore,
    readonly queue: JobQueue,
    private readonly o: DesktopOptions,
    private readonly clock: Clock,
  ) {
    const client = this.client();
    const committer: Committer = {
      commit: async (job, bytes, ctx) => {
        const m = decodeSigned<Manifest>(bytes, "manifest").body;
        const pub = m.publication;
        const key = m.encryption ? this.keys.get(pub) : undefined;
        if (m.encryption && !key) throw new Error("missing local key for private publication");
        const r = await uploadPackage(client, {
          manifestBytes: bytes,
          publication: pub,
          meta: withoutOrigin(metaFromJob(job, "desktop")),
          ...(key ? { key: { key: key.key, epoch: key.epoch } } : {}),
          readChunk: async (i) => {
            const b = await this.store.get(toHex(o.creator), pub, toHex(m.chunks[i] as Uint8Array));
            if (!b) throw new Error(`local chunk ${i} missing or corrupted; re-prepare the job`);
            return b;
          },
          signal: ctx.signal,
          onProgress: (done, total) =>
            ctx.update({
              stage: "upload",
              progress: 0.88 + 0.08 * (done / total),
              state: { uploadedChunks: done, totalChunks: total },
            }),
        });
        return { catalogSeq: r.catalogSeq };
      },
    };
    const pipeline = createPipeline({
      creator: o.creator,
      signer,
      store,
      keys,
      workDir: join(dir, "work"),
      committer,
      clock,
      ...(o.tools ? { tools: o.tools } : {}),
      ...(o.chunkSize ? { chunkSize: o.chunkSize } : {}),
      ...(o.onEncodeStart ? { onEncodeStart: o.onEncodeStart } : {}),
    });
    this.runner = new JobRunner(queue, pipeline, {
      retryDelaySeconds: o.retryDelaySeconds ?? 30,
      pollMs: 200,
      onCancelled: (j) =>
        discardJobOutput(j, { store, keys, workDir: join(dir, "work"), creator: o.creator }),
    });
  }

  static async open(o: DesktopOptions): Promise<DesktopPublisher> {
    const dir = profileDir(o.baseDir, o.profile);
    await mkdir(dir, { recursive: true });
    const signer = o.signer ?? (await loadOrCreateDesktopKey(dir));
    const store = await ChunkStore.open(join(dir, "chunks"), o.quotaBytes ?? 200 * 2 ** 30);
    const keys = await KeyStore.open(dir);
    const queue = await JobQueue.open(dir, o.clock ?? nowSec);
    return new DesktopPublisher(dir, signer, store, keys, queue, o, o.clock ?? nowSec);
  }

  client(): ServerClient {
    return {
      baseUrl: this.o.serverUrl,
      token: async () => {
        const t = await this.o.credentials.load();
        if (!t) throw new RetryableError("not signed in to the CMS");
        if (t.expiresAt !== null && t.expiresAt <= this.clock())
          throw new RetryableError("CMS credential expired; sign in again");
        return t.accessToken;
      },
    };
  }

  /** Queue a job; the source file is only read, never modified or deleted. */
  add(spec: JobSpec, idempotencyKey: string | null = null): Job {
    const job = this.queue.create(spec, "desktop", idempotencyKey);
    this.runner.kick();
    return job;
  }

  start(): void {
    this.runner.start();
  }

  /** Server-committed, not cleaned publications (the only ones seeded): chunk and manifest maps. */
  private async committedManifests(): Promise<{
    chunks: Map<string, string>;
    manifests: Map<string, Uint8Array>;
  }> {
    const chunks = new Map<string, string>();
    const manifests = new Map<string, Uint8Array>();
    for (const j of this.queue.list()) {
      if (!j.state["committed"] || j.state["cleaned"] || !j.state.publication) continue;
      const bytes = await readJobManifest(join(this.dir, "work"), j.id).catch(() => null);
      if (!bytes) continue;
      const signed = decodeSigned<Manifest>(bytes, "manifest");
      manifests.set(toHex(objectId(signed)), bytes);
      for (const c of signed.body.chunks) chunks.set(toHex(c), signed.body.publication);
    }
    return { chunks, manifests };
  }

  /** The server's current signed assignment and trust objects (public endpoints). */
  private async serverState(): Promise<{
    assignment: Uint8Array;
    delegations: Uint8Array[];
    revocations: Uint8Array[];
  } | null> {
    try {
      const base = this.o.serverUrl.replace(/\/$/, "");
      const a = await fetch(`${base}/api/assignments`, { signal: AbortSignal.timeout(10_000) });
      const t = await fetch(`${base}/api/trust`, { signal: AbortSignal.timeout(10_000) });
      if (!a.ok || !t.ok) return null;
      const trust = (await t.json()) as { delegations: string[]; revocations: string[] };
      const b64 = (x: string) => new Uint8Array(Buffer.from(x, "base64"));
      return {
        assignment: new Uint8Array(await a.arrayBuffer()),
        delegations: trust.delegations.map(b64),
        revocations: trust.revocations.map(b64),
      };
    } catch {
      return null;
    }
  }

  /**
   * Desktop-first seeding to Agents over the Agent peer protocol (role "publisher"), preferred
   * over the server while this desktop still has the bytes. The server's signed assignment and
   * trust objects are relayed so Agents can start even before they reach the server.
   */
  async startSeeding(
    dht: HyperDHT,
    keyPair: { publicKey: Uint8Array; secretKey: Uint8Array },
    membership: Membership = openMembership(),
    opts: { refreshMs?: number } = {},
  ): Promise<Seeder> {
    let index = await this.committedManifests();
    const seeder = await Seeder.start({
      dht,
      keyPair,
      creator: this.o.creator,
      store: this.store,
      resolve: (id) => index.chunks.get(id),
      manifest: (h) => index.manifests.get(h),
      membership,
    });
    this.seeder = seeder;
    const refresh = async (): Promise<void> => {
      index = await this.committedManifests();
      const st = await this.serverState();
      if (!st) return;
      seeder.setTrust(st.delegations, st.revocations);
      seeder.setAssignment(st.assignment);
    };
    await refresh().catch(() => undefined);
    const timer = setInterval(() => void refresh().catch(() => undefined), opts.refreshMs ?? 2000);
    timer.unref();
    const close = seeder.close.bind(seeder);
    seeder.close = async () => {
      clearInterval(timer);
      await close();
    };
    return seeder;
  }

  /**
   * Deletes local *encoded* data for a finished job only when the server reports a committed,
   * freshly verified complete copy and enough verified replicas. Never touches the source.
   */
  async cleanup(jobId: string): Promise<CleanupDecision> {
    const job = this.queue.get(jobId);
    if (!job) throw new InputError("unknown job");
    if (job.status !== "done" || !job.state.publication || !job.state.manifestHash)
      return { allowed: false, reasons: ["job-not-finished"] };
    if (job.state["cleaned"]) return { allowed: true, reasons: [] };
    const status = await fetchPublicationStatus(this.client(), job.state.publication);
    const d = evaluateCleanup(
      status,
      job.state.manifestHash,
      this.o.cleanup ?? DEFAULT_CLEANUP_POLICY,
      this.clock(),
    );
    if (!d.allowed) return d;
    const work = jobDir(join(this.dir, "work"), job.id);
    assertNotSource(work, job.spec.source);
    assertNotSource(join(this.dir, "chunks"), job.spec.source);
    await this.store.deletePublication(toHex(this.o.creator), job.state.publication);
    this.queue.update(job.id, { state: { ...job.state, cleaned: true } });
    return d;
  }

  async close(): Promise<void> {
    await this.runner.stop();
    await this.seeder?.close().catch(() => undefined);
    this.store.close();
    this.keys.close();
    this.queue.close();
  }
}
