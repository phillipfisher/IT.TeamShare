import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { AccessPolicy, ReleaseMode } from "./catalog.js";
import {
  CancelledError,
  ConflictError,
  RetryableError,
  newId,
  nowSec,
  type Clock,
} from "./util.js";

export type JobStatus = "queued" | "running" | "waiting" | "done" | "failed" | "cancelled";
export type JobStage =
  | "queued"
  | "probe"
  | "encode"
  | "package"
  | "store"
  | "sign"
  | "upload"
  | "commit"
  | "seed"
  | "done";

export interface JobSpec {
  kind: "vod" | "file";
  /** Absolute, already validated source path. Never modified or deleted. */
  source: string;
  sourceName: string;
  title: string;
  private: boolean;
  /** Target total encoded size across renditions (VOD only). */
  targetBytes?: number;
  maxRenditions?: number;
  segmentSeconds?: number;
  release: ReleaseMode;
  publishAt: number | null;
  access: AccessPolicy;
  /** Opaque CMS reference (handoff metadata return). */
  externalRef?: string;
}

/** Durable pipeline state; lets a restarted job skip completed stages. */
export interface JobState {
  publication?: string;
  encoded?: boolean;
  manifestHash?: string;
  catalogSeq?: number;
  warnings?: string[];
  estimatedBytes?: number;
  uploadedChunks?: number;
  totalChunks?: number;
  [k: string]: unknown;
}

export interface Job {
  id: string;
  owner: string;
  idempotencyKey: string | null;
  spec: JobSpec;
  status: JobStatus;
  stage: JobStage;
  progress: number;
  state: JobState;
  error: string | null;
  attempts: number;
  nextAttemptAt: number;
  createdAt: number;
  updatedAt: number;
}

interface Row {
  id: string;
  data: string;
}

/**
 * Persistent, crash-safe job queue (SQLite, synchronous=FULL). Jobs left "running" by a crash
 * are re-queued on open; their persisted state lets the pipeline resume.
 */
export class JobQueue {
  private constructor(
    private readonly db: DatabaseSync,
    private readonly clock: Clock,
  ) {}

  static async open(dir: string, clock: Clock = nowSec): Promise<JobQueue> {
    await mkdir(dir, { recursive: true });
    const db = new DatabaseSync(join(dir, "jobs.sqlite"));
    db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, seq INTEGER NOT NULL, owner TEXT NOT NULL,
        idem TEXT, status TEXT NOT NULL, data TEXT NOT NULL);
      CREATE UNIQUE INDEX IF NOT EXISTS jobs_idem ON jobs(owner, idem) WHERE idem IS NOT NULL;`);
    const q = new JobQueue(db, clock);
    for (const j of q.list()) if (j.status === "running") q.save({ ...j, status: "queued" });
    return q;
  }

  close(): void {
    this.db.close();
  }

  now(): number {
    return this.clock();
  }

  private save(j: Job): Job {
    this.db
      .prepare("UPDATE jobs SET status=?, data=? WHERE id=?")
      .run(j.status, JSON.stringify(j), j.id);
    return j;
  }

  /** Idempotent per (owner, idempotencyKey): a retried create returns the original job. */
  create(spec: JobSpec, owner: string, idempotencyKey: string | null = null): Job {
    if (idempotencyKey !== null) {
      const row = this.db
        .prepare("SELECT id, data FROM jobs WHERE owner=? AND idem=?")
        .get(owner, idempotencyKey) as Row | undefined;
      if (row) {
        const j = JSON.parse(row.data) as Job;
        if (JSON.stringify(j.spec) !== JSON.stringify(spec))
          throw new ConflictError("idempotency key reused with a different request");
        return j;
      }
    }
    const now = this.clock();
    const j: Job = {
      id: newId(),
      owner,
      idempotencyKey,
      spec,
      status: "queued",
      stage: "queued",
      progress: 0,
      state: {},
      error: null,
      attempts: 0,
      nextAttemptAt: 0,
      createdAt: now,
      updatedAt: now,
    };
    const seq = (
      this.db.prepare("SELECT COALESCE(MAX(seq),0)+1 AS n FROM jobs").get() as { n: number }
    ).n;
    this.db
      .prepare("INSERT INTO jobs (id, seq, owner, idem, status, data) VALUES (?,?,?,?,?,?)")
      .run(j.id, seq, owner, idempotencyKey, j.status, JSON.stringify(j));
    return j;
  }

  findByIdempotencyKey(owner: string, idempotencyKey: string): Job | undefined {
    const row = this.db
      .prepare("SELECT id, data FROM jobs WHERE owner=? AND idem=?")
      .get(owner, idempotencyKey) as Row | undefined;
    return row ? (JSON.parse(row.data) as Job) : undefined;
  }

  get(id: string): Job | undefined {
    const row = this.db.prepare("SELECT id, data FROM jobs WHERE id=?").get(id) as Row | undefined;
    return row ? (JSON.parse(row.data) as Job) : undefined;
  }

  list(limit = 1000): Job[] {
    return (
      this.db
        .prepare("SELECT id, data FROM jobs ORDER BY seq DESC LIMIT ?")
        .all(limit) as unknown as Row[]
    ).map((r) => JSON.parse(r.data) as Job);
  }

  update(id: string, patch: Partial<Omit<Job, "id" | "spec" | "owner">>): Job {
    const j = this.get(id);
    if (!j) throw new Error(`unknown job ${id}`);
    return this.save({ ...j, ...patch, updatedAt: this.clock() });
  }

  /** Oldest runnable job (FIFO), marked running. Waiting jobs become runnable after their delay. */
  claimNext(): Job | undefined {
    const now = this.clock();
    const rows = this.db
      .prepare("SELECT id, data FROM jobs WHERE status IN ('queued','waiting') ORDER BY seq")
      .all() as unknown as Row[];
    for (const r of rows) {
      const j = JSON.parse(r.data) as Job;
      if (j.status === "waiting" && j.nextAttemptAt > now) continue;
      return this.save({ ...j, status: "running", attempts: j.attempts + 1, updatedAt: now });
    }
    return undefined;
  }

  /** Cancels a queued, waiting or running job. Completed jobs cannot be cancelled. */
  cancel(id: string): Job {
    const j = this.get(id);
    if (!j) throw new Error(`unknown job ${id}`);
    if (j.status === "done" || j.status === "failed")
      throw new ConflictError(`job already ${j.status}`);
    if (j.status === "cancelled") return j;
    return this.save({ ...j, status: "cancelled", updatedAt: this.clock() });
  }
}

export interface JobContext {
  signal: AbortSignal;
  /** Persists progress and durable state immediately. */
  update(patch: { stage?: JobStage; progress?: number; state?: JobState }): Job;
  job(): Job;
}

export type JobExecutor = (job: Job, ctx: JobContext) => Promise<void>;

export interface RunnerOptions {
  retryDelaySeconds?: number;
  pollMs?: number;
  /** Called after a job is cancelled, so partial (uncommitted) output can be removed. */
  onCancelled?: (job: Job) => Promise<void>;
  onFinished?: (job: Job) => void;
}

/** Processes jobs strictly one at a time, in creation order. */
export class JobRunner {
  private stopped = true;
  private current: { id: string; ctrl: AbortController } | null = null;
  private wake: (() => void) | null = null;
  private loop: Promise<void> | null = null;

  constructor(
    readonly queue: JobQueue,
    private readonly exec: JobExecutor,
    private readonly opts: RunnerOptions = {},
  ) {}

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.loop = this.run();
  }

  /** Wakes the loop (new job, or a retry might now succeed). */
  kick(): void {
    this.wake?.();
  }

  /**
   * Stops the loop and aborts the running job *without* recording an outcome, exactly like a
   * crash: on the next open the job is re-queued and resumes from its persisted state.
   */
  async stop(): Promise<void> {
    this.stopped = true;
    this.current?.ctrl.abort();
    this.kick();
    await this.loop;
  }

  cancel(id: string): Job {
    const j = this.queue.cancel(id);
    if (this.current?.id === id) this.current.ctrl.abort();
    else if (j.status === "cancelled") void this.opts.onCancelled?.(j);
    return j;
  }

  get busy(): boolean {
    return this.current !== null;
  }

  /** Resolves when no job is runnable or running (used by CLIs and tests). */
  async idle(timeoutMs = 120_000): Promise<void> {
    const end = Date.now() + timeoutMs;
    for (;;) {
      const pending = this.queue
        .list()
        .some((j) => j.status === "queued" || j.status === "running");
      if (!pending && !this.current) return;
      if (Date.now() > end) throw new Error("timed out waiting for jobs");
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  private async run(): Promise<void> {
    while (!this.stopped) {
      const job = this.queue.claimNext();
      if (!job) {
        await new Promise<void>((res) => {
          const t = setTimeout(res, this.opts.pollMs ?? 1000);
          this.wake = () => {
            clearTimeout(t);
            res();
          };
        });
        this.wake = null;
        continue;
      }
      const ctrl = new AbortController();
      this.current = { id: job.id, ctrl };
      const ctx: JobContext = {
        signal: ctrl.signal,
        job: () => this.queue.get(job.id) as Job,
        update: (p) => {
          const cur = this.queue.get(job.id) as Job;
          return this.queue.update(job.id, {
            ...(p.stage ? { stage: p.stage } : {}),
            ...(p.progress !== undefined ? { progress: p.progress } : {}),
            ...(p.state ? { state: { ...cur.state, ...p.state } } : {}),
          });
        },
      };
      try {
        await this.exec(job, ctx);
        // A job that completed (committed) wins over a late cancel; deletion is a tombstone.
        this.queue.update(job.id, { status: "done", stage: "done", progress: 1, error: null });
      } catch (e) {
        const latest = this.queue.get(job.id) as Job;
        if (this.stopped && latest.status === "running") {
          // Shutdown/crash: leave "running" so the next open re-queues it.
        } else if (latest.status === "cancelled" || e instanceof CancelledError) {
          this.queue.update(job.id, { status: "cancelled", error: null });
          await this.opts.onCancelled?.(this.queue.get(job.id) as Job).catch(() => undefined);
        } else if (e instanceof RetryableError) {
          this.queue.update(job.id, {
            status: "waiting",
            error: e.message,
            nextAttemptAt: this.queue.now() + (this.opts.retryDelaySeconds ?? 30),
          });
        } else {
          this.queue.update(job.id, { status: "failed", error: (e as Error).message });
        }
      } finally {
        this.current = null;
      }
      const fin = this.queue.get(job.id);
      if (fin && fin.status !== "running") this.opts.onFinished?.(fin);
    }
  }
}
