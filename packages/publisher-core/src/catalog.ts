import { DatabaseSync } from "node:sqlite";
import { mkdir, open, readFile, rm } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { equalBytes, fromHex, toHex, type KeyPair } from "@teamshare/crypto";
import {
  ZERO_HASH,
  checkManifestShape,
  decodeSigned,
  encodeSigned,
  objectId,
  signObject,
  verifySignature,
  type CatalogEntry,
  type Manifest,
  type Signed,
  type TrustStore,
  type CatalogCheckpoint,
} from "@teamshare/protocol";
import { ConflictError, InputError, isValidId, nowSec, type Clock } from "./util.js";

export type ReleaseMode = "immediate" | "scheduled" | "ready";

/** Viewer entitlement for private publications (interim, TeamShare-side; see PUBLISHER.md). */
export interface AccessPolicy {
  /** Viewer's CMS `SubscriptionLevel` must be at least this. */
  minSubscriptionLevel?: number;
  /** Viewer must hold one of these CMS roles. */
  roles?: string[];
}

export interface PublicationMeta {
  title: string;
  release: ReleaseMode;
  /** Unix seconds; required for "scheduled". */
  publishAt: number | null;
  access: AccessPolicy;
  origin: "server" | "desktop";
}

export interface PublicationRecord extends PublicationMeta {
  publication: string;
  kind: Manifest["kind"];
  private: boolean;
  keyEpoch: number;
  manifestHash: string;
  size: number;
  chunkSize: number;
  chunkCount: number;
  createdAt: number;
  committedSeq: number;
  /** Latched the first time the publication became visible (schedule reached or ready). */
  releasedAt: number | null;
  status: "active" | "tombstoned";
  tombstonedAt: number | null;
}

export interface CatalogHead {
  seq: number;
  hash: Uint8Array;
}

const MAX_TITLE = 300;

export function checkMeta(meta: PublicationMeta): PublicationMeta {
  if (typeof meta.title !== "string" || meta.title.length > MAX_TITLE)
    throw new InputError("invalid title");
  if (!["immediate", "scheduled", "ready"].includes(meta.release))
    throw new InputError("invalid release mode");
  if (meta.release === "scheduled") {
    if (!Number.isSafeInteger(meta.publishAt) || (meta.publishAt as number) < 0)
      throw new InputError("scheduled release needs publishAt (unix seconds)");
  } else if (meta.publishAt !== null) {
    throw new InputError("publishAt is only valid for scheduled release");
  }
  const a = meta.access ?? {};
  if (
    a.minSubscriptionLevel !== undefined &&
    (!Number.isSafeInteger(a.minSubscriptionLevel) || a.minSubscriptionLevel < 0)
  )
    throw new InputError("invalid minSubscriptionLevel");
  if (
    a.roles !== undefined &&
    (!Array.isArray(a.roles) ||
      a.roles.length > 32 ||
      a.roles.some((r) => typeof r !== "string" || !/^[A-Za-z0-9_.-]{1,64}$/.test(r)))
  )
    throw new InputError("invalid roles");
  return meta;
}

/** Strictly decodes and checks a signed manifest for `trust`'s creator. */
export function verifyManifestForCommit(bytes: Uint8Array, trust: TrustStore): Signed<Manifest> {
  let m: Signed<Manifest>;
  try {
    m = decodeSigned<Manifest>(bytes, "manifest");
  } catch (e) {
    throw new InputError(`bad manifest: ${(e as Error).message}`);
  }
  if (!equalBytes(encodeSigned(m), bytes)) throw new InputError("non-canonical manifest");
  if (!verifySignature(m)) throw new InputError("manifest signature invalid");
  if (!(m.body.creator instanceof Uint8Array) || !equalBytes(m.body.creator, trust.root))
    throw new InputError("manifest creator is not this creator");
  if (!isValidId(m.body.publication)) throw new InputError("invalid publication id");
  if (!["vod", "file", "live"].includes(m.body.kind)) throw new InputError("invalid kind");
  const ok =
    trust.authorizes(m.signer, "server", "publish") ||
    trust.authorizes(m.signer, "desktop", "publish");
  if (!ok) throw new InputError("manifest signer is not delegated to publish");
  try {
    checkManifestShape(m.body);
  } catch (e) {
    throw new InputError(`bad manifest: ${(e as Error).message}`);
  }
  return m;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Linux process start time (clock ticks since boot), used to tell a reused pid from the writer. */
function procStart(pid: number): string | null {
  if (process.platform !== "linux") return null;
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19] ?? null;
  } catch {
    return null;
  }
}

const heldLocks = new Set<string>();

/**
 * True if the lock file names a writer that is still running. A lock naming this process's own pid
 * that this process does not hold is stale: pids are reused across restarts (containers in
 * particular restart with the same pid).
 */
function lockHeld(content: string): boolean {
  let pid = NaN;
  let start: string | null = null;
  try {
    const j = JSON.parse(content) as unknown;
    if (j !== null && typeof j === "object") {
      const o = j as { pid?: unknown; start?: unknown };
      pid = Number(o.pid);
      start = typeof o.start === "string" ? o.start : null;
    } else {
      pid = Number(j);
    }
  } catch {
    pid = Number(content.trim());
  }
  if (!Number.isSafeInteger(pid) || pid <= 0 || pid === process.pid) return false;
  if (!pidAlive(pid)) return false;
  const now = start === null ? null : procStart(pid);
  return now === null || now === start;
}

/** Exclusive writer lock: competing catalog writers are refused, stale locks reclaimed. */
async function acquireLock(path: string): Promise<void> {
  const key = resolve(path);
  if (heldLocks.has(key)) throw new ConflictError("catalog is already open in this process");
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fh = await open(path, "wx", 0o600);
      await fh.writeFile(JSON.stringify({ pid: process.pid, start: procStart(process.pid) }));
      await fh.close();
      heldLocks.add(key);
      return;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      const content = await readFile(path, "utf8").catch(() => "");
      if (lockHeld(content)) {
        const pid = /\d+/.exec(content)?.[0] ?? "?";
        throw new ConflictError(`catalog is locked by writer pid ${pid}`);
      }
      await rm(path, { force: true });
    }
  }
  throw new ConflictError("could not acquire catalog lock");
}

async function releaseLock(path: string): Promise<void> {
  heldLocks.delete(resolve(path));
  await rm(path, { force: true });
}

interface Row {
  publication: string;
  meta: string;
}

/**
 * The authoritative single-writer catalog. Entries form a signed hash chain (monotonic `seq`,
 * `prev` = object id of the previous entry) written only with the delegated server key. Writes
 * are SQLite transactions; the chain is re-verified when the catalog is opened.
 */
export class CatalogWriter {
  private seq = 0;
  private headHash: Uint8Array = ZERO_HASH;
  private closed = false;
  private listeners = new Set<() => void>();

  private constructor(
    private readonly db: DatabaseSync,
    private readonly lockPath: string,
    readonly trust: TrustStore,
    private readonly signer: KeyPair,
    private readonly clock: Clock,
  ) {}

  static async open(
    dir: string,
    trust: TrustStore,
    signer: KeyPair,
    clock: Clock = nowSec,
  ): Promise<CatalogWriter> {
    await mkdir(dir, { recursive: true });
    const lockPath = join(dir, "catalog.lock");
    await acquireLock(lockPath);
    let db: DatabaseSync | undefined;
    try {
      db = new DatabaseSync(join(dir, "catalog.sqlite"));
      db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, publication TEXT NOT NULL,
          op TEXT NOT NULL, bytes BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS manifests (publication TEXT PRIMARY KEY, bytes BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS publications (publication TEXT PRIMARY KEY, meta TEXT NOT NULL);`);
      const w = new CatalogWriter(db, lockPath, trust, signer, clock);
      w.verifyChain();
      if (!trust.authorizes(signer.publicKey, "server", "catalog"))
        throw new Error("server key is not delegated to write the catalog");
      return w;
    } catch (e) {
      db?.close();
      await releaseLock(lockPath);
      throw e;
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
    await releaseLock(this.lockPath);
  }

  onChange(fn: () => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private emit(): void {
    for (const fn of this.listeners) fn();
  }

  /** Detects truncation, reordering, tampering and forks in the stored chain. */
  private verifyChain(): void {
    const rows = this.db.prepare("SELECT seq, bytes FROM entries ORDER BY seq").all() as {
      seq: number;
      bytes: Uint8Array;
    }[];
    let prev: Uint8Array = ZERO_HASH;
    let expect = 1;
    for (const r of rows) {
      const e = decodeSigned<CatalogEntry>(r.bytes, "catalog-entry");
      if (!verifySignature(e)) throw new Error(`catalog entry ${r.seq}: bad signature`);
      if (!equalBytes(e.body.creator, this.trust.root))
        throw new Error(`catalog entry ${r.seq}: wrong creator`);
      if (e.body.seq !== expect || Number(r.seq) !== expect)
        throw new Error(`catalog entry ${r.seq}: sequence gap`);
      if (!equalBytes(e.body.prev, prev)) throw new Error(`catalog entry ${r.seq}: chain broken`);
      prev = objectId(e);
      expect++;
    }
    this.seq = expect - 1;
    this.headHash = prev;
  }

  get head(): CatalogHead {
    return { seq: this.seq, hash: this.headHash };
  }

  private appendEntry(
    op: CatalogEntry["op"],
    publication: string,
    manifestHash: Uint8Array | null,
    write: () => void,
  ): Signed<CatalogEntry> {
    if (this.closed) throw new Error("catalog closed");
    if (!this.trust.authorizes(this.signer.publicKey, "server", "catalog"))
      throw new Error("server key is no longer delegated to write the catalog");
    const entry = signObject<CatalogEntry>(
      "catalog-entry",
      {
        creator: this.trust.root,
        seq: this.seq + 1,
        prev: this.headHash,
        op,
        publication,
        manifestHash,
        at: this.clock(),
      },
      this.signer,
    );
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare("INSERT INTO entries (seq, publication, op, bytes) VALUES (?,?,?,?)")
        .run(entry.body.seq, publication, op, encodeSigned(entry));
      write();
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
    this.seq = entry.body.seq;
    this.headHash = objectId(entry);
    this.emit();
    return entry;
  }

  /** Signed snapshot of the current head and active/tombstoned publications for replica bootstrap. */
  checkpoint(): Signed<CatalogCheckpoint> {
    if (!this.trust.authorizes(this.signer.publicKey, "server", "catalog"))
      throw new Error("server key is no longer delegated to write the catalog");
    const recs = this.records();
    return signObject<CatalogCheckpoint>(
      "catalog-checkpoint",
      {
        creator: this.trust.root,
        seq: this.seq,
        head: this.headHash,
        at: this.clock(),
        publications: recs
          .filter((r) => r.status === "active")
          .map((r) => ({ publication: r.publication, manifestHash: fromHex(r.manifestHash) })),
        tombstones: recs.filter((r) => r.status === "tombstoned").map((r) => r.publication),
      },
      this.signer,
    );
  }

  /** Commits a verified manifest. Publication ids are immutable: a second publish is refused. */
  publish(manifestBytes: Uint8Array, meta: PublicationMeta): PublicationRecord {
    checkMeta(meta);
    const m = verifyManifestForCommit(manifestBytes, this.trust);
    const id = m.body.publication;
    const existing = this.record(id);
    if (existing?.status === "tombstoned") throw new ConflictError("publication was deleted");
    if (existing) throw new ConflictError("publication already committed");
    const manifestHash = objectId(m);
    const now = this.clock();
    let rec: PublicationRecord | undefined;
    this.appendEntry("publish", id, manifestHash, () => {
      rec = {
        ...meta,
        publication: id,
        kind: m.body.kind,
        private: m.body.encryption !== null,
        keyEpoch: m.body.encryption?.keyEpoch ?? 0,
        manifestHash: toHex(manifestHash),
        size: m.body.size,
        chunkSize: m.body.chunkSize,
        chunkCount: m.body.chunks.length,
        createdAt: now,
        committedSeq: this.seq + 1,
        releasedAt: meta.release === "immediate" ? now : null,
        status: "active",
        tombstonedAt: null,
      };
      this.db
        .prepare("INSERT INTO manifests (publication, bytes) VALUES (?,?)")
        .run(id, manifestBytes);
      this.db
        .prepare("INSERT INTO publications (publication, meta) VALUES (?,?)")
        .run(id, JSON.stringify(rec));
    });
    return rec as PublicationRecord;
  }

  /** Signed deletion: the manifest is dropped (no retained version history). */
  tombstone(publication: string): Signed<CatalogEntry> {
    const rec = this.record(publication);
    if (!rec) throw new InputError("unknown publication");
    if (rec.status === "tombstoned") throw new ConflictError("already deleted");
    return this.appendEntry("tombstone", publication, null, () => {
      this.db.prepare("DELETE FROM manifests WHERE publication=?").run(publication);
      const next: PublicationRecord = {
        ...rec,
        status: "tombstoned",
        tombstonedAt: this.clock(),
      };
      this.db
        .prepare("UPDATE publications SET meta=? WHERE publication=?")
        .run(JSON.stringify(next), publication);
    });
  }

  /** Latches the release time once (schedule reached or readiness achieved). */
  markReleased(publication: string, at: number): void {
    const rec = this.record(publication);
    if (!rec || rec.releasedAt !== null) return;
    this.db
      .prepare("UPDATE publications SET meta=? WHERE publication=?")
      .run(JSON.stringify({ ...rec, releasedAt: at }), publication);
    this.emit();
  }

  record(publication: string): PublicationRecord | undefined {
    const row = this.db
      .prepare("SELECT publication, meta FROM publications WHERE publication=?")
      .get(publication) as Row | undefined;
    return row ? (JSON.parse(row.meta) as PublicationRecord) : undefined;
  }

  records(): PublicationRecord[] {
    return (
      this.db
        .prepare("SELECT publication, meta FROM publications ORDER BY rowid")
        .all() as unknown as Row[]
    ).map((r) => JSON.parse(r.meta) as PublicationRecord);
  }

  manifestBytes(publication: string): Uint8Array | undefined {
    const row = this.db
      .prepare("SELECT bytes FROM manifests WHERE publication=?")
      .get(publication) as { bytes: Uint8Array } | undefined;
    return row ? new Uint8Array(row.bytes) : undefined;
  }

  manifest(publication: string): Manifest | undefined {
    const b = this.manifestBytes(publication);
    return b ? decodeSigned<Manifest>(b, "manifest").body : undefined;
  }

  entries(sinceSeq = 0): { seq: number; bytes: Uint8Array }[] {
    return (
      this.db
        .prepare("SELECT seq, bytes FROM entries WHERE seq > ? ORDER BY seq")
        .all(sinceSeq) as { seq: number; bytes: Uint8Array }[]
    ).map((r) => ({ seq: Number(r.seq), bytes: new Uint8Array(r.bytes) }));
  }

  /** Hex chunk ids of the active publication (empty if unknown or deleted). */
  chunkIds(publication: string): string[] {
    return this.manifest(publication)?.chunks.map(toHex) ?? [];
  }
}
