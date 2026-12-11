import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

/**
 * Crash-safe on-disk state for the relay: a compacted snapshot (`state.snap`) plus an append-only
 * log (`state.log`). Both are line-framed JSON (`<16 hex sha256 prefix>\t<json>\n`) so a torn or
 * corrupted line is detected and skipped without losing the rest of the file. Snapshots are
 * written to a temp file, fsynced and renamed over the previous one; each file starts with a
 * header carrying a generation number so a log made obsolete by a compaction that crashed before
 * replacing the log is never applied twice. Node built-ins only.
 */

export const STATE_FORMAT_VERSION = 1;
const MAGIC = "teamshare-relay-state";
const SNAP = "state.snap";
const LOG = "state.log";
const SEED = "operator.seed";

export interface StateHeader {
  h: typeof MAGIC;
  v: number;
  gen: number;
}

const checksum = (json: string): string =>
  createHash("sha256").update(json).digest("hex").slice(0, 16);

export function frameLine(obj: unknown): string {
  const json = JSON.stringify(obj);
  return `${checksum(json)}\t${json}\n`;
}

export interface ParsedStateFile {
  exists: boolean;
  header: StateHeader | null;
  records: Record<string, unknown>[];
  /** Lines that failed framing, checksum or JSON validation (including a torn final line). */
  bad: number;
}

const isHeader = (v: unknown): v is StateHeader =>
  typeof v === "object" &&
  v !== null &&
  (v as StateHeader).h === MAGIC &&
  Number.isSafeInteger((v as StateHeader).v) &&
  Number.isSafeInteger((v as StateHeader).gen);

/** Reads a framed state file. Missing files are empty; other I/O errors (e.g. EACCES) throw. */
export function readStateFile(path: string): ParsedStateFile {
  let buf: Buffer;
  try {
    buf = readFileSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT")
      return { exists: false, header: null, records: [], bad: 0 };
    throw e;
  }
  const out: ParsedStateFile = { exists: true, header: null, records: [], bad: 0 };
  let start = 0;
  while (start < buf.length) {
    let end = buf.indexOf(0x0a, start);
    const torn = end < 0;
    if (torn) end = buf.length;
    const line = buf.subarray(start, end).toString("utf8");
    start = end + 1;
    if (line.length === 0) continue;
    if (torn) {
      out.bad++;
      continue;
    }
    const tab = line.indexOf("\t");
    if (tab !== 16) {
      out.bad++;
      continue;
    }
    const json = line.slice(17);
    if (checksum(json) !== line.slice(0, 16)) {
      out.bad++;
      continue;
    }
    let v: unknown;
    try {
      v = JSON.parse(json);
    } catch {
      out.bad++;
      continue;
    }
    if (isHeader(v)) {
      if (v.v > STATE_FORMAT_VERSION)
        throw new Error(
          `${path} was written by a newer relay (state format ${v.v} > ${STATE_FORMAT_VERSION}); refusing to start`,
        );
      if (!out.header) out.header = v;
      continue;
    }
    if (
      typeof v === "object" &&
      v !== null &&
      !Array.isArray(v) &&
      typeof (v as { t?: unknown }).t === "string"
    )
      out.records.push(v as Record<string, unknown>);
    else out.bad++;
  }
  return out;
}

function fsyncDir(dir: string): void {
  // Directory fsync makes the rename durable on POSIX; Windows cannot open directories this way.
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
    // unsupported on this platform
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Writes `chunks` to `path` atomically: temp file, fsync, rename, directory fsync. */
export function writeFileAtomic(path: string, chunks: Iterable<string>, mode = 0o600): void {
  const tmp = `${path}.tmp`;
  const fd = openSync(tmp, "w", mode);
  try {
    let pending = "";
    for (const c of chunks) {
      pending += c;
      if (pending.length >= 1 << 20) {
        writeSync(fd, pending);
        pending = "";
      }
    }
    if (pending) writeSync(fd, pending);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
  fsyncDir(join(path, ".."));
}

export interface StateFilesOptions {
  /** A single framed record larger than this is refused (bounds log lines). */
  maxRecordBytes?: number;
}

export interface LoadedState {
  files: StateFiles;
  records: Record<string, unknown>[];
  warnings: string[];
}

/**
 * The snapshot + append-only log pair. One relay process per directory (no cross-process lock).
 */
export class StateFiles {
  private fd: number | null = null;
  private gen: number;
  private bytes = 0;
  private dirty = false;
  private readonly maxRecordBytes: number;

  private constructor(
    readonly dir: string,
    gen: number,
    o: StateFilesOptions,
  ) {
    this.gen = gen;
    this.maxRecordBytes = o.maxRecordBytes ?? 4 * 1024 * 1024;
  }

  /** Loads snapshot then log, skipping (and reporting) anything invalid. Never throws on corruption. */
  static open(dir: string, o: StateFilesOptions = {}): LoadedState {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    rmSync(join(dir, `${SNAP}.tmp`), { force: true });
    rmSync(join(dir, `${LOG}.tmp`), { force: true });
    const warnings: string[] = [];
    const snap = readStateFile(join(dir, SNAP));
    const log = readStateFile(join(dir, LOG));
    if (snap.bad > 0) warnings.push(`${SNAP}: skipped ${snap.bad} corrupted or truncated line(s)`);
    if (log.bad > 0) warnings.push(`${LOG}: skipped ${log.bad} corrupted or truncated line(s)`);
    if (snap.exists && !snap.header) warnings.push(`${SNAP}: header missing or corrupted`);
    if (log.exists && !log.header && log.records.length > 0)
      warnings.push(`${LOG}: header missing or corrupted; applying its valid records`);
    const records = [...snap.records];
    // A log older than the snapshot is the pre-compaction log of a compaction that crashed after
    // the snapshot rename; its contents are already in the snapshot.
    const staleLog =
      snap.header !== null && log.header !== null && log.header.gen < snap.header.gen;
    if (!staleLog) records.push(...log.records);
    const gen = Math.max(snap.header?.gen ?? 0, log.header?.gen ?? 0);
    return { files: new StateFiles(dir, gen, o), records, warnings };
  }

  get logBytes(): number {
    return this.bytes;
  }

  private ensureOpen(): number {
    if (this.fd === null) throw new Error("state files are not open (compact first)");
    return this.fd;
  }

  /** Appends one record; `durable` fsyncs before returning (otherwise call sync() later). */
  append(record: object, durable: boolean): void {
    const fd = this.ensureOpen();
    const line = frameLine(record);
    const n = Buffer.byteLength(line);
    if (n > this.maxRecordBytes) throw new Error(`state record too large (${n} bytes)`);
    writeSync(fd, line);
    this.bytes += n;
    if (durable) fsyncSync(fd);
    else this.dirty = true;
  }

  sync(): void {
    if (this.fd !== null && this.dirty) {
      fsyncSync(this.fd);
      this.dirty = false;
    }
  }

  /**
   * Replaces the snapshot with `records` and starts a fresh, empty log (next generation). Crash at
   * any point leaves either the old snapshot + old log or the new snapshot (+ stale/new log).
   */
  compact(records: Iterable<object>): void {
    const gen = this.gen + 1;
    const header = (): StateHeader => ({ h: MAGIC, v: STATE_FORMAT_VERSION, gen });
    const maxRecordBytes = this.maxRecordBytes;
    function* lines(): Generator<string> {
      yield frameLine(header());
      for (const r of records) {
        const line = frameLine(r);
        if (Buffer.byteLength(line) <= maxRecordBytes) yield line;
      }
    }
    writeFileAtomic(join(this.dir, SNAP), lines());
    if (this.fd !== null) {
      closeSync(this.fd);
      this.fd = null;
    }
    const first = frameLine(header());
    writeFileAtomic(join(this.dir, LOG), [first]);
    this.fd = openSync(join(this.dir, LOG), "a", 0o600);
    this.gen = gen;
    this.bytes = Buffer.byteLength(first);
    this.dirty = false;
  }

  close(): void {
    if (this.fd === null) return;
    try {
      fsyncSync(this.fd);
    } finally {
      closeSync(this.fd);
      this.fd = null;
    }
  }
}

/**
 * Returns the operator seed stored in `dir`, creating one if absent, so a relay without a
 * configured seed keeps a stable identity (announcement signer, contribution verifier key).
 */
export function loadOrCreateSeed(dir: string): { seed: string; created: boolean } {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, SEED);
  try {
    const s = readFileSync(path, "utf8").trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(s)) return { seed: s, created: false };
    throw new Error(`${path} is not a 32-byte hex seed; fix or remove it`);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
  const seed = randomBytes(32).toString("hex");
  writeFileAtomic(path, [`${seed}\n`]);
  return { seed, created: true };
}
