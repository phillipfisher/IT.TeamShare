import { DatabaseSync } from "node:sqlite";
import { mkdir, open, readdir, readFile, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { equalBytes, fromHex, hash, toHex } from "@teamshare/crypto";

export class QuotaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuotaError";
  }
}

export interface ScanReport {
  checked: number;
  corrupted: string[];
  missing: string[];
}

const dirName = (s: string): string => toHex(hash(new TextEncoder().encode(s))).slice(0, 32);

/**
 * Content-addressed chunk store: one file per chunk, a SQLite index, atomic writes, crash recovery,
 * per-creator namespaces and a quota that also covers in-flight temporary data.
 * Names on disk are derived from hashes, so no caller-supplied string is ever used as a path.
 */
export class ChunkStore {
  private db: DatabaseSync;
  private reserved = 0;

  private constructor(
    private readonly root: string,
    private readonly quota: number,
  ) {
    this.db = new DatabaseSync(join(root, "index.sqlite"));
    this.db.exec(`CREATE TABLE IF NOT EXISTS chunks (
      creator TEXT NOT NULL, publication TEXT NOT NULL, id TEXT NOT NULL, size INTEGER NOT NULL,
      PRIMARY KEY (creator, publication, id));`);
  }

  static async open(root: string, quotaBytes: number): Promise<ChunkStore> {
    await mkdir(join(root, "tmp"), { recursive: true });
    const store = new ChunkStore(root, quotaBytes);
    await store.recover();
    return store;
  }

  close(): void {
    this.db.close();
  }

  get usedBytes(): number {
    const row = this.db.prepare("SELECT COALESCE(SUM(size),0) AS n FROM chunks").get() as {
      n: number;
    };
    return Number(row.n) + this.reserved;
  }

  private path(creator: string, publication: string, id: string): string {
    if (!/^[0-9a-f]{64}$/.test(id) || !/^[0-9a-f]{64}$/.test(creator))
      throw new Error("bad identifier");
    return join(this.root, "data", creator.slice(0, 32), dirName(publication), id);
  }

  /** Delete leftover temp files and orphan chunk files, drop index rows without files. */
  private async recover(): Promise<void> {
    for (const f of await readdir(join(this.root, "tmp")))
      await rm(join(this.root, "tmp", f), { force: true });
    await this.scan();
    const rows = this.db.prepare("SELECT creator, publication, id FROM chunks").all() as {
      creator: string;
      publication: string;
      id: string;
    }[];
    const indexed = new Set(rows.map((r) => this.path(r.creator, r.publication, r.id)));
    const walk = async (d: string): Promise<void> => {
      let entries: string[];
      try {
        entries = await readdir(d);
      } catch {
        return;
      }
      for (const e of entries) {
        const p = join(d, e);
        if ((await stat(p)).isDirectory()) await walk(p);
        else if (!indexed.has(p)) await rm(p, { force: true });
      }
    };
    await walk(join(this.root, "data"));
  }

  /** Stores a chunk after verifying its object ID (BLAKE2b-256 of the bytes). Idempotent. */
  async put(creator: string, publication: string, bytes: Uint8Array): Promise<string> {
    const id = toHex(hash(bytes));
    const final = this.path(creator, publication, id);
    if (this.has(creator, publication, id)) return id;
    if (this.usedBytes + bytes.length > this.quota) throw new QuotaError("quota exceeded");
    this.reserved += bytes.length; // synchronous with the check above: no await in between
    const tmp = join(
      this.root,
      "tmp",
      `${id}.${process.pid}.${Math.random().toString(36).slice(2)}`,
    );
    try {
      await mkdir(join(final, ".."), { recursive: true });
      const fh = await open(tmp, "w");
      try {
        await fh.writeFile(bytes);
        await fh.sync();
      } finally {
        await fh.close();
      }
      await rename(tmp, final);
      this.db
        .prepare("INSERT OR REPLACE INTO chunks (creator, publication, id, size) VALUES (?,?,?,?)")
        .run(creator, publication, id, bytes.length);
    } catch (e) {
      await rm(tmp, { force: true });
      throw e;
    } finally {
      this.reserved -= bytes.length;
    }
    return id;
  }

  has(creator: string, publication: string, id: string): boolean {
    return !!this.db
      .prepare("SELECT 1 FROM chunks WHERE creator=? AND publication=? AND id=?")
      .get(creator, publication, id);
  }

  /** Returns verified bytes, or null if absent or corrupted (corrupted entries are evicted). */
  async get(creator: string, publication: string, id: string): Promise<Uint8Array | null> {
    if (!this.has(creator, publication, id)) return null;
    const p = this.path(creator, publication, id);
    let data: Uint8Array;
    try {
      data = await readFile(p);
    } catch {
      this.forget(creator, publication, id);
      return null;
    }
    if (!equalBytes(hash(data), fromHex(id))) {
      await rm(p, { force: true });
      this.forget(creator, publication, id);
      return null;
    }
    return new Uint8Array(data.buffer, data.byteOffset, data.length);
  }

  list(creator: string, publication: string): string[] {
    return (
      this.db
        .prepare("SELECT id FROM chunks WHERE creator=? AND publication=? ORDER BY id")
        .all(creator, publication) as {
        id: string;
      }[]
    ).map((r) => r.id);
  }

  /** Chunk ids from `wanted` that this store does not hold: input for repair. */
  missing(creator: string, publication: string, wanted: string[]): string[] {
    return wanted.filter((id) => !this.has(creator, publication, id));
  }

  /** Publications with at least one stored chunk for `creator`, with their stored byte totals. */
  publications(creator: string): { publication: string; chunks: number; bytes: number }[] {
    return (
      this.db
        .prepare(
          "SELECT publication, COUNT(*) AS chunks, SUM(size) AS bytes FROM chunks WHERE creator=? GROUP BY publication ORDER BY publication",
        )
        .all(creator) as { publication: string; chunks: number; bytes: number }[]
    ).map((r) => ({
      publication: r.publication,
      chunks: Number(r.chunks),
      bytes: Number(r.bytes),
    }));
  }

  /** Creators with at least one stored chunk. */
  creators(): string[] {
    return (
      this.db.prepare("SELECT DISTINCT creator FROM chunks ORDER BY creator").all() as {
        creator: string;
      }[]
    ).map((r) => r.creator);
  }

  /**
   * Deletes one chunk. The index row goes first, so a crash between the two steps leaves an
   * orphan file that `open()` removes, never an index entry without data. Returns whether it existed.
   */
  async deleteChunk(creator: string, publication: string, id: string): Promise<boolean> {
    const p = this.path(creator, publication, id);
    const existed = this.has(creator, publication, id);
    this.forget(creator, publication, id);
    await rm(p, { force: true });
    return existed;
  }

  private forget(creator: string, publication: string, id: string): void {
    this.db
      .prepare("DELETE FROM chunks WHERE creator=? AND publication=? AND id=?")
      .run(creator, publication, id);
  }

  async deletePublication(creator: string, publication: string): Promise<void> {
    this.db
      .prepare("DELETE FROM chunks WHERE creator=? AND publication=?")
      .run(creator, publication);
    await rm(join(this.root, "data", creator.slice(0, 32), dirName(publication)), {
      recursive: true,
      force: true,
    });
  }

  /** Volunteer withdrawal: remove every chunk belonging to one creator. */
  async purgeCreator(creator: string): Promise<void> {
    this.db.prepare("DELETE FROM chunks WHERE creator=?").run(creator);
    await rm(join(this.root, "data", creator.slice(0, 32)), { recursive: true, force: true });
  }

  /** Verifies every indexed file and reconciles the index with the disk. */
  async scan(): Promise<ScanReport> {
    const report: ScanReport = { checked: 0, corrupted: [], missing: [] };
    const rows = this.db.prepare("SELECT creator, publication, id FROM chunks").all() as {
      creator: string;
      publication: string;
      id: string;
    }[];
    for (const r of rows) {
      report.checked++;
      try {
        const data = await readFile(this.path(r.creator, r.publication, r.id));
        if (!equalBytes(hash(data), fromHex(r.id))) {
          report.corrupted.push(r.id);
          await rm(this.path(r.creator, r.publication, r.id), { force: true });
          this.forget(r.creator, r.publication, r.id);
        }
      } catch {
        report.missing.push(r.id);
        this.forget(r.creator, r.publication, r.id);
      }
    }
    return report;
  }

  /** Number of chunk files on disk (used to check index/disk consistency). */
  async diskFileCount(): Promise<number> {
    let n = 0;
    const walk = async (d: string): Promise<void> => {
      let entries: string[];
      try {
        entries = await readdir(d);
      } catch {
        return;
      }
      for (const e of entries) {
        const p = join(d, e);
        if ((await stat(p)).isDirectory()) await walk(p);
        else n++;
      }
    };
    await walk(join(this.root, "data"));
    return n;
  }
}
