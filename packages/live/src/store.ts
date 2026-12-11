import { randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

/**
 * Dedicated byte budget for live data. It is a separate object from any VOD/preservation quota,
 * so live streams can never borrow preservation space (and vice versa). Several streams may
 * share one LiveQuota (an Agent's live allocation).
 */
export class LiveQuota {
  private usedBytes = 0;

  constructor(readonly limitBytes: number) {
    if (!(limitBytes > 0) || !Number.isSafeInteger(limitBytes)) throw new Error("bad live quota");
  }

  get used(): number {
    return this.usedBytes;
  }

  get free(): number {
    return this.limitBytes - this.usedBytes;
  }

  /** All-or-nothing reservation; synchronous so concurrent callers cannot overshoot. */
  tryReserve(bytes: number): boolean {
    if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error("bad reservation");
    if (this.usedBytes + bytes > this.limitBytes) return false;
    this.usedBytes += bytes;
    return true;
  }

  release(bytes: number): void {
    this.usedBytes = Math.max(0, this.usedBytes - bytes);
  }
}

export class LiveQuotaError extends Error {}

const HEX64 = /^[0-9a-f]{64}$/;

interface SegmentRecord {
  index: number;
  rendition: string;
  hash: string;
  init: string;
  size: number;
  durationMs: number;
}

interface InitRecord {
  size: number;
  refs: number;
  rendition: string;
}

/**
 * Full-DVR segment store with oldest-first eviction under a LiveQuota. Objects are content
 * addressed (hex BLAKE2b-256 of the stored bytes) and written atomically (temp file + rename).
 * Evicting an index removes that media sequence from every rendition at once, so the retained
 * window is always a contiguous suffix shared by all renditions.
 */
export class LiveDvr {
  private segments = new Map<number, SegmentRecord[]>();
  private inits = new Map<string, InitRecord>();
  /** Latest init per rendition is pinned even with no segments, so new segments can use it. */
  private latestInit = new Map<string, string>();
  private ready: Promise<unknown>;
  evictedSegments = 0;

  constructor(
    private readonly dir: string,
    readonly quota: LiveQuota,
  ) {
    this.ready = mkdir(dir, { recursive: true });
  }

  private path(hash: string): string {
    if (!HEX64.test(hash)) throw new Error("bad object id");
    return join(this.dir, hash);
  }

  private async write(hash: string, bytes: Uint8Array): Promise<void> {
    await this.ready;
    const tmp = join(this.dir, `.tmp-${randomBytes(8).toString("hex")}`);
    await writeFile(tmp, bytes);
    await rename(tmp, this.path(hash));
  }

  get firstIndex(): number | null {
    let min: number | null = null;
    for (const i of this.segments.keys()) if (min === null || i < min) min = i;
    return min;
  }

  get lastIndex(): number | null {
    let max: number | null = null;
    for (const i of this.segments.keys()) if (max === null || i > max) max = i;
    return max;
  }

  get segmentCount(): number {
    let n = 0;
    for (const s of this.segments.values()) n += s.length;
    return n;
  }

  /** Span of the retained window measured on the longest rendition track. */
  get spanMs(): number {
    const per = new Map<string, number>();
    for (const list of this.segments.values()) {
      for (const s of list) per.set(s.rendition, (per.get(s.rendition) ?? 0) + s.durationMs);
    }
    return Math.max(0, ...per.values());
  }

  has(hash: string): boolean {
    return this.inits.has(hash) || (this.objects.get(hash) ?? 0) > 0;
  }

  /** Segment hash -> number of retained records using it. */
  private objects = new Map<string, number>();

  async get(hash: string): Promise<Uint8Array | null> {
    if (!HEX64.test(hash) || !this.has(hash)) return null;
    try {
      return new Uint8Array(await readFile(this.path(hash)));
    } catch {
      return null;
    }
  }

  async addInit(rendition: string, hash: string, bytes: Uint8Array): Promise<number[]> {
    if (this.inits.has(hash)) {
      this.latestInit.set(rendition, hash);
      return [];
    }
    const evicted = this.reserve(bytes.length, null);
    try {
      await this.write(hash, bytes);
    } catch (e) {
      this.quota.release(bytes.length);
      throw e;
    }
    this.inits.set(hash, { size: bytes.length, refs: 0, rendition });
    this.latestInit.set(rendition, hash);
    await this.collectInits();
    return evicted;
  }

  /**
   * Stores one segment, evicting the oldest media sequences first when the quota is full. The
   * segment's own index is never evicted to make room for itself; if it still does not fit the
   * call throws LiveQuotaError and nothing is stored. Returns the evicted indexes.
   */
  async addSegment(rec: Omit<SegmentRecord, "size">, bytes: Uint8Array): Promise<number[]> {
    if (!this.inits.has(rec.init)) throw new Error("segment references an unknown init");
    const evicted = this.reserve(bytes.length, rec.index);
    try {
      await this.write(rec.hash, bytes);
    } catch (e) {
      this.quota.release(bytes.length);
      throw e;
    }
    const init = this.inits.get(rec.init);
    if (!init) {
      // The init was collected while writing; keep the invariant that segments have an init.
      this.quota.release(bytes.length);
      throw new Error("segment init was evicted");
    }
    const list = this.segments.get(rec.index) ?? [];
    list.push({ ...rec, size: bytes.length });
    this.segments.set(rec.index, list);
    this.objects.set(rec.hash, (this.objects.get(rec.hash) ?? 0) + 1);
    init.refs++;
    await this.collectInits();
    return evicted;
  }

  private pendingDeletes: string[] = [];

  private reserve(size: number, keepIndex: number | null): number[] {
    const evicted: number[] = [];
    let evictable = 0;
    for (const [i, list] of this.segments) {
      if (i !== keepIndex) for (const s of list) evictable += s.size;
    }
    // Refuse up front rather than wiping the DVR for an object that cannot fit anyway.
    if (size > this.quota.free + evictable) {
      throw new LiveQuotaError(`live quota exhausted (${this.quota.free} bytes free)`);
    }
    while (!this.quota.tryReserve(size)) {
      const oldest = this.firstIndex;
      if (oldest === null || oldest === keepIndex) {
        throw new LiveQuotaError(`live quota exhausted (${this.quota.free} bytes free)`);
      }
      this.evictIndex(oldest);
      evicted.push(oldest);
    }
    return evicted;
  }

  private evictIndex(index: number): void {
    for (const s of this.segments.get(index) ?? []) {
      this.quota.release(s.size);
      const n = (this.objects.get(s.hash) ?? 1) - 1;
      if (n > 0) this.objects.set(s.hash, n);
      else this.objects.delete(s.hash);
      this.pendingDeletes.push(s.hash);
      const init = this.inits.get(s.init);
      if (init) init.refs--;
      this.evictedSegments++;
    }
    this.segments.delete(index);
  }

  private async deleteEvicted(): Promise<void> {
    for (const h of this.pendingDeletes.splice(0)) {
      if (!this.has(h)) await rm(this.path(h), { force: true });
    }
  }

  private async collectInits(): Promise<void> {
    const pinned = new Set(this.latestInit.values());
    for (const [hash, rec] of this.inits) {
      if (rec.refs <= 0 && !pinned.has(hash)) {
        this.inits.delete(hash);
        this.quota.release(rec.size);
        await rm(this.path(hash), { force: true });
      }
    }
    await this.deleteEvicted();
  }

  /** Evicts everything older than `index` (used when following a signed window record). */
  async evictBefore(index: number): Promise<number[]> {
    const out: number[] = [];
    for (const i of [...this.segments.keys()].sort((a, b) => a - b)) {
      if (i >= index) break;
      this.evictIndex(i);
      out.push(i);
    }
    await this.collectInits();
    return out;
  }

  /** Releases all bytes and deletes the directory. */
  async destroy(): Promise<void> {
    for (const i of [...this.segments.keys()]) this.evictIndex(i);
    this.pendingDeletes.length = 0;
    for (const rec of this.inits.values()) this.quota.release(rec.size);
    this.inits.clear();
    this.latestInit.clear();
    await rm(this.dir, { recursive: true, force: true });
  }
}
