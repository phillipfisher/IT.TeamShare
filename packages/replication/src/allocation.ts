export type Pool = "storage" | "live";

export class AllocationError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "AllocationError";
  }
}

export interface CreatorLimits {
  storageBytes: number;
  liveBytes: number;
}

export interface CreatorAllocation extends CreatorLimits {
  creator: string;
  /** "reclaiming": the volunteer removed the creator; data is released gracefully. */
  state: "active" | "reclaiming";
  /** Reclaiming: after this time data is released even without replacement confirmation. */
  reclaimDeadline: number | null;
  /** Set when a limit is lowered below use: excess is released gracefully until this time. */
  shrinkDeadline: number | null;
}

/** A UTC weekly participation window. `endMinute < startMinute` wraps past midnight. */
export interface ScheduleWindow {
  days: number[];
  startMinute: number;
  endMinute: number;
}

export interface ModuleLimits {
  /** Global TeamShare module allocation; per-creator allocations must fit inside it. */
  storageBytes: number;
  liveBytes: number;
  /** Grace period for coordinated reclamation, seconds. */
  graceSeconds: number;
}

const isBytes = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/**
 * Volunteer-controlled allocations for the TeamShare module. Each creator has independent
 * manual storage and live budgets; nothing is ever borrowed across creators or pools.
 */
export class AgentAllocations {
  private creatorsMap = new Map<string, CreatorAllocation>();
  private pausedFlag = false;
  private windows: ScheduleWindow[] = [];

  constructor(readonly module: ModuleLimits) {
    if (
      !isBytes(module.storageBytes) ||
      !isBytes(module.liveBytes) ||
      !isBytes(module.graceSeconds)
    )
      throw new AllocationError("bad-limits", "module limits must be non-negative integers");
  }

  /** Enroll (explicit consent) or change a creator's manual allocation. */
  setCreator(creator: string, limits: CreatorLimits, now: number, holdings?: Holdings): void {
    if (!isBytes(limits.storageBytes) || !isBytes(limits.liveBytes))
      throw new AllocationError("bad-limits", "allocation must be non-negative integers");
    let storage = 0;
    let live = 0;
    for (const a of this.creatorsMap.values()) {
      if (a.creator === creator) continue;
      storage += a.storageBytes;
      live += a.liveBytes;
    }
    if (storage + limits.storageBytes > this.module.storageBytes)
      throw new AllocationError("over-module", "storage allocations exceed module allocation");
    if (live + limits.liveBytes > this.module.liveBytes)
      throw new AllocationError("over-module", "live allocations exceed module allocation");
    const prev = this.creatorsMap.get(creator);
    const shrinking =
      holdings !== undefined &&
      (holdings.used(creator, "storage") > limits.storageBytes ||
        holdings.used(creator, "live") > limits.liveBytes);
    this.creatorsMap.set(creator, {
      creator,
      ...limits,
      state: "active",
      reclaimDeadline: null,
      shrinkDeadline: shrinking ? (prev?.shrinkDeadline ?? now + this.module.graceSeconds) : null,
    });
  }

  /**
   * Withdraw consent for a creator. "graceful" (default) stops new acquisitions and releases
   * data once replacements are confirmed or the grace period ends; "immediate" is the
   * volunteer's hard override and drops membership at once so all data is purged.
   */
  removeCreator(creator: string, now: number, mode: "graceful" | "immediate" = "graceful"): void {
    const a = this.creatorsMap.get(creator);
    if (!a) return;
    if (mode === "immediate") {
      this.creatorsMap.delete(creator);
      return;
    }
    if (a.state === "reclaiming") return;
    this.creatorsMap.set(creator, {
      ...a,
      state: "reclaiming",
      reclaimDeadline: now + this.module.graceSeconds,
    });
  }

  /** Called once a reclaiming creator's data is gone. */
  finishRemoval(creator: string): void {
    if (this.creatorsMap.get(creator)?.state === "reclaiming") this.creatorsMap.delete(creator);
  }

  /** Clears the shrink grace once use fits within the new limits. */
  clearShrink(creator: string): void {
    const a = this.creatorsMap.get(creator);
    if (a && a.shrinkDeadline !== null)
      this.creatorsMap.set(creator, { ...a, shrinkDeadline: null });
  }

  get(creator: string): CreatorAllocation | undefined {
    return this.creatorsMap.get(creator);
  }

  creators(): string[] {
    return [...this.creatorsMap.keys()].sort();
  }

  /** Bytes that may be newly stored for `creator` in `pool`; 0 unless actively enrolled. */
  limit(creator: string, pool: Pool): number {
    const a = this.creatorsMap.get(creator);
    if (!a || a.state !== "active") return 0;
    return pool === "live" ? a.liveBytes : a.storageBytes;
  }

  pause(): void {
    this.pausedFlag = true;
  }

  resume(): void {
    this.pausedFlag = false;
  }

  get paused(): boolean {
    return this.pausedFlag;
  }

  setSchedule(windows: ScheduleWindow[]): void {
    for (const w of windows) {
      const okMinute = (m: number) => Number.isInteger(m) && m >= 0 && m <= 1440;
      if (!okMinute(w.startMinute) || !okMinute(w.endMinute) || w.startMinute === w.endMinute)
        throw new AllocationError("bad-schedule", "invalid window minutes");
      if (w.days.some((d) => !Number.isInteger(d) || d < 0 || d > 6))
        throw new AllocationError("bad-schedule", "days are 0 (Sunday) to 6");
    }
    this.windows = windows.map((w) => ({ ...w, days: [...w.days] }));
  }

  /** Whether the Agent participates (fetches and serves) at unix time `now`. No schedule = always. */
  isParticipating(now: number): boolean {
    if (this.pausedFlag) return false;
    if (this.windows.length === 0) return true;
    const day = Math.floor(now / 86_400);
    const weekday = (day + 4) % 7; // 1970-01-01 was a Thursday
    const minute = Math.floor((now % 86_400) / 60);
    return this.windows.some((w) => {
      if (w.startMinute < w.endMinute)
        return w.days.includes(weekday) && minute >= w.startMinute && minute < w.endMinute;
      // Wrapping window: the late part belongs to the listed day, the early part to the next.
      if (minute >= w.startMinute) return w.days.includes(weekday);
      return minute < w.endMinute && w.days.includes((weekday + 6) % 7);
    });
  }
}

export interface HeldPublication {
  pool: Pool;
  chunks: ReadonlyMap<number, number>;
}

/**
 * Local chunk holdings per creator. Every write is checked against that creator's own pool
 * limit, so a quota can never be satisfied with another creator's (or pool's) unused space.
 */
export class Holdings {
  private data = new Map<string, Map<string, { pool: Pool; chunks: Map<number, number> }>>();

  constructor(private readonly alloc: AgentAllocations) {}

  add(creator: string, publication: string, pool: Pool, chunk: number, bytes: number): void {
    if (!isBytes(bytes) || !Number.isSafeInteger(chunk) || chunk < 0)
      throw new AllocationError("bad-chunk", "invalid chunk");
    let pubs = this.data.get(creator);
    const held = pubs?.get(publication);
    if (held && held.pool !== pool) throw new AllocationError("pool-mismatch", publication);
    if (held?.chunks.has(chunk)) return;
    const limit = this.alloc.limit(creator, pool);
    if (this.used(creator, pool) + bytes > limit)
      throw new AllocationError(
        "quota",
        `creator ${creator.slice(0, 8)} ${pool} allocation exhausted (${limit} bytes)`,
      );
    if (!pubs) this.data.set(creator, (pubs = new Map()));
    let entry = pubs.get(publication);
    if (!entry) pubs.set(publication, (entry = { pool, chunks: new Map() }));
    entry.chunks.set(chunk, bytes);
  }

  /** Remove the given chunks, or the whole publication when `chunks` is omitted. */
  remove(creator: string, publication: string, chunks?: Iterable<number>): void {
    const pubs = this.data.get(creator);
    const entry = pubs?.get(publication);
    if (!pubs || !entry) return;
    if (chunks === undefined) entry.chunks.clear();
    else for (const c of chunks) entry.chunks.delete(c);
    if (entry.chunks.size === 0) pubs.delete(publication);
    if (pubs.size === 0) this.data.delete(creator);
  }

  used(creator: string, pool: Pool): number {
    let n = 0;
    for (const e of this.data.get(creator)?.values() ?? [])
      if (e.pool === pool) for (const b of e.chunks.values()) n += b;
    return n;
  }

  totalUsed(): number {
    let n = 0;
    for (const c of this.data.keys()) n += this.used(c, "storage") + this.used(c, "live");
    return n;
  }

  creators(): string[] {
    return [...this.data.keys()].sort();
  }

  publications(creator: string): Map<string, HeldPublication> {
    return new Map(this.data.get(creator) ?? []);
  }

  chunks(creator: string, publication: string): ReadonlySet<number> {
    return new Set(this.data.get(creator)?.get(publication)?.chunks.keys() ?? []);
  }

  /** Simulates sudden loss of the storage volume. */
  wipe(): void {
    this.data.clear();
  }
}
