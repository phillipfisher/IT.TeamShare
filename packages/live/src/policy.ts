import type { LiveEntry, LiveRendition } from "@teamshare/protocol";

/*
 * Overload handling is a pure policy so it can be tested exhaustively: reduce quality first (drop
 * the top renditions), then refuse new viewers or streams. Capacity is an estimate from the
 * Agents' dedicated live allocations; with no global coordination it is best-effort, never an
 * enforceable network-wide viewer limit.
 */

export interface CapacityInput {
  /** Estimated aggregate live upload capacity available to this stream, bits per second. */
  capacityBps: number;
  /** Viewers currently admitted. */
  viewers: number;
  renditions: LiveRendition[];
  /** Fraction of capacity that may be planned (default 0.8). */
  headroom?: number;
  /** Number of renditions currently offered; restoring quality needs extra margin (hysteresis). */
  currentAllowed?: number;
  /** Demand must fit within this fraction of usable capacity to restore a rendition (0.9). */
  restoreMargin?: number;
}

export interface CapacityDecision {
  /** Offered renditions, highest first. Always at least the lowest rendition. */
  allowed: string[];
  dropped: string[];
  /** Whether one more viewer can be admitted at the lowest rendition. */
  admitting: boolean;
  level: "normal" | "degraded" | "saturated";
  /** Estimated concurrent viewers the capacity supports at the lowest rendition. */
  maxViewers: number;
  usableBps: number;
  /** Worst-case demand if every admitted viewer watches the highest offered rendition. */
  demandBps: number;
  warnings: string[];
}

export function decideLiveCapacity(i: CapacityInput): CapacityDecision {
  if (i.renditions.length === 0) throw new Error("no renditions");
  if (!(i.capacityBps >= 0) || !(i.viewers >= 0)) throw new Error("bad capacity input");
  const sorted = [...i.renditions].sort((a, b) => b.bandwidth - a.bandwidth);
  const headroom = i.headroom ?? 0.8;
  const usable = i.capacityBps * headroom;
  const currentDrop = sorted.length - (i.currentAllowed ?? sorted.length);
  const margin = i.restoreMargin ?? 0.9;
  let drop = -1;
  for (let k = 0; k < sorted.length; k++) {
    const top = (sorted[k] as LiveRendition).bandwidth;
    // Restoring a rendition that is currently dropped requires extra margin to avoid flapping.
    const limit = k < currentDrop ? usable * margin : usable;
    if (i.viewers * top <= limit) {
      drop = k;
      break;
    }
  }
  const fits = drop >= 0;
  if (!fits) drop = sorted.length - 1;
  const lowest = sorted[sorted.length - 1] as LiveRendition;
  const admitting = (i.viewers + 1) * lowest.bandwidth <= usable;
  const allowed = sorted.slice(drop).map((r) => r.name);
  const dropped = sorted.slice(0, drop).map((r) => r.name);
  const warnings: string[] = [];
  if (dropped.length) warnings.push(`quality reduced: ${dropped.join(", ")} not offered`);
  if (!fits) warnings.push("demand exceeds estimated capacity even at the lowest quality");
  if (!admitting) warnings.push("not admitting new viewers (estimated capacity reached)");
  return {
    allowed,
    dropped,
    admitting,
    level: !fits || !admitting ? "saturated" : drop > 0 ? "degraded" : "normal",
    maxViewers: Math.floor(usable / lowest.bandwidth),
    usableBps: usable,
    demandBps: i.viewers * (sorted[drop] as LiveRendition).bandwidth,
    warnings,
  };
}

export interface StreamAdmissionInput {
  renditions: LiveRendition[];
  /** Free bytes in the dedicated live quota. */
  liveQuotaFree: number;
  /** Minimum DVR the stream must be able to hold to start (default 60 s). */
  minDvrSeconds?: number;
  capacityBps: number;
  /** Bandwidth already planned for other active streams. */
  activeDemandBps: number;
  headroom?: number;
}

/** Admission control for a new stream: it needs live storage and spare delivery capacity. */
export function admitStream(i: StreamAdmissionInput): { admit: boolean; reason?: string } {
  const total = i.renditions.reduce((s, r) => s + r.bandwidth, 0);
  const lowest = Math.min(...i.renditions.map((r) => r.bandwidth));
  const dvrBytes = Math.ceil(((i.minDvrSeconds ?? 60) * total) / 8);
  if (i.liveQuotaFree < dvrBytes) {
    return { admit: false, reason: `live storage: need ${dvrBytes} bytes for the minimum DVR` };
  }
  const usable = i.capacityBps * (i.headroom ?? 0.8);
  if (i.activeDemandBps + lowest > usable) {
    return { admit: false, reason: "live delivery capacity is fully planned" };
  }
  return { admit: true };
}

export interface AdmissionOptions {
  renditions: LiveRendition[];
  capacityBps: number;
  headroom?: number;
  /** Admissions expire unless renewed, so abandoned viewers free capacity (default 60 s). */
  leaseMs?: number;
  clock?: () => number;
}

/** Stateful viewer admission built on decideLiveCapacity, with expiring leases. */
export class ViewerAdmission {
  private leases = new Map<string, number>();
  refused = 0;
  admittedTotal = 0;
  private allowedCount: number;
  private readonly clock: () => number;

  constructor(private opts: AdmissionOptions) {
    this.clock = opts.clock ?? Date.now;
    this.allowedCount = opts.renditions.length;
  }

  setCapacity(bps: number): void {
    this.opts = { ...this.opts, capacityBps: bps };
  }

  private expire(): void {
    const now = this.clock();
    for (const [id, until] of this.leases) if (until <= now) this.leases.delete(id);
  }

  get viewers(): number {
    this.expire();
    return this.leases.size;
  }

  decision(): CapacityDecision {
    const d = decideLiveCapacity({
      capacityBps: this.opts.capacityBps,
      viewers: this.viewers,
      renditions: this.opts.renditions,
      currentAllowed: this.allowedCount,
      ...(this.opts.headroom !== undefined ? { headroom: this.opts.headroom } : {}),
    });
    this.allowedCount = d.allowed.length;
    return d;
  }

  /** Admits (or renews) a viewer when capacity allows; existing viewers are always renewed. */
  request(viewerId: string): { admitted: boolean; allowed: string[]; leaseUntil: number | null } {
    const now = this.clock();
    this.expire();
    const leaseUntil = now + (this.opts.leaseMs ?? 60_000);
    if (this.leases.has(viewerId)) {
      this.leases.set(viewerId, leaseUntil);
      return { admitted: true, allowed: this.decision().allowed, leaseUntil };
    }
    const d = this.decision();
    if (!d.admitting) {
      this.refused++;
      return { admitted: false, allowed: d.allowed, leaseUntil: null };
    }
    this.leases.set(viewerId, leaseUntil);
    this.admittedTotal++;
    return { admitted: true, allowed: this.decision().allowed, leaseUntil };
  }

  release(viewerId: string): void {
    this.leases.delete(viewerId);
  }
}

/** A segment is stale for live-edge work once its signed deadline has passed. */
export const isPastDeadline = (e: LiveEntry, now: number): boolean =>
  e.op === "segment" && (e.deadline as number) <= now;

export interface PushItem {
  seq: number;
  /** Signed deadline for segment payloads; null for log metadata that must always be sent. */
  deadline: number | null;
  bytes: number;
}

/**
 * Deadline-aware push scheduling for seed Agents: log metadata first (in log order), then
 * payloads by earliest deadline; payloads past their deadline are dropped rather than sent late.
 * At most `budgetBytes` are scheduled now (at least one item, so progress is always possible).
 */
export function planPushes<T extends PushItem>(
  items: T[],
  now: number,
  budgetBytes: number,
): { send: T[]; drop: T[]; defer: T[] } {
  const drop = items.filter((x) => x.deadline !== null && x.deadline <= now);
  const live = items
    .filter((x) => x.deadline === null || x.deadline > now)
    .sort((a, b) => {
      if ((a.deadline === null) !== (b.deadline === null)) return a.deadline === null ? -1 : 1;
      if (a.deadline !== null && b.deadline !== null && a.deadline !== b.deadline) {
        return a.deadline - b.deadline;
      }
      return a.seq - b.seq;
    });
  const send: T[] = [];
  const defer: T[] = [];
  let used = 0;
  for (const x of live) {
    if (send.length === 0 || used + x.bytes <= budgetBytes) {
      send.push(x);
      used += x.bytes;
    } else defer.push(x);
  }
  return { send, drop, defer };
}
