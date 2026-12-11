import { systemClock, type Clock } from "./common.js";

/**
 * Local, per-node reputation for services and agents.
 *
 * Scores summarise what THIS node observed (reliability, latency, success). They are a selection
 * heuristic only and are NOT proof of honesty: a well-behaved node can still serve tampered bytes
 * (content verification catches that), lie in receipts, or be one of many Sybil identities.
 * Scores are never shared or aggregated network-wide.
 */
export interface ReputationOptions {
  clock?: Clock;
  /** Observations lose half their weight after this long. */
  halfLifeMs?: number;
  /** Latency at which the latency factor is 0.5. */
  targetLatencyMs?: number;
  /** Weight of a "malicious" event (e.g. served corrupted bytes) relative to an ordinary failure. */
  maliciousWeight?: number;
  /** Bound memory; the least recently observed subjects are dropped first. */
  maxSubjects?: number;
}

export interface Observation {
  success: boolean;
  latencyMs?: number;
}

interface Entry {
  successes: number;
  failures: number;
  latencyEwma: number | null;
  latencyWeight: number;
  updatedAt: number;
}

export interface ReputationSnapshot {
  reliability: number;
  latencyMs: number | null;
  /** Effective (decayed) number of observations. */
  evidence: number;
  score: number;
}

export class LocalReputation {
  private readonly clock: Clock;
  private readonly halfLifeMs: number;
  private readonly targetLatencyMs: number;
  private readonly maliciousWeight: number;
  private readonly maxSubjects: number;
  private readonly entries = new Map<string, Entry>();

  constructor(opts: ReputationOptions = {}) {
    this.clock = opts.clock ?? systemClock;
    this.halfLifeMs = opts.halfLifeMs ?? 24 * 3600_000;
    this.targetLatencyMs = opts.targetLatencyMs ?? 250;
    this.maliciousWeight = opts.maliciousWeight ?? 10;
    this.maxSubjects = opts.maxSubjects ?? 10_000;
  }

  private decayed(id: string): Entry {
    const now = this.clock();
    const e = this.entries.get(id) ?? {
      successes: 0,
      failures: 0,
      latencyEwma: null,
      latencyWeight: 0,
      updatedAt: now,
    };
    const f = Math.pow(0.5, Math.max(0, now - e.updatedAt) / this.halfLifeMs);
    e.successes *= f;
    e.failures *= f;
    e.latencyWeight *= f;
    e.updatedAt = now;
    return e;
  }

  private store(id: string, e: Entry): void {
    this.entries.delete(id);
    this.entries.set(id, e);
    while (this.entries.size > this.maxSubjects) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }

  record(id: string, obs: Observation): void {
    const e = this.decayed(id);
    if (obs.success) e.successes += 1;
    else e.failures += 1;
    if (obs.latencyMs !== undefined && Number.isFinite(obs.latencyMs) && obs.latencyMs >= 0) {
      // Weighted mean that decays with the same half-life as the counters.
      const w = e.latencyWeight;
      e.latencyEwma =
        e.latencyEwma === null ? obs.latencyMs : (e.latencyEwma * w + obs.latencyMs) / (w + 1);
      e.latencyWeight = w + 1;
    }
    this.store(id, e);
  }

  /** Strong negative evidence, e.g. a verified integrity failure attributable to this subject. */
  penalize(id: string, weight = this.maliciousWeight): void {
    const e = this.decayed(id);
    e.failures += weight;
    this.store(id, e);
  }

  snapshot(id: string): ReputationSnapshot {
    const e = this.entries.has(id) ? this.decayed(id) : null;
    const s = e?.successes ?? 0;
    const f = e?.failures ?? 0;
    // Beta(1,1) prior: unknown subjects start at 0.5 so newcomers are still explored.
    const reliability = (s + 1) / (s + f + 2);
    const latencyMs = e?.latencyEwma ?? null;
    const latencyFactor =
      latencyMs === null ? 0.5 : this.targetLatencyMs / (this.targetLatencyMs + latencyMs);
    return {
      reliability,
      latencyMs,
      evidence: s + f,
      score: reliability * (0.5 + 0.5 * latencyFactor),
    };
  }

  /** Selection weight in (0, 1]; floor keeps a small exploration probability for poor subjects. */
  weight(id: string): number {
    return Math.max(0.01, this.snapshot(id).score);
  }

  size(): number {
    return this.entries.size;
  }
}

/** Fixed-window per-key rate limiter (bounded memory via periodic sweep). */
export class RateLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();
  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly clock: Clock = systemClock,
  ) {}

  allow(key: string): boolean {
    const now = this.clock();
    let w = this.windows.get(key);
    if (!w || now - w.start >= this.windowMs) {
      w = { start: now, count: 0 };
      this.windows.set(key, w);
      if (this.windows.size > 50_000) this.sweep(now);
    }
    if (w.count >= this.limit) return false;
    w.count++;
    return true;
  }

  private sweep(now: number): void {
    for (const [k, w] of this.windows) if (now - w.start >= this.windowMs) this.windows.delete(k);
  }
}
