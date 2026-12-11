import { equalBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  CreatorAnalytics,
  STATS_REPORT_TYPE,
  aggregatePublicStats,
  createStatsReport,
  encodeEnvelope,
  isBytes,
  isInt,
  signEnvelope,
  validStatsReport,
  verifyEnvelope,
  type CreatorAnalyticsMode,
  type CreatorAnalyticsSettings,
  type CreatorAnalyticsSummary,
  type Envelope,
  type PlaybackEvent,
  type PublicAggregate,
  type PublicStatsReport,
  type PublicStatsSettings,
  type Result,
  type Rng,
  type SignedStatsReport,
} from "@teamshare/verification";
import type { StateRecordInput } from "./state.js";

export { STATS_REPORT_TYPE };

const envB64 = <T>(env: Envelope<T>): string => Buffer.from(encodeEnvelope(env)).toString("base64");

export const STATS_OPT_OUT_TYPE = "relay-public-stats-opt-out";
export const ANALYTICS_SETTINGS_TYPE = "relay-creator-analytics-settings";
export const ANALYTICS_READ_TYPE = "relay-creator-analytics-read";
const SKEW_MS = 5 * 60_000;

export interface StatsOptOut {
  reporter: Uint8Array;
  at: number;
}

/** A node withdraws from public stats: its stored reports are deleted and older ones refused. */
export function signStatsOptOut(key: KeyPair, at: number): Envelope<StatsOptOut> {
  return signEnvelope(STATS_OPT_OUT_TYPE, { reporter: key.publicKey, at }, key);
}

export interface PublicStatsCollectorOptions {
  clock?: () => number;
  /** Minimum distinct reporters before anything is published. */
  k?: number;
  /** Laplace noise epsilon (requires rng). */
  epsilon?: number;
  rng?: Rng;
  maxReporters?: number;
}

/**
 * Collects voluntary, node-level signed stats reports and publishes only k-thresholded, rounded,
 * optionally noised aggregates. Opt-out is honoured by deletion and by refusing any report issued
 * at or before the opt-out (so replays of old reports cannot re-enrol a node).
 */
export class PublicStatsCollector {
  private readonly reports = new Map<string, SignedStatsReport>();
  private readonly optedOut = new Map<string, number>();
  private readonly clock: () => number;
  /** Journal hook (set by the persistence layer): called after every state change. */
  onRecord: ((r: StateRecordInput) => void) | null = null;

  constructor(private readonly o: PublicStatsCollectorOptions = {}) {
    this.clock = o.clock ?? Date.now;
  }

  submit(r: SignedStatsReport): Result {
    const now = this.clock();
    if (!validStatsReport(r, now)) return { ok: false, reason: "invalid report" };
    const id = toHex(r.body.reporter);
    const out = this.optedOut.get(id);
    if (out !== undefined && r.body.issuedAt <= out)
      return { ok: false, reason: "reporter opted out" };
    const prev = this.reports.get(id);
    if (prev && prev.body.issuedAt >= r.body.issuedAt)
      return { ok: false, reason: "stale or replayed report" };
    if (!prev && this.reports.size >= (this.o.maxReporters ?? 100_000)) {
      this.prune();
      if (this.reports.size >= (this.o.maxReporters ?? 100_000))
        return { ok: false, reason: "collector full" };
    }
    this.reports.set(id, r);
    this.onRecord?.({ t: "stats-report", reporter: id, expiresAt: r.body.expiresAt, r: envB64(r) });
    return { ok: true };
  }

  optOut(env: Envelope<StatsOptOut>): Result {
    const b = env.body as Partial<StatsOptOut> | null;
    const now = this.clock();
    if (
      typeof b !== "object" ||
      b === null ||
      !isBytes(b.reporter, 32) ||
      !isInt(b.at) ||
      !isBytes(env.signer) ||
      !equalBytes(env.signer, b.reporter) ||
      !verifyEnvelope(env, STATS_OPT_OUT_TYPE)
    )
      return { ok: false, reason: "invalid opt-out" };
    if (Math.abs(now - b.at) > SKEW_MS) return { ok: false, reason: "opt-out timestamp skew" };
    const id = toHex(b.reporter);
    this.optedOut.set(id, Math.max(this.optedOut.get(id) ?? 0, b.at));
    this.reports.delete(id);
    this.onRecord?.({ t: "stats-optout", reporter: id, e: envB64(env) });
    return { ok: true };
  }

  isOptedOut(reporter: Uint8Array): boolean {
    return this.optedOut.has(toHex(reporter));
  }

  hasReport(reporter: Uint8Array): boolean {
    return this.reports.has(toHex(reporter));
  }

  size(): number {
    return this.reports.size;
  }

  private prune(): void {
    const now = this.clock();
    for (const [k, r] of this.reports) if (r.body.expiresAt <= now) this.reports.delete(k);
  }

  aggregate(): PublicAggregate {
    this.prune();
    return aggregatePublicStats([...this.reports.values()], {
      now: this.clock(),
      ...(this.o.k !== undefined ? { k: this.o.k } : {}),
      ...(this.o.epsilon !== undefined ? { epsilon: this.o.epsilon } : {}),
      ...(this.o.rng !== undefined ? { rng: this.o.rng } : {}),
    });
  }
}

/** The relay's own report; null (nothing produced or sent) unless the operator opted in. */
export function relayStatsReport(
  settings: PublicStatsSettings,
  data: Omit<PublicStatsReport, "reporter" | "issuedAt" | "expiresAt">,
  key: KeyPair,
  now: number,
): SignedStatsReport | null {
  return createStatsReport(settings, data, key, now);
}

export interface AnalyticsSettingsBody {
  creator: Uint8Array;
  mode: CreatorAnalyticsMode;
  retentionMs?: number;
  minGeoCell?: number;
  at: number;
}

export interface AnalyticsReadBody {
  creator: Uint8Array;
  publication?: string;
  at: number;
}

const MODES: CreatorAnalyticsMode[] = ["anonymous", "authenticated", "disabled"];
const COUNTRY_RE = /^[A-Z]{2}$/;
const QUALITY_RE = /^[a-z0-9_-]{1,16}$/i;

/**
 * Whitelisted copy of a viewer event (same rules as CreatorAnalytics.record), so stray identifiers
 * in the request are neither stored in memory nor written to disk.
 */
export function sanitizePlaybackEvent(ev: PlaybackEvent): PlaybackEvent | null {
  if (typeof ev !== "object" || ev === null || !isInt(ev.bytes) || !isInt(ev.at)) return null;
  const clean: PlaybackEvent = {
    publication: String(ev.publication).slice(0, 128),
    kind: ev.kind === "download" ? "download" : "view",
    bytes: ev.bytes,
    at: ev.at,
  };
  if (typeof ev.country === "string" && COUNTRY_RE.test(ev.country)) clean.country = ev.country;
  if (typeof ev.quality === "string" && QUALITY_RE.test(ev.quality)) clean.quality = ev.quality;
  if (isInt(ev.bufferingMs)) clean.bufferingMs = ev.bufferingMs;
  if (typeof ev.completed === "boolean") clean.completed = ev.completed;
  return clean;
}

/**
 * Per-creator playback analytics. Privacy by default: nothing is recorded for a creator until the
 * creator (signing with its root key) enables analytics; "disabled" stops collection and deletes
 * stored data. Settings and reads are creator-signed with monotonic timestamps.
 */
export class CreatorAnalyticsHub {
  private readonly creators = new Map<string, { analytics: CreatorAnalytics; at: number }>();
  private readonly clock: () => number;
  /** Journal hook (set by the persistence layer): called after every state change. */
  onRecord: ((r: StateRecordInput) => void) | null = null;

  constructor(private readonly o: { clock?: () => number; maxCreators?: number } = {}) {
    this.clock = o.clock ?? Date.now;
  }

  configure(env: Envelope<AnalyticsSettingsBody>): Result {
    const b = env.body as Partial<AnalyticsSettingsBody> | null;
    const now = this.clock();
    if (
      typeof b !== "object" ||
      b === null ||
      !isBytes(b.creator, 32) ||
      !MODES.includes(b.mode as CreatorAnalyticsMode) ||
      !isInt(b.at) ||
      (b.retentionMs !== undefined && !isInt(b.retentionMs, 1, 400 * 24 * 3600_000)) ||
      (b.minGeoCell !== undefined && !isInt(b.minGeoCell, 1, 1000)) ||
      !isBytes(env.signer) ||
      !equalBytes(env.signer, b.creator) ||
      !verifyEnvelope(env, ANALYTICS_SETTINGS_TYPE)
    )
      return { ok: false, reason: "invalid settings" };
    if (Math.abs(now - b.at) > SKEW_MS) return { ok: false, reason: "timestamp skew" };
    const id = toHex(b.creator);
    const prev = this.creators.get(id);
    if (prev && prev.at >= b.at) return { ok: false, reason: "stale or replayed settings" };
    if (b.mode === "disabled") {
      prev?.analytics.disable();
      // Keep a tombstone so older "enable" messages cannot be replayed.
      const a = new CreatorAnalytics({ mode: "disabled" }, this.clock);
      this.creators.set(id, { analytics: a, at: b.at });
      this.onRecord?.({ t: "analytics-settings", creator: id, mode: "disabled", e: envB64(env) });
      return { ok: true };
    }
    if (!prev && this.creators.size >= (this.o.maxCreators ?? 10_000))
      return { ok: false, reason: "too many creators" };
    const settings: Partial<CreatorAnalyticsSettings> = {
      mode: b.mode as CreatorAnalyticsMode,
      ...(b.retentionMs !== undefined ? { retentionMs: b.retentionMs } : {}),
      ...(b.minGeoCell !== undefined ? { minGeoCell: b.minGeoCell } : {}),
    };
    // Settings changes start a fresh store; nothing collected under old settings is carried over.
    prev?.analytics.disable();
    this.creators.set(id, { analytics: new CreatorAnalytics(settings, this.clock), at: b.at });
    this.onRecord?.({
      t: "analytics-settings",
      creator: id,
      mode: settings.mode as CreatorAnalyticsMode,
      ...(b.retentionMs !== undefined ? { retentionMs: b.retentionMs } : {}),
      e: envB64(env),
    });
    return { ok: true };
  }

  mode(creator: string): CreatorAnalyticsMode {
    return this.creators.get(creator)?.analytics.mode ?? "disabled";
  }

  /** Returns false (and stores nothing) if the creator has not enabled analytics. */
  record(creator: string, ev: PlaybackEvent): boolean {
    const c = this.creators.get(creator);
    if (!c) return false;
    const clean = sanitizePlaybackEvent(ev);
    if (!clean || !c.analytics.record(clean)) return false;
    this.onRecord?.({ t: "analytics-event", creator, ev: clean });
    return true;
  }

  storedEvents(creator: string): number {
    return this.creators.get(creator)?.analytics.storedEvents() ?? 0;
  }

  /** Creator-signed read of the k-thresholded summary. */
  summary(env: Envelope<AnalyticsReadBody>): CreatorAnalyticsSummary | { error: string } {
    const b = env.body as Partial<AnalyticsReadBody> | null;
    if (
      typeof b !== "object" ||
      b === null ||
      !isBytes(b.creator, 32) ||
      !isInt(b.at) ||
      (b.publication !== undefined && typeof b.publication !== "string") ||
      !isBytes(env.signer) ||
      !equalBytes(env.signer, b.creator) ||
      !verifyEnvelope(env, ANALYTICS_READ_TYPE)
    )
      return { error: "invalid read request" };
    if (Math.abs(this.clock() - b.at) > 60_000) return { error: "timestamp skew" };
    const c = this.creators.get(toHex(b.creator));
    if (!c || c.analytics.mode === "disabled") return { error: "analytics disabled" };
    return c.analytics.summary(b.publication);
  }
}
