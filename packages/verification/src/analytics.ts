import { equalBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  isBytes,
  isInt,
  signEnvelope,
  systemClock,
  verifyEnvelope,
  type Clock,
  type Envelope,
  type Rng,
} from "./common.js";

// ---------------------------------------------------------------------------------------------
// Creator analytics (local to the creator's Publisher). Anonymous by default, can be disabled.
// ---------------------------------------------------------------------------------------------

export type CreatorAnalyticsMode = "anonymous" | "authenticated" | "disabled";

export interface CreatorAnalyticsSettings {
  mode: CreatorAnalyticsMode;
  retentionMs: number;
  /** Countries with fewer events than this are merged into "other". */
  minGeoCell: number;
}

export const DEFAULT_CREATOR_ANALYTICS: CreatorAnalyticsSettings = {
  mode: "anonymous",
  retentionMs: 30 * 24 * 3600_000,
  minGeoCell: 5,
};

/** Deliberately has no viewer id, IP or user-agent field. */
export interface PlaybackEvent {
  publication: string;
  kind: "view" | "download";
  /** ISO 3166-1 alpha-2, approximate. */
  country?: string;
  bytes: number;
  quality?: string;
  bufferingMs?: number;
  completed?: boolean;
  at: number;
}

export interface CreatorAnalyticsSummary {
  views: number;
  downloads: number;
  bytes: number;
  completionRate: number | null;
  avgBufferingMs: number | null;
  qualities: Record<string, number>;
  countries: Record<string, number>;
}

const COUNTRY_RE = /^[A-Z]{2}$/;
const QUALITY_RE = /^[a-z0-9_-]{1,16}$/i;

export class CreatorAnalytics {
  private readonly settings: CreatorAnalyticsSettings;
  private events: PlaybackEvent[] = [];

  constructor(
    settings: Partial<CreatorAnalyticsSettings> = {},
    private readonly clock: Clock = systemClock,
  ) {
    this.settings = { ...DEFAULT_CREATOR_ANALYTICS, ...settings };
  }

  get mode(): CreatorAnalyticsMode {
    return this.settings.mode;
  }

  /** Copies only whitelisted fields, so stray identifiers in the input are never retained. */
  record(ev: PlaybackEvent): boolean {
    if (this.settings.mode === "disabled") return false;
    if (!isInt(ev.bytes) || !isInt(ev.at)) return false;
    const clean: PlaybackEvent = {
      publication: String(ev.publication).slice(0, 128),
      kind: ev.kind === "download" ? "download" : "view",
      bytes: ev.bytes,
      at: ev.at,
    };
    if (ev.country && COUNTRY_RE.test(ev.country)) clean.country = ev.country;
    if (ev.quality && QUALITY_RE.test(ev.quality)) clean.quality = ev.quality;
    if (isInt(ev.bufferingMs)) clean.bufferingMs = ev.bufferingMs;
    if (typeof ev.completed === "boolean") clean.completed = ev.completed;
    this.events.push(clean);
    return true;
  }

  purgeExpired(): number {
    const cutoff = this.clock() - this.settings.retentionMs;
    const before = this.events.length;
    this.events = this.events.filter((e) => e.at >= cutoff);
    return before - this.events.length;
  }

  /** Called when the creator disables analytics: stops collection and deletes stored data. */
  disable(): void {
    this.settings.mode = "disabled";
    this.events = [];
  }

  storedEvents(): number {
    return this.events.length;
  }

  summary(publication?: string): CreatorAnalyticsSummary {
    this.purgeExpired();
    const evs = this.events.filter(
      (e) => publication === undefined || e.publication === publication,
    );
    const qualities: Record<string, number> = {};
    const rawCountries = new Map<string, number>();
    let bytes = 0;
    let completedKnown = 0;
    let completed = 0;
    let bufSum = 0;
    let bufN = 0;
    for (const e of evs) {
      bytes += e.bytes;
      if (e.quality) qualities[e.quality] = (qualities[e.quality] ?? 0) + 1;
      const c = e.country ?? "unknown";
      rawCountries.set(c, (rawCountries.get(c) ?? 0) + 1);
      if (e.completed !== undefined) {
        completedKnown++;
        if (e.completed) completed++;
      }
      if (e.bufferingMs !== undefined) {
        bufSum += e.bufferingMs;
        bufN++;
      }
    }
    const countries: Record<string, number> = {};
    let other = 0;
    for (const [c, n] of rawCountries) {
      if (n >= this.settings.minGeoCell && c !== "unknown") countries[c] = n;
      else other += n;
    }
    if (other > 0) countries.other = other;
    return {
      views: evs.filter((e) => e.kind === "view").length,
      downloads: evs.filter((e) => e.kind === "download").length,
      bytes,
      completionRate: completedKnown ? completed / completedKnown : null,
      avgBufferingMs: bufN ? bufSum / bufN : null,
      qualities,
      countries,
    };
  }
}

// ---------------------------------------------------------------------------------------------
// Voluntary public aggregate network statistics.
// ---------------------------------------------------------------------------------------------

export const STATS_REPORT_TYPE = "public-stats-report";
export const STATS_REGIONS = ["af", "an", "as", "eu", "na", "oc", "sa"] as const;
export type StatsRegion = (typeof STATS_REGIONS)[number];

/** Node-level, never viewer-level. Region is continent-coarse. */
export interface PublicStatsReport {
  reporter: Uint8Array;
  region: StatsRegion;
  capacityBytes: number;
  usedBytes: number;
  relayBandwidthBps: number;
  issuedAt: number;
  expiresAt: number;
}

export type SignedStatsReport = Envelope<PublicStatsReport>;

export interface PublicStatsSettings {
  /** Off by default: reporting is voluntary. */
  optIn: boolean;
}

export const DEFAULT_PUBLIC_STATS: PublicStatsSettings = { optIn: false };
export const MAX_STATS_REPORT_LIFETIME_MS = 24 * 3600_000;

export function createStatsReport(
  settings: PublicStatsSettings,
  data: Omit<PublicStatsReport, "reporter" | "issuedAt" | "expiresAt">,
  key: KeyPair,
  now: number,
  ttlMs = 6 * 3600_000,
): SignedStatsReport | null {
  if (!settings.optIn) return null;
  return signEnvelope(
    STATS_REPORT_TYPE,
    {
      reporter: key.publicKey,
      region: data.region,
      capacityBytes: data.capacityBytes,
      usedBytes: data.usedBytes,
      relayBandwidthBps: data.relayBandwidthBps,
      issuedAt: now,
      expiresAt: now + Math.min(ttlMs, MAX_STATS_REPORT_LIFETIME_MS),
    },
    key,
  );
}

export function validStatsReport(r: SignedStatsReport, now: number, skewMs = 5 * 60_000): boolean {
  const b = r.body as Partial<PublicStatsReport> | null;
  return (
    typeof b === "object" &&
    b !== null &&
    isBytes(b.reporter, 32) &&
    isBytes(r.signer) &&
    equalBytes(b.reporter, r.signer) &&
    STATS_REGIONS.includes(b.region as StatsRegion) &&
    isInt(b.capacityBytes) &&
    isInt(b.usedBytes) &&
    isInt(b.relayBandwidthBps) &&
    isInt(b.issuedAt) &&
    isInt(b.expiresAt) &&
    b.issuedAt <= now + skewMs &&
    b.expiresAt > now &&
    b.expiresAt - b.issuedAt <= MAX_STATS_REPORT_LIFETIME_MS &&
    verifyEnvelope(r, STATS_REPORT_TYPE)
  );
}

export interface AggregateOptions {
  now: number;
  /** Minimum distinct reporters per published cell (k-anonymity style threshold). */
  k?: number;
  /** Laplace noise privacy parameter; omit to disable noise. Requires rng. */
  epsilon?: number;
  rng?: Rng;
  /** Per-node clamp; bounds each node's influence and the noise sensitivity. */
  maxCapacityPerNode?: number;
  maxRelayPerNode?: number;
  countBucket?: number;
}

export interface RegionStats {
  nodes: number;
  capacityBytes: number;
  relayBandwidthBps: number;
}

export interface PublicAggregate {
  suppressed: boolean;
  activeNodes?: number;
  totalCapacityBytes?: number;
  usedBytes?: number;
  relayBandwidthBps?: number;
  regions: Record<string, RegionStats>;
  rejectedReports: number;
}

function laplace(rng: Rng, scale: number): number {
  const u = rng.nextFloat() - 0.5;
  return -scale * Math.sign(u) * Math.log(Math.max(Number.MIN_VALUE, 1 - 2 * Math.abs(u)));
}

const roundTo = (x: number, step: number): number => Math.max(0, Math.round(x / step) * step);

/** Two significant figures: hides exact per-node values in sums. */
function roundSig(x: number): number {
  if (x <= 0) return 0;
  const mag = Math.pow(10, Math.floor(Math.log10(x)) - 1);
  return Math.round(x / mag) * mag;
}

/**
 * Aggregates voluntary node reports. Cells (and the whole result) with fewer than k distinct
 * reporters are suppressed; small regions are merged into "other" so totals cannot be differenced
 * to recover a suppressed cell. Counts from Sybil identities are not detectable here.
 */
export function aggregatePublicStats(
  reports: SignedStatsReport[],
  opts: AggregateOptions,
): PublicAggregate {
  const k = opts.k ?? 10;
  const capMax = opts.maxCapacityPerNode ?? 100e12;
  const relayMax = opts.maxRelayPerNode ?? 10e9;
  const bucket = opts.countBucket ?? 5;
  let rejected = 0;
  const latest = new Map<string, PublicStatsReport>();
  for (const r of reports) {
    if (!validStatsReport(r, opts.now)) {
      rejected++;
      continue;
    }
    const id = toHex(r.body.reporter);
    const prev = latest.get(id);
    if (!prev || prev.issuedAt < r.body.issuedAt) latest.set(id, r.body);
  }
  const nodes = [...latest.values()];
  if (nodes.length < k) return { suppressed: true, regions: {}, rejectedReports: rejected };

  const noise = (x: number, sensitivity: number): number =>
    opts.epsilon !== undefined && opts.rng ? x + laplace(opts.rng, sensitivity / opts.epsilon) : x;
  const cell = (ns: PublicStatsReport[]): RegionStats => ({
    nodes: roundTo(noise(ns.length, 1), bucket),
    capacityBytes: roundSig(
      noise(
        ns.reduce((a, n) => a + Math.min(n.capacityBytes, capMax), 0),
        capMax,
      ),
    ),
    relayBandwidthBps: roundSig(
      noise(
        ns.reduce((a, n) => a + Math.min(n.relayBandwidthBps, relayMax), 0),
        relayMax,
      ),
    ),
  });

  const byRegion = new Map<string, PublicStatsReport[]>();
  for (const n of nodes) byRegion.set(n.region, [...(byRegion.get(n.region) ?? []), n]);
  const visible = [...byRegion.entries()].filter(([, ns]) => ns.length >= k);
  let other = nodes.filter((n) => !visible.some(([, ns]) => ns.includes(n)));
  visible.sort((a, b) => a[1].length - b[1].length);
  while (other.length > 0 && other.length < k && visible.length > 0) {
    const [, ns] = visible.shift() as [string, PublicStatsReport[]];
    other = other.concat(ns);
  }
  const regions: Record<string, RegionStats> = {};
  for (const [r, ns] of visible) regions[r] = cell(ns);
  if (other.length >= k) regions.other = cell(other);

  const total = cell(nodes);
  return {
    suppressed: false,
    activeNodes: total.nodes,
    totalCapacityBytes: total.capacityBytes,
    usedBytes: roundSig(
      noise(
        nodes.reduce((a, n) => a + Math.min(n.usedBytes, capMax), 0),
        capMax,
      ),
    ),
    relayBandwidthBps: total.relayBandwidthBps,
    regions,
    rejectedReports: rejected,
  };
}
