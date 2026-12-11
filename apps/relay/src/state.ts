import { decode } from "@teamshare/protocol";
import {
  DEFAULT_CREATOR_ANALYTICS,
  STATS_REPORT_TYPE,
  decodeEnvelope,
  type ChallengeOutcome,
  type ChallengeToken,
  type CreatorAnalyticsMode,
  type PlaybackEvent,
} from "@teamshare/verification";
import { fromHex } from "@teamshare/crypto";
import { MAX_ENVELOPE_BYTES, toB64, type ContributionService } from "./contribution.js";
import { StateFiles, type StateFilesOptions } from "./persistence.js";
import {
  ANALYTICS_SETTINGS_TYPE,
  STATS_OPT_OUT_TYPE,
  type AnalyticsSettingsBody,
  type CreatorAnalyticsHub,
  type PublicStatsCollector,
  type StatsOptOut,
} from "./stats.js";
import type { TurnPersistedState, TurnService } from "./turn.js";

/** Journal records. `at` is the relay clock when the change was accepted (replayed at that time). */
export type StateRecord =
  | { t: "receipt"; at: number; r: string; cs?: string }
  | { t: "tokens"; at: number; chunkSize: number; tokens: string }
  | { t: "token-use"; at: number; chunkId: string }
  | { t: "outcome"; at: number; o: ChallengeOutcome }
  | { t: "stats-report"; at: number; reporter: string; expiresAt: number; r: string }
  | { t: "stats-optout"; at: number; reporter: string; e: string }
  | {
      t: "analytics-settings";
      at: number;
      creator: string;
      mode: CreatorAnalyticsMode;
      retentionMs?: number;
      e: string;
    }
  | { t: "analytics-event"; at: number; creator: string; ev: PlaybackEvent }
  | ({ t: "turn"; at: number } & TurnPersistedState);

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
export type StateRecordInput = DistributiveOmit<StateRecord, "at">;

/** Records whose loss could re-open a replay, re-enable a withdrawn party or re-issue a token. */
const DURABLE = new Set<StateRecord["t"]>([
  "receipt",
  "tokens",
  "token-use",
  "outcome",
  "stats-optout",
  "analytics-settings",
]);

export interface RelayStateOptions extends StateFilesOptions {
  /** Compact when the append-only log exceeds this many bytes. */
  maxLogBytes?: number;
  /** Interval for fsyncing non-durable records and saving TURN usage. */
  flushIntervalMs?: number;
  /** Newest analytics events kept per creator in snapshots. */
  maxAnalyticsEventsPerCreator?: number;
  log?: (msg: string) => void;
  clock?: () => number;
}

export interface RelayStateTargets {
  contribution: ContributionService | null;
  stats: PublicStatsCollector | null;
  analytics: CreatorAnalyticsHub | null;
  turn: TurnService | null;
}

const b64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64"));

interface AnalyticsModel {
  settings: Extract<StateRecord, { t: "analytics-settings" }>;
  events: Extract<StateRecord, { t: "analytics-event" }>[];
}

/**
 * Relay persistence: replays the journal into freshly constructed services (at each record's
 * original time, so time-dependent validation is identical), keeps a compact model of what must
 * survive, appends every accepted change and compacts the log into a snapshot when it grows.
 */
export class RelayState {
  private readonly loaded: Record<string, unknown>[];
  private readonly clock: () => number;
  private readonly log: (m: string) => void;
  private readonly maxLogBytes: number;
  private readonly maxEvents: number;
  private readonly flushMs: number;
  private receipts: StateRecord[] = [];
  private outcomes: StateRecord[] = [];
  private readonly reports = new Map<string, StateRecord>();
  private readonly optOuts = new Map<string, StateRecord>();
  private readonly analytics = new Map<string, AnalyticsModel>();
  /** Records of features that are currently disabled; kept so toggling a feature loses nothing. */
  private passthrough: StateRecord[] = [];
  private turnRecord: Extract<StateRecord, { t: "turn" }> | null = null;
  private lastTurnJson = "";
  private targets: RelayStateTargets = {
    contribution: null,
    stats: null,
    analytics: null,
    turn: null,
  };
  private timer: NodeJS.Timeout | null = null;
  private compactTimer: NodeJS.Timeout | null = null;
  private closed = false;
  private attached = false;

  private constructor(
    private readonly files: StateFiles,
    loaded: Record<string, unknown>[],
    o: RelayStateOptions,
  ) {
    this.loaded = loaded;
    this.clock = o.clock ?? Date.now;
    this.log = o.log ?? (() => undefined);
    this.maxLogBytes = o.maxLogBytes ?? 16 * 1024 * 1024;
    this.maxEvents = o.maxAnalyticsEventsPerCreator ?? 100_000;
    this.flushMs = o.flushIntervalMs ?? 2000;
  }

  /** Loads state from `dir`; corrupted or truncated content is skipped with a warning. */
  static open(dir: string, o: RelayStateOptions = {}): RelayState {
    const { files, records, warnings } = StateFiles.open(dir, o);
    for (const w of warnings) (o.log ?? (() => undefined))(`relay: WARNING state ${dir}: ${w}`);
    return new RelayState(files, records, o);
  }

  /** Last persisted TURN state (pass to startTurnService before restore()). */
  turnState(): TurnPersistedState | undefined {
    for (let i = this.loaded.length - 1; i >= 0; i--) {
      const r = this.loaded[i] as { t?: unknown; usage?: unknown; stats?: unknown };
      if (r.t === "turn" && Array.isArray(r.usage) && typeof r.stats === "object" && r.stats)
        return { usage: r.usage as TurnPersistedState["usage"], stats: r.stats };
    }
    return undefined;
  }

  /**
   * Replays loaded records into `targets`. `setReplayTime` must make the targets' clock return the
   * given time (null restores the real clock). Synchronous: nothing else runs during replay.
   */
  restore(targets: RelayStateTargets, setReplayTime: (at: number | null) => void): void {
    this.targets = targets;
    let applied = 0;
    let skipped = 0;
    try {
      for (const raw of this.loaded) {
        const rec = raw as StateRecord;
        if (!Number.isSafeInteger(rec.at)) {
          skipped++;
          continue;
        }
        setReplayTime(rec.at);
        let ok: boolean;
        try {
          ok = this.apply(rec);
        } catch {
          ok = false;
        }
        if (ok) applied++;
        else skipped++;
      }
    } finally {
      setReplayTime(null);
    }
    this.loaded.length = 0;
    if (applied + skipped > 0)
      this.log(`relay: restored ${applied} state record(s) from ${this.files.dir}`);
    if (skipped > 0)
      this.log(`relay: WARNING skipped ${skipped} invalid or no longer applicable state record(s)`);
  }

  /** Applies one record to the targets and the compaction model; false if it no longer applies. */
  private apply(rec: StateRecord): boolean {
    const { contribution: c, stats: s, analytics: a } = this.targets;
    switch (rec.t) {
      case "receipt": {
        if (!c) return this.keep(rec);
        const r = c.submitReceipt(b64(rec.r), rec.cs === undefined ? undefined : fromHex(rec.cs));
        if (r.ok) this.receipts.push(rec);
        return r.ok;
      }
      case "tokens": {
        if (!c) return this.keep(rec);
        const tokens = decode(b64(rec.tokens)) as unknown as ChallengeToken[];
        if (!Array.isArray(tokens) || !Number.isSafeInteger(rec.chunkSize)) return false;
        return c.addTokens(tokens, rec.chunkSize) > 0;
      }
      case "token-use":
        if (!c) return this.keep(rec);
        return c.consumeToken(rec.chunkId);
      case "outcome": {
        if (!c) return this.keep(rec);
        const o = rec.o;
        if (typeof o !== "object" || o === null || typeof o.agent !== "string" || !o.chunkId)
          return false;
        c.restoreOutcome(o);
        this.outcomes.push(rec);
        return true;
      }
      case "stats-report": {
        if (!s) return this.keepLatest(this.reports, rec.reporter, rec);
        const env = decodeEnvelope(b64(rec.r), STATS_REPORT_TYPE, MAX_ENVELOPE_BYTES);
        const r = s.submit(env as Parameters<PublicStatsCollector["submit"]>[0]);
        if (r.ok) this.reports.set(rec.reporter, rec);
        return r.ok;
      }
      case "stats-optout": {
        this.reports.delete(rec.reporter);
        if (!s) return this.keepLatest(this.optOuts, rec.reporter, rec);
        const env = decodeEnvelope<StatsOptOut>(b64(rec.e), STATS_OPT_OUT_TYPE, MAX_ENVELOPE_BYTES);
        const r = s.optOut(env);
        if (r.ok) this.optOuts.set(rec.reporter, rec);
        return r.ok;
      }
      case "analytics-settings": {
        if (a) {
          const env = decodeEnvelope<AnalyticsSettingsBody>(
            b64(rec.e),
            ANALYTICS_SETTINGS_TYPE,
            MAX_ENVELOPE_BYTES,
          );
          if (!a.configure(env).ok) return false;
        }
        this.analytics.set(rec.creator, { settings: rec, events: [] });
        return true;
      }
      case "analytics-event": {
        const m = this.analytics.get(rec.creator);
        if (!m || m.settings.mode === "disabled") return false;
        if (a && !a.record(rec.creator, rec.ev)) return false;
        m.events.push(rec);
        return true;
      }
      case "turn":
        this.turnRecord = rec;
        return true;
      default:
        return false;
    }
  }

  private keep(rec: StateRecord): boolean {
    this.passthrough.push(rec);
    return true;
  }

  private keepLatest(map: Map<string, StateRecord>, key: string, rec: StateRecord): boolean {
    map.set(key, rec);
    return true;
  }

  /** Hooks the targets' journals, writes a fresh snapshot and starts the flush timer. */
  attach(): void {
    const journal = (r: StateRecordInput): void => this.record(r);
    const { contribution, stats, analytics } = this.targets;
    if (contribution) contribution.onRecord = journal;
    if (stats) stats.onRecord = journal;
    if (analytics) analytics.onRecord = journal;
    // Always compact at startup: it drops torn tails and stale entries and starts a clean log.
    this.compact();
    this.attached = true;
    this.timer = setInterval(() => this.flush(), this.flushMs);
    this.timer.unref();
  }

  /** Journal entry point: updates the model and appends (fsynced if security relevant). */
  record(input: StateRecordInput): void {
    if (this.closed) return;
    const rec = { ...input, at: this.clock() } as StateRecord;
    switch (rec.t) {
      case "receipt":
        this.receipts.push(rec);
        break;
      case "outcome":
        this.outcomes.push(rec);
        break;
      case "stats-report":
        this.reports.set(rec.reporter, rec);
        break;
      case "stats-optout":
        this.reports.delete(rec.reporter);
        this.optOuts.set(rec.reporter, rec);
        // Opt-out deletes the reporter's data: rewrite the files so it leaves the disk too.
        this.compactSoon();
        break;
      case "analytics-settings":
        this.analytics.set(rec.creator, { settings: rec, events: [] });
        this.compactSoon();
        break;
      case "analytics-event":
        this.analytics.get(rec.creator)?.events.push(rec);
        break;
      default:
        break;
    }
    this.files.append(rec, DURABLE.has(rec.t));
    if (this.files.logBytes > this.maxLogBytes) this.compact();
  }

  private compactSoon(): void {
    if (this.compactTimer || this.closed) return;
    this.compactTimer = setTimeout(() => {
      this.compactTimer = null;
      try {
        this.compact();
      } catch (e) {
        this.log(`relay: WARNING state compaction failed: ${(e as Error).message}`);
      }
    }, 1000);
    this.compactTimer.unref();
  }

  private flush(): void {
    try {
      this.saveTurn();
      this.files.sync();
    } catch (e) {
      this.log(`relay: WARNING state flush failed: ${(e as Error).message}`);
    }
  }

  private saveTurn(): void {
    const t = this.targets.turn;
    if (!t) return;
    const st = t.exportState();
    const json = JSON.stringify(st);
    if (json === this.lastTurnJson) return;
    this.lastTurnJson = json;
    const rec: StateRecord = { t: "turn", at: this.clock(), ...st };
    this.turnRecord = rec;
    this.files.append(rec, false);
    if (this.files.logBytes > this.maxLogBytes) this.compact();
  }

  private *snapshot(): Generator<StateRecord> {
    const now = this.clock();
    const { contribution } = this.targets;
    yield* this.passthrough;
    // Opt-outs before reports: a report accepted after an opt-out must still replay.
    yield* this.optOuts.values();
    for (const [k, r] of this.reports) {
      if (r.t === "stats-report" && r.expiresAt <= now) this.reports.delete(k);
      else yield r;
    }
    for (const m of this.analytics.values()) {
      yield m.settings;
      if (m.settings.mode === "disabled") {
        m.events = [];
        continue;
      }
      const cutoff = now - (m.settings.retentionMs ?? DEFAULT_CREATOR_ANALYTICS.retentionMs);
      m.events = m.events.filter((e) => e.ev.at >= cutoff).slice(-this.maxEvents);
      yield* m.events;
    }
    if (contribution)
      for (const batch of contribution.exportTokens())
        yield {
          t: "tokens",
          at: now,
          chunkSize: batch.chunkSize,
          tokens: toB64(batch.tokens),
        };
    yield* this.receipts;
    yield* this.outcomes;
    if (this.turnRecord) yield this.turnRecord;
  }

  /** Rewrites the snapshot from the in-memory model and starts a new, empty log. */
  compact(): void {
    if (this.targets.turn) {
      const st = this.targets.turn.exportState();
      this.turnRecord = { t: "turn", at: this.clock(), ...st };
      this.lastTurnJson = JSON.stringify(st);
    }
    this.files.compact(this.snapshot());
  }

  async close(): Promise<void> {
    if (this.closed) return;
    if (this.timer) clearInterval(this.timer);
    if (this.compactTimer) clearTimeout(this.compactTimer);
    const { contribution, stats, analytics } = this.targets;
    try {
      // Before attach() nothing was restored: compacting would overwrite the files with nothing.
      if (this.attached) {
        this.saveTurn();
        this.compact();
      }
    } catch (e) {
      this.log(`relay: WARNING final state write failed: ${(e as Error).message}`);
    } finally {
      this.closed = true;
      if (contribution) contribution.onRecord = null;
      if (stats) stats.onRecord = null;
      if (analytics) analytics.onRecord = null;
      this.files.close();
    }
  }
}
