import { hash, toHex } from "@teamshare/crypto";
import { liveSlotId, TrustError, type LiveEntry, type TrustStore } from "@teamshare/protocol";
import { LiveLogState } from "./log.js";
import { isPastDeadline } from "./policy.js";
import { LiveDvr, LiveQuota, LiveQuotaError } from "./store.js";

export interface LiveRelayOptions {
  trust: TrustStore;
  creator: Uint8Array;
  stream: string;
  /** Directory for this relay's live objects. */
  dir: string;
  /** The Agent's dedicated live allocation (bytes), independent of its VOD allocation. */
  quota: LiveQuota | number;
  /**
   * "dvr" keeps every segment it can (full DVR); "edge" skips payloads whose signed deadline has
   * already passed, so a lagging Agent spends its bandwidth on the live edge.
   */
  mode?: "dvr" | "edge";
  clock?: () => number;
}

export interface LiveRelayStats {
  accepted: number;
  rejected: number;
  stored: number;
  droppedStale: number;
  droppedQuota: number;
  hashMismatches: number;
  served: number;
  /** Reason for the most recent rejected entry (TrustError message), for diagnostics. */
  lastRejection: string | null;
}

/** Fetches a live object (init or segment) by hash hex from an upstream peer or the Publisher. */
export type LiveObjectFetch = (hashHex: string) => Promise<Uint8Array | null>;

/**
 * Agent-side live seeding. Verifies every entry against the creator's trust store (signature,
 * live delegation, revocation, stream, rollback/fork/end rules), stores payloads only when their
 * hash matches the signed entry, follows signed window records and answers ChunkSource lookups:
 * live slot ids return signed entries (slot 0 = newest entry), hashes return stored objects.
 */
export class LiveRelay {
  readonly state: LiveLogState;
  readonly dvr: LiveDvr;
  readonly stats: LiveRelayStats = {
    accepted: 0,
    rejected: 0,
    stored: 0,
    droppedStale: 0,
    droppedQuota: 0,
    hashMismatches: 0,
    served: 0,
    lastRejection: null,
  };
  private slots = new Map<string, number>();
  private headSlot: string;
  private queue: Promise<void> = Promise.resolve();
  private readonly clock: () => number;
  private readonly quota: LiveQuota;

  constructor(private readonly opts: LiveRelayOptions) {
    this.state = new LiveLogState(opts.trust, opts.stream);
    this.quota = typeof opts.quota === "number" ? new LiveQuota(opts.quota) : opts.quota;
    this.dvr = new LiveDvr(opts.dir, this.quota);
    this.clock = opts.clock ?? Date.now;
    this.headSlot = toHex(liveSlotId(opts.creator, opts.stream, 0));
  }

  /**
   * Queues one signed entry; payload-bearing entries are completed with `fetch`. Entries are
   * processed strictly in arrival order. Resolves with the verified entry, or null if rejected.
   */
  offer(bytes: Uint8Array, fetch: LiveObjectFetch): Promise<LiveEntry | null> {
    const p = this.queue.then(() => this.process(bytes, fetch));
    this.queue = p.then(
      () => undefined,
      () => undefined,
    );
    return p;
  }

  /** Waits until every queued entry has been processed. */
  idle(): Promise<void> {
    return this.queue;
  }

  private async process(bytes: Uint8Array, fetch: LiveObjectFetch): Promise<LiveEntry | null> {
    let entry: LiveEntry;
    try {
      const r = this.state.accept(bytes);
      if (r.outcome === "duplicate") return r.entry;
      entry = r.entry;
    } catch (e) {
      if (!(e instanceof TrustError)) throw e;
      this.stats.rejected++;
      this.stats.lastRejection = (e as Error).message;
      return null;
    }
    this.stats.accepted++;
    this.slots.set(toHex(liveSlotId(this.opts.creator, this.opts.stream, entry.seq)), entry.seq);
    if (entry.op === "window") {
      await this.dvr.evictBefore(entry.firstIndex as number);
      for (const [slot, seq] of this.slots) if (!this.state.get(seq)) this.slots.delete(slot);
      return entry;
    }
    if (entry.op !== "init" && entry.op !== "segment") return entry;
    if (this.opts.mode === "edge" && isPastDeadline(entry, this.clock())) {
      this.stats.droppedStale++;
      return entry;
    }
    const hex = toHex(entry.hash as Uint8Array);
    if (this.dvr.has(hex) && entry.op === "segment") return entry;
    const payload = await fetch(hex);
    if (!payload) return entry;
    if (payload.length !== entry.size || toHex(hash(payload)) !== hex) {
      this.stats.hashMismatches++;
      return entry;
    }
    try {
      if (entry.op === "init") await this.dvr.addInit(entry.rendition as string, hex, payload);
      else {
        await this.dvr.addSegment(
          {
            index: entry.index as number,
            rendition: entry.rendition as string,
            hash: hex,
            init: toHex(entry.init as Uint8Array),
            durationMs: entry.durationMs as number,
          },
          payload,
        );
      }
      this.stats.stored++;
    } catch (e) {
      if (!(e instanceof LiveQuotaError) && !/unknown init/.test((e as Error).message)) throw e;
      this.stats.droppedQuota++;
    }
    return entry;
  }

  /** ChunkSource.get for the WebRTC gateway and the native transport. */
  async get(idHex: string): Promise<Uint8Array | null> {
    let out: Uint8Array | null = null;
    if (idHex === this.headSlot) {
      out = this.state.get(this.state.maxSeq)?.bytes ?? null;
    } else {
      const seq = this.slots.get(idHex);
      out = seq !== undefined ? (this.state.get(seq)?.bytes ?? null) : await this.dvr.get(idHex);
    }
    if (out) this.stats.served++;
    return out;
  }

  async destroy(): Promise<void> {
    await this.queue;
    await this.dvr.destroy();
  }
}

/** Anything that publishes signed entries and serves objects (a LiveSession or another relay). */
export interface LiveUpstream {
  subscribe(fn: (bytes: Uint8Array, entry: LiveEntry) => void): () => void;
  get(idHex: string): Promise<Uint8Array | null>;
}

/** Connects a relay to an upstream: every entry is verified and its payload pulled by hash. */
export function followUpstream(relay: LiveRelay, upstream: LiveUpstream): () => void {
  return upstream.subscribe((bytes) => {
    void relay.offer(bytes, (hex) => upstream.get(hex));
  });
}
