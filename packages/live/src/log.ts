import { equalBytes, type KeyPair } from "@teamshare/crypto";
import {
  TrustError,
  checkLiveEntryShape,
  decodeSigned,
  encodeSigned,
  liveScopes,
  signObject,
  verifySignature,
  type LiveEntry,
  type TrustStore,
} from "@teamshare/protocol";

export type LiveEntryFields = Omit<LiveEntry, "creator" | "stream" | "seq" | "at"> & {
  at?: number;
};

export interface AppendedEntry {
  entry: LiveEntry;
  /** Canonical encoding of the signed entry (what Agents store and viewers verify). */
  bytes: Uint8Array;
}

/** Single writer for one stream's log: assigns sequence numbers and signs with the live key. */
export class LiveLogWriter {
  private seq = 0;

  constructor(
    private readonly signer: KeyPair,
    readonly creator: Uint8Array,
    readonly stream: string,
    private readonly clock: () => number = Date.now,
  ) {}

  get head(): number {
    return this.seq;
  }

  append(fields: LiveEntryFields): AppendedEntry {
    const entry = {
      ...fields,
      creator: this.creator,
      stream: this.stream,
      seq: this.seq + 1,
      at: fields.at ?? this.clock(),
    } as LiveEntry;
    checkLiveEntryShape(entry);
    const bytes = encodeSigned(signObject<LiveEntry>("live-entry", entry, this.signer));
    this.seq++;
    return { entry, bytes };
  }
}

/**
 * Verifies one encoded entry: canonical decoding, signature, creator, delegation (role "live",
 * scope "live" or "live:<stream>", validity window, revocation), stream id and shape.
 */
export function verifyLiveEntry(bytes: Uint8Array, trust: TrustStore, stream: string): LiveEntry {
  let signed;
  try {
    signed = decodeSigned<LiveEntry>(bytes, "live-entry");
  } catch (e) {
    throw new TrustError("bad-encoding", (e as Error).message);
  }
  if (!verifySignature(signed)) throw new TrustError("bad-signature", "live entry signature");
  const e = signed.body;
  if (!(e.creator instanceof Uint8Array) || !equalBytes(e.creator, trust.root)) {
    throw new TrustError("wrong-creator", "live entry creator mismatch");
  }
  if (!liveScopes(stream).some((s) => trust.authorizes(signed.signer, "live", s))) {
    throw new TrustError("unauthorized", "signer may not write this live log");
  }
  if (e.stream !== stream) throw new TrustError("wrong-stream", "entry belongs to another stream");
  try {
    checkLiveEntryShape(e);
  } catch (err) {
    throw new TrustError("bad-entry", (err as Error).message);
  }
  return e;
}

export type AcceptOutcome = "accepted" | "duplicate";

interface Held {
  entry: LiveEntry;
  bytes: Uint8Array;
}

/**
 * Verified view of a live log, tolerant of out-of-order arrival (late joiners walk backwards)
 * but rejecting forks, rollbacks of the DVR window, entries after the end record and segments
 * that were already evicted. Shared by Agents (relays) and tests; browser-core mirrors it.
 */
export class LiveLogState {
  start: LiveEntry | null = null;
  end: LiveEntry | null = null;
  maxSeq = 0;
  /** Oldest retained media sequence according to the newest verified window record. */
  firstIndex = 0;
  private windowSeq = 0;
  private windows = new Map<number, number>();
  private entries = new Map<number, Held>();
  private segments = new Map<string, number>();

  constructor(
    private readonly trust: TrustStore,
    readonly stream: string,
  ) {}

  get(seq: number): Held | undefined {
    return this.entries.get(seq);
  }

  segment(rendition: string, index: number): Held | undefined {
    const seq = this.segments.get(`${rendition}/${index}`);
    return seq === undefined ? undefined : this.entries.get(seq);
  }

  /** All held entries in log order. */
  list(): Held[] {
    return [...this.entries.keys()].sort((a, b) => a - b).map((s) => this.entries.get(s) as Held);
  }

  /** A head pointer older than what we already verified is a rollback and is ignored. */
  observeHead(bytes: Uint8Array): "ahead" | "current" | "stale" {
    const e = verifyLiveEntry(bytes, this.trust, this.stream);
    if (e.seq > this.maxSeq) return "ahead";
    return e.seq === this.maxSeq ? "current" : "stale";
  }

  accept(bytes: Uint8Array): { entry: LiveEntry; outcome: AcceptOutcome } {
    const e = verifyLiveEntry(bytes, this.trust, this.stream);
    const held = this.entries.get(e.seq);
    if (held) {
      if (equalBytes(held.bytes, bytes)) return { entry: held.entry, outcome: "duplicate" };
      throw new TrustError("fork", `two different entries for seq ${e.seq}`);
    }
    if (this.end && e.seq > this.end.seq) {
      throw new TrustError("after-end", `seq ${e.seq} follows the end record`);
    }
    switch (e.op) {
      case "segment": {
        const index = e.index as number;
        if (index < this.firstIndex) {
          throw new TrustError("evicted", `segment ${index} precedes the DVR window`);
        }
        this.checkRendition(e.rendition as string);
        const key = `${e.rendition}/${index}`;
        if (this.segments.has(key)) throw new TrustError("fork", `duplicate segment ${key}`);
        this.segments.set(key, e.seq);
        break;
      }
      case "init":
        this.checkRendition(e.rendition as string);
        break;
      case "start":
        this.start = e;
        for (const h of this.entries.values()) {
          if (h.entry.rendition !== undefined) this.checkRendition(h.entry.rendition);
        }
        break;
      case "policy":
        for (const n of e.allowed as string[]) this.checkRendition(n);
        break;
      case "window": {
        const first = e.firstIndex as number;
        // Windows must advance strictly with the log sequence in both directions.
        for (const [seq, idx] of this.windows) {
          if ((seq < e.seq && idx >= first) || (seq > e.seq && idx <= first)) {
            throw new TrustError("rollback", `window ${first} at seq ${e.seq} moves backwards`);
          }
        }
        this.windows.set(e.seq, first);
        if (e.seq > this.windowSeq) {
          this.windowSeq = e.seq;
          this.firstIndex = first;
          this.prune();
        }
        break;
      }
      case "end":
        if (this.end) throw new TrustError("fork", "second end record");
        if (this.maxSeq > e.seq) throw new TrustError("after-end", "entries follow the end record");
        this.end = e;
        break;
    }
    this.entries.set(e.seq, { entry: e, bytes });
    this.maxSeq = Math.max(this.maxSeq, e.seq);
    return { entry: e, outcome: "accepted" };
  }

  private checkRendition(name: string): void {
    if (this.start && !this.start.renditions?.some((r) => r.name === name)) {
      throw new TrustError("bad-entry", `unknown rendition ${name}`);
    }
  }

  /** Drops segment entries that the window evicted; the log keeps their sequence numbers. */
  private prune(): void {
    for (const [key, seq] of this.segments) {
      const h = this.entries.get(seq);
      if (h && (h.entry.index as number) < this.firstIndex) {
        this.segments.delete(key);
        this.entries.delete(seq);
      }
    }
  }
}
