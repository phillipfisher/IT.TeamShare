import { encode } from "@teamshare/cbor";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { KeyDeniedError, type PeerPool } from "./fetcher.js";
import {
  decodeSigned,
  equalBytes,
  hash32,
  verifySigned,
  type Delegation,
  type TrustBundle,
} from "./manifest.js";

/*
 * Browser-side live streams (ADR-008). Mirrors @teamshare/protocol live entries byte for byte:
 * every log entry is verified individually (signature, live delegation, revocation, stream, shape)
 * and the HLS playlists are synthesised from verified entries only. Unsigned playlists are never
 * fetched or trusted. The browser only requests; it never serves live data.
 */

export type LiveOp = "start" | "init" | "segment" | "window" | "policy" | "end";

export interface LiveRendition {
  name: string;
  width: number;
  height: number;
  bandwidth: number;
}

export interface LiveEntry {
  creator: Uint8Array;
  stream: string;
  seq: number;
  op: LiveOp;
  at: number;
  renditions?: LiveRendition[];
  segmentMs?: number;
  encryption?: { alg: "xchacha20poly1305-ietf"; keyEpoch: number } | null;
  rendition?: string;
  hash?: Uint8Array;
  size?: number;
  index?: number;
  durationMs?: number;
  discontinuity?: boolean;
  pdt?: number;
  deadline?: number;
  init?: Uint8Array;
  firstIndex?: number;
  allowed?: string[];
  admitting?: boolean;
  reason?: "stopped" | "timeout" | "error";
  lastIndex?: number;
  retainUntil?: number;
}

const LIVE_FIELDS: Record<LiveOp, string[]> = {
  start: ["renditions", "segmentMs", "encryption"],
  init: ["rendition", "hash", "size"],
  segment: [
    "rendition",
    "hash",
    "size",
    "index",
    "durationMs",
    "discontinuity",
    "pdt",
    "deadline",
    "init",
  ],
  window: ["firstIndex"],
  policy: ["allowed", "admitting"],
  end: ["reason", "lastIndex", "retainUntil"],
};
const LIVE_COMMON = ["creator", "stream", "seq", "op", "at"];
const NAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
const STREAM_RE = /^[A-Za-z0-9._-]{1,128}$/;
/** Must match @teamshare/protocol MAX_LIVE_OBJECT. */
export const MAX_LIVE_OBJECT = 64 * 1024 * 1024;
const MAX_ENTRY_BYTES = 64 * 1024;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;

const isUint = (x: unknown): x is number =>
  typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isHash = (x: unknown): x is Uint8Array => x instanceof Uint8Array && x.length === 32;
const hex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Same rules as @teamshare/protocol checkLiveEntryShape. */
export function checkLiveEntryShape(e: LiveEntry): void {
  const fields = LIVE_FIELDS[e.op];
  if (!fields) throw new Error("unknown live op");
  const allowed = new Set([...LIVE_COMMON, ...fields]);
  for (const k of Object.keys(e)) if (!allowed.has(k)) throw new Error(`unexpected field ${k}`);
  for (const k of [...LIVE_COMMON, ...fields]) {
    if ((e as unknown as Record<string, unknown>)[k] === undefined) {
      throw new Error(`missing field ${k}`);
    }
  }
  if (!isHash(e.creator)) throw new Error("bad creator");
  if (typeof e.stream !== "string" || !STREAM_RE.test(e.stream)) throw new Error("bad stream id");
  if (!isUint(e.seq) || e.seq < 1 || !isUint(e.at)) throw new Error("bad seq");
  switch (e.op) {
    case "start": {
      const r = e.renditions;
      if (!Array.isArray(r) || r.length === 0 || r.length > 8) throw new Error("bad renditions");
      const names = new Set<string>();
      for (const x of r) {
        if (typeof x !== "object" || x === null || Object.keys(x).length !== 4) {
          throw new Error("bad rendition");
        }
        if (!NAME_RE.test(x.name) || names.has(x.name)) throw new Error("bad rendition name");
        names.add(x.name);
        if (!isUint(x.width) || !isUint(x.height) || !isUint(x.bandwidth) || x.bandwidth === 0) {
          throw new Error("bad rendition");
        }
      }
      if (e.seq !== 1) throw new Error("start must be the first entry");
      if (!isUint(e.segmentMs) || e.segmentMs < 100) throw new Error("bad segment length");
      if (e.encryption !== null) {
        const enc = e.encryption;
        if (!enc || enc.alg !== "xchacha20poly1305-ietf" || !isUint(enc.keyEpoch)) {
          throw new Error("bad encryption");
        }
      }
      break;
    }
    case "init":
    case "segment":
      if (typeof e.rendition !== "string" || !NAME_RE.test(e.rendition)) {
        throw new Error("bad rendition name");
      }
      if (!isHash(e.hash)) throw new Error("bad hash");
      if (!isUint(e.size) || e.size === 0 || e.size > MAX_LIVE_OBJECT) throw new Error("bad size");
      if (e.op === "segment") {
        if (!isUint(e.index)) throw new Error("bad index");
        if (!isUint(e.durationMs) || e.durationMs === 0) throw new Error("bad duration");
        if (typeof e.discontinuity !== "boolean") throw new Error("bad discontinuity");
        if (!isUint(e.pdt) || !isUint(e.deadline)) throw new Error("bad timing");
        if (!isHash(e.init)) throw new Error("bad init reference");
      }
      break;
    case "window":
      if (!isUint(e.firstIndex)) throw new Error("bad window");
      break;
    case "policy":
      if (!Array.isArray(e.allowed) || e.allowed.length === 0) throw new Error("bad policy");
      if (e.allowed.some((n) => typeof n !== "string" || !NAME_RE.test(n))) {
        throw new Error("bad policy");
      }
      if (typeof e.admitting !== "boolean") throw new Error("bad policy");
      break;
    case "end":
      if (e.reason !== "stopped" && e.reason !== "timeout" && e.reason !== "error") {
        throw new Error("bad end reason");
      }
      if (!isUint(e.lastIndex) || !isUint(e.retainUntil)) throw new Error("bad end");
      break;
  }
}

/** Lookup id of a log slot (seq 0 = head pointer); bytes are trusted only after verification. */
export function liveSlotHex(creator: Uint8Array, stream: string, seq: number): string {
  return hex(hash32(encode({ d: "teamshare/v1/live-slot", creator, stream, seq })));
}

export function liveAad(
  creator: Uint8Array,
  stream: string,
  kind: "init" | "segment",
  rendition: string,
  index: number,
  keyEpoch: number,
): Uint8Array {
  return encode({ creator, stream, kind, rendition, index, keyEpoch });
}

/**
 * Verifies one encoded live log entry against the pinned creator root: signature, signer is the
 * root or holds a valid, unrevoked "live" delegation scoped to "live" or "live:<stream>", stream id
 * and shape. Throws on any failure.
 */
export function verifyLiveEntry(bytes: Uint8Array, trust: TrustBundle, stream: string): LiveEntry {
  if (bytes.length > MAX_ENTRY_BYTES) throw new Error("live entry too large");
  const s = decodeSigned<LiveEntry>(bytes, "live-entry");
  if (!verifySigned(s)) throw new Error("live entry signature invalid");
  const e = s.body;
  if (!(e.creator instanceof Uint8Array) || !equalBytes(e.creator, trust.root)) {
    throw new Error("live entry creator mismatch");
  }
  if (!equalBytes(s.signer, trust.root)) {
    const now = trust.now ?? Math.floor(Date.now() / 1000);
    for (const r of trust.revocations ?? []) {
      const rv = decodeSigned<{ creator: Uint8Array; delegate: Uint8Array }>(r, "revocation");
      if (!equalBytes(rv.signer, trust.root) || !verifySigned(rv))
        throw new Error("bad revocation");
      if (equalBytes(rv.body.delegate, s.signer)) throw new Error("live signer revoked");
    }
    const scopes = ["live", `live:${stream}`];
    const ok = (trust.delegations ?? []).some((raw) => {
      const d = decodeSigned<Delegation>(raw, "delegation");
      return (
        equalBytes(d.signer, trust.root) &&
        verifySigned(d) &&
        equalBytes(d.body.creator, trust.root) &&
        equalBytes(d.body.delegate, s.signer) &&
        d.body.role === "live" &&
        d.body.scopes.some((x) => scopes.includes(x)) &&
        now >= d.body.notBefore &&
        now < d.body.expires
      );
    });
    if (!ok) throw new Error("live signer is not delegated for this stream");
  }
  if (e.stream !== stream) throw new Error("live entry belongs to another stream");
  checkLiveEntryShape(e);
  return e;
}

/** Decrypts a private live object (nonce || ciphertext || tag) after its hash was verified. */
export function decryptLiveObject(
  key: Uint8Array,
  stored: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error("bad key length");
  if (stored.length < NONCE_BYTES + TAG_BYTES) throw new Error("ciphertext too short");
  try {
    return xchacha20poly1305(key, stored.subarray(0, NONCE_BYTES), aad).decrypt(
      stored.subarray(NONCE_BYTES),
    );
  } catch {
    throw new Error("decryption failed");
  }
}

export class LiveLogError extends Error {
  constructor(
    readonly code: "fork" | "rollback" | "after-end" | "evicted" | "bad-entry",
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

/**
 * Verified, out-of-order tolerant view of a live log for playback: rejects forks, window
 * rollbacks, entries after the end record and already-evicted segments, and synthesises HLS
 * playlists from what it has verified.
 */
export class LiveLog {
  start: LiveEntry | null = null;
  end: LiveEntry | null = null;
  policy: LiveEntry | null = null;
  maxSeq = 0;
  firstIndex = 0;
  private windowSeq = 0;
  private windows = new Map<number, number>();
  /** seq -> hex digest of the accepted encoding (fork detection). */
  private seen = new Map<number, string>();
  private segs = new Map<string, Map<number, LiveEntry>>();
  /** Indexes flagged as discontinuities per rendition; kept after eviction for numbering. */
  private discs = new Map<string, Set<number>>();
  private pendingRenditions: string[] = [];

  constructor(
    private readonly trust: TrustBundle,
    readonly stream: string,
  ) {}

  has(seq: number): boolean {
    return this.seen.has(seq);
  }

  accept(bytes: Uint8Array): { entry: LiveEntry; outcome: "accepted" | "duplicate" } {
    const e = verifyLiveEntry(bytes, this.trust, this.stream);
    const digest = hex(hash32(bytes));
    const prev = this.seen.get(e.seq);
    if (prev !== undefined) {
      if (prev === digest) return { entry: e, outcome: "duplicate" };
      throw new LiveLogError("fork", `two different entries for seq ${e.seq}`);
    }
    if (this.end && e.seq > this.end.seq) {
      throw new LiveLogError("after-end", `seq ${e.seq} follows the end record`);
    }
    switch (e.op) {
      case "segment": {
        const index = e.index as number;
        if (index < this.firstIndex) throw new LiveLogError("evicted", `segment ${index}`);
        const r = e.rendition as string;
        this.checkRendition(r);
        const map = this.segs.get(r) ?? new Map<number, LiveEntry>();
        if (map.has(index)) throw new LiveLogError("fork", `duplicate segment ${r}/${index}`);
        map.set(index, e);
        this.segs.set(r, map);
        if (e.discontinuity) {
          const d = this.discs.get(r) ?? new Set<number>();
          d.add(index);
          this.discs.set(r, d);
        }
        break;
      }
      case "init":
        this.checkRendition(e.rendition as string);
        break;
      case "start":
        this.start = e;
        for (const r of this.pendingRenditions.splice(0)) this.checkRendition(r);
        break;
      case "policy":
        for (const n of e.allowed as string[]) this.checkRendition(n);
        if (!this.policy || e.seq > this.policy.seq) this.policy = e;
        break;
      case "window": {
        const first = e.firstIndex as number;
        for (const [seq, idx] of this.windows) {
          if ((seq < e.seq && idx >= first) || (seq > e.seq && idx <= first)) {
            throw new LiveLogError("rollback", `window ${first} at seq ${e.seq} moves backwards`);
          }
        }
        this.windows.set(e.seq, first);
        if (e.seq > this.windowSeq) {
          this.windowSeq = e.seq;
          this.firstIndex = first;
          for (const map of this.segs.values()) {
            for (const i of [...map.keys()]) if (i < first) map.delete(i);
          }
        }
        break;
      }
      case "end":
        if (this.maxSeq > e.seq) throw new LiveLogError("after-end", "entries follow the end");
        this.end = e;
        break;
    }
    this.seen.set(e.seq, digest);
    this.maxSeq = Math.max(this.maxSeq, e.seq);
    return { entry: e, outcome: "accepted" };
  }

  private checkRendition(name: string): void {
    if (!this.start) {
      this.pendingRenditions.push(name);
      return;
    }
    if (!this.start.renditions?.some((r) => r.name === name)) {
      throw new LiveLogError("bad-entry", `unknown rendition ${name}`);
    }
  }

  get renditions(): LiveRendition[] {
    return this.start?.renditions ?? [];
  }

  /** Renditions currently offered under the newest signed policy (all when none was signed). */
  get allowed(): string[] {
    return (this.policy?.allowed as string[] | undefined) ?? this.renditions.map((r) => r.name);
  }

  segment(rendition: string, index: number): LiveEntry | undefined {
    return this.segs.get(rendition)?.get(index);
  }

  /** Whether `initHex` is the init of a verified segment of `rendition` (so it may be fetched). */
  knowsInit(rendition: string, initHex: string): boolean {
    for (const e of this.segs.get(rendition)?.values() ?? []) {
      if (hex(e.init as Uint8Array) === initHex) return true;
    }
    return false;
  }

  /** Contiguous run of verified segments ending at the newest one (what a playlist may list). */
  playable(rendition: string): LiveEntry[] {
    const map = this.segs.get(rendition);
    if (!map || map.size === 0) return [];
    let i = Math.max(...map.keys());
    const out: LiveEntry[] = [];
    while (i >= this.firstIndex && map.has(i)) out.push(map.get(i--) as LiveEntry);
    return out.reverse();
  }

  masterPlaylist(): string {
    const lines = ["#EXTM3U", "#EXT-X-VERSION:7", "#EXT-X-INDEPENDENT-SEGMENTS"];
    for (const r of this.renditions) {
      lines.push(
        `#EXT-X-STREAM-INF:BANDWIDTH=${r.bandwidth},RESOLUTION=${r.width}x${r.height}`,
        `media-${r.name}.m3u8`,
      );
    }
    return lines.join("\n") + "\n";
  }

  /** Media playlist built only from verified entries; ENDLIST once the signed end is known. */
  mediaPlaylist(rendition: string): string {
    const segs = this.playable(rendition);
    const first = (segs[0]?.index as number | undefined) ?? this.firstIndex;
    let discSeq = 0;
    for (const i of this.discs.get(rendition) ?? []) if (i <= first) discSeq++;
    const maxMs = Math.max(
      this.start?.segmentMs ?? 2000,
      ...segs.map((s) => s.durationMs as number),
    );
    const lines = [
      "#EXTM3U",
      "#EXT-X-VERSION:7",
      `#EXT-X-TARGETDURATION:${Math.ceil(maxMs / 1000)}`,
      `#EXT-X-MEDIA-SEQUENCE:${first}`,
      `#EXT-X-DISCONTINUITY-SEQUENCE:${discSeq}`,
    ];
    let init = "";
    segs.forEach((s, n) => {
      if (n > 0 && s.discontinuity) lines.push("#EXT-X-DISCONTINUITY");
      const ih = hex(s.init as Uint8Array);
      if (ih !== init) {
        lines.push(`#EXT-X-MAP:URI="init/${rendition}/${ih}.mp4"`);
        init = ih;
      }
      lines.push(
        `#EXT-X-PROGRAM-DATE-TIME:${new Date(s.pdt as number).toISOString()}`,
        `#EXTINF:${((s.durationMs as number) / 1000).toFixed(3)},`,
        `seg/${rendition}/${s.index as number}.m4s`,
      );
    });
    if (this.end) lines.push("#EXT-X-ENDLIST");
    return lines.join("\n") + "\n";
  }
}

export type LiveKeyProvider = (stream: string, keyEpoch: number) => Promise<Uint8Array>;

/** CMS key release for private streams: POST, session cookie, `{ key: hex, keyEpoch }` or 401/403. */
export function httpLiveKeyProvider(
  endpoint: (stream: string) => string,
  init: RequestInit = { credentials: "include" },
): LiveKeyProvider {
  return async (stream, keyEpoch) => {
    const res = await fetch(endpoint(stream), { method: "POST", ...init });
    if (res.status === 401 || res.status === 403) throw new KeyDeniedError("access denied");
    if (!res.ok) throw new Error(`key service error ${res.status}`);
    const body = (await res.json()) as { key?: string; keyEpoch?: number };
    if (typeof body.key !== "string" || !/^[0-9a-f]{64}$/.test(body.key)) {
      throw new Error("malformed key response");
    }
    if (body.keyEpoch !== keyEpoch) throw new Error("key epoch mismatch");
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = parseInt(body.key.slice(i * 2, i * 2 + 2), 16);
    return key;
  };
}

export interface LiveFollowerOptions {
  pool: PeerPool;
  trust: TrustBundle;
  stream: string;
  /** Head poll interval (default 1000 ms). */
  refreshMs?: number;
  /** On join, how many log entries before the head to fetch (default 240). */
  backfillEntries?: number;
  /** Per-request timeout (default 5000 ms). */
  timeoutMs?: number;
  /** Parallel slot requests (default 8). */
  parallel?: number;
  onUpdate?: (log: LiveLog) => void;
  onError?: (e: Error) => void;
}

export interface LiveFollowerStats {
  entries: number;
  rejected: number;
  headPolls: number;
  staleHeads: number;
  missingSlots: number;
}

/**
 * Follows a live log through Agents: polls the head slot, fetches missing entries by slot id,
 * verifies each and keeps a LiveLog. Media objects are fetched on demand by hash and decrypted.
 */
export class LiveFollower {
  readonly log: LiveLog;
  readonly stats: LiveFollowerStats = {
    entries: 0,
    rejected: 0,
    headPolls: 0,
    staleHeads: 0,
    missingSlots: 0,
  };
  key: Uint8Array | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private refreshing: Promise<void> | null = null;
  private readonly creator: Uint8Array;

  constructor(private readonly opts: LiveFollowerOptions) {
    this.creator = opts.trust.root;
    this.log = new LiveLog(opts.trust, opts.stream);
  }

  private slot(seq: number): string {
    return liveSlotHex(this.creator, this.opts.stream, seq);
  }

  private async fetchEntry(seq: number): Promise<boolean> {
    try {
      const bytes = await this.opts.pool.getWith(
        this.slot(seq),
        MAX_ENTRY_BYTES,
        (b) => this.verifies(b),
        undefined,
        this.opts.timeoutMs ?? 5000,
      );
      this.offer(bytes);
      return true;
    } catch {
      this.stats.missingSlots++;
      return false;
    }
  }

  private verifies(b: Uint8Array): boolean {
    try {
      verifyLiveEntry(b, this.opts.trust, this.opts.stream);
      return true;
    } catch {
      return false;
    }
  }

  private offer(bytes: Uint8Array): LiveEntry | null {
    try {
      const r = this.log.accept(bytes);
      if (r.outcome === "accepted") this.stats.entries++;
      return r.entry;
    } catch (e) {
      this.stats.rejected++;
      this.opts.onError?.(e as Error);
      return null;
    }
  }

  /** Loads the start record and the recent log, then keeps polling until stopped or ended. */
  async start(): Promise<void> {
    const deadline = Date.now() + (this.opts.timeoutMs ?? 5000) * 3;
    while (!this.log.start) {
      if (await this.fetchEntry(1)) break;
      if (Date.now() > deadline) throw new Error("live stream start record unavailable");
      await new Promise((r) => setTimeout(r, 500));
    }
    if (!this.log.start) throw new Error("live stream start record unavailable");
    await this.refresh();
    this.schedule();
  }

  private schedule(): void {
    if (this.stopped || this.log.end) return;
    this.timer = setTimeout(() => {
      void this.refresh().finally(() => this.schedule());
    }, this.opts.refreshMs ?? 1000);
  }

  /** One head poll plus gap fill. Concurrent calls share the same run. */
  refresh(): Promise<void> {
    this.refreshing ??= this.doRefresh().finally(() => (this.refreshing = null));
    return this.refreshing;
  }

  private async doRefresh(): Promise<void> {
    this.stats.headPolls++;
    let head: LiveEntry | null = null;
    try {
      const bytes = await this.opts.pool.getWith(
        this.slot(0),
        MAX_ENTRY_BYTES,
        (b) => this.verifies(b),
        undefined,
        this.opts.timeoutMs ?? 5000,
      );
      head = verifyLiveEntry(bytes, this.opts.trust, this.opts.stream);
      if (head.seq > this.log.maxSeq) this.offer(bytes);
      else this.stats.staleHeads++;
    } catch {
      // No Agent answered; probe the next slot below in case only the head is lagging.
    }
    const before = this.log.maxSeq;
    const top = Math.max(head?.seq ?? 0, this.log.maxSeq);
    const lo = Math.max(2, top - (this.opts.backfillEntries ?? 240));
    const want: number[] = [];
    for (let s = top - 1; s >= lo; s--) if (!this.log.has(s)) want.push(s);
    // A stale head from a lagging Agent must not stall playback: probe ahead as well.
    if (!head || head.seq <= before) want.unshift(this.log.maxSeq + 1);
    const parallel = Math.max(1, this.opts.parallel ?? 8);
    let next = 0;
    let missing = 0;
    const worker = async (): Promise<void> => {
      while (next < want.length) {
        const seq = want[next++] as number;
        // Older slots past a run of misses are evicted or not retained; stop walking back.
        if (missing > parallel * 2 && seq < this.log.maxSeq - 1) return;
        if (!(await this.fetchEntry(seq))) missing++;
      }
    };
    await Promise.all(Array.from({ length: parallel }, worker));
    this.opts.onUpdate?.(this.log);
  }

  /** Verified (and for private streams decrypted) media segment bytes. */
  async segment(rendition: string, index: number, signal?: AbortSignal): Promise<Uint8Array> {
    const e = this.log.segment(rendition, index);
    if (!e) throw new Error(`segment ${rendition}/${index} is not in the verified log`);
    const stored = await this.opts.pool.get(
      hex(e.hash as Uint8Array),
      e.size as number,
      signal,
      this.opts.timeoutMs ?? 5000,
    );
    return this.open(stored, "segment", rendition, index);
  }

  /** Init segment, accepted only if a verified segment entry of the rendition references it. */
  async init(rendition: string, initHex: string, signal?: AbortSignal): Promise<Uint8Array> {
    if (!this.log.knowsInit(rendition, initHex)) throw new Error("init not referenced by the log");
    const stored = await this.opts.pool.get(
      initHex,
      8 * 1024 * 1024,
      signal,
      this.opts.timeoutMs ?? 5000,
    );
    return this.open(stored, "init", rendition, 0);
  }

  private open(
    stored: Uint8Array,
    kind: "init" | "segment",
    rendition: string,
    index: number,
  ): Uint8Array {
    const enc = this.log.start?.encryption;
    if (!enc) return stored;
    if (!this.key) throw new Error("key required for private stream");
    return decryptLiveObject(
      this.key,
      stored,
      liveAad(this.creator, this.opts.stream, kind, rendition, index, enc.keyEpoch),
    );
  }

  /** Resolves once every rendition has at least `n` playable segments (or the stream ended). */
  async ready(n = 3, timeoutMs = 60_000): Promise<void> {
    const end = Date.now() + timeoutMs;
    for (;;) {
      const names = this.log.renditions.map((r) => r.name);
      if (names.length && names.every((r) => this.log.playable(r).length >= n)) return;
      if (this.log.end) return;
      if (Date.now() > end) throw new Error("live stream not ready");
      await new Promise((r) => setTimeout(r, 250));
    }
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
  }
}
