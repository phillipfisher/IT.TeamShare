import { mkdir, readFile, rm } from "node:fs/promises";
import { createSocket } from "node:dgram";
import { createServer, isIPv6, type AddressInfo } from "node:net";
import { join } from "node:path";
import { aeadEncrypt, fromHex, hash, toHex, type KeyPair } from "@teamshare/crypto";
import type { Tools } from "@teamshare/media";
import { liveAad, liveSlotId, type LiveEntry, type LiveRendition } from "@teamshare/protocol";
import {
  liveFfmpegArgs,
  liveRenditions,
  parseMediaPlaylist,
  planLiveLadder,
  spawnIngest,
  type IngestProcess,
  type LiveEncodeOptions,
  type LiveRenditionSpec,
} from "./ingest.js";
import { LiveLogWriter, type AppendedEntry, type LiveEntryFields } from "./log.js";
import { admitStream, ViewerAdmission, type CapacityDecision } from "./policy.js";
import { startRtmpAuthProxy, type RtmpAuthProxy } from "./rtmp.js";
import { LiveDvr, LiveQuota, LiveQuotaError } from "./store.js";

export type LiveState = "waiting" | "live" | "reconnecting" | "ended";

export interface LiveSessionOptions {
  /** Working directory (encoder output and DVR objects); removed by destroy(). */
  dir: string;
  tools: Tools;
  /** Delegated live key (role "live", scope "live" or "live:<stream>"). */
  signer: KeyPair;
  creator: Uint8Array;
  stream: string;
  /** Secret stream key presented by the encoder (RTMP stream name or SRT passphrase). */
  streamKey: string;
  /** Contribution protocol; SRT requires an FFmpeg build with libsrt. */
  ingest?: "rtmp" | "srt";
  /** Address the encoder connects to (default 127.0.0.1 and a free port). */
  host?: string;
  port?: number;
  app?: string;
  ladder?: LiveRenditionSpec[];
  encode?: LiveEncodeOptions;
  /** Private stream: per-stream AEAD key released by the CMS to entitled viewers. */
  key?: Uint8Array;
  keyEpoch?: number;
  /** Dedicated live quota (bytes), independent of VOD; pass a shared LiveQuota for many streams. */
  quota: LiveQuota | number;
  /** Wait this long for the encoder to come back before ending the stream (default 30 s). */
  reconnectTimeoutMs?: number;
  /** A segment is useful at the live edge until pdt + duration + deadlineMs (default 30 s). */
  deadlineMs?: number;
  /** Advertised retention of temporary live data after the end record (default 24 h). */
  retainAfterEndMs?: number;
  pollMs?: number;
  /** Estimated aggregate delivery capacity for overload policy; omit to disable admission. */
  capacityBps?: number;
  headroom?: number;
  /** Minimum DVR the live quota must hold for the stream to be admitted (default 20 s). */
  minDvrSeconds?: number;
  /** Bandwidth already planned for other streams sharing the capacity estimate. */
  activeDemandBps?: number;
  clock?: () => number;
}

export interface LatencyStats {
  /** Ingest-to-available: log append time minus the segment's end (pdt + duration). */
  lastMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  samples: number;
}

export interface LiveStatus {
  stream: string;
  state: LiveState;
  encrypted: boolean;
  publisherConnected: boolean;
  renditions: string[];
  allowed: string[];
  admitting: boolean;
  ingestKbps: number;
  logSeq: number;
  segmentsLogged: number;
  firstIndex: number | null;
  lastIndex: number | null;
  dvrSpanMs: number;
  dvrBytes: number;
  quotaBytes: number;
  evictedSegments: number;
  droppedSegments: number;
  discontinuities: number;
  reconnects: number;
  viewers: { current: number; admitted: number; refused: number };
  latency: LatencyStats;
  endReason: LiveEntry["reason"] | null;
  warnings: string[];
}

export class LiveAdmissionError extends Error {}

interface EncoderRun {
  n: number;
  dir: string;
  port: number;
  proc: IngestProcess;
  base: number;
  published: boolean;
  discontinuity: boolean;
  segments: number;
  firstNumber: number | null;
  /** Wall-clock time the publisher was authenticated (media time 0 of this run), RTMP only. */
  anchor: number | null;
  /** Media time already logged per rendition in this run. */
  offsets: Map<string, number>;
  processed: Map<string, Set<number>>;
  inits: Map<string, string>;
}

type Listener = (bytes: Uint8Array, entry: LiveEntry) => void;

const freePort = (host: string): Promise<number> =>
  new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, host, () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => resolve(p));
    });
  });

// SRT is UDP; Windows reserves UDP and TCP port ranges separately, so probe with a UDP bind.
const freeUdpPort = (host: string): Promise<number> =>
  new Promise((resolve, reject) => {
    const sock = createSocket(isIPv6(host) ? "udp6" : "udp4");
    sock.once("error", reject);
    sock.bind(0, host, () => {
      const p = sock.address().port;
      sock.close(() => resolve(p));
    });
  });

/**
 * Resolves true once an SRT listener answers a caller induction handshake on host:port. The
 * induction is stateless on the listener (SYN cookie), so probing does not disturb it.
 */
export function srtListening(host: string, port: number, timeoutMs: number): Promise<boolean> {
  const pkt = Buffer.alloc(64);
  pkt.writeUInt32BE(0x80000000, 0); // control packet, type 0 = handshake
  pkt.writeUInt32BE(4, 16); // HSv4 caller induction
  pkt.writeUInt16BE(2, 22); // extension field: UDT_DGRAM
  pkt.writeUInt32BE(Math.floor(Math.random() * 0x7fffffff), 24); // initial sequence number
  pkt.writeUInt32BE(1500, 28); // MTU
  pkt.writeUInt32BE(8192, 32); // flow window
  pkt.writeUInt32BE(1, 36); // handshake type: induction
  pkt.writeUInt32BE(Math.floor(Math.random() * 0x3fffffff) + 1, 40); // socket id
  return new Promise((resolve) => {
    let done = false;
    let sock: ReturnType<typeof createSocket> | null = null;
    const closeSock = (): void => {
      try {
        sock?.close();
      } catch {
        // already closed
      }
      sock = null;
    };
    const finish = (ok: boolean): void => {
      if (done) return;
      done = true;
      clearInterval(tick);
      clearTimeout(timer);
      closeSock();
      resolve(ok);
    };
    // A fresh socket per attempt: on Windows an ICMP port-unreachable from an early probe can leave
    // a UDP socket unable to receive later replies.
    const attempt = (): void => {
      if (done) return;
      closeSock();
      const s = createSocket(isIPv6(host) ? "udp6" : "udp4");
      sock = s;
      s.on("message", (msg) => {
        if (msg.length >= 64 && msg.readUInt32BE(0) >>> 16 === 0x8000) finish(true);
      });
      s.on("error", () => undefined);
      s.send(pkt, port, host, () => undefined);
    };
    const tick = setInterval(attempt, 250);
    const timer = setTimeout(() => finish(false), timeoutMs);
    attempt();
  });
}

/**
 * One live stream on the Publisher: authenticated ingest, FFmpeg transcoding to an aligned fMP4
 * ladder, the signed live log, the DVR under a dedicated quota, reconnect handling, overload
 * policy records and status metrics. Seeds (Agents' LiveRelay) subscribe to the log.
 */
export class LiveSession {
  readonly renditions: LiveRendition[];
  readonly specs: LiveRenditionSpec[];
  readonly dvr: LiveDvr;
  readonly quota: LiveQuota;
  state: LiveState = "waiting";
  /** Public contribution URL without the key (RTMP: rtmp://host:port/app; SRT: srt://host:port). */
  ingestUrl = "";
  private writer: LiveLogWriter;
  private log: AppendedEntry[] = [];
  private listeners = new Set<Listener>();
  private proxy: RtmpAuthProxy | null = null;
  private run: EncoderRun | null = null;
  private runs = 0;
  private nextIndex = 0;
  private windowFirst = 0;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private pollTimer: NodeJS.Timeout | null = null;
  private polling: Promise<void> = Promise.resolve();
  private failures = 0;
  private everPublished = false;
  private pendingPublish = false;
  private publishAt = 0;
  private stopping = false;
  private segmentsLogged = 0;
  private dropped = 0;
  private discontinuities = 0;
  private reconnects = 0;
  private latencies: number[] = [];
  private latencyMax = 0;
  private latencySum = 0;
  private bytesSamples: { t: number; bytes: number }[] = [];
  /** Plaintext bytes produced by the encoder (ingest estimate when there is no RTMP proxy). */
  private outBytes = 0;
  private warnings = new Set<string>();
  private admission: ViewerAdmission | null = null;
  private policy: { allowed: string[]; admitting: boolean };
  private endEntry: LiveEntry | null = null;
  private readonly clock: () => number;
  private ended: Promise<void>;
  private resolveEnded!: () => void;

  private constructor(private readonly opts: LiveSessionOptions) {
    this.clock = opts.clock ?? Date.now;
    this.specs = opts.ladder ?? planLiveLadder();
    this.renditions = liveRenditions(this.specs);
    this.quota = typeof opts.quota === "number" ? new LiveQuota(opts.quota) : opts.quota;
    this.dvr = new LiveDvr(join(opts.dir, "dvr"), this.quota);
    this.writer = new LiveLogWriter(opts.signer, opts.creator, opts.stream, this.clock);
    this.policy = { allowed: this.renditions.map((r) => r.name), admitting: true };
    this.ended = new Promise((r) => (this.resolveEnded = r));
    if (opts.capacityBps !== undefined) {
      this.admission = new ViewerAdmission({
        renditions: this.renditions,
        capacityBps: opts.capacityBps,
        ...(opts.headroom !== undefined ? { headroom: opts.headroom } : {}),
        clock: this.clock,
      });
    }
  }

  static async start(opts: LiveSessionOptions): Promise<LiveSession> {
    const s = new LiveSession(opts);
    if (opts.capacityBps !== undefined || opts.minDvrSeconds !== undefined) {
      const d = admitStream({
        renditions: s.renditions,
        liveQuotaFree: s.quota.free,
        minDvrSeconds: opts.minDvrSeconds ?? 20,
        capacityBps: opts.capacityBps ?? Number.MAX_SAFE_INTEGER,
        activeDemandBps: opts.activeDemandBps ?? 0,
        ...(opts.headroom !== undefined ? { headroom: opts.headroom } : {}),
      });
      if (!d.admit) throw new LiveAdmissionError(d.reason ?? "stream refused");
    }
    await mkdir(opts.dir, { recursive: true });
    s.append({
      op: "start",
      renditions: s.renditions,
      segmentMs: (opts.encode?.segmentSeconds ?? 2) * 1000,
      encryption: opts.key ? { alg: "xchacha20poly1305-ietf", keyEpoch: opts.keyEpoch ?? 0 } : null,
    });
    const host = opts.host ?? "127.0.0.1";
    if ((opts.ingest ?? "rtmp") === "rtmp") {
      s.proxy = await startRtmpAuthProxy({
        host,
        ...(opts.port !== undefined ? { port: opts.port } : {}),
        ...(opts.app !== undefined ? { app: opts.app } : {}),
        streamKey: opts.streamKey,
        upstream: () => (s.run ? { host: "127.0.0.1", port: s.run.port } : null),
        onPublish: () => s.onPublish(),
      });
      s.ingestUrl = s.proxy.url;
    } else {
      if (opts.streamKey.length < 10 || opts.streamKey.length > 79) {
        throw new Error("SRT passphrases must be 10-79 characters");
      }
      const port = opts.port ?? (await freeUdpPort(host));
      s.ingestUrl = `srt://${host}:${port}`;
    }
    await s.spawnRun();
    if (!s.proxy) {
      // FFmpeg itself is the SRT listener; callers that connect before it binds fail outright.
      const u = new URL(s.ingestUrl);
      const ready = await srtListening(u.hostname.replace(/^\[|\]$/g, ""), Number(u.port), 15_000);
      if (!ready) {
        const why = [...s.warnings].slice(-3).join("; ");
        await s.destroy();
        throw new Error(
          `SRT listener did not start (FFmpeg built without libsrt?)${why ? `: ${why}` : ""}`,
        );
      }
    }
    s.pollTimer = setInterval(() => s.schedulePoll(), opts.pollMs ?? 200);
    return s;
  }

  get encrypted(): boolean {
    return this.opts.key !== undefined;
  }

  /** Resolves once the end record has been appended. */
  whenEnded(): Promise<void> {
    return this.ended;
  }

  /** Signed log entries currently retained (evicted segment entries are dropped). */
  entries(): AppendedEntry[] {
    return [...this.log];
  }

  /** Replays the retained log, then streams new entries. Returns an unsubscribe function. */
  subscribe(fn: Listener): () => void {
    for (const e of this.log) fn(e.bytes, e.entry);
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** ChunkSource for the Publisher's own gateway: slot ids return entries, hashes return bytes. */
  async get(idHex: string): Promise<Uint8Array | null> {
    const head = this.log[this.log.length - 1];
    if (head && idHex === toHex(liveSlotId(this.opts.creator, this.opts.stream, 0))) {
      return head.bytes;
    }
    for (const e of this.log) {
      if (toHex(liveSlotId(this.opts.creator, this.opts.stream, e.entry.seq)) === idHex) {
        return e.bytes;
      }
    }
    return this.dvr.get(idHex);
  }

  private append(fields: LiveEntryFields): AppendedEntry {
    if (this.endEntry) throw new Error("live log already ended");
    const a = this.writer.append(fields);
    this.log.push(a);
    for (const fn of this.listeners) {
      try {
        fn(a.bytes, a.entry);
      } catch {
        // A failing subscriber must not break the publisher.
      }
    }
    return a;
  }

  private onPublish(): void {
    if (this.state === "ended") return;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.everPublished) this.reconnects++;
    this.everPublished = true;
    this.state = "live";
    // The previous encoder may still be flushing; the next listener then inherits the publish.
    this.publishAt = this.clock();
    if (this.run && !this.run.published) {
      this.run.published = true;
      this.run.anchor = this.publishAt;
    } else this.pendingPublish = true;
  }

  private async spawnRun(): Promise<void> {
    const n = this.runs++;
    const dir = join(this.opts.dir, `enc-${n}`);
    for (const s of this.specs) await mkdir(join(dir, s.name), { recursive: true });
    let inputArgs: string[];
    let url: string;
    let port: number;
    if (this.proxy) {
      port = await freePort("127.0.0.1");
      inputArgs = ["-listen", "1", "-rw_timeout", "15000000"];
      url = `rtmp://127.0.0.1:${port}/${this.opts.app ?? "live"}/ingest`;
    } else {
      const u = new URL(this.ingestUrl);
      port = Number(u.port);
      inputArgs = [];
      const q = new URLSearchParams({
        mode: "listener",
        passphrase: this.opts.streamKey,
        pbkeylen: "32",
        latency: "200000",
      });
      url = `srt://${u.hostname}:${port}?${q.toString()}`;
    }
    const args = liveFfmpegArgs(inputArgs, url, this.specs, this.opts.encode ?? {});
    const proc = spawnIngest(this.opts.tools, args, dir);
    const run: EncoderRun = {
      n,
      dir,
      port,
      proc,
      base: this.nextIndex,
      published: false,
      discontinuity: this.segmentsLogged > 0,
      segments: 0,
      firstNumber: null,
      anchor: null,
      offsets: new Map(),
      processed: new Map(this.specs.map((s) => [s.name, new Set<number>()])),
      inits: new Map(),
    };
    this.run = run;
    if (this.pendingPublish) {
      run.published = true;
      run.anchor = this.publishAt;
      this.pendingPublish = false;
    }
    void proc.exited.then(({ code, stderr }) => this.onRunExit(run, code, stderr));
  }

  private async onRunExit(run: EncoderRun, code: number | null, stderr: string): Promise<void> {
    if (this.run === run) this.run = null;
    await this.enqueuePoll(run);
    if (!this.running) return;
    const hadMedia = run.published || run.segments > 0;
    if (!hadMedia) {
      this.failures++;
      if (stderr.trim()) {
        const tail = stderr.trim().split(this.opts.streamKey).join("***").slice(-200);
        this.warn(`ingest listener exited (${code}): ${tail}`);
      }
      if (this.failures > 5) {
        await this.finish("error");
        return;
      }
      await new Promise((r) => setTimeout(r, 300 * this.failures));
      if (this.running) await this.spawnRun();
      return;
    }
    this.failures = 0;
    if (!this.pendingPublish) {
      this.state = "reconnecting";
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        void this.finish("timeout");
      }, this.opts.reconnectTimeoutMs ?? 30_000);
    }
    await this.spawnRun();
  }

  private get running(): boolean {
    return !this.stopping && this.state !== "ended";
  }

  /** Warnings are deduplicated and bounded; messages never contain the stream key. */
  private warn(message: string): void {
    this.warnings.delete(message);
    this.warnings.add(message);
    while (this.warnings.size > 20) {
      const first = this.warnings.values().next().value as string;
      this.warnings.delete(first);
    }
  }

  private schedulePoll(): void {
    if (this.run) void this.enqueuePoll(this.run);
    this.sampleBytes();
  }

  private enqueuePoll(run: EncoderRun): Promise<void> {
    this.polling = this.polling
      .then(() => this.poll(run))
      .catch((e: unknown) => {
        this.warn(`segment watcher: ${(e as Error).message}`);
      });
    return this.polling;
  }

  private sampleBytes(): void {
    const bytes = this.proxy ? this.proxy.stats.bytesIn : this.outBytes;
    const t = this.clock();
    this.bytesSamples.push({ t, bytes });
    while (this.bytesSamples.length > 2 && t - (this.bytesSamples[0]?.t ?? t) > 5000) {
      this.bytesSamples.shift();
    }
  }

  private async poll(run: EncoderRun): Promise<void> {
    if (this.state === "ended") return;
    // Renditions are processed index by index so log order follows media order.
    const lists = new Map<string, ReturnType<typeof parseMediaPlaylist>>();
    for (const s of this.specs) {
      try {
        lists.set(
          s.name,
          parseMediaPlaylist(await readFile(join(run.dir, s.name, "index.m3u8"), "utf8")),
        );
      } catch {
        // Not written yet.
      }
    }
    const numbers = new Set<number>();
    for (const [name, l] of lists) {
      const done = run.processed.get(name) as Set<number>;
      for (const seg of l.segments) if (!done.has(seg.number)) numbers.add(seg.number);
    }
    for (const num of [...numbers].sort((a, b) => a - b)) {
      for (const s of this.specs) {
        const done = run.processed.get(s.name) as Set<number>;
        // A lagging rendition keeps `num` pending; renditions that already logged it are skipped.
        if (done.has(num)) continue;
        const seg = lists.get(s.name)?.segments.find((x) => x.number === num);
        if (!seg) continue;
        done.add(num);
        run.firstNumber ??= num;
        await this.ingestSegment(run, s.name, seg);
      }
    }
  }

  private seal(
    plain: Uint8Array,
    kind: "init" | "segment",
    rendition: string,
    index: number,
  ): Uint8Array {
    if (!this.opts.key) return plain;
    const aad = liveAad(
      this.opts.creator,
      this.opts.stream,
      kind,
      rendition,
      index,
      this.opts.keyEpoch ?? 0,
    );
    return aeadEncrypt(this.opts.key, plain, aad);
  }

  private async ingestSegment(
    run: EncoderRun,
    rendition: string,
    seg: ReturnType<typeof parseMediaPlaylist>["segments"][number],
  ): Promise<void> {
    if (!seg.map) {
      this.warn("segment without an init section");
      return;
    }
    let init = run.inits.get(rendition);
    if (!init) {
      const plain = new Uint8Array(await readFile(join(run.dir, rendition, seg.map)));
      const stored = this.seal(plain, "init", rendition, 0);
      const h = hash(stored);
      init = toHex(h);
      try {
        const evicted = await this.dvr.addInit(rendition, init, stored);
        this.afterEviction(evicted);
      } catch (e) {
        if (!(e instanceof LiveQuotaError)) throw e;
        this.dropped++;
        this.warn("live quota too small for an init segment");
        return;
      }
      run.inits.set(rendition, init);
      this.append({ op: "init", rendition, hash: h, size: stored.length });
    }
    const index = run.base + seg.number;
    const offset = run.offsets.get(rendition) ?? 0;
    run.offsets.set(rendition, offset + seg.durationMs);
    if (index < this.windowFirst) return;
    let plain: Uint8Array;
    try {
      plain = new Uint8Array(await readFile(join(run.dir, rendition, seg.uri)));
    } catch {
      this.dropped++;
      this.warn("segment deleted before it was logged (watcher too slow)");
      return;
    }
    if (!this.proxy && this.state !== "live") this.onPublish();
    this.outBytes += plain.length;
    const stored = this.seal(plain, "segment", rendition, index);
    const h = hash(stored);
    try {
      const evicted = await this.dvr.addSegment(
        { index, rendition, hash: toHex(h), init, durationMs: seg.durationMs },
        stored,
      );
      this.afterEviction(evicted);
    } catch (e) {
      if (!(e instanceof LiveQuotaError)) throw e;
      this.dropped++;
      this.warn("live quota too small for one segment; segment dropped");
      return;
    }
    const now = this.clock();
    // RTMP: media time is anchored at the authenticated publish; SRT falls back to FFmpeg's PDT.
    const pdt = Math.round(
      run.anchor !== null ? run.anchor + offset : (seg.pdt ?? now - seg.durationMs),
    );
    const discontinuity = run.discontinuity && seg.number === run.firstNumber;
    run.segments++;
    if (discontinuity && rendition === this.specs[0]?.name) this.discontinuities++;
    this.nextIndex = Math.max(this.nextIndex, index + 1);
    this.append({
      op: "segment",
      rendition,
      hash: h,
      size: stored.length,
      index,
      durationMs: seg.durationMs,
      discontinuity,
      pdt,
      deadline: pdt + seg.durationMs + (this.opts.deadlineMs ?? 30_000),
      init: fromHex(init),
    });
    this.segmentsLogged++;
    if (rendition === this.specs[0]?.name) {
      const lat = now - (pdt + seg.durationMs);
      this.latencies.push(lat);
      this.latencySum += lat;
      this.latencyMax = Math.max(this.latencyMax, lat);
    }
  }

  private afterEviction(evicted: number[]): void {
    if (evicted.length === 0) return;
    const first = this.dvr.firstIndex ?? Math.max(...evicted) + 1;
    if (first <= this.windowFirst) return;
    this.windowFirst = first;
    this.log = this.log.filter(
      (e) => e.entry.op !== "segment" || (e.entry.index as number) >= first,
    );
    this.append({ op: "window", firstIndex: first });
  }

  /** Records an overload policy change in the log (renditions offered, viewer admission). */
  private applyDecision(d: CapacityDecision): void {
    const same =
      d.admitting === this.policy.admitting &&
      d.allowed.length === this.policy.allowed.length &&
      d.allowed.every((n, i) => n === this.policy.allowed[i]);
    if (same || this.state === "ended") return;
    this.policy = { allowed: d.allowed, admitting: d.admitting };
    this.append({ op: "policy", allowed: d.allowed, admitting: d.admitting });
  }

  /** Viewer admission (with lease renewal); appends a signed policy record when it changes. */
  admitViewer(viewerId: string): { admitted: boolean; allowed: string[] } {
    if (!this.admission) return { admitted: true, allowed: this.policy.allowed };
    const r = this.admission.request(viewerId);
    this.applyDecision(this.admission.decision());
    return { admitted: r.admitted, allowed: r.allowed };
  }

  releaseViewer(viewerId: string): void {
    if (!this.admission) return;
    this.admission.release(viewerId);
    this.applyDecision(this.admission.decision());
  }

  /** Updates the delivery-capacity estimate (e.g. from Agent reports) and re-evaluates policy. */
  setCapacity(bps: number): void {
    if (!this.admission) return;
    this.admission.setCapacity(bps);
    this.applyDecision(this.admission.decision());
  }

  status(): LiveStatus {
    const s0 = this.bytesSamples[0];
    const s1 = this.bytesSamples[this.bytesSamples.length - 1];
    const kbps =
      s0 && s1 && s1.t > s0.t ? Math.round(((s1.bytes - s0.bytes) * 8) / (s1.t - s0.t)) : 0;
    const n = this.latencies.length;
    const warnings = [...this.warnings];
    const d = this.admission?.decision();
    if (d) warnings.push(...d.warnings);
    if (this.dvr.evictedSegments > 0) warnings.push("DVR full: oldest segments are being evicted");
    return {
      stream: this.opts.stream,
      state: this.state,
      encrypted: this.encrypted,
      publisherConnected: this.proxy ? this.proxy.active : this.state === "live",
      renditions: this.renditions.map((r) => r.name),
      allowed: this.policy.allowed,
      admitting: this.policy.admitting,
      ingestKbps: kbps,
      logSeq: this.writer.head,
      segmentsLogged: this.segmentsLogged,
      firstIndex: this.dvr.firstIndex,
      lastIndex: this.dvr.lastIndex,
      dvrSpanMs: this.dvr.spanMs,
      dvrBytes: this.quota.used,
      quotaBytes: this.quota.limitBytes,
      evictedSegments: this.dvr.evictedSegments,
      droppedSegments: this.dropped,
      discontinuities: this.discontinuities,
      reconnects: this.reconnects,
      viewers: {
        current: this.admission?.viewers ?? 0,
        admitted: this.admission?.admittedTotal ?? 0,
        refused: this.admission?.refused ?? 0,
      },
      latency: {
        lastMs: n ? (this.latencies[n - 1] as number) : null,
        avgMs: n ? Math.round(this.latencySum / n) : null,
        maxMs: n ? this.latencyMax : null,
        samples: n,
      },
      endReason: this.endEntry?.reason ?? null,
      warnings,
    };
  }

  private async finish(reason: "stopped" | "timeout" | "error"): Promise<void> {
    if (this.state === "ended") return;
    this.stopping = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    const run = this.run;
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
    if (run) {
      run.proc.kill();
      await run.proc.exited;
    }
    // Drain every queued watcher pass (one may have been chained while we waited).
    for (let p = this.polling; ; p = this.polling) {
      await p;
      if (p === this.polling) break;
    }
    await this.proxy?.close();
    this.state = "ended";
    this.endEntry = this.append({
      op: "end",
      reason,
      lastIndex: Math.max(0, this.nextIndex - 1),
      retainUntil: this.clock() + (this.opts.retainAfterEndMs ?? 24 * 3600_000),
    }).entry;
    this.resolveEnded();
  }

  /** Ends the stream gracefully: the current encoder output is flushed into the log first. */
  async stop(): Promise<void> {
    if (this.state === "ended") return;
    this.stopping = true;
    const run = this.run;
    if (run && this.proxy?.active) {
      // Let FFmpeg finish the final partial segment when the publisher is still connected.
      await this.proxy.close();
      await Promise.race([run.proc.exited, new Promise((r) => setTimeout(r, 5000))]);
    }
    if (run) await this.enqueuePoll(run);
    await this.finish("stopped");
  }

  /** Releases DVR bytes and deletes the working directory (after archiving, if wanted). */
  async destroy(): Promise<void> {
    if (this.state !== "ended") await this.finish("stopped");
    await this.dvr.destroy();
    await rm(this.opts.dir, { recursive: true, force: true });
  }
}
