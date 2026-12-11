import { createHash, randomFillSync, timingSafeEqual } from "node:crypto";
import { connect, createServer, type AddressInfo, type Server, type Socket } from "node:net";

/**
 * FFmpeg's RTMP listener accepts any stream name (it only logs a warning) and serves exactly one
 * connection, so it cannot check a stream key and must not be reachable by unauthenticated
 * clients. The proxy below (startRtmpAuthProxy) is the only externally reachable RTMP endpoint.
 */

const HANDSHAKE_BYTES = 1 + 1536 + 1536;
const MSG_SET_CHUNK_SIZE = 1;
const MSG_AMF0_COMMAND = 20;
const MSG_AMF3_COMMAND = 17;

type Amf = number | boolean | string | null | undefined | { [k: string]: Amf } | Amf[];

class AmfReader {
  constructor(
    private b: Buffer,
    public off = 0,
  ) {}

  private need(n: number): void {
    if (this.off + n > this.b.length) throw new Error("amf: truncated");
  }

  private str16(): string {
    this.need(2);
    const n = this.b.readUInt16BE(this.off);
    this.off += 2;
    this.need(n);
    const s = this.b.toString("utf8", this.off, this.off + n);
    this.off += n;
    return s;
  }

  private props(depth: number): { [k: string]: Amf } {
    const o: { [k: string]: Amf } = {};
    for (let i = 0; i < 256; i++) {
      const k = this.str16();
      this.need(1);
      if (k === "" && this.b[this.off] === 0x09) {
        this.off++;
        return o;
      }
      o[k] = this.value(depth + 1);
    }
    throw new Error("amf: too many properties");
  }

  value(depth = 0): Amf {
    if (depth > 8) throw new Error("amf: too deep");
    this.need(1);
    const t = this.b[this.off++] as number;
    switch (t) {
      case 0x00:
        this.need(8);
        this.off += 8;
        return this.b.readDoubleBE(this.off - 8);
      case 0x01:
        this.need(1);
        return this.b[this.off++] !== 0;
      case 0x02:
        return this.str16();
      case 0x03:
        return this.props(depth);
      case 0x05:
        return null;
      case 0x06:
        return undefined;
      case 0x08:
        this.need(4);
        this.off += 4;
        return this.props(depth);
      case 0x0a: {
        this.need(4);
        const n = this.b.readUInt32BE(this.off);
        this.off += 4;
        if (n > 256) throw new Error("amf: array too long");
        const out: Amf[] = [];
        for (let i = 0; i < n; i++) out.push(this.value(depth + 1));
        return out;
      }
      case 0x0c: {
        this.need(4);
        const n = this.b.readUInt32BE(this.off);
        this.off += 4;
        this.need(n);
        const s = this.b.toString("utf8", this.off, this.off + n);
        this.off += n;
        return s;
      }
      default:
        throw new Error(`amf: unsupported type ${t}`);
    }
  }
}

/** Decodes an AMF0 command message into its values (name, transaction id, object, args...). */
export function parseAmfCommand(payload: Buffer): Amf[] {
  const r = new AmfReader(payload);
  const out: Amf[] = [];
  while (r.off < payload.length && out.length < 8) out.push(r.value());
  return out;
}

interface ChunkStreamState {
  length: number;
  type: number;
  extended: boolean;
  parts: Buffer[];
  received: number;
}

export interface SnifferEvent {
  command: string;
  args: Amf[];
}

/**
 * Incremental parser of the client-to-server half of an RTMP connection. `push` returns the
 * byte ranges that are complete chunks (safe to forward) and the command messages they finish.
 */
export class RtmpClientSniffer {
  private buf = Buffer.alloc(0);
  private handshakeLeft = HANDSHAKE_BYTES;
  private chunkSize = 128;
  private streams = new Map<number, ChunkStreamState>();

  constructor(
    private readonly maxMessage = 64 * 1024,
    expectHandshake = true,
  ) {
    if (!expectHandshake) this.handshakeLeft = 0;
  }

  /** Bytes received but not yet part of a complete chunk. */
  remainder(): Buffer {
    const r = this.buf;
    this.buf = Buffer.alloc(0);
    return r;
  }

  push(data: Buffer): { chunks: { bytes: Buffer; command?: SnifferEvent }[] } {
    this.buf = Buffer.concat([this.buf, data]);
    const chunks: { bytes: Buffer; command?: SnifferEvent }[] = [];
    if (this.handshakeLeft > 0) {
      const n = Math.min(this.handshakeLeft, this.buf.length);
      if (this.handshakeLeft === HANDSHAKE_BYTES && n > 0 && this.buf[0] !== 3) {
        throw new Error("rtmp: unsupported handshake version");
      }
      chunks.push({ bytes: this.buf.subarray(0, n) });
      this.buf = this.buf.subarray(n);
      this.handshakeLeft -= n;
      if (this.handshakeLeft > 0) return { chunks };
    }
    for (;;) {
      const r = this.parseChunk();
      if (!r) break;
      chunks.push(r);
    }
    return { chunks };
  }

  private parseChunk(): { bytes: Buffer; command?: SnifferEvent } | null {
    const b = this.buf;
    if (b.length < 1) return null;
    const fmt = (b[0] as number) >> 6;
    let csid = (b[0] as number) & 0x3f;
    let off = 1;
    if (csid === 0) {
      if (b.length < 2) return null;
      csid = 64 + (b[1] as number);
      off = 2;
    } else if (csid === 1) {
      if (b.length < 3) return null;
      csid = 64 + (b[1] as number) + (b[2] as number) * 256;
      off = 3;
    }
    const headerLen = [11, 7, 3, 0][fmt] as number;
    if (b.length < off + headerLen) return null;
    let st = this.streams.get(csid);
    if (!st) {
      if (fmt !== 0) throw new Error("rtmp: chunk stream without a type-0 header");
      st = { length: 0, type: 0, extended: false, parts: [], received: 0 };
    }
    let ts = 0;
    if (fmt <= 2) ts = b.readUIntBE(off, 3);
    if (fmt <= 1) {
      if (st.received !== 0) throw new Error("rtmp: new message header mid-message");
      st.length = b.readUIntBE(off + 3, 3);
      st.type = b[off + 6] as number;
    }
    off += headerLen;
    if (fmt <= 2) st.extended = ts === 0xffffff;
    if (st.extended) {
      if (b.length < off + 4) return null;
      off += 4;
    }
    if (st.length > this.maxMessage) throw new Error("rtmp: message too large before publish");
    const take = Math.min(this.chunkSize, st.length - st.received);
    if (b.length < off + take) return null;
    const payload = b.subarray(off, off + take);
    const bytes = b.subarray(0, off + take);
    this.buf = b.subarray(off + take);
    this.streams.set(csid, st);
    st.parts.push(payload);
    st.received += take;
    if (st.received < st.length) return { bytes };
    const msg = Buffer.concat(st.parts);
    st.parts = [];
    st.received = 0;
    if (st.type === MSG_SET_CHUNK_SIZE && msg.length >= 4) {
      const size = msg.readUInt32BE(0) & 0x7fffffff;
      if (size < 1 || size > 0xffffff) throw new Error("rtmp: bad chunk size");
      this.chunkSize = size;
    }
    if (st.type === MSG_AMF0_COMMAND || st.type === MSG_AMF3_COMMAND) {
      const body = st.type === MSG_AMF3_COMMAND ? msg.subarray(1) : msg;
      const values = parseAmfCommand(body);
      if (typeof values[0] === "string") {
        return { bytes, command: { command: values[0], args: values.slice(1) } };
      }
    }
    return { bytes };
  }
}

const digest = (s: string): Buffer => createHash("sha256").update(s, "utf8").digest();

/** Constant-time comparison that does not leak the key length. */
export function streamKeyMatches(candidate: string, key: string): boolean {
  return timingSafeEqual(digest(candidate), digest(key));
}

function amf0(values: Amf[]): Buffer {
  const parts: Buffer[] = [];
  const str16 = (s: string): void => {
    const b = Buffer.from(s, "utf8");
    const h = Buffer.alloc(2);
    h.writeUInt16BE(b.length);
    parts.push(h, b);
  };
  const value = (v: Amf): void => {
    if (typeof v === "number") {
      const b = Buffer.alloc(9);
      b[0] = 0x00;
      b.writeDoubleBE(v, 1);
      parts.push(b);
    } else if (typeof v === "boolean") parts.push(Buffer.from([0x01, v ? 1 : 0]));
    else if (typeof v === "string") {
      parts.push(Buffer.from([0x02]));
      str16(v);
    } else if (v === null) parts.push(Buffer.from([0x05]));
    else if (v === undefined) parts.push(Buffer.from([0x06]));
    else if (Array.isArray(v)) throw new Error("amf: arrays are not encoded");
    else {
      parts.push(Buffer.from([0x03]));
      for (const [k, x] of Object.entries(v)) {
        str16(k);
        value(x);
      }
      parts.push(Buffer.from([0x00, 0x00, 0x09]));
    }
  };
  for (const v of values) value(v);
  return Buffer.concat(parts);
}

/** One RTMP message as type-0 + type-3 chunks with the default 128-byte chunk size. */
function rtmpMessage(csid: number, type: number, streamId: number, payload: Buffer): Buffer {
  const out: Buffer[] = [];
  const h = Buffer.alloc(12);
  h[0] = csid & 0x3f;
  h.writeUIntBE(0, 1, 3);
  h.writeUIntBE(payload.length, 4, 3);
  h[7] = type;
  h.writeUInt32LE(streamId, 8);
  out.push(h);
  for (let off = 0; off < payload.length; off += 128) {
    if (off > 0) out.push(Buffer.from([0xc0 | (csid & 0x3f)]));
    out.push(payload.subarray(off, off + 128));
  }
  return Buffer.concat(out);
}

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};

export interface RtmpAuthProxyOptions {
  host?: string;
  port?: number;
  streamKey: string;
  /** Required RTMP application name (OBS "Server" path), default "live". */
  app?: string;
  /** Loopback address of the current FFmpeg listener, or null while it is restarting. */
  upstream: () => { host: string; port: number } | null;
  /** Time allowed from TCP accept to a valid publish command. */
  authTimeoutMs?: number;
  /** Disconnect a publisher that sends nothing for this long (stalled encoder). */
  idleTimeoutMs?: number;
  /** Upstream connect retry window while FFmpeg (re)starts listening. */
  upstreamWaitMs?: number;
  /** Concurrent unauthenticated connections allowed (default 8). */
  maxPending?: number;
  onPublish?: () => void;
  onDisconnect?: () => void;
  onReject?: (reason: string) => void;
}

export interface RtmpAuthProxy {
  port: number;
  url: string;
  readonly active: boolean;
  stats: { accepted: number; rejected: number; bytesIn: number };
  close(): Promise<void>;
}

function connectWithRetry(
  target: () => { host: string; port: number } | null,
  waitMs: number,
): Promise<Socket> {
  const deadline = Date.now() + waitMs;
  return new Promise((resolve, reject) => {
    const attempt = (): void => {
      const t = target();
      const retry = (err: Error): void => {
        if (Date.now() > deadline) reject(err);
        else setTimeout(attempt, 100);
      };
      if (!t) return retry(new Error("ingest listener unavailable"));
      const s = connect({ host: t.host, port: t.port });
      s.once("connect", () => {
        s.removeAllListeners("error");
        resolve(s);
      });
      s.once("error", (e) => {
        s.destroy();
        retry(e);
      });
    };
    attempt();
  });
}

/**
 * Authenticating RTMP front end. FFmpeg's RTMP listener accepts any stream name and serves a
 * single connection, so it must never see an unauthenticated client. The proxy therefore
 * terminates the RTMP handshake and the pre-publish commands itself (connect, releaseStream,
 * FCPublish, createStream), answers them, and validates the "publish" stream name against the
 * secret key in constant time. Only then does it connect to the loopback FFmpeg listener,
 * perform its own handshake, replay the client's recorded command chunks verbatim (so FFmpeg's
 * chunk-stream state matches the client's), discard FFmpeg's replies (the client has already
 * been answered) and switch to raw forwarding of the media.
 */
export async function startRtmpAuthProxy(opts: RtmpAuthProxyOptions): Promise<RtmpAuthProxy> {
  const app = opts.app ?? "live";
  const stats = { accepted: 0, rejected: 0, bytesIn: 0 };
  let active: Socket | null = null;
  let pendingCount = 0;
  const sockets = new Set<Socket>();

  const handle = (client: Socket): void => {
    sockets.add(client);
    client.setNoDelay(true);
    let rejected = false;
    let counted = true;
    pendingCount++;
    const unpend = (): void => {
      if (counted) pendingCount--;
      counted = false;
    };
    const reject = (reason: string): void => {
      if (rejected) return;
      rejected = true;
      stats.rejected++;
      opts.onReject?.(reason);
      client.destroy();
    };
    client.on("close", () => {
      sockets.delete(client);
      unpend();
    });
    client.on("error", () => client.destroy());
    if (active) return reject("another publisher is active");
    if (pendingCount > (opts.maxPending ?? 8)) return reject("too many pending connections");

    let phase: "c0c1" | "c2" | "commands" | "connecting" | "forwarding" = "c0c1";
    let buf = Buffer.alloc(0);
    let c1: Buffer | null = null;
    const sniffer = new RtmpClientSniffer(64 * 1024, false);
    const transcript: Buffer[] = [];
    const queued: Buffer[] = [];
    let preBytes = 0;
    let appOk = false;
    let upstream: Socket | null = null;
    const authTimer = setTimeout(
      () => reject("authentication timeout"),
      opts.authTimeoutMs ?? 10_000,
    );

    const reply = (csid: number, type: number, streamId: number, payload: Buffer): void => {
      client.write(rtmpMessage(csid, type, streamId, payload));
    };
    const result = (txn: Amf, ...rest: Amf[]): void =>
      reply(3, MSG_AMF0_COMMAND, 0, amf0(["_result", txn ?? 0, ...rest]));

    const startUpstream = (): void => {
      phase = "connecting";
      clearTimeout(authTimer);
      connectWithRetry(opts.upstream, opts.upstreamWaitMs ?? 5_000).then(
        (s) => {
          if (client.destroyed) {
            s.destroy();
            return;
          }
          upstream = s;
          s.setNoDelay(true);
          s.on("error", () => client.destroy());
          s.on("close", () => client.destroy());
          let hs = Buffer.alloc(0);
          const c1u = Buffer.alloc(1536);
          randomFillSync(c1u, 8);
          s.write(Buffer.concat([Buffer.from([3]), c1u]));
          const onHandshake = (d: Buffer): void => {
            hs = Buffer.concat([hs, d]);
            if (hs.length < HANDSHAKE_BYTES) return;
            s.off("data", onHandshake);
            // Echo FFmpeg's S1 as C2, then replay the recorded client chunks and the media.
            s.write(hs.subarray(1, 1537));
            for (const b of transcript.splice(0)) s.write(b);
            for (const b of queued.splice(0)) s.write(b);
            phase = "forwarding";
            // Replies from FFmpeg were already answered by the proxy; keep draining them.
            s.on("data", () => undefined);
          };
          s.on("data", onHandshake);
        },
        () => reject("ingest listener unavailable"),
      );
    };

    const handleCommands = (data: Buffer): void => {
      let parsed;
      try {
        parsed = sniffer.push(data);
      } catch (e) {
        return reject((e as Error).message);
      }
      for (const c of parsed.chunks) {
        transcript.push(Buffer.from(c.bytes));
        const cmd = c.command;
        if (!cmd) continue;
        const txn = cmd.args[0];
        switch (cmd.command) {
          case "connect": {
            const obj = cmd.args[1];
            const a =
              obj && typeof obj === "object" && !Array.isArray(obj) ? obj["app"] : undefined;
            appOk = typeof a === "string" && a.replace(/\/+$/, "") === app;
            if (!appOk) return reject("unknown application");
            reply(2, 5, 0, u32(2_500_000));
            reply(2, 6, 0, Buffer.concat([u32(2_500_000), Buffer.from([2])]));
            result(
              txn,
              { fmsVer: "FMS/3,0,1,123", capabilities: 31 },
              {
                level: "status",
                code: "NetConnection.Connect.Success",
                description: "Connection succeeded.",
                objectEncoding: 0,
              },
            );
            break;
          }
          case "createStream":
            if (!appOk) return reject("createStream before connect");
            result(txn, null, 1);
            break;
          case "publish": {
            const name = cmd.args[2];
            if (!appOk || typeof name !== "string" || !streamKeyMatches(name, opts.streamKey)) {
              return reject("invalid stream key");
            }
            if (active) return reject("another publisher is active");
            active = client;
            unpend();
            stats.accepted++;
            // StreamBegin, then NetStream.Publish.Start (the key is never echoed back).
            reply(2, 4, 0, Buffer.from([0, 0, 0, 0, 0, 1]));
            reply(
              5,
              MSG_AMF0_COMMAND,
              1,
              amf0([
                "onStatus",
                0,
                null,
                { level: "status", code: "NetStream.Publish.Start", description: "Publishing" },
              ]),
            );
            const tail = sniffer.remainder();
            if (tail.length) queued.push(tail);
            const rest = parsed.chunks.slice(parsed.chunks.indexOf(c) + 1);
            for (const r of rest) queued.push(Buffer.from(r.bytes));
            startUpstream();
            opts.onPublish?.();
            return;
          }
          default:
            // releaseStream, FCPublish and other pre-publish calls get an empty result.
            if (typeof txn === "number" && txn > 0) result(txn, null);
        }
      }
    };

    const onData = (data: Buffer): void => {
      stats.bytesIn += data.length;
      if (phase === "forwarding" && upstream) {
        upstream.write(data);
        return;
      }
      if (phase === "connecting") {
        queued.push(data);
        return;
      }
      preBytes += data.length;
      if (preBytes > 256 * 1024) return reject("too much data before publish");
      buf = Buffer.concat([buf, data]);
      if (phase === "c0c1") {
        if (buf.length < 1537) return;
        if (buf[0] !== 3) return reject("unsupported RTMP version");
        c1 = buf.subarray(1, 1537);
        const s1 = Buffer.alloc(1536);
        randomFillSync(s1, 8);
        client.write(Buffer.concat([Buffer.from([3]), s1, c1]));
        buf = buf.subarray(1537);
        phase = "c2";
      }
      if (phase === "c2") {
        if (buf.length < 1536) return;
        buf = buf.subarray(1536);
        phase = "commands";
      }
      if (phase === "commands" && buf.length) {
        const b = buf;
        buf = Buffer.alloc(0);
        handleCommands(b);
      }
    };
    client.on("data", onData);
    client.setTimeout(opts.idleTimeoutMs ?? 10_000, () => client.destroy());
    client.on("close", () => {
      clearTimeout(authTimer);
      (upstream as Socket | null)?.end();
      if (active === client) {
        active = null;
        opts.onDisconnect?.();
      }
    });
  };

  const server: Server = createServer(handle);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 0, opts.host ?? "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  const host = addr.family === "IPv6" ? `[${addr.address}]` : addr.address;
  return {
    port: addr.port,
    url: `rtmp://${host}:${addr.port}/${app}`,
    get active() {
      return active !== null;
    },
    stats,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}
