import { FrameReader, MAX_FRAME, type createDht } from "@teamshare/native-network";
import { decode, encode, negotiate, type Capabilities, type CborValue } from "@teamshare/protocol";
import { toHex } from "@teamshare/crypto";

export type Dht = ReturnType<typeof createDht>;
export type Socket = ReturnType<Dht["connect"]>;

export const WIRE_VERSION = 1;
export const WIRE_FEATURES = ["chunks", "reports", "assignments", "manifests", "trust"];
export const LOCAL_CAPS: Capabilities = {
  minVersion: WIRE_VERSION,
  maxVersion: WIRE_VERSION,
  features: WIRE_FEATURES,
};

const MAX_LIST = 100_000;
const MAX_TRUST = 64;

/** A peer's inventory claim as carried on the wire (the receiver assigns identity and freshness). */
export interface WireReport {
  region: string;
  reportedAt: number;
  allocationBytes: number;
  freeBytes: number;
  freeLiveBytes: number;
  accepting: boolean;
  holdings: { publication: string; chunks: number[] | "all" }[];
  releasing: string[];
}

export type WireMessage =
  | { t: "hello"; caps: Capabilities; region: string; role: "agent" | "publisher" }
  | { t: "get"; rid: number; id: Uint8Array }
  | { t: "data"; rid: number; data: Uint8Array | null }
  | { t: "report"; creator: Uint8Array; report: WireReport }
  | { t: "assignment"; bytes: Uint8Array }
  | { t: "manifest"; bytes: Uint8Array }
  | { t: "want"; hash: Uint8Array }
  | { t: "trust"; creator: Uint8Array; delegations: Uint8Array[]; revocations: Uint8Array[] };

export class WireError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WireError";
  }
}

type M = { [k: string]: CborValue };
const isMap = (v: unknown): v is M =>
  typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
const bytes = (v: unknown, len?: number): Uint8Array => {
  if (!(v instanceof Uint8Array) || (len !== undefined && v.length !== len))
    throw new WireError("bad bytes field");
  return v;
};
const uint = (v: unknown): number => {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new WireError("bad uint");
  return v;
};
const str = (v: unknown, max = 256): string => {
  if (typeof v !== "string" || v.length > max) throw new WireError("bad string");
  return v;
};
const list = <T>(v: unknown, max: number, f: (x: unknown) => T): T[] => {
  if (!Array.isArray(v) || v.length > max) throw new WireError("bad list");
  return v.map(f);
};

function reportToCbor(r: WireReport): CborValue {
  return {
    region: r.region,
    reportedAt: Math.floor(r.reportedAt),
    allocationBytes: r.allocationBytes,
    freeBytes: r.freeBytes,
    freeLiveBytes: r.freeLiveBytes,
    accepting: r.accepting,
    holdings: r.holdings.map((h) => ({ publication: h.publication, chunks: h.chunks })),
    releasing: r.releasing,
  };
}

function reportFromCbor(v: CborValue): WireReport {
  if (!isMap(v)) throw new WireError("report must be a map");
  if (typeof v.accepting !== "boolean") throw new WireError("bad accepting");
  return {
    region: str(v.region, 64),
    reportedAt: uint(v.reportedAt),
    allocationBytes: uint(v.allocationBytes),
    freeBytes: uint(v.freeBytes),
    freeLiveBytes: uint(v.freeLiveBytes),
    accepting: v.accepting,
    holdings: list(v.holdings, MAX_LIST, (h) => {
      if (!isMap(h)) throw new WireError("bad holding");
      const chunks = h.chunks === "all" ? "all" : list(h.chunks, 1_000_000, uint);
      return { publication: str(h.publication), chunks };
    }),
    releasing: list(v.releasing, MAX_LIST, (x) => str(x)),
  };
}

export function encodeMessage(m: WireMessage): Uint8Array {
  let v: CborValue;
  switch (m.t) {
    case "hello":
      v = {
        t: m.t,
        caps: {
          minVersion: m.caps.minVersion,
          maxVersion: m.caps.maxVersion,
          features: m.caps.features,
        },
        region: m.region,
        role: m.role,
      };
      break;
    case "report":
      v = { t: m.t, creator: m.creator, report: reportToCbor(m.report) };
      break;
    case "trust":
      v = { t: m.t, creator: m.creator, delegations: m.delegations, revocations: m.revocations };
      break;
    default:
      v = m as unknown as CborValue;
  }
  return encode(v);
}

/** Strict, bounded decoding of one wire message. Throws WireError on anything unexpected. */
export function decodeMessage(buf: Uint8Array): WireMessage {
  let v: CborValue;
  try {
    v = decode(buf, MAX_FRAME);
  } catch (e) {
    throw new WireError(`undecodable message: ${(e as Error).message}`);
  }
  if (!isMap(v)) throw new WireError("message must be a map");
  switch (v.t) {
    case "hello": {
      const c = v.caps;
      if (!isMap(c)) throw new WireError("bad caps");
      const role = v.role === "publisher" ? "publisher" : "agent";
      return {
        t: "hello",
        caps: {
          minVersion: uint(c.minVersion),
          maxVersion: uint(c.maxVersion),
          features: list(c.features, 64, (x) => str(x, 64)),
        },
        region: str(v.region, 64),
        role,
      };
    }
    case "get":
      return { t: "get", rid: uint(v.rid), id: bytes(v.id, 32) };
    case "data":
      return { t: "data", rid: uint(v.rid), data: v.data === null ? null : bytes(v.data) };
    case "report":
      return {
        t: "report",
        creator: bytes(v.creator, 32),
        report: reportFromCbor(v.report ?? null),
      };
    case "assignment":
      return { t: "assignment", bytes: bytes(v.bytes) };
    case "manifest":
      return { t: "manifest", bytes: bytes(v.bytes) };
    case "want":
      return { t: "want", hash: bytes(v.hash, 32) };
    case "trust":
      return {
        t: "trust",
        creator: bytes(v.creator, 32),
        delegations: list(v.delegations, MAX_TRUST, (x) => bytes(x)),
        revocations: list(v.revocations, MAX_TRUST, (x) => bytes(x)),
      };
    default:
      throw new WireError(`unknown message type ${String(v.t)}`);
  }
}

function frame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + payload.length);
  new DataView(out.buffer).setUint32(0, payload.length);
  out.set(payload, 4);
  return out;
}

export interface LinkOptions {
  role: "agent" | "publisher";
  region: string;
  requestTimeoutMs: number;
  /** Called for every message except hello/data; processed sequentially per link. */
  onMessage(link: PeerLink, msg: WireMessage): Promise<void> | void;
  onClose?(link: PeerLink): void;
  onError?(link: PeerLink, err: Error): void;
}

/**
 * One authenticated, encrypted HyperDHT (Noise) connection speaking the TeamShare peer protocol:
 * length-prefixed canonical CBOR frames, a hello with capability negotiation, request/response chunk
 * transfer and pushed control messages. The remote identity is the Noise static key, never a field.
 */
export class PeerLink {
  readonly remoteKey: string;
  remoteRole: "agent" | "publisher" | null = null;
  remoteRegion = "unknown";
  closed = false;
  private nextRid = 1;
  private pending = new Map<
    number,
    { resolve(v: Uint8Array | null): void; reject(e: Error): void; timer: NodeJS.Timeout }
  >();
  private queue: WireMessage[] = [];
  private draining = false;
  private readyResolve!: (ok: boolean) => void;
  /** Resolves true after a compatible hello, false if the link closes or negotiation fails. */
  readonly ready: Promise<boolean> = new Promise((r) => (this.readyResolve = r));

  constructor(
    private readonly socket: Socket,
    private readonly opts: LinkOptions,
  ) {
    this.remoteKey = toHex(socket.remotePublicKey);
    const reader = new FrameReader(socket);
    socket.on("error", (e: Error) => opts.onError?.(this, e));
    socket.on("close", () => this.shutdown());
    this.send({ t: "hello", caps: LOCAL_CAPS, region: opts.region, role: opts.role });
    void (async () => {
      for (;;) {
        const f = await reader.next();
        if (!f) break;
        let msg: WireMessage;
        try {
          msg = decodeMessage(f);
        } catch (e) {
          opts.onError?.(this, e as Error);
          this.close();
          break;
        }
        this.dispatch(msg);
      }
      this.shutdown();
    })();
  }

  private dispatch(msg: WireMessage): void {
    if (msg.t === "hello") {
      const n = negotiate(LOCAL_CAPS, msg.caps, WIRE_VERSION);
      if (!n.ok) {
        this.opts.onError?.(this, new WireError(`negotiation failed: ${n.reason}`));
        this.close();
        return;
      }
      this.remoteRole = msg.role;
      this.remoteRegion = msg.region;
      this.readyResolve(true);
      return;
    }
    if (this.remoteRole === null) {
      this.opts.onError?.(this, new WireError("message before hello"));
      this.close();
      return;
    }
    if (msg.t === "data") {
      const p = this.pending.get(msg.rid);
      if (!p) return;
      this.pending.delete(msg.rid);
      clearTimeout(p.timer);
      p.resolve(msg.data);
      return;
    }
    if (this.queue.length >= 256) {
      this.opts.onError?.(this, new WireError("peer exceeded inbound queue"));
      this.close();
      return;
    }
    this.queue.push(msg);
    void this.drain();
  }

  private async drain(): Promise<void> {
    if (this.draining) return;
    this.draining = true;
    try {
      for (let m = this.queue.shift(); m && !this.closed; m = this.queue.shift()) {
        try {
          await this.opts.onMessage(this, m);
        } catch (e) {
          this.opts.onError?.(this, e as Error);
        }
      }
    } finally {
      this.draining = false;
    }
  }

  send(msg: WireMessage): void {
    if (this.closed) return;
    const payload = encodeMessage(msg);
    if (payload.length > MAX_FRAME) throw new WireError("message too large");
    this.socket.write(frame(payload));
  }

  /** Requests a chunk by object id. Bytes are NOT verified here; callers must hash-check them. */
  request(id: Uint8Array): Promise<Uint8Array | null> {
    if (this.closed) return Promise.reject(new Error("link closed"));
    const rid = this.nextRid++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(rid);
        reject(new Error("request timeout"));
      }, this.opts.requestTimeoutMs);
      this.pending.set(rid, { resolve, reject, timer });
      this.send({ t: "get", rid, id });
    });
  }

  close(): void {
    if (!this.closed) this.socket.destroy();
    this.shutdown();
  }

  private shutdown(): void {
    if (this.closed) return;
    this.closed = true;
    this.readyResolve(false);
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error("link closed"));
    }
    this.pending.clear();
    this.queue = [];
    this.opts.onClose?.(this);
  }
}

/** Opens an outbound connection authenticated with `keyPair` to a pinned remote key. */
export function openSocket(
  dht: Dht,
  remote: Uint8Array,
  keyPair: { publicKey: Uint8Array; secretKey: Uint8Array },
  timeoutMs: number,
): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = dht.connect(remote, { keyPair });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("connect timeout"));
    }, timeoutMs);
    socket.on("error", (e: Error) => {
      clearTimeout(timer);
      reject(e);
    });
    socket.on("open", () => {
      clearTimeout(timer);
      if (toHex(socket.remotePublicKey) !== toHex(remote)) {
        socket.destroy();
        reject(new Error("remote key does not match pinned key"));
        return;
      }
      resolve(socket);
    });
  });
}
