import { createHash, createHmac, randomBytes } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import { isIP } from "node:net";

/**
 * Minimal STUN/TURN (RFC 5389/5766) UDP client. Used for TURN health probes and for the relay's
 * real-socket tests; it is not a full ICE agent.
 */
export const STUN = {
  BINDING: 0x001,
  ALLOCATE: 0x003,
  REFRESH: 0x004,
  SEND: 0x006,
  DATA: 0x007,
  CREATE_PERMISSION: 0x008,
  CHANNEL_BIND: 0x009,
  REQUEST: 0,
  INDICATION: 1,
  SUCCESS: 2,
  ERROR: 3,
} as const;

export const ATTR = {
  USERNAME: 0x0006,
  MESSAGE_INTEGRITY: 0x0008,
  ERROR_CODE: 0x0009,
  CHANNEL_NUMBER: 0x000c,
  LIFETIME: 0x000d,
  XOR_PEER_ADDRESS: 0x0012,
  DATA: 0x0013,
  REALM: 0x0014,
  NONCE: 0x0015,
  XOR_RELAYED_ADDRESS: 0x0016,
  REQUESTED_TRANSPORT: 0x0019,
  XOR_MAPPED_ADDRESS: 0x0020,
} as const;

const COOKIE = 0x2112a442;

export interface StunAttr {
  type: number;
  value: Buffer;
}

export interface StunMessage {
  method: number;
  cls: number;
  txId: Buffer;
  attrs: StunAttr[];
}

type AttrSource = StunAttr[] | ((txId: Buffer) => StunAttr[]);

export interface HostPort {
  address: string;
  port: number;
}

const pad4 = (n: number): number => (4 - (n % 4)) % 4;

function messageType(method: number, cls: number): number {
  return (
    ((method & 0x0f80) << 2) |
    ((method & 0x0070) << 1) |
    (method & 0x000f) |
    ((cls & 2) << 7) |
    ((cls & 1) << 4)
  );
}

function encodeAttrs(attrs: StunAttr[]): Buffer {
  const parts: Buffer[] = [];
  for (const a of attrs) {
    const h = Buffer.alloc(4);
    h.writeUInt16BE(a.type, 0);
    h.writeUInt16BE(a.value.length, 2);
    parts.push(h, a.value, Buffer.alloc(pad4(a.value.length)));
  }
  return Buffer.concat(parts);
}

export function encodeStun(m: StunMessage, integrityKey?: Buffer): Buffer {
  const body = encodeAttrs(m.attrs);
  const header = Buffer.alloc(20);
  header.writeUInt16BE(messageType(m.method, m.cls), 0);
  header.writeUInt32BE(COOKIE, 4);
  m.txId.copy(header, 8);
  if (!integrityKey) {
    header.writeUInt16BE(body.length, 2);
    return Buffer.concat([header, body]);
  }
  header.writeUInt16BE(body.length + 24, 2);
  const mac = createHmac("sha1", integrityKey)
    .update(Buffer.concat([header, body]))
    .digest();
  return Buffer.concat([header, body, encodeAttrs([{ type: ATTR.MESSAGE_INTEGRITY, value: mac }])]);
}

export function decodeStun(buf: Buffer): StunMessage | null {
  if (buf.length < 20 || (buf[0] as number) & 0xc0) return null;
  if (buf.readUInt32BE(4) !== COOKIE) return null;
  const t = buf.readUInt16BE(0);
  const len = buf.readUInt16BE(2);
  if (len + 20 > buf.length) return null;
  const method = ((t & 0x3e00) >> 2) | ((t & 0x00e0) >> 1) | (t & 0x000f);
  const cls = ((t & 0x0100) >> 7) | ((t & 0x0010) >> 4);
  const attrs: StunAttr[] = [];
  let off = 20;
  while (off + 4 <= 20 + len) {
    const type = buf.readUInt16BE(off);
    const l = buf.readUInt16BE(off + 2);
    if (off + 4 + l > buf.length) return null;
    attrs.push({ type, value: buf.subarray(off + 4, off + 4 + l) });
    off += 4 + l + pad4(l);
  }
  return { method, cls, txId: buf.subarray(8, 20), attrs };
}

export function encodeXorAddress(a: HostPort, txId: Buffer): Buffer {
  const fam = isIP(a.address);
  if (fam === 0) throw new Error("address must be an IP literal");
  const out = Buffer.alloc(fam === 4 ? 8 : 20);
  out[1] = fam === 4 ? 1 : 2;
  out.writeUInt16BE(a.port ^ (COOKIE >>> 16), 2);
  const key = Buffer.alloc(16);
  key.writeUInt32BE(COOKIE, 0);
  txId.copy(key, 4);
  if (fam === 4) {
    a.address.split(".").forEach((p, i) => (out[4 + i] = Number(p) ^ (key[i] as number)));
  } else {
    const groups = expandV6(a.address);
    groups.forEach((g, i) => out.writeUInt16BE(g ^ key.readUInt16BE(i * 2), 4 + i * 2));
  }
  return out;
}

function expandV6(raw: string): number[] {
  let ip = raw;
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number) as [number, number, number, number];
    ip = ip.slice(0, v4.index) + `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = "", tail] = ip.split("::");
  const h = head ? head.split(":").map((x) => parseInt(x, 16)) : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":").map((x) => parseInt(x, 16)) : [];
  return [...h, ...new Array<number>(8 - h.length - t.length).fill(0), ...t];
}

export function decodeXorAddress(v: Buffer, txId: Buffer): HostPort {
  const port = v.readUInt16BE(2) ^ (COOKIE >>> 16);
  const key = Buffer.alloc(16);
  key.writeUInt32BE(COOKIE, 0);
  txId.copy(key, 4);
  if (v[1] === 1) {
    const parts = [0, 1, 2, 3].map((i) => (v[4 + i] as number) ^ (key[i] as number));
    return { address: parts.join("."), port };
  }
  const groups: string[] = [];
  for (let i = 0; i < 8; i++)
    groups.push((v.readUInt16BE(4 + i * 2) ^ key.readUInt16BE(i * 2)).toString(16));
  return { address: groups.join(":"), port };
}

export class TurnError extends Error {
  constructor(
    readonly code: number,
    reason: string,
  ) {
    super(`TURN error ${code}: ${reason}`);
  }
}

const attr = (m: StunMessage, type: number): Buffer | undefined =>
  m.attrs.find((a) => a.type === type)?.value;

export function errorOf(m: StunMessage): TurnError | null {
  const v = attr(m, ATTR.ERROR_CODE);
  if (!v || v.length < 4) return null;
  return new TurnError((v[2] as number) * 100 + (v[3] as number), v.subarray(4).toString("utf8"));
}

export interface TurnClientOptions {
  server: HostPort;
  username?: string;
  password?: string;
  /** Local bind address (default 127.0.0.1 for loopback servers, otherwise 0.0.0.0). */
  bindAddress?: string;
  timeoutMs?: number;
}

/** One UDP socket = one TURN 5-tuple = at most one allocation. */
export class TurnClient {
  private readonly socket: Socket;
  private readonly pending = new Map<
    string,
    { resolve: (m: StunMessage) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }
  >();
  private realm: string | null = null;
  private nonce: string | null = null;
  private readonly dataHandlers: ((from: HostPort, data: Buffer) => void)[] = [];
  private ready: Promise<void>;

  constructor(private readonly opts: TurnClientOptions) {
    const fam = isIP(opts.server.address) === 6 ? "udp6" : "udp4";
    this.socket = createSocket(fam);
    this.socket.on("message", (buf) => this.onMessage(buf));
    this.socket.on("error", () => undefined);
    const bind =
      opts.bindAddress ??
      (opts.server.address.startsWith("127.") ? "127.0.0.1" : fam === "udp6" ? "::" : "0.0.0.0");
    this.ready = new Promise((res) => this.socket.bind(0, bind, () => res()));
  }

  get localPort(): number {
    return this.socket.address().port;
  }

  onData(cb: (from: HostPort, data: Buffer) => void): void {
    this.dataHandlers.push(cb);
  }

  private onMessage(buf: Buffer): void {
    const m = decodeStun(buf);
    if (!m) return;
    if (m.cls === STUN.INDICATION && m.method === STUN.DATA) {
      const peer = attr(m, ATTR.XOR_PEER_ADDRESS);
      const data = attr(m, ATTR.DATA);
      if (peer && data) {
        const from = decodeXorAddress(peer, m.txId);
        for (const h of this.dataHandlers) h(from, Buffer.from(data));
      }
      return;
    }
    const key = m.txId.toString("hex");
    const p = this.pending.get(key);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(key);
    p.resolve(m);
  }

  private key(): Buffer | undefined {
    if (!this.opts.username || this.opts.password === undefined || this.realm === null)
      return undefined;
    return createHash("md5")
      .update(`${this.opts.username}:${this.realm}:${this.opts.password}`)
      .digest();
  }

  private authAttrs(): StunAttr[] {
    if (!this.opts.username || this.realm === null || this.nonce === null) return [];
    return [
      { type: ATTR.USERNAME, value: Buffer.from(this.opts.username, "utf8") },
      { type: ATTR.REALM, value: Buffer.from(this.realm, "utf8") },
      { type: ATTR.NONCE, value: Buffer.from(this.nonce, "utf8") },
    ];
  }

  private async transact(method: number, attrs: AttrSource, auth: boolean): Promise<StunMessage> {
    await this.ready;
    const txId = randomBytes(12);
    const base = typeof attrs === "function" ? attrs(txId) : attrs;
    const msg: StunMessage = {
      method,
      cls: STUN.REQUEST,
      txId,
      attrs: auth ? [...base, ...this.authAttrs()] : base,
    };
    const buf = encodeStun(msg, auth ? this.key() : undefined);
    const timeout = this.opts.timeoutMs ?? 3000;
    return new Promise((resolve, reject) => {
      const key = txId.toString("hex");
      let tries = 0;
      const send = (): void => {
        this.socket.send(buf, this.opts.server.port, this.opts.server.address);
      };
      const timer = setInterval(() => {
        if (++tries >= 3) {
          clearInterval(timer);
          this.pending.delete(key);
          reject(new TurnError(0, "timeout"));
        } else send();
      }, timeout / 3);
      this.pending.set(key, { resolve, reject, timer });
      send();
    });
  }

  /** Sends an authenticated request, performing the 401/438 realm+nonce dance as needed. */
  private async request(method: number, attrs: AttrSource): Promise<StunMessage> {
    for (let i = 0; i < 3; i++) {
      const res = await this.transact(method, attrs, this.realm !== null);
      if (res.cls === STUN.SUCCESS) return res;
      const err = errorOf(res) ?? new TurnError(0, "malformed error");
      const realm = attr(res, ATTR.REALM);
      const nonce = attr(res, ATTR.NONCE);
      const retryable =
        (err.code === 438 || (err.code === 401 && this.realm === null)) &&
        realm !== undefined &&
        nonce !== undefined &&
        this.opts.username !== undefined;
      if (!retryable) throw err;
      this.realm = realm.toString("utf8");
      this.nonce = nonce.toString("utf8");
    }
    throw new TurnError(0, "authentication loop");
  }

  /** Unauthenticated STUN Binding; returns the server-reflexive address. */
  async binding(): Promise<HostPort> {
    const res = await this.transact(STUN.BINDING, [], false);
    const v = attr(res, ATTR.XOR_MAPPED_ADDRESS);
    if (res.cls !== STUN.SUCCESS || !v) throw errorOf(res) ?? new TurnError(0, "bad binding");
    return decodeXorAddress(v, res.txId);
  }

  async allocate(lifetimeSec?: number): Promise<{ relayed: HostPort; lifetime: number }> {
    const attrs: StunAttr[] = [
      { type: ATTR.REQUESTED_TRANSPORT, value: Buffer.from([17, 0, 0, 0]) },
    ];
    if (lifetimeSec !== undefined) {
      const v = Buffer.alloc(4);
      v.writeUInt32BE(lifetimeSec);
      attrs.push({ type: ATTR.LIFETIME, value: v });
    }
    const res = await this.request(STUN.ALLOCATE, attrs);
    const relayed = attr(res, ATTR.XOR_RELAYED_ADDRESS);
    const life = attr(res, ATTR.LIFETIME);
    if (!relayed) throw new TurnError(0, "no relayed address");
    return { relayed: decodeXorAddress(relayed, res.txId), lifetime: life?.readUInt32BE(0) ?? 0 };
  }

  async refresh(lifetimeSec: number): Promise<number> {
    const v = Buffer.alloc(4);
    v.writeUInt32BE(lifetimeSec);
    const res = await this.request(STUN.REFRESH, [{ type: ATTR.LIFETIME, value: v }]);
    return attr(res, ATTR.LIFETIME)?.readUInt32BE(0) ?? 0;
  }

  async createPermission(peers: string[]): Promise<void> {
    await this.request(STUN.CREATE_PERMISSION, (txId) =>
      peers.map((p) => ({
        type: ATTR.XOR_PEER_ADDRESS,
        value: encodeXorAddress({ address: p, port: 0 }, txId),
      })),
    );
  }

  async channelBind(peer: HostPort, channel: number): Promise<void> {
    const ch = Buffer.alloc(4);
    ch.writeUInt16BE(channel, 0);
    await this.request(STUN.CHANNEL_BIND, (txId) => [
      { type: ATTR.CHANNEL_NUMBER, value: ch },
      { type: ATTR.XOR_PEER_ADDRESS, value: encodeXorAddress(peer, txId) },
    ]);
  }

  /** Send indication (unauthenticated by design; bound to this 5-tuple's allocation). */
  async send(peer: HostPort, data: Buffer): Promise<void> {
    await this.ready;
    const txId = randomBytes(12);
    const buf = encodeStun({
      method: STUN.SEND,
      cls: STUN.INDICATION,
      txId,
      attrs: [
        { type: ATTR.XOR_PEER_ADDRESS, value: encodeXorAddress(peer, txId) },
        { type: ATTR.DATA, value: data },
      ],
    });
    await new Promise<void>((res, rej) =>
      this.socket.send(buf, this.opts.server.port, this.opts.server.address, (e) =>
        e ? rej(e) : res(),
      ),
    );
  }

  close(): void {
    for (const p of this.pending.values()) {
      clearInterval(p.timer);
      p.reject(new TurnError(0, "closed"));
    }
    this.pending.clear();
    try {
      this.socket.close();
    } catch {
      // already closed
    }
  }
}
