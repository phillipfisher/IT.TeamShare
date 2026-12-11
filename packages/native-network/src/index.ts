import HyperDHT, { type DhtKeyPair, type DhtServer, type SecretStream } from "hyperdht";
import { equalBytes, hash, toHex } from "@teamshare/crypto";
import { encode } from "@teamshare/protocol";

export type Bootstrap = (string | { host: string; port: number })[];

/** A network is defined only by its bootstrap list; identities and object IDs never depend on it. */
export interface NetworkConfig {
  name: string;
  bootstrap: Bootstrap;
}

export const MAX_FRAME = 8 * 1024 * 1024;

/** Domain-separated discovery topic derived from the creator root public key. */
export function topicFor(creatorRoot: Uint8Array): Uint8Array {
  return hash(encode(["teamshare/topic/v1", creatorRoot]));
}

export function createDht(net: NetworkConfig, keyPair?: DhtKeyPair): HyperDHT {
  return new HyperDHT({ bootstrap: net.bootstrap, ...(keyPair ? { keyPair } : {}) });
}

function frame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + payload.length);
  new DataView(out.buffer).setUint32(0, payload.length);
  out.set(payload, 4);
  return out;
}

/** Reads length-prefixed frames from a stream; rejects frames above MAX_FRAME. */
export class FrameReader {
  private buf = new Uint8Array(0);
  private waiters: ((f: Uint8Array | null) => void)[] = [];
  private frames: Uint8Array[] = [];
  private ended = false;
  failed: Error | null = null;

  constructor(stream: SecretStream) {
    stream.on("data", (chunk: Uint8Array) => this.push(chunk));
    stream.on("end", () => this.finish());
    stream.on("close", () => this.finish());
    stream.on("error", () => this.finish());
  }

  private finish(): void {
    this.ended = true;
    for (const w of this.waiters.splice(0)) w(null);
  }

  private push(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    for (;;) {
      if (this.buf.length < 4) return;
      const len = new DataView(this.buf.buffer, this.buf.byteOffset).getUint32(0);
      if (len > MAX_FRAME) {
        this.failed = new Error("frame too large");
        this.finish();
        return;
      }
      if (this.buf.length < 4 + len) return;
      const f = this.buf.slice(4, 4 + len);
      this.buf = this.buf.slice(4 + len);
      const w = this.waiters.shift();
      if (w) w(f);
      else this.frames.push(f);
    }
  }

  next(): Promise<Uint8Array | null> {
    const f = this.frames.shift();
    if (f) return Promise.resolve(f);
    if (this.ended) return Promise.resolve(null);
    return new Promise((res) => this.waiters.push(res));
  }
}

export interface ChunkProvider {
  get(id: string): Promise<Uint8Array | null>;
}

export interface ServedStats {
  connections: number;
  requests: number;
  bytesServed: number;
}

/**
 * Native chunk server over an authenticated, encrypted Holepunch (Noise) connection. Requests are a 32-byte
 * object id; the response is one frame: 0x01 + bytes, or 0x00 when absent. `allow` restricts who may connect.
 */
export async function serveChunks(
  dht: HyperDHT,
  keyPair: DhtKeyPair,
  provider: ChunkProvider,
  allow?: (remotePublicKey: Uint8Array) => boolean,
): Promise<{ server: DhtServer; stats: ServedStats; close(): Promise<void> }> {
  const stats: ServedStats = { connections: 0, requests: 0, bytesServed: 0 };
  const server = dht.createServer({ firewall: (pk) => (allow ? !allow(pk) : false) });
  server.on("connection", (socket) => {
    stats.connections++;
    const reader = new FrameReader(socket);
    socket.on("error", () => undefined);
    void (async () => {
      for (;;) {
        const req = await reader.next();
        if (!req) break;
        if (req.length !== 32) {
          socket.destroy();
          break;
        }
        stats.requests++;
        const data = await provider.get(toHex(req));
        const body = data ? new Uint8Array([1, ...(data as Uint8Array)]) : new Uint8Array([0]);
        if (data) stats.bytesServed += data.length;
        socket.write(frame(body));
      }
    })();
  });
  await server.listen(keyPair);
  return { server, stats, close: () => server.close() };
}

export interface ChunkClient {
  fetch(id: Uint8Array): Promise<Uint8Array | null>;
  close(): void;
  remotePublicKey: Uint8Array;
}

/** Connects to a pinned server key and verifies every returned chunk against its object id. */
export function connectChunkClient(
  dht: HyperDHT,
  serverKey: Uint8Array,
  timeoutMs = 10_000,
): Promise<ChunkClient> {
  return new Promise((resolve, reject) => {
    const socket = dht.connect(serverKey);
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
      if (!equalBytes(socket.remotePublicKey, serverKey)) {
        socket.destroy();
        reject(new Error("remote key does not match pinned key"));
        return;
      }
      const reader = new FrameReader(socket);
      resolve({
        remotePublicKey: socket.remotePublicKey,
        close: () => socket.destroy(),
        async fetch(id) {
          socket.write(frame(id));
          const res = await reader.next();
          if (!res) throw new Error(reader.failed?.message ?? "connection closed");
          if (res[0] === 0) return null;
          const bytes = res.slice(1);
          if (!equalBytes(hash(bytes), id)) throw new Error("chunk failed hash verification");
          return bytes;
        },
      });
    });
  });
}

/** Announce on the creator topic and collect peers found by a lookup. */
export async function announce(
  dht: HyperDHT,
  creatorRoot: Uint8Array,
  keyPair: DhtKeyPair,
): Promise<void> {
  await dht.announce(topicFor(creatorRoot), keyPair).finished();
}

export async function discover(dht: HyperDHT, creatorRoot: Uint8Array): Promise<Uint8Array[]> {
  const found = new Map<string, Uint8Array>();
  for await (const r of dht.lookup(topicFor(creatorRoot))) {
    for (const p of r.peers) found.set(toHex(p.publicKey), p.publicKey);
  }
  return [...found.values()];
}

export { HyperDHT };
