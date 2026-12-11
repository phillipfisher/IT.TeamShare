import type { AgentPeer } from "./index.js";
import { decryptChunk, findFile, hash32, plainChunkLength, type Manifest } from "./manifest.js";

const hex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

interface PeerScore {
  inflight: number;
  /** EWMA of milliseconds per KiB, including latency. */
  msPerKiB: number;
  successes: number;
  failures: number;
}

export interface PoolOptions {
  /** Optional creator-configured HTTPS fallback; ignored unless `fallbackEnabled`. */
  fallbackUrl?: (objHex: string) => string;
  fallbackEnabled?: boolean;
  requestTimeoutMs?: number;
  maxInflightPerPeer?: number;
}

export interface PoolReport {
  rejectedChunks: number;
  failedRequests: number;
  fallbackChunks: number;
  perPeer: Record<string, number>;
}

export class ChunkUnavailableError extends Error {}

/**
 * Chooses Agents adaptively by measured throughput, in-flight load and reliability; peers that
 * serve bytes that fail verification are excluded for the lifetime of the pool.
 */
export class PeerPool {
  readonly report: PoolReport = {
    rejectedChunks: 0,
    failedRequests: 0,
    fallbackChunks: 0,
    perPeer: {},
  };
  private scores = new Map<AgentPeer, PeerScore>();
  private banned = new Set<AgentPeer>();

  constructor(
    private peers: AgentPeer[],
    private readonly opts: PoolOptions = {},
  ) {}

  add(peer: AgentPeer): void {
    if (!this.peers.includes(peer)) this.peers.push(peer);
  }

  get available(): number {
    return this.peers.filter((p) => p.open && !this.banned.has(p)).length;
  }

  private score(p: AgentPeer): PeerScore {
    let s = this.scores.get(p);
    if (!s) {
      s = { inflight: 0, msPerKiB: 1, successes: 0, failures: 0 };
      this.scores.set(p, s);
    }
    return s;
  }

  private pick(tried: Set<AgentPeer>): AgentPeer | undefined {
    const max = this.opts.maxInflightPerPeer ?? 4;
    let best: AgentPeer | undefined;
    let bestCost = Infinity;
    for (const p of this.peers) {
      if (!p.open || this.banned.has(p) || tried.has(p)) continue;
      const s = this.score(p);
      const reliability = (s.successes + 1) / (s.successes + s.failures + 1);
      const cost = ((s.inflight + 1) * s.msPerKiB) / reliability + (s.inflight >= max ? 1e6 : 0);
      if (cost < bestCost) {
        bestCost = cost;
        best = p;
      }
    }
    return best;
  }

  /** Returns bytes whose BLAKE2b-256 equals `expectedHex`, or throws ChunkUnavailableError. */
  get(
    expectedHex: string,
    limit: number,
    signal?: AbortSignal,
    timeoutMs?: number,
  ): Promise<Uint8Array> {
    return this.getWith(
      expectedHex,
      limit,
      (b) => hex(hash32(b)) === expectedHex,
      signal,
      timeoutMs,
    );
  }

  /**
   * Like `get` for ids that are not content hashes (e.g. signed live log slots): `accept` must
   * verify the bytes (signature check); peers serving bytes that fail it are excluded.
   */
  async getWith(
    expectedHex: string,
    limit: number,
    accept: (bytes: Uint8Array) => boolean,
    signal?: AbortSignal,
    timeoutMs?: number,
  ): Promise<Uint8Array> {
    const tried = new Set<AgentPeer>();
    for (;;) {
      if (signal?.aborted) throw new Error("aborted");
      const peer = this.pick(tried);
      if (!peer) break;
      tried.add(peer);
      const s = this.score(peer);
      s.inflight++;
      const start = performance.now();
      try {
        const bytes = await peer.request(
          expectedHex,
          limit,
          timeoutMs ?? this.opts.requestTimeoutMs ?? 15_000,
          signal,
        );
        if (!bytes) {
          s.failures++;
          continue;
        }
        if (!accept(bytes)) {
          this.report.rejectedChunks++;
          this.banned.add(peer);
          continue;
        }
        const ms = performance.now() - start;
        s.msPerKiB = 0.7 * s.msPerKiB + 0.3 * (ms / Math.max(1, bytes.length / 1024));
        s.successes++;
        this.report.perPeer[peer.agentKey] =
          (this.report.perPeer[peer.agentKey] ?? 0) + bytes.length;
        return bytes;
      } catch (e) {
        if (signal?.aborted) throw e;
        s.failures++;
        this.report.failedRequests++;
      } finally {
        s.inflight--;
      }
    }
    if (this.opts.fallbackEnabled && this.opts.fallbackUrl) {
      const res = await fetch(this.opts.fallbackUrl(expectedHex), signal ? { signal } : {});
      if (res.ok) {
        const bytes = new Uint8Array(await res.arrayBuffer());
        if (bytes.length <= limit && accept(bytes)) {
          this.report.fallbackChunks++;
          return bytes;
        }
        this.report.rejectedChunks++;
      }
    }
    throw new ChunkUnavailableError(`chunk ${expectedHex.slice(0, 12)} unavailable from all peers`);
  }
}

export interface FileFetchOptions {
  key?: Uint8Array;
  parallel?: number;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Skip chunks already held (resume); indexes are relative to the file. */
  skip?: (j: number) => boolean;
  onProgress?: (doneBytes: number, totalBytes: number) => void;
  /**
   * Streaming mode: verified plaintext chunks are delivered in order and not retained, so memory
   * is bounded by `parallel` chunks. The returned promise then resolves to null.
   */
  onChunk?: (plain: Uint8Array, j: number) => void | Promise<void>;
}

/** Fetches one file of a verified manifest, verifying and (for private content) decrypting each chunk. */
export async function fetchFile(
  m: Manifest,
  path: string,
  pool: PeerPool,
  opts: FileFetchOptions = {},
): Promise<Uint8Array | null> {
  const f = findFile(m, path);
  if (m.encryption && !opts.key) throw new Error("key required for private publication");
  const parallel = Math.max(1, opts.parallel ?? 4);
  const limit = m.chunkSize + 64;
  const out = opts.onChunk ? null : new Uint8Array(f.size);
  const ready = new Map<number, Uint8Array>();
  let deliver = 0;
  let next = 0;
  let done = 0;
  const waiters: (() => void)[] = [];
  const wake = (): void => {
    for (const w of waiters.splice(0)) w();
  };

  const flush = async (): Promise<void> => {
    while (ready.has(deliver)) {
      const plain = ready.get(deliver) as Uint8Array;
      ready.delete(deliver);
      if (opts.onChunk && !opts.skip?.(deliver)) await opts.onChunk(plain, deliver);
      deliver++;
      wake();
    }
  };

  const worker = async (): Promise<void> => {
    while (next < f.chunkCount) {
      // Bound memory in streaming mode: do not run more than `parallel` chunks ahead of delivery.
      while (opts.onChunk && next - deliver >= parallel * 2) {
        await new Promise<void>((r) => waiters.push(r));
      }
      const j = next++;
      if (j >= f.chunkCount) break;
      const len = plainChunkLength(m, f, j);
      if (opts.skip?.(j)) {
        ready.set(j, new Uint8Array(0));
      } else {
        const i = f.firstChunk + j;
        const stored = await pool.get(
          hex(m.chunks[i] as Uint8Array),
          limit,
          opts.signal,
          opts.timeoutMs,
        );
        const plain = opts.key ? decryptChunk(m, i, stored, opts.key) : stored;
        if (plain.length !== len) throw new Error(`chunk ${i} has wrong length`);
        if (out) out.set(plain, j * m.chunkSize);
        else ready.set(j, plain);
      }
      done += len;
      opts.onProgress?.(done, f.size);
      if (!out) await flush();
    }
  };
  await Promise.all(Array.from({ length: Math.min(parallel, f.chunkCount) }, worker));
  if (!out) await flush();
  return out;
}

export class KeyDeniedError extends Error {}

export type KeyProvider = (m: Manifest) => Promise<Uint8Array>;

/**
 * Requests a publication key from the CMS. The CMS alone decides entitlement; the browser sends
 * its session cookie and receives `{ key: hex, keyEpoch }` or 401/403.
 */
export function httpKeyProvider(
  endpoint: (publication: string) => string,
  init: RequestInit = { credentials: "include" },
): KeyProvider {
  return async (m) => {
    const res = await fetch(endpoint(m.publication), { method: "POST", ...init });
    if (res.status === 401 || res.status === 403) throw new KeyDeniedError("access denied");
    if (!res.ok) throw new Error(`key service error ${res.status}`);
    const body = (await res.json()) as { key?: string; keyEpoch?: number };
    if (typeof body.key !== "string" || !/^[0-9a-f]{64}$/.test(body.key)) {
      throw new Error("malformed key response");
    }
    if (body.keyEpoch !== (m.encryption?.keyEpoch ?? 0)) throw new Error("key epoch mismatch");
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = parseInt(body.key.slice(i * 2, i * 2 + 2), 16);
    return key;
  };
}
