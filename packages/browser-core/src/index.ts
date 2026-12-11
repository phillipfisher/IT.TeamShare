import { ed25519 } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";

export * from "./manifest.js";
export * from "./fetcher.js";
export * from "./live.js";

/** Must match @teamshare/webrtc-gateway. */
const RESPONSE_HEADER = 6;
const STATUS_DATA = 1;

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function fromHex(s: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/i.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** BLAKE2b-256, identical to the native object id. */
export function objectHash(bytes: Uint8Array): string {
  return toHex(blake2b(bytes, { dkLen: 32 }));
}

export interface PeerOptions {
  signalingUrl: string;
  agentKey: string;
  iceServers?: RTCIceServer[];
  /** "relay" forces TURN; used to test the relay path and disabled-direct configurations. */
  iceTransportPolicy?: RTCIceTransportPolicy;
  connectTimeoutMs?: number;
  /**
   * Require the Agent to prove its pinned Ed25519 identity by signing the DTLS fingerprints, so a
   * malicious signaling server cannot substitute itself. Default true.
   */
  verifyIdentity?: boolean;
}

const ANSWER_DOMAIN = "teamshare/v1/webrtc-answer";

function sdpFingerprint(sdp: string): string | null {
  const m = /a=fingerprint:(\S+) ([0-9A-Fa-f:]+)/.exec(sdp);
  return m ? `${(m[1] as string).toLowerCase()} ${(m[2] as string).toUpperCase()}` : null;
}

/** Checks the Agent's signature over "answerFingerprint|offerFingerprint". */
export function verifyAnswerProof(
  agentKeyHex: string,
  offerSdp: string,
  answerSdp: string,
  proofHex: string | undefined,
): boolean {
  const a = sdpFingerprint(answerSdp);
  const o = sdpFingerprint(offerSdp);
  if (!a || !o || !proofHex || !/^[0-9a-f]{128}$/.test(proofHex)) return false;
  const msg = new TextEncoder().encode(`${a}|${o}`);
  const d = new TextEncoder().encode(ANSWER_DOMAIN);
  const full = new Uint8Array(1 + d.length + msg.length);
  full[0] = d.length;
  full.set(d, 1);
  full.set(msg, 1 + d.length);
  try {
    return ed25519.verify(fromHex(proofHex), full, fromHex(agentKeyHex), { zip215: false });
  } catch {
    return false;
  }
}

export interface PeerStats {
  bytesReceived: number;
  chunksReceived: number;
  signalingBytesSent: number;
  signalingBytesReceived: number;
  candidateType: string | null;
}

interface Pending {
  resolve(b: Uint8Array | null): void;
  reject(e: Error): void;
  parts: Uint8Array[];
  size: number;
  limit: number;
  timer: ReturnType<typeof setTimeout>;
}

/** A WebRTC data channel to one Agent. The browser only ever requests; it never serves content. */
export class AgentPeer {
  readonly agentKey: string;
  readonly stats: PeerStats = {
    bytesReceived: 0,
    chunksReceived: 0,
    signalingBytesSent: 0,
    signalingBytesReceived: 0,
    candidateType: null,
  };
  private pending = new Map<number, Pending>();
  private nextId = 1;
  private closedError: Error | null = null;

  private constructor(
    private pc: RTCPeerConnection,
    private dc: RTCDataChannel,
    private ws: WebSocket,
    agentKey: string,
  ) {
    this.agentKey = agentKey;
    dc.binaryType = "arraybuffer";
    dc.onmessage = (e) => this.onMessage(e.data as ArrayBuffer);
    const fail = (): void => this.failAll(new Error("peer connection closed"));
    dc.onclose = fail;
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState === "failed" || pc.connectionState === "closed") fail();
    });
  }

  static connect(opts: PeerOptions): Promise<AgentPeer> {
    return new Promise((resolve, reject) => {
      const pc = new RTCPeerConnection({
        iceServers: opts.iceServers ?? [],
        iceTransportPolicy: opts.iceTransportPolicy ?? "all",
      });
      const dc = pc.createDataChannel("teamshare", { ordered: true });
      const ws = new WebSocket(opts.signalingUrl);
      const sig = { sent: 0, received: 0 };
      let done = false;
      const timer = setTimeout(
        () => finish(new Error("connect timeout")),
        opts.connectTimeoutMs ?? 15_000,
      );
      const finish = (err: Error | null): void => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        if (err) {
          pc.close();
          ws.close();
          reject(err);
          return;
        }
        const peer = new AgentPeer(pc, dc, ws, opts.agentKey);
        peer.stats.signalingBytesSent = sig.sent;
        peer.stats.signalingBytesReceived = sig.received;
        void peer.detectCandidateType();
        // Signaling is no longer needed once the data channel is open.
        ws.close();
        resolve(peer);
      };
      const send = (data: unknown): void => {
        const text = JSON.stringify({ t: "signal", to: opts.agentKey, data });
        sig.sent += text.length;
        ws.send(text);
      };
      const queued: RTCIceCandidate[] = [];
      let wsOpen = false;
      let offerSdp = "";
      pc.onicecandidate = (e) => {
        if (!e.candidate) return;
        if (wsOpen)
          send({ kind: "candidate", candidate: e.candidate.candidate, mid: e.candidate.sdpMid });
        else queued.push(e.candidate);
      };
      dc.onopen = () => finish(null);
      pc.addEventListener("connectionstatechange", () => {
        if (pc.connectionState === "failed") finish(new Error("ice failed"));
      });
      ws.onerror = () => finish(new Error("signaling unreachable"));
      ws.onmessage = async (e) => {
        const text = String(e.data);
        sig.received += text.length;
        const msg = JSON.parse(text) as {
          t: string;
          reason?: string;
          data?: { kind: string; sdp?: string; candidate?: string; mid?: string; proof?: string };
        };
        if (msg.t === "welcome") {
          wsOpen = true;
          const offer = await pc.createOffer();
          await pc.setLocalDescription(offer);
          offerSdp = offer.sdp ?? "";
          send({ kind: "offer", sdp: offer.sdp });
          for (const c of queued.splice(0))
            send({ kind: "candidate", candidate: c.candidate, mid: c.sdpMid });
        } else if (msg.t === "error") {
          finish(new Error(`signaling: ${msg.reason ?? "error"}`));
        } else if (msg.t === "signal" && msg.data) {
          const d = msg.data;
          if (d.kind === "busy") finish(new Error("agent busy"));
          else if (d.kind === "answer" && d.sdp) {
            if (
              opts.verifyIdentity !== false &&
              !verifyAnswerProof(opts.agentKey, offerSdp, d.sdp, d.proof)
            ) {
              finish(new Error("agent identity proof failed"));
              return;
            }
            await pc.setRemoteDescription({ type: "answer", sdp: d.sdp });
          } else if (d.kind === "candidate" && d.candidate) {
            await pc
              .addIceCandidate({ candidate: d.candidate, sdpMid: d.mid ?? "0" })
              .catch(() => undefined);
          }
        }
      };
    });
  }

  private async detectCandidateType(): Promise<void> {
    for (let i = 0; i < 20 && !this.stats.candidateType; i++) {
      const report = await this.pc.getStats();
      report.forEach(
        (s: { type: string; state?: string; nominated?: boolean; localCandidateId?: string }) => {
          if (s.type === "candidate-pair" && s.state === "succeeded" && s.localCandidateId) {
            const local = report.get(s.localCandidateId) as { candidateType?: string } | undefined;
            if (local?.candidateType) this.stats.candidateType = local.candidateType;
          }
        },
      );
      if (!this.stats.candidateType) await new Promise((r) => setTimeout(r, 100));
    }
  }

  candidateType(): Promise<string | null> {
    return this.detectCandidateType().then(() => this.stats.candidateType);
  }

  private onMessage(buf: ArrayBuffer): void {
    if (buf.byteLength < RESPONSE_HEADER) return;
    const view = new DataView(buf);
    const id = view.getUint32(0);
    const status = view.getUint8(4);
    const last = view.getUint8(5);
    const p = this.pending.get(id);
    if (!p) return;
    const piece = new Uint8Array(buf, RESPONSE_HEADER);
    this.stats.bytesReceived += piece.length;
    if (status !== STATUS_DATA) {
      this.settle(id)?.resolve(null);
      return;
    }
    p.size += piece.length;
    if (p.size > p.limit) {
      this.settle(id)?.reject(new Error("response exceeds expected size"));
      return;
    }
    p.parts.push(piece.slice());
    if (last) {
      const out = new Uint8Array(p.size);
      let off = 0;
      for (const part of p.parts) {
        out.set(part, off);
        off += part.length;
      }
      this.stats.chunksReceived++;
      this.settle(id)?.resolve(out);
    }
  }

  private settle(id: number): Pending | undefined {
    const p = this.pending.get(id);
    if (p) {
      clearTimeout(p.timer);
      this.pending.delete(id);
    }
    return p;
  }

  private failAll(err: Error): void {
    this.closedError = err;
    for (const id of [...this.pending.keys()]) this.settle(id)?.reject(err);
  }

  get open(): boolean {
    return !this.closedError && this.dc.readyState === "open";
  }

  /** Requests raw object bytes. Callers must verify the hash; `limit` bounds memory per response. */
  request(
    objHex: string,
    limit: number,
    timeoutMs = 15_000,
    signal?: AbortSignal,
  ): Promise<Uint8Array | null> {
    if (this.closedError) return Promise.reject(this.closedError);
    if (signal?.aborted) return Promise.reject(new Error("aborted"));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => this.settle(id)?.reject(new Error("request timeout")),
        timeoutMs,
      );
      // A cancelled request is dropped locally; any late response pieces are ignored.
      signal?.addEventListener("abort", () => this.settle(id)?.reject(new Error("aborted")), {
        once: true,
      });
      this.pending.set(id, { resolve, reject, parts: [], size: 0, limit, timer });
      this.dc.send(JSON.stringify({ id, obj: objHex }));
    });
  }

  close(): void {
    this.failAll(new Error("closed"));
    this.dc.close();
    this.pc.close();
    this.ws.close();
  }
}

export interface FetchPlan {
  /** Expected BLAKE2b-256 hex for each chunk, from a verified manifest. */
  chunks: string[];
  size: number;
  chunkSize: number;
}

export interface FetchOptions {
  peers: AgentPeer[];
  /** Optional creator-configured HTTPS fallback; ignored unless `fallbackEnabled`. */
  fallbackUrl?: (objHex: string) => string;
  fallbackEnabled?: boolean;
  parallel?: number;
  onProgress?: (done: number, total: number) => void;
}

export interface FetchReport {
  bytes: Uint8Array;
  rejectedChunks: number;
  failedRequests: number;
  fallbackChunks: number;
  perPeer: Record<string, number>;
}

/**
 * Fetches every chunk, verifying each against the manifest hash before accepting it. Peers that serve bad bytes
 * or fail are skipped for the rest of the transfer. Fallback is only used when explicitly enabled.
 */
export async function fetchVerified(plan: FetchPlan, opts: FetchOptions): Promise<FetchReport> {
  const report: FetchReport = {
    bytes: new Uint8Array(plan.size),
    rejectedChunks: 0,
    failedRequests: 0,
    fallbackChunks: 0,
    perPeer: {},
  };
  const bad = new Set<AgentPeer>();
  let next = 0;
  let done = 0;
  let rr = 0;

  const fetchOne = async (index: number): Promise<void> => {
    const expected = plan.chunks[index] as string;
    const tried = new Set<AgentPeer>();
    for (;;) {
      const candidates = opts.peers.filter((p) => p.open && !bad.has(p) && !tried.has(p));
      const peer = candidates[rr++ % Math.max(1, candidates.length)];
      if (!peer) break;
      tried.add(peer);
      try {
        const bytes = await peer.request(expected, plan.chunkSize + 1024);
        if (!bytes) continue;
        if (objectHash(bytes) !== expected) {
          report.rejectedChunks++;
          bad.add(peer);
          continue;
        }
        report.bytes.set(bytes, index * plan.chunkSize);
        report.perPeer[peer.agentKey] = (report.perPeer[peer.agentKey] ?? 0) + bytes.length;
        return;
      } catch {
        report.failedRequests++;
      }
    }
    if (opts.fallbackEnabled && opts.fallbackUrl) {
      const res = await fetch(opts.fallbackUrl(expected));
      if (res.ok) {
        const bytes = new Uint8Array(await res.arrayBuffer());
        if (objectHash(bytes) === expected) {
          report.bytes.set(bytes, index * plan.chunkSize);
          report.fallbackChunks++;
          return;
        }
        report.rejectedChunks++;
      }
    }
    throw new Error(`chunk ${index} unavailable from all peers`);
  };

  const worker = async (): Promise<void> => {
    while (next < plan.chunks.length) {
      const i = next++;
      await fetchOne(i);
      opts.onProgress?.(++done, plan.chunks.length);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.parallel ?? 4) }, worker));
  return report;
}
