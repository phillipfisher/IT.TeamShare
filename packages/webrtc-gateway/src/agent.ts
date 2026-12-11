import nodeDataChannel from "node-datachannel";
import WebSocket from "ws";
import { sign, toHex, fromHex, type KeyPair } from "@teamshare/crypto";
import { REGISTER_DOMAIN } from "./signaling.js";

type PeerConnection = InstanceType<typeof nodeDataChannel.PeerConnection>;
type DataChannel = ReturnType<PeerConnection["createDataChannel"]>;

/** Wire format shared with browser-core: response header is u32 request id, u8 status, u8 last-piece flag. */
export const RESPONSE_HEADER = 6;
export const PIECE_SIZE = 64 * 1024 - RESPONSE_HEADER;
export const STATUS_MISSING = 0;
export const STATUS_DATA = 1;
const HIGH_WATER = 1024 * 1024;

/** Domain for the Agent's signature binding its Ed25519 identity to the DTLS fingerprints. */
export const ANSWER_DOMAIN = "teamshare/v1/webrtc-answer";

/** Normalized "sha-256 AB:CD:..." from an SDP, or null. */
export function sdpFingerprint(sdp: string): string | null {
  const m = /a=fingerprint:(\S+) ([0-9A-Fa-f:]+)/.exec(sdp);
  return m ? `${(m[1] as string).toLowerCase()} ${(m[2] as string).toUpperCase()}` : null;
}

export function answerProofMessage(answerFp: string, offerFp: string): Uint8Array {
  return new TextEncoder().encode(`${answerFp}|${offerFp}`);
}

export interface ChunkSource {
  get(idHex: string): Promise<Uint8Array | null>;
}

export interface AgentOptions {
  signalingUrl: string;
  identity: KeyPair;
  source: ChunkSource;
  /** e.g. ["stun:host:port"]; TURN is optional and opt-in. */
  iceServers?: string[];
  maxPeers?: number;
  /** Trust a self-signed signaling certificate (tests only). */
  insecureTls?: boolean;
  /** Re-register after the signaling connection drops (default true). */
  reconnect?: boolean;
  reconnectBaseMs?: number;
}

export interface AgentStats {
  peers: number;
  requests: number;
  bytesServed: number;
  rejectedPeers: number;
}

export interface WebRtcAgent {
  key: string;
  stats: AgentStats;
  /** True while registered with the signaling server. */
  readonly signalingConnected: boolean;
  close(): void;
}

export async function startWebRtcAgent(opts: AgentOptions): Promise<WebRtcAgent> {
  const key = toHex(opts.identity.publicKey);
  const stats: AgentStats = { peers: 0, requests: 0, bytesServed: 0, rejectedPeers: 0 };
  const peers = new Map<string, PeerConnection>();
  const maxPeers = opts.maxPeers ?? 64;
  let ws: WebSocket | null = null;
  let closed = false;
  let registered = false;
  let retryTimer: ReturnType<typeof setTimeout> | undefined;

  const signal = (to: string, data: unknown): void => {
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: "signal", to, data }));
  };

  const serve = (dc: DataChannel): void => {
    const queue: { id: number; obj: string }[] = [];
    let busy = false;
    const waitDrain = (): Promise<void> =>
      new Promise((res) => {
        if (dc.bufferedAmount() < HIGH_WATER) return res();
        dc.setBufferedAmountLowThreshold(HIGH_WATER / 2);
        dc.onBufferedAmountLow(() => res());
      });
    const pump = async (): Promise<void> => {
      if (busy) return;
      busy = true;
      try {
        while (queue.length && dc.isOpen()) {
          const req = queue.shift() as { id: number; obj: string };
          stats.requests++;
          const data = /^[0-9a-f]{64}$/.test(req.obj) ? await opts.source.get(req.obj) : null;
          if (!data) {
            dc.sendMessageBinary(header(req.id, STATUS_MISSING, 1));
            continue;
          }
          for (let off = 0; off < data.length || off === 0; off += PIECE_SIZE) {
            const piece = data.subarray(off, off + PIECE_SIZE);
            const last = off + PIECE_SIZE >= data.length ? 1 : 0;
            const msg = new Uint8Array(RESPONSE_HEADER + piece.length);
            msg.set(header(req.id, STATUS_DATA, last));
            msg.set(piece, RESPONSE_HEADER);
            await waitDrain();
            if (!dc.isOpen()) return;
            dc.sendMessageBinary(msg);
            stats.bytesServed += piece.length;
            if (last) break;
          }
        }
      } finally {
        busy = false;
      }
    };
    dc.onMessage((msg) => {
      if (typeof msg !== "string" || msg.length > 512) return;
      try {
        const req = JSON.parse(msg) as { id?: unknown; obj?: unknown };
        if (typeof req.id === "number" && typeof req.obj === "string" && queue.length < 256) {
          queue.push({ id: req.id >>> 0, obj: req.obj });
          void pump();
        }
      } catch {
        /* ignore malformed request */
      }
    });
  };

  const onSignal = (
    from: string,
    data: { kind?: string; sdp?: string; candidate?: string; mid?: string },
  ): void => {
    let pc = peers.get(from);
    if (data.kind === "offer" && typeof data.sdp === "string") {
      if (pc) return;
      if (peers.size >= maxPeers) {
        stats.rejectedPeers++;
        signal(from, { kind: "busy" });
        return;
      }
      pc = new nodeDataChannel.PeerConnection(`ts-${from.slice(0, 8)}`, {
        iceServers: opts.iceServers ?? [],
      });
      peers.set(from, pc);
      stats.peers++;
      const offerFp = sdpFingerprint(data.sdp);
      pc.onLocalDescription((sdp, type) => {
        const answerFp = sdpFingerprint(sdp);
        const proof =
          answerFp && offerFp
            ? toHex(
                sign(ANSWER_DOMAIN, answerProofMessage(answerFp, offerFp), opts.identity.secretKey),
              )
            : undefined;
        signal(from, { kind: type, sdp, proof });
      });
      pc.onLocalCandidate((candidate, mid) => signal(from, { kind: "candidate", candidate, mid }));
      pc.onDataChannel((dc) => serve(dc));
      pc.onStateChange((state) => {
        if (state === "closed" || state === "failed" || state === "disconnected") {
          peers.get(from)?.close();
          peers.delete(from);
        }
      });
      pc.setRemoteDescription(data.sdp, "offer");
    } else if (
      data.kind === "candidate" &&
      pc &&
      typeof data.candidate === "string" &&
      data.candidate
    ) {
      try {
        pc.addRemoteCandidate(data.candidate, data.mid ?? "0");
      } catch {
        /* ignore stale candidate */
      }
    }
  };

  /** Opens the signaling socket and registers; resolves once registered. */
  const connect = (): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      const sock = new WebSocket(opts.signalingUrl, { rejectUnauthorized: !opts.insecureTls });
      ws = sock;
      let settled = false;
      const fail = (e: Error): void => {
        if (!settled) {
          settled = true;
          reject(e);
        }
      };
      sock.on("error", (e) => fail(e));
      sock.on("close", () => {
        const wasRegistered = registered;
        registered = false;
        fail(new Error("signaling closed before registration"));
        if (wasRegistered && !closed && ws === sock) scheduleReconnect(0);
      });
      sock.on("message", (raw) => {
        let msg: {
          t: string;
          challenge?: string;
          from?: string;
          data?: Record<string, string>;
          reason?: string;
        };
        try {
          msg = JSON.parse(raw.toString()) as typeof msg;
        } catch {
          return;
        }
        if (msg.t === "welcome" && msg.challenge) {
          const sig = sign(REGISTER_DOMAIN, fromHex(msg.challenge), opts.identity.secretKey);
          sock.send(JSON.stringify({ t: "register", key, sig: toHex(sig) }));
        } else if (msg.t === "registered") {
          registered = true;
          if (!settled) {
            settled = true;
            resolve();
          }
        } else if (msg.t === "error" && msg.reason?.includes("registration"))
          fail(new Error(msg.reason));
        else if (msg.t === "signal" && msg.from && msg.data && !closed)
          onSignal(msg.from, msg.data);
      });
    });

  // After a registered connection drops, re-register with capped exponential backoff.
  const scheduleReconnect = (attempt: number): void => {
    if (closed || opts.reconnect === false) return;
    const delay = Math.min(30_000, (opts.reconnectBaseMs ?? 500) * 2 ** attempt);
    retryTimer = setTimeout(() => {
      connect().catch(() => {
        const failed = ws;
        ws = null;
        failed?.terminate();
        scheduleReconnect(attempt + 1);
      });
    }, delay);
  };

  await connect();

  return {
    key,
    stats,
    get signalingConnected() {
      return registered;
    },
    close() {
      closed = true;
      clearTimeout(retryTimer);
      for (const pc of peers.values()) pc.close();
      peers.clear();
      ws?.close();
    },
  };
}

function header(id: number, status: number, last: number): Uint8Array {
  const h = new Uint8Array(RESPONSE_HEADER);
  const v = new DataView(h.buffer);
  v.setUint32(0, id);
  h[4] = status;
  h[5] = last;
  return h;
}

export function shutdownWebRtc(): void {
  nodeDataChannel.cleanup();
}
