import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { WebSocketServer, type WebSocket } from "ws";
import { fromHex, randomBytes, toHex, verify } from "@teamshare/crypto";

/** Signaling carries only small JSON control messages; anything larger or binary is rejected. */
export const MAX_SIGNAL_MESSAGE = 16 * 1024;
export const REGISTER_DOMAIN = "teamshare/signal-register/v1";

export interface SignalingStats {
  messagesIn: number;
  bytesIn: number;
  bytesOut: number;
  rejected: number;
}

export interface SignalingOptions {
  host?: string;
  port?: number;
  /** PEM key/cert enables WSS (required outside localhost). */
  tls?: { key: string; cert: string };
  maxMessagesPerSession?: number;
}

export interface SignalingServer {
  url: string;
  stats: SignalingStats;
  agents(): string[];
  close(): Promise<void>;
}

interface Session {
  id: string;
  ws: WebSocket;
  agentKey: string | null;
  challenge: string;
  messages: number;
}

/**
 * Minimal signaling relay. Agents prove possession of their Ed25519 key by signing a per-connection challenge;
 * viewers are anonymous and may only address registered agents. Agents may only answer sessions that contacted them.
 */
export async function startSignaling(opts: SignalingOptions = {}): Promise<SignalingServer> {
  const stats: SignalingStats = { messagesIn: 0, bytesIn: 0, bytesOut: 0, rejected: 0 };
  const sessions = new Map<string, Session>();
  const agents = new Map<string, Session>();
  const contacted = new Map<string, Set<string>>();
  const maxMessages = opts.maxMessagesPerSession ?? 500;

  const http: HttpServer = opts.tls ? createHttpsServer(opts.tls) : createHttpServer();
  const wss = new WebSocketServer({ server: http, maxPayload: MAX_SIGNAL_MESSAGE });

  const send = (s: Session, msg: unknown): void => {
    const text = JSON.stringify(msg);
    stats.bytesOut += Buffer.byteLength(text);
    s.ws.send(text);
  };
  const reject = (s: Session, reason: string): void => {
    stats.rejected++;
    send(s, { t: "error", reason });
  };

  wss.on("connection", (ws) => {
    const s: Session = {
      id: toHex(randomBytes(16)),
      ws,
      agentKey: null,
      challenge: toHex(randomBytes(32)),
      messages: 0,
    };
    sessions.set(s.id, s);
    send(s, { t: "welcome", session: s.id, challenge: s.challenge });

    ws.on("message", (raw, isBinary) => {
      const size = Array.isArray(raw)
        ? raw.reduce((n, b) => n + b.length, 0)
        : (raw as Buffer | ArrayBuffer).byteLength;
      stats.messagesIn++;
      stats.bytesIn += size;
      if (isBinary) return reject(s, "binary messages are not allowed");
      if (++s.messages > maxMessages) {
        reject(s, "rate limit");
        ws.close(1008, "rate limit");
        return;
      }
      let msg: { t?: unknown; [k: string]: unknown };
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return reject(s, "bad json");
      }
      if (typeof msg !== "object" || msg === null) return reject(s, "bad message");
      switch (msg.t) {
        case "register": {
          const key = typeof msg.key === "string" ? msg.key : "";
          const sig = typeof msg.sig === "string" ? msg.sig : "";
          let ok = false;
          try {
            ok =
              key.length === 64 &&
              verify(REGISTER_DOMAIN, fromHex(s.challenge), fromHex(sig), fromHex(key));
          } catch {
            ok = false;
          }
          if (!ok) return reject(s, "registration signature invalid");
          s.agentKey = key;
          agents.set(key, s);
          return send(s, { t: "registered", key });
        }
        case "list":
          return send(s, { t: "agents", agents: [...agents.keys()] });
        case "signal": {
          const data = msg.data;
          if (typeof data !== "object" || data === null) return reject(s, "bad signal");
          if (typeof msg.to === "string" && agents.has(msg.to)) {
            const target = agents.get(msg.to) as Session;
            let set = contacted.get(target.id);
            if (!set) contacted.set(target.id, (set = new Set()));
            set.add(s.id);
            return send(target, { t: "signal", from: s.id, data });
          }
          if (typeof msg.to === "string" && s.agentKey && contacted.get(s.id)?.has(msg.to)) {
            const target = sessions.get(msg.to);
            if (target) return send(target, { t: "signal", from: s.agentKey, data });
          }
          return reject(s, "unknown or unauthorized recipient");
        }
        default:
          return reject(s, "unknown message type");
      }
    });
    ws.on("close", () => {
      sessions.delete(s.id);
      contacted.delete(s.id);
      if (s.agentKey && agents.get(s.agentKey) === s) agents.delete(s.agentKey);
    });
    ws.on("error", () => undefined);
  });

  await new Promise<void>((res) => http.listen(opts.port ?? 0, opts.host ?? "127.0.0.1", res));
  const addr = http.address() as AddressInfo;
  return {
    url: `${opts.tls ? "wss" : "ws"}://${opts.host ?? "127.0.0.1"}:${addr.port}`,
    stats,
    agents: () => [...agents.keys()],
    close: () =>
      new Promise<void>((res) => {
        for (const c of wss.clients) c.terminate();
        wss.close();
        http.close(() => res());
      }),
  };
}
