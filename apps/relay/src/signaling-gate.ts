import { connect, createServer, type Server, type Socket } from "node:net";
import { startSignaling, type SignalingServer } from "@teamshare/webrtc-gateway";
import { RateLimiter } from "@teamshare/verification";

export interface SignalingLimits {
  /** Concurrent connections for the whole service. */
  maxConnections: number;
  /** Concurrent connections per remote IP. */
  maxConnectionsPerIp: number;
  /** New connections per remote IP per minute. */
  connectsPerIpPerMinute: number;
  /** Sustained inbound bytes/second per connection (excess is throttled by pausing the socket). */
  maxBytesPerSecondPerConnection: number;
  /** Signaling messages per WebSocket session (lifetime cap enforced by webrtc-gateway). */
  maxMessagesPerSession: number;
  /** Connections idle (no bytes either way) longer than this are closed. */
  idleTimeoutMs: number;
}

export const DEFAULT_SIGNALING_LIMITS: SignalingLimits = {
  maxConnections: 2000,
  maxConnectionsPerIp: 32,
  connectsPerIpPerMinute: 60,
  maxBytesPerSecondPerConnection: 64 * 1024,
  maxMessagesPerSession: 500,
  idleTimeoutMs: 120_000,
};

export interface SignalingServiceOptions {
  host: string;
  port: number;
  /** Hostname used in the advertised URL (defaults to host). */
  publicHost?: string;
  /** PEM key/cert: TLS is terminated by the inner webrtc-gateway server (wss://). */
  tls?: { key: string; cert: string };
  limits?: Partial<SignalingLimits>;
  clock?: () => number;
}

export interface SignalingGateStats {
  active: number;
  accepted: number;
  refusedCapacity: number;
  refusedPerIp: number;
  refusedRate: number;
  idleClosed: number;
  throttled: number;
}

export interface SignalingService {
  /** ws:// or wss:// URL clients connect to. */
  url: string;
  port: number;
  gate: SignalingGateStats;
  inner: SignalingServer;
  close(): Promise<void>;
}

/**
 * webrtc-gateway signaling behind a TCP admission gate. The gate enforces what the gateway does not:
 * global and per-IP connection caps, per-IP connect rate, per-connection inbound byte rate and idle
 * timeouts. Refused connections are closed before any byte reaches the WebSocket server.
 */
export async function startSignalingService(o: SignalingServiceOptions): Promise<SignalingService> {
  const lim: SignalingLimits = { ...DEFAULT_SIGNALING_LIMITS, ...o.limits };
  const clock = o.clock ?? Date.now;
  const inner = await startSignaling({
    host: "127.0.0.1",
    port: 0,
    maxMessagesPerSession: lim.maxMessagesPerSession,
    ...(o.tls ? { tls: o.tls } : {}),
  });
  const innerPort = Number(new URL(inner.url).port);
  const stats: SignalingGateStats = {
    active: 0,
    accepted: 0,
    refusedCapacity: 0,
    refusedPerIp: 0,
    refusedRate: 0,
    idleClosed: 0,
    throttled: 0,
  };
  const perIp = new Map<string, number>();
  const rate = new RateLimiter(lim.connectsPerIpPerMinute, 60_000, clock);
  const sockets = new Set<Socket>();

  const server: Server = createServer({ pauseOnConnect: true }, (client) => {
    const ip = client.remoteAddress ?? "unknown";
    const refuse = (counter: "refusedCapacity" | "refusedPerIp" | "refusedRate"): void => {
      stats[counter]++;
      client.destroy();
    };
    if (sockets.size >= lim.maxConnections) return refuse("refusedCapacity");
    if ((perIp.get(ip) ?? 0) >= lim.maxConnectionsPerIp) return refuse("refusedPerIp");
    if (!rate.allow(ip)) return refuse("refusedRate");

    perIp.set(ip, (perIp.get(ip) ?? 0) + 1);
    sockets.add(client);
    stats.accepted++;
    stats.active = sockets.size;
    const upstream = connect(innerPort, "127.0.0.1");
    let closed = false;
    const cleanup = (): void => {
      if (closed) return;
      closed = true;
      sockets.delete(client);
      stats.active = sockets.size;
      const n = (perIp.get(ip) ?? 1) - 1;
      if (n <= 0) perIp.delete(ip);
      else perIp.set(ip, n);
      client.destroy();
      upstream.destroy();
    };
    client.on("close", cleanup);
    upstream.on("close", cleanup);
    client.on("error", cleanup);
    upstream.on("error", cleanup);
    client.setTimeout(lim.idleTimeoutMs, () => {
      stats.idleClosed++;
      cleanup();
    });

    // Token bucket on inbound bytes; exceeding it pauses reads (TCP backpressure), never drops.
    const capacity = Math.max(lim.maxBytesPerSecondPerConnection, 16 * 1024);
    let tokens = capacity;
    let last = clock();
    let resumeTimer: NodeJS.Timeout | null = null;
    client.on("data", (chunk: Buffer) => {
      const now = clock();
      tokens = Math.min(
        capacity,
        tokens + ((now - last) / 1000) * lim.maxBytesPerSecondPerConnection,
      );
      last = now;
      tokens -= chunk.length;
      if (!upstream.write(chunk)) client.pause();
      if (tokens < 0 && !resumeTimer) {
        stats.throttled++;
        client.pause();
        const waitMs = Math.ceil((-tokens / lim.maxBytesPerSecondPerConnection) * 1000);
        resumeTimer = setTimeout(() => {
          resumeTimer = null;
          if (!closed) client.resume();
        }, waitMs);
        resumeTimer.unref();
      }
    });
    upstream.on("drain", () => {
      if (!resumeTimer) client.resume();
    });
    upstream.pipe(client);
    upstream.once("connect", () => client.resume());
  });
  server.maxConnections = lim.maxConnections + 64;

  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(o.port, o.host, () => {
      server.off("error", rej);
      res();
    });
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : o.port;
  const host = o.publicHost ?? o.host;
  const hostPart = host.includes(":") ? `[${host}]` : host;
  return {
    url: `${o.tls ? "wss" : "ws"}://${hostPart}:${port}`,
    port,
    gate: stats,
    inner,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((res) => server.close(() => res()));
      await inner.close();
    },
  };
}
