import { afterEach, describe, expect, it } from "vitest";
import { startSignalingService, type SignalingService } from "../src/signaling-gate.js";
import { waitFor } from "./helpers.js";

interface Opened {
  ws: WebSocket;
  welcome: { t: string; session: string };
  messages: unknown[];
  closed: Promise<number>;
}

function open(url: string): Promise<Opened> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const messages: unknown[] = [];
    let resolveClose: (code: number) => void = () => undefined;
    const closed = new Promise<number>((r) => (resolveClose = r));
    ws.addEventListener("close", (ev) => {
      resolveClose(ev.code);
      reject(new Error(`closed ${ev.code}`));
    });
    ws.addEventListener("error", () => reject(new Error("ws error")));
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data)) as { t: string; session: string };
      messages.push(msg);
      if (msg.t === "welcome") resolve({ ws, welcome: msg, messages, closed });
    });
  });
}

describe("signaling service behind the admission gate (real WebSocket)", () => {
  let svc: SignalingService | undefined;
  const sockets: WebSocket[] = [];
  const track = async (url: string): Promise<Opened> => {
    const o = await open(url);
    sockets.push(o.ws);
    return o;
  };
  afterEach(async () => {
    for (const s of sockets.splice(0)) s.close();
    await svc?.close();
    svc = undefined;
  });

  it("relays the webrtc-gateway welcome and supports the normal protocol", async () => {
    svc = await startSignalingService({ host: "127.0.0.1", port: 0 });
    expect(svc.url).toMatch(/^ws:\/\/127\.0\.0\.1:\d+$/);
    const a = await track(svc.url);
    expect(a.welcome.session).toMatch(/^[0-9a-f]{32}$/);
    a.ws.send(JSON.stringify({ t: "list" }));
    await waitFor(() => a.messages.some((m) => (m as { t: string }).t === "agents"));
    expect(svc.gate.accepted).toBe(1);
    expect(svc.gate.active).toBe(1);
  });

  it("enforces the per-IP connection cap and the global cap", async () => {
    svc = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { maxConnectionsPerIp: 2, maxConnections: 10 },
    });
    await track(svc.url);
    const second = await track(svc.url);
    await expect(open(svc.url)).rejects.toThrow();
    expect(svc.gate.refusedPerIp).toBe(1);
    second.ws.close();
    await waitFor(() => svc!.gate.active === 1);
    await track(svc.url);

    const svc2 = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { maxConnections: 1 },
    });
    try {
      const only = await open(svc2.url);
      await expect(open(svc2.url)).rejects.toThrow();
      expect(svc2.gate.refusedCapacity).toBe(1);
      only.ws.close();
    } finally {
      await svc2.close();
    }
  });

  it("rate-limits new connections per IP even when earlier ones were closed", async () => {
    let now = 1_000_000;
    svc = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { connectsPerIpPerMinute: 3 },
      clock: () => now,
    });
    for (let i = 0; i < 3; i++) {
      const o = await open(svc.url);
      o.ws.close();
      await o.closed;
    }
    await expect(open(svc.url)).rejects.toThrow();
    expect(svc.gate.refusedRate).toBe(1);
    now += 61_000;
    await track(svc.url);
  });

  it("closes sessions that exceed the message cap with 1008", async () => {
    svc = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { maxMessagesPerSession: 5 },
    });
    const a = await track(svc.url);
    for (let i = 0; i < 6; i++) a.ws.send(JSON.stringify({ t: "list" }));
    expect(await a.closed).toBe(1008);
    expect(a.messages).toContainEqual({ t: "error", reason: "rate limit" });
  });

  it("closes idle connections and throttles inbound byte floods", async () => {
    svc = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { idleTimeoutMs: 300 },
    });
    const idle = await track(svc.url);
    await idle.closed;
    expect(svc.gate.idleClosed).toBe(1);
    await svc.close();

    svc = await startSignalingService({
      host: "127.0.0.1",
      port: 0,
      limits: { maxBytesPerSecondPerConnection: 16 * 1024, maxMessagesPerSession: 1000 },
    });
    const flood = await track(svc.url);
    const payload = JSON.stringify({ t: "list", pad: "x".repeat(8 * 1024) });
    const started = Date.now();
    for (let i = 0; i < 8; i++) flood.ws.send(payload); // ~64 KiB against a 16 KiB/s budget
    await waitFor(
      () => flood.messages.filter((m) => (m as { t: string }).t === "agents").length === 8,
      10_000,
    );
    const elapsed = Date.now() - started;
    expect(svc.gate.throttled).toBeGreaterThan(0);
    // 16 KiB burst + 16 KiB/s sustained: the remaining ~48 KiB take ≥ ~2.5 s.
    expect(elapsed).toBeGreaterThan(2000);
  });
});
