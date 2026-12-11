import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { generateKeyPair, randomBytes, sign, toHex, fromHex } from "@teamshare/crypto";
import {
  MAX_SIGNAL_MESSAGE,
  REGISTER_DOMAIN,
  startSignaling,
  type SignalingServer,
} from "../src/index.js";

let sig: SignalingServer;
beforeAll(async () => {
  sig = await startSignaling();
});
afterAll(() => sig.close());

interface Client {
  ws: WebSocket;
  welcome: { session: string; challenge: string };
  next(): Promise<Record<string, unknown>>;
  closed: Promise<number>;
}

async function client(): Promise<Client> {
  const ws = new WebSocket(sig.url);
  const queue: Record<string, unknown>[] = [];
  const waiters: ((m: Record<string, unknown>) => void)[] = [];
  ws.on("message", (raw) => {
    const m = JSON.parse(raw.toString()) as Record<string, unknown>;
    const w = waiters.shift();
    if (w) w(m);
    else queue.push(m);
  });
  const closed = new Promise<number>((r) => ws.on("close", (code) => r(code)));
  const next = (): Promise<Record<string, unknown>> =>
    queue.length
      ? Promise.resolve(queue.shift() as Record<string, unknown>)
      : new Promise((r) => waiters.push(r));
  const welcome = (await next()) as unknown as Client["welcome"];
  return { ws, welcome, next, closed };
}

async function agent(): Promise<Client & { key: string }> {
  const c = await client();
  const kp = generateKeyPair();
  const key = toHex(kp.publicKey);
  c.ws.send(
    JSON.stringify({
      t: "register",
      key,
      sig: toHex(sign(REGISTER_DOMAIN, fromHex(c.welcome.challenge), kp.secretKey)),
    }),
  );
  expect(await c.next()).toEqual({ t: "registered", key });
  return { ...c, key };
}

describe("signaling service (real WebSocket)", () => {
  it("relays viewer -> agent -> viewer and lists agents", async () => {
    const a = await agent();
    const v = await client();
    v.ws.send(JSON.stringify({ t: "list" }));
    expect(((await v.next()).agents as string[]).includes(a.key)).toBe(true);
    v.ws.send(JSON.stringify({ t: "signal", to: a.key, data: { kind: "offer", sdp: "x" } }));
    expect(await a.next()).toEqual({
      t: "signal",
      from: v.welcome.session,
      data: { kind: "offer", sdp: "x" },
    });
    a.ws.send(
      JSON.stringify({ t: "signal", to: v.welcome.session, data: { kind: "answer", sdp: "y" } }),
    );
    expect(await v.next()).toEqual({
      t: "signal",
      from: a.key,
      data: { kind: "answer", sdp: "y" },
    });
    a.ws.close();
    v.ws.close();
  });

  it("rejects agent registration with a signature over the wrong challenge or by the wrong key", async () => {
    const c = await client();
    const kp = generateKeyPair();
    c.ws.send(
      JSON.stringify({
        t: "register",
        key: toHex(kp.publicKey),
        sig: toHex(sign(REGISTER_DOMAIN, randomBytes(32), kp.secretKey)),
      }),
    );
    expect((await c.next()).reason).toMatch(/registration/);
    const other = generateKeyPair();
    c.ws.send(
      JSON.stringify({
        t: "register",
        key: toHex(kp.publicKey),
        sig: toHex(sign(REGISTER_DOMAIN, fromHex(c.welcome.challenge), other.secretKey)),
      }),
    );
    expect((await c.next()).reason).toMatch(/registration/);
    c.ws.close();
  });

  it("refuses binary payloads and oversized messages, so media cannot traverse signaling", async () => {
    const c = await client();
    c.ws.send(randomBytes(1000));
    expect((await c.next()).reason).toMatch(/binary/);
    c.ws.send(
      JSON.stringify({ t: "signal", to: "x", data: { blob: "a".repeat(MAX_SIGNAL_MESSAGE) } }),
    );
    expect(await c.closed).toBe(1009);
  });

  it("prevents viewers from addressing other viewers and agents from addressing uncontacted sessions", async () => {
    const v1 = await client();
    const v2 = await client();
    v1.ws.send(JSON.stringify({ t: "signal", to: v2.welcome.session, data: { kind: "offer" } }));
    expect((await v1.next()).reason).toMatch(/unauthorized/);
    const a = await agent();
    a.ws.send(JSON.stringify({ t: "signal", to: v2.welcome.session, data: { kind: "answer" } }));
    expect((await a.next()).reason).toMatch(/unauthorized/);
    for (const c of [v1, v2, a]) c.ws.close();
  });

  it("rate-limits a session", async () => {
    const small = await startSignaling({ maxMessagesPerSession: 5 });
    const ws = new WebSocket(small.url);
    const closed = new Promise<number>((r) => ws.on("close", (code) => r(code)));
    await new Promise((r) => ws.once("message", r));
    for (let i = 0; i < 10; i++) ws.send(JSON.stringify({ t: "list" }));
    expect(await closed).toBe(1008);
    await small.close();
  });
});
