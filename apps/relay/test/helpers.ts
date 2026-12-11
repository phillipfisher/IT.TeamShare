import { createSocket } from "node:dgram";
import { createServer } from "node:net";

/** Picks a currently free UDP port on 127.0.0.1 (small race window; acceptable for tests). */
export async function freeUdpPort(): Promise<number> {
  const s = createSocket("udp4");
  await new Promise<void>((res) => s.bind(0, "127.0.0.1", () => res()));
  const port = s.address().port;
  await new Promise<void>((res) => s.close(() => res()));
  return port;
}

export async function freeTcpPort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((res) => s.listen(0, "127.0.0.1", () => res()));
  const addr = s.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  await new Promise<void>((res) => s.close(() => res()));
  return port;
}

/** A UDP "peer" (e.g. an Agent) that echoes everything it receives. */
export async function udpEcho(): Promise<{
  port: number;
  received: Buffer[];
  close(): Promise<void>;
}> {
  const s = createSocket("udp4");
  const received: Buffer[] = [];
  s.on("message", (msg, rinfo) => {
    received.push(msg);
    s.send(msg, rinfo.port, rinfo.address);
  });
  await new Promise<void>((res) => s.bind(0, "127.0.0.1", () => res()));
  return {
    port: s.address().port,
    received,
    close: () => new Promise<void>((res) => s.close(() => res())),
  };
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export async function waitFor(cond: () => boolean, timeoutMs = 5000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > end) throw new Error("waitFor timed out");
    await sleep(20);
  }
}
