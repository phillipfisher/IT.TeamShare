import { afterAll, describe, expect, it } from "vitest";
import { generateKeyPair } from "@teamshare/crypto";
import { shutdownWebRtc, startSignaling, startWebRtcAgent } from "../src/index.js";

afterAll(() => shutdownWebRtc());

const until = async (cond: () => boolean, ms: number): Promise<boolean> => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (cond()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return cond();
};

describe("Agent signaling reconnect", () => {
  it("re-registers after the signaling server restarts", async () => {
    const first = await startSignaling();
    const port = Number(new URL(first.url).port);
    const agent = await startWebRtcAgent({
      signalingUrl: first.url,
      identity: generateKeyPair(),
      source: { get: async () => null },
      reconnectBaseMs: 50,
    });
    try {
      expect(agent.signalingConnected).toBe(true);
      await first.close();
      expect(await until(() => !agent.signalingConnected, 5_000)).toBe(true);
      // Stay down for a few backoff rounds, then come back on the same port.
      await new Promise((r) => setTimeout(r, 300));
      const second = await startSignaling({ port });
      try {
        expect(await until(() => agent.signalingConnected, 10_000)).toBe(true);
      } finally {
        agent.close();
        await second.close();
      }
    } finally {
      agent.close();
    }
  });

  it("does not reconnect after close()", async () => {
    const sig = await startSignaling();
    const agent = await startWebRtcAgent({
      signalingUrl: sig.url,
      identity: generateKeyPair(),
      source: { get: async () => null },
      reconnectBaseMs: 20,
    });
    agent.close();
    await new Promise((r) => setTimeout(r, 200));
    expect(agent.signalingConnected).toBe(false);
    await sig.close();
  });
});
