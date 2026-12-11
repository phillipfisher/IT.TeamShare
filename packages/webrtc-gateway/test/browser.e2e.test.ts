import { createServer, type Server } from "node:http";
import { createSocket } from "node:dgram";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { build } from "esbuild";
import { chromium, type Browser, type Page } from "playwright-core";
import createTestnet from "hyperdht/testnet.js";
import HyperDHT from "hyperdht";
import Turn from "node-turn";
import { generateKeyPair, hash, randomBytes, toHex } from "@teamshare/crypto";
import { preparePublication } from "@teamshare/protocol";
import { connectChunkClient, createDht, serveChunks } from "@teamshare/native-network";
import {
  shutdownWebRtc,
  startSignaling,
  startWebRtcAgent,
  type ChunkSource,
  type SignalingServer,
  type WebRtcAgent,
} from "../src/index.js";

/**
 * Phase 1 spike acceptance on real sockets: Publisher seeds Agents over HyperDHT, then a real browser fetches the
 * publication from Agents over WebRTC data channels via WS signaling, verifying every chunk hash in the browser.
 * Localhost only; this does not demonstrate NAT traversal.
 */

const CHANNELS = (process.env.TEAMSHARE_BROWSERS ?? "chrome,msedge").split(",").filter(Boolean);
const REQUIRE = process.env.TEAMSHARE_REQUIRE_BROWSER === "1";

type Testnet = Awaited<ReturnType<typeof createTestnet>>;
let testnet: Testnet;
let bundle = "";
let http: Server;
let origin = "";
const fallbackHits: string[] = [];
let fallbackStore = new Map<string, Uint8Array>();

const DATA = randomBytes(3 * 1024 * 1024 + 12345);
const pub = preparePublication(DATA, {
  creator: generateKeyPair().publicKey,
  publication: "spike-video",
  kind: "file",
  chunkSize: 256 * 1024,
  now: 1_700_000_000_000,
});
const plan = {
  chunks: pub.manifestBody.chunks.map(toHex),
  size: pub.manifestBody.size,
  chunkSize: pub.manifestBody.chunkSize,
};
const expectedDigest = toHex(hash(DATA));

/** Publisher-side: serves chunks to Agents only, over authenticated HyperDHT. */
let publisherStats: { bytesServed: number; connections: number };
let publisherClose: () => Promise<void>;
const agentStores: Map<string, Uint8Array>[] = [];

async function availableChannels(): Promise<string[]> {
  const ok: string[] = [];
  for (const channel of CHANNELS) {
    try {
      const b = await chromium.launch({ channel, headless: true });
      await b.close();
      ok.push(channel);
    } catch {
      /* not installed */
    }
  }
  return ok;
}

let channels: string[] = [];

/** Address of the default-route interface (no packets are sent); avoids link-local/virtual adapters. */
async function lanIPv4(): Promise<string | undefined> {
  const s = createSocket("udp4");
  try {
    await new Promise<void>((res, rej) => {
      s.once("error", rej);
      s.connect(9, "192.0.2.1", () => res());
    });
    const ip = s.address().address;
    return ip && !ip.startsWith("127.") ? ip : undefined;
  } catch {
    return undefined;
  } finally {
    s.close();
  }
}

beforeAll(async () => {
  channels = await availableChannels();
  if (REQUIRE && channels.length === 0)
    throw new Error(`no browser available from ${CHANNELS.join(",")}`);

  const out = await build({
    entryPoints: [fileURLToPath(new URL("../../browser-core/src/index.ts", import.meta.url))],
    bundle: true,
    format: "iife",
    globalName: "TeamShare",
    platform: "browser",
    target: "es2022",
    write: false,
  });
  bundle = out.outputFiles[0]?.text ?? "";

  http = createServer((req, res) => {
    if (req.url === "/core.js") {
      res.writeHead(200, { "content-type": "text/javascript" });
      return res.end(bundle);
    }
    const m = /^\/fallback\/([0-9a-f]{64})$/.exec(req.url ?? "");
    if (m) {
      fallbackHits.push(m[1] as string);
      const b = fallbackStore.get(m[1] as string);
      res.writeHead(b ? 200 : 404, { "access-control-allow-origin": "*" });
      return res.end(b ? Buffer.from(b) : undefined);
    }
    res.writeHead(200, { "content-type": "text/html" });
    res.end('<!doctype html><script src="/core.js"></script>');
  });
  await new Promise<void>((r) => http.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;

  // Publisher seeds two Agents over the real DHT, then goes away.
  testnet = await createTestnet(4);
  const pubDht = createDht({ name: "test", bootstrap: testnet.bootstrap });
  const pubKey = HyperDHT.keyPair();
  const byId = new Map(pub.chunkData.map((c) => [toHex(hash(c)), c]));
  const served = await serveChunks(pubDht, pubKey, { get: async (id) => byId.get(id) ?? null });
  publisherStats = served.stats;
  for (let a = 0; a < 2; a++) {
    const dht = createDht({ name: "test", bootstrap: testnet.bootstrap });
    const client = await connectChunkClient(dht, pubKey.publicKey);
    const store = new Map<string, Uint8Array>();
    for (const id of plan.chunks) {
      const bytes = await client.fetch(Buffer.from(id, "hex"));
      if (!bytes) throw new Error("seed failed");
      store.set(id, bytes);
    }
    client.close();
    await dht.destroy();
    agentStores.push(store);
  }
  publisherClose = async () => {
    await served.close();
    await pubDht.destroy();
  };
  await publisherClose();
}, 120_000);

afterAll(async () => {
  await new Promise<void>((r) => http?.close(() => r()));
  await testnet?.destroy();
  shutdownWebRtc();
});

const mapSource = (
  m: Map<string, Uint8Array>,
  tamper?: (id: string, b: Uint8Array) => Uint8Array,
): ChunkSource => ({
  get: async (id) => {
    const b = m.get(id);
    return b && tamper ? tamper(id, b) : (b ?? null);
  },
});

async function withBrowser<T>(channel: string, fn: (page: Page) => Promise<T>): Promise<T> {
  const browser: Browser = await chromium.launch({ channel, headless: true });
  try {
    const page = await browser.newPage();
    await page.goto(origin);
    await page.waitForFunction(() => "TeamShare" in window);
    return await fn(page);
  } finally {
    await browser.close();
  }
}

interface BrowserResult {
  digest?: string;
  error?: string;
  rejectedChunks?: number;
  failedRequests?: number;
  fallbackChunks?: number;
  perPeer?: Record<string, number>;
  candidateTypes?: (string | null)[];
  signalingBytes?: number;
  bytesReceived?: number;
}

interface FetchArgs {
  signalingUrl: string;
  agents: string[];
  plan: typeof plan;
  iceServers?: RTCIceServer[];
  policy?: RTCIceTransportPolicy;
  fallbackUrl?: string;
  fallbackEnabled?: boolean;
  closeFirstAfter?: number;
  connectTimeoutMs?: number;
}

function browserFetch(page: Page, args: FetchArgs): Promise<BrowserResult> {
  return page.evaluate(async (a) => {
    type Core = typeof import("../../browser-core/src/index.js");
    const T = (window as unknown as { TeamShare: Core }).TeamShare;
    const peers: Awaited<ReturnType<Core["AgentPeer"]["connect"]>>[] = [];
    const errors: string[] = [];
    for (const agentKey of a.agents) {
      try {
        peers.push(
          await T.AgentPeer.connect({
            signalingUrl: a.signalingUrl,
            agentKey,
            ...(a.iceServers ? { iceServers: a.iceServers } : {}),
            ...(a.policy ? { iceTransportPolicy: a.policy } : {}),
            connectTimeoutMs: a.connectTimeoutMs ?? 15_000,
          }),
        );
      } catch (e) {
        errors.push((e as Error).message);
      }
    }
    const candidateTypes = await Promise.all(peers.map((p) => p.candidateType()));
    try {
      const fallbackUrl = a.fallbackUrl;
      const report = await T.fetchVerified(a.plan, {
        peers,
        ...(fallbackUrl ? { fallbackUrl: (h: string) => `${fallbackUrl}/${h}` } : {}),
        fallbackEnabled: !!a.fallbackEnabled,
        parallel: 3,
        onProgress: (done) => {
          if (a.closeFirstAfter && done === a.closeFirstAfter) peers[0]?.close();
        },
      });
      const digest = await crypto.subtle.digest("SHA-256", report.bytes as Uint8Array<ArrayBuffer>);
      return {
        digest: T.objectHash(report.bytes),
        sha256: T.toHex(new Uint8Array(digest)),
        rejectedChunks: report.rejectedChunks,
        failedRequests: report.failedRequests,
        fallbackChunks: report.fallbackChunks,
        perPeer: report.perPeer,
        candidateTypes,
        signalingBytes: peers.reduce(
          (n, p) => n + p.stats.signalingBytesSent + p.stats.signalingBytesReceived,
          0,
        ),
        bytesReceived: peers.reduce((n, p) => n + p.stats.bytesReceived, 0),
      };
    } catch (e) {
      return {
        error: `${(e as Error).message}${errors.length ? `; connect: ${errors.join(",")}` : ""}`,
        candidateTypes,
      };
    } finally {
      for (const p of peers) p.close();
    }
  }, args);
}

async function withAgents<T>(
  sources: ChunkSource[],
  fn: (sig: SignalingServer, agents: WebRtcAgent[]) => Promise<T>,
): Promise<T> {
  const sig = await startSignaling();
  const agents: WebRtcAgent[] = [];
  try {
    for (const source of sources) {
      agents.push(
        await startWebRtcAgent({ signalingUrl: sig.url, identity: generateKeyPair(), source }),
      );
    }
    return await fn(sig, agents);
  } finally {
    for (const a of agents) a.close();
    await sig.close();
  }
}

describe("Phase 1 spike: browser <-> native Agent over WebRTC", () => {
  it("publisher served only Agents, never a viewer", () => {
    // Two agents each received the whole publication; the publisher has no WebRTC endpoint at all.
    const total = pub.chunkData.reduce((n, c) => n + c.length, 0);
    expect(publisherStats.bytesServed).toBe(2 * total);
    expect(publisherStats.connections).toBe(2);
  });

  it("each available browser fetches and verifies a 3 MB publication from two Agents (direct path)", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    for (const channel of channels) {
      await withAgents(
        agentStores.map((s) => mapSource(s)),
        async (sig, agents) => {
          const res = await withBrowser(channel, (page) =>
            browserFetch(page, { signalingUrl: sig.url, agents: agents.map((a) => a.key), plan }),
          );
          expect(res.error, channel).toBeUndefined();
          expect(res.digest, channel).toBe(expectedDigest);
          expect(
            res.candidateTypes?.every((t) => t === "host" || t === "prflx" || t === "srflx"),
          ).toBe(true);
          const served = agents.reduce((n, a) => n + a.stats.bytesServed, 0);
          expect(served).toBeGreaterThanOrEqual(DATA.length);
          // Signaling carried only control messages: a few KB versus megabytes of media.
          expect(sig.stats.bytesIn + sig.stats.bytesOut).toBeLessThan(64 * 1024);
          expect(sig.stats.rejected).toBe(0);
          console.log(
            `[${channel}] direct: agents served ${served} B, signaling ${sig.stats.bytesIn + sig.stats.bytesOut} B, candidates ${res.candidateTypes?.join(",")}`,
          );
        },
      );
    }
  });

  it("rejects a corrupted Agent's chunks in the browser and completes from an honest Agent", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0] as string;
    const evil = (_id: string, b: Uint8Array): Uint8Array => {
      const c = b.slice();
      c[0] = (c[0] as number) ^ 0xff;
      return c;
    };
    await withAgents(
      [
        mapSource(agentStores[0] as Map<string, Uint8Array>, evil),
        mapSource(agentStores[1] as Map<string, Uint8Array>),
      ],
      async (sig, agents) => {
        const res = await withBrowser(channel, (page) =>
          browserFetch(page, { signalingUrl: sig.url, agents: agents.map((a) => a.key), plan }),
        );
        expect(res.error).toBeUndefined();
        expect(res.digest).toBe(expectedDigest);
        expect(res.rejectedChunks).toBeGreaterThanOrEqual(1);
        expect(res.perPeer?.[agents[0]?.key as string]).toBeUndefined();
      },
    );
  });

  it("survives an Agent disappearing mid-transfer (churn)", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0] as string;
    await withAgents(
      agentStores.map((s) => mapSource(s)),
      async (sig, agents) => {
        const res = await withBrowser(channel, (page) =>
          browserFetch(page, {
            signalingUrl: sig.url,
            agents: agents.map((a) => a.key),
            plan,
            closeFirstAfter: 3,
          }),
        );
        expect(res.error).toBeUndefined();
        expect(res.digest).toBe(expectedDigest);
        expect(res.perPeer?.[agents[1]?.key as string]).toBeGreaterThan(0);
      },
    );
  });

  it("uses TURN when direct paths are disallowed (relay-only policy, local TURN fixture)", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0] as string;
    const port = 30000 + Math.floor(Math.random() * 20000);
    // Bind to a LAN address: the Agent never advertises loopback candidates, and a loopback-bound relay cannot reach it.
    const ip = await lanIPv4();
    if (!ip) return ctx.skip();
    const turn = new Turn({
      listeningPort: port,
      listeningIps: [ip],
      relayIps: [ip],
      authMech: "long-term",
      credentials: { viewer: "secret" },
      realm: "teamshare.test",
      debugLevel: "OFF",
    });
    turn.start();
    try {
      await withAgents(
        [mapSource(agentStores[0] as Map<string, Uint8Array>)],
        async (sig, agents) => {
          const res = await withBrowser(channel, (page) =>
            browserFetch(page, {
              signalingUrl: sig.url,
              agents: agents.map((a) => a.key),
              plan,
              iceServers: [
                {
                  urls: `turn:${ip}:${port}?transport=udp`,
                  username: "viewer",
                  credential: "secret",
                },
              ],
              policy: "relay",
            }),
          );
          expect(res.error).toBeUndefined();
          expect(res.digest).toBe(expectedDigest);
          expect(res.candidateTypes).toEqual(["relay"]);
        },
      );
    } finally {
      turn.stop();
    }
  });

  it("with no reachable path and fallback disabled, fails with a clear error and makes no fallback request", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0] as string;
    fallbackStore = new Map(agentStores[0]);
    fallbackHits.length = 0;
    await withAgents(
      [mapSource(agentStores[0] as Map<string, Uint8Array>)],
      async (sig, agents) => {
        const disabled = await withBrowser(channel, (page) =>
          browserFetch(page, {
            signalingUrl: sig.url,
            agents: agents.map((a) => a.key),
            plan,
            policy: "relay", // no TURN configured: no candidate pair can form
            connectTimeoutMs: 4000,
            fallbackUrl: `${origin}/fallback`,
            fallbackEnabled: false,
          }),
        );
        expect(disabled.error).toMatch(/unavailable from all peers/);
        expect(fallbackHits).toEqual([]);

        const enabled = await withBrowser(channel, (page) =>
          browserFetch(page, {
            signalingUrl: sig.url,
            agents: agents.map((a) => a.key),
            plan,
            policy: "relay",
            connectTimeoutMs: 4000,
            fallbackUrl: `${origin}/fallback`,
            fallbackEnabled: true,
          }),
        );
        expect(enabled.error).toBeUndefined();
        expect(enabled.digest).toBe(expectedDigest);
        expect(enabled.fallbackChunks).toBe(plan.chunks.length);
      },
    );
  });
});
