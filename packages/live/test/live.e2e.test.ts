import { createServer, type Server } from "node:http";
import { rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { build, type Plugin } from "esbuild";
import { chromium, type Browser, type Page } from "playwright-core";
import { generateKeyPair, randomBytes, toHex } from "@teamshare/crypto";
import { encodeSigned } from "@teamshare/protocol";
import {
  shutdownWebRtc,
  startSignaling,
  startWebRtcAgent,
  type WebRtcAgent,
} from "@teamshare/webrtc-gateway";
import { followUpstream, LiveRelay, LiveSession } from "../src/index.js";
import {
  dataDir,
  haveFfmpeg,
  makeCreator,
  requireBrowser,
  startPush,
  streamKey,
  testLadder,
  tools,
  waitFor,
} from "./fixtures.js";

/**
 * Phase 6 acceptance on real sockets and real browsers: FFmpeg RTMP push -> authenticating proxy
 * -> FFmpeg live HLS -> signed live log -> two Agent relays (verify + store) -> WebRTC -> browser
 * LiveFollower (verifies every entry, synthesises playlists) -> HLS.js. The CMS key endpoint is a
 * TEST FIXTURE (cookie entitlement), not the real CMS.
 */

const CHANNELS = (process.env.TEAMSHARE_BROWSERS ?? "chrome,msedge").split(",").filter(Boolean);
const ok = await haveFfmpeg();
const channels: string[] = [];
let http: Server | null = null;
let origin = "";
let bundle = "";
const liveKey = randomBytes(32);
const keyRequests: { stream: string; allowed: boolean }[] = [];
const dirs: string[] = [];
const dir = (name: string): string => {
  const d = dataDir(name);
  dirs.push(d);
  return d;
};

/** Bundle browser-core and player from source (single copy of each module). */
const sourcePlugin: Plugin = {
  name: "teamshare-src",
  setup(b) {
    const map: Record<string, string> = {
      "@teamshare/browser-core": "../../browser-core/src/index.ts",
      "@teamshare/player": "../../player/src/index.ts",
    };
    b.onResolve({ filter: /^@teamshare\/(browser-core|player)$/ }, (args) => ({
      path: fileURLToPath(new URL(map[args.path] as string, import.meta.url)),
    }));
  },
};

beforeAll(async () => {
  for (const channel of CHANNELS) {
    try {
      const b = await chromium.launch({ channel, headless: true });
      await b.close();
      channels.push(channel);
    } catch {
      /* not installed */
    }
  }
  if (requireBrowser && channels.length === 0) throw new Error("no browser available");
  if (!ok || channels.length === 0) return;
  const out = await build({
    entryPoints: [fileURLToPath(new URL("./browser-entry.ts", import.meta.url))],
    bundle: true,
    format: "iife",
    globalName: "TS",
    platform: "browser",
    target: "es2022",
    write: false,
    plugins: [sourcePlugin],
  });
  bundle = out.outputFiles[0]?.text ?? "";
  http = createServer((req, res) => {
    if (req.url === "/bundle.js") {
      res.writeHead(200, { "content-type": "text/javascript" });
      return res.end(bundle);
    }
    // CMS LIVE KEY-RELEASE TEST FIXTURE: entitlement is a cookie; the real CMS contract is pending.
    const m = /^\/cms\/live-keys\/([\w.-]+)$/.exec(req.url ?? "");
    if (m && req.method === "POST") {
      const allowed = /(?:^|;\s*)session=entitled(?:;|$)/.test(req.headers.cookie ?? "");
      keyRequests.push({ stream: m[1] as string, allowed });
      if (!allowed) {
        res.writeHead(403);
        return res.end();
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      return res.end(JSON.stringify({ key: toHex(liveKey), keyEpoch: 0 }));
    }
    res.writeHead(200, { "content-type": "text/html" });
    res.end('<!doctype html><div id="app"></div><script src="/bundle.js"></script>');
  });
  await new Promise<void>((r) => http?.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
}, 60_000);

afterAll(async () => {
  await new Promise<void>((r) => (http ? http.close(() => r()) : r()));
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  shutdownWebRtc();
});

interface LiveArgs {
  signalingUrl: string;
  agents: string[];
  rootHex: string;
  delegationHex: string;
  stream: string;
  origin: string;
}

interface LiveResult {
  error?: string;
  joinMs?: number;
  played?: number;
  latencies?: number[];
  ended?: boolean;
  endState?: string;
  levels?: number;
  rejectedChunks?: number;
  entriesVerified?: number;
  entriesRejected?: number;
  loaded?: string[];
}

function watch(page: Page, a: LiveArgs): Promise<LiveResult> {
  return page.evaluate(async (a) => {
    type Mod = typeof import("./browser-entry.js");
    const { core, player } = (window as unknown as { TS: Mod }).TS;
    const loaded: string[] = [];
    const peers = [];
    for (const k of a.agents) {
      peers.push(await core.AgentPeer.connect({ signalingUrl: a.signalingUrl, agentKey: k }));
    }
    const pool = new core.PeerPool(peers);
    const t0 = performance.now();
    const p = await player.TeamSharePlayer.createLive(document.getElementById("app")!, {
      live: {
        pool,
        trust: { root: core.fromHex(a.rootHex), delegations: [core.fromHex(a.delegationHex)] },
        stream: a.stream,
      },
      keyProvider: core.httpLiveKeyProvider((s) => `${a.origin}/cms/live-keys/${s}`),
      autoplay: true,
      onLoaded: (path) => loaded.push(path),
    });
    const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
    const wait = async (cond: () => boolean, ms: number): Promise<boolean> => {
      const end = performance.now() + ms;
      while (performance.now() < end) {
        if (cond()) return true;
        if (p.root.getAttribute("data-state") === "error") return false;
        await sleep(100);
      }
      return cond();
    };
    try {
      if (p.root.getAttribute("data-state") === "error") {
        return { error: p.root.getAttribute("data-error") ?? "error", loaded };
      }
      p.video.muted = true;
      void p.video.play().catch(() => undefined);
      await wait(() => p.video.currentTime > 0.5, 30_000);
      const joinMs = Math.round(performance.now() - t0);
      const start = p.video.currentTime;
      const latencies: number[] = [];
      for (let i = 0; i < 10; i++) {
        await sleep(500);
        const l = p.liveLatencyMs();
        if (l !== null) latencies.push(Math.round(l));
      }
      const played = p.video.currentTime - start;
      // The encoder stops; after the reconnect timeout the signed end record arrives.
      const ended = await wait(
        () => p.follower?.log.end !== null && p.follower?.log.end !== undefined,
        45_000,
      );
      await wait(() => p.root.getAttribute("data-state") === "ended", 20_000);
      const err = p.root.getAttribute("data-error");
      return {
        ...(err ? { error: err } : {}),
        joinMs,
        played,
        latencies,
        ended,
        endState: p.root.getAttribute("data-state") ?? "",
        levels: p.hls?.levels.length ?? 0,
        rejectedChunks: pool.report.rejectedChunks,
        entriesVerified: p.follower?.stats.entries ?? 0,
        entriesRejected: p.follower?.stats.rejected ?? 0,
        loaded,
      };
    } finally {
      p.destroy();
      for (const peer of peers) peer.close();
    }
  }, a);
}

async function withPage<T>(channel: string, entitled: boolean, fn: (p: Page) => Promise<T>) {
  const browser: Browser = await chromium.launch({
    channel,
    headless: true,
    args: ["--autoplay-policy=no-user-gesture-required"],
  });
  try {
    const ctx = await browser.newContext();
    if (entitled) await ctx.addCookies([{ name: "session", value: "entitled", url: origin }]);
    const page = await ctx.newPage();
    await page.goto(origin);
    await page.waitForFunction(() => "TS" in window);
    return await fn(page);
  } finally {
    await browser.close();
  }
}

/** One live stream with two Agent relays; the encoder pushes `seconds` of real-time video. */
async function liveStream(
  name: string,
  seconds: number,
  key: Uint8Array | null,
  fn: (args: LiveArgs, session: LiveSession) => Promise<void>,
): Promise<void> {
  const stream = `${name}-${Date.now()}`;
  const c = makeCreator(stream);
  const sk = streamKey();
  const session = await LiveSession.start({
    dir: dir(name),
    tools,
    signer: c.live,
    creator: c.root.publicKey,
    stream,
    streamKey: sk,
    ladder: testLadder,
    quota: 50_000_000,
    reconnectTimeoutMs: 3_000,
    ...(key ? { key } : {}),
  });
  const relays = [0, 1].map(
    (i) =>
      new LiveRelay({
        trust: c.trust(),
        creator: c.root.publicKey,
        stream,
        dir: dir(`${name}-relay${i}`),
        quota: 50_000_000,
      }),
  );
  const unsub = relays.map((r) => followUpstream(r, session));
  const sig = await startSignaling();
  const agents: WebRtcAgent[] = [];
  const push = startPush(`${session.ingestUrl}/${sk}`, seconds);
  try {
    for (const relay of relays) {
      agents.push(
        await startWebRtcAgent({
          signalingUrl: sig.url,
          identity: generateKeyPair(),
          source: relay,
        }),
      );
    }
    await waitFor(() => session.status().segmentsLogged > 0, 20_000, "first live segment");
    await fn(
      {
        signalingUrl: sig.url,
        agents: agents.map((x) => x.key),
        rootHex: toHex(c.root.publicKey),
        delegationHex: toHex(encodeSigned(c.delegation)),
        stream,
        origin,
      },
      session,
    );
    // Viewers fetched only from Agents: the session object itself was never a WebRTC source.
    expect(agents.reduce((n, x) => n + x.stats.bytesServed, 0)).toBeGreaterThan(0);
  } finally {
    push.child.kill();
    await push.done;
    for (const a of agents) a.close();
    await sig.close();
    unsub.forEach((u) => u());
    await session.destroy();
    for (const r of relays) await r.destroy();
  }
}

const stats = (xs: number[]): string =>
  xs.length
    ? `min ${Math.min(...xs)} / median ${[...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]} / max ${Math.max(...xs)} ms`
    : "no samples";

describe.runIf(ok)("Phase 6: live playback through verified Agents in a real browser", () => {
  it(
    "plays a public live stream to its signed end in every available browser",
    { timeout: 240_000 },
    async (ctx) => {
      if (channels.length === 0) ctx.skip();
      for (const channel of channels) {
        await liveStream("pub", 22, null, async (args, session) => {
          expect(session.admitViewer("viewer-1").admitted).toBe(true);
          const res = await withPage(channel, false, (page) => watch(page, args));
          expect(res.error, channel).toBeUndefined();
          expect(res.played, channel).toBeGreaterThan(3);
          expect(res.levels, channel).toBe(2);
          expect(res.loaded?.[0], channel).toBe("master.m3u8");
          expect(res.rejectedChunks, channel).toBe(0);
          expect(res.entriesRejected, channel).toBe(0);
          expect(res.ended, channel).toBe(true);
          expect(res.endState, channel).toBe("ended");
          console.log(
            `[${channel}] live public: join ${res.joinMs} ms, played ${res.played?.toFixed(1)} s, ` +
              `glass-to-glass-ish latency ${stats(res.latencies ?? [])}; ` +
              `ingest->available ${session.status().latency.avgMs} ms avg; ` +
              `entries verified ${res.entriesVerified}, files ${res.loaded?.length}`,
          );
        });
      }
    },
  );

  it(
    "plays a private live stream only for an entitled viewer",
    { timeout: 180_000 },
    async (ctx) => {
      if (channels.length === 0) ctx.skip();
      const channel = channels[0] as string;
      keyRequests.length = 0;
      await liveStream("priv", 22, liveKey, async (args, session) => {
        const denied = await withPage(channel, false, (page) => watch(page, args));
        expect(denied.error).toMatch(/do not have access/);
        expect(denied.loaded).toEqual([]);
        const res = await withPage(channel, true, (page) => watch(page, args));
        expect(res.error).toBeUndefined();
        expect(res.played).toBeGreaterThan(3);
        expect(res.ended).toBe(true);
        expect(keyRequests.map((k) => k.allowed)).toEqual([false, true]);
        // Agents hold only ciphertext: no stored init segment starts with an MP4 'ftyp' box.
        const inits = session.entries().filter((e) => e.entry.op === "init");
        expect(inits.length).toBeGreaterThan(0);
        for (const e of inits) {
          const b = await session.get(toHex(e.entry.hash as Uint8Array));
          if (b) expect(Buffer.from(b.subarray(4, 8)).toString("latin1")).not.toBe("ftyp");
        }
        console.log(
          `[${channel}] live private: join ${res.joinMs} ms, played ${res.played?.toFixed(1)} s, ` +
            `glass-to-glass-ish latency ${stats(res.latencies ?? [])}`,
        );
      });
    },
  );
});
