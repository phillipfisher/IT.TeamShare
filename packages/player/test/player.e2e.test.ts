import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { build } from "esbuild";
import { chromium, type Browser, type Page } from "playwright-core";
import { generateKeyPair, hash, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  encodeSigned,
  preparePackage,
  signObject,
  type Delegation,
  type Manifest,
  type PreparedPublication,
} from "@teamshare/protocol";
import { encodeHls, packageHls, planLadder, probe, run, toolsAvailable } from "@teamshare/media";
import {
  shutdownWebRtc,
  startSignaling,
  startWebRtcAgent,
  type ChunkSource,
  type SignalingServer,
  type WebRtcAgent,
} from "@teamshare/webrtc-gateway";

/**
 * Phase 3 acceptance on real sockets and real browsers: FFmpeg-encoded HLS, signed manifests,
 * WebRTC Agents, HLS.js custom loader, and a CMS key-release TEST FIXTURE (not the real CMS).
 */

const CHANNELS = (process.env.TEAMSHARE_BROWSERS ?? "chrome,msedge").split(",").filter(Boolean);
const REQUIRE = process.env.TEAMSHARE_REQUIRE_BROWSER === "1";
const require = createRequire(import.meta.url);
const tools = {
  ffmpeg: require("ffmpeg-static") as string,
  ffprobe: (require("ffprobe-static") as { path: string }).path,
};

let channels: string[] = [];
let workDir = "";
let http: Server;
let origin = "";
let bundle = "";
const keyRequests: { publication: string; allowed: boolean }[] = [];

const root = generateKeyPair();
const server = generateKeyPair();
const NOW = Math.floor(Date.now() / 1000);
const delegation = encodeSigned(
  signObject<Delegation>(
    "delegation",
    {
      creator: root.publicKey,
      delegate: server.publicKey,
      role: "server",
      scopes: ["publish", "catalog"],
      epoch: 1,
      notBefore: NOW - 60,
      expires: NOW + 3600,
    },
    root,
  ),
);
const privateKey = randomBytes(32);
let publicPub: PreparedPublication;
let privatePub: PreparedPublication;

const signManifest = (p: PreparedPublication, signer: KeyPair): string =>
  toHex(encodeSigned(signObject<Manifest>("manifest", p.manifestBody, signer)));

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

const haveFfmpeg = await toolsAvailable(tools);
if (!haveFfmpeg && process.env.TEAMSHARE_REQUIRE_FFMPEG === "1") {
  throw new Error("FFmpeg required (TEAMSHARE_REQUIRE_FFMPEG=1) but ffmpeg-static is unusable");
}

beforeAll(async () => {
  channels = await availableChannels();
  if (REQUIRE && channels.length === 0) throw new Error("no browser available");
  if (!haveFfmpeg) return;
  workDir = await mkdtemp(join(tmpdir(), "ts-play-"));
  const src = join(workDir, "src.mp4");
  const r = await run(tools.ffmpeg, [
    "-hide_banner",
    "-loglevel",
    "error",
    "-y",
    "-f",
    "lavfi",
    "-i",
    "testsrc2=size=640x360:rate=30",
    "-f",
    "lavfi",
    "-i",
    "sine=frequency=440:sample_rate=48000",
    "-t",
    "16",
    "-c:v",
    "libx264",
    "-pix_fmt",
    "yuv420p",
    "-c:a",
    "aac",
    "-shortest",
    src,
  ]);
  if (r.code !== 0) throw new Error(r.stderr);
  const p = await probe(src, tools);
  const out = join(workDir, "hls");
  await encodeHls(src, out, p, planLadder(p), { tools });
  const base = { creator: root.publicKey, kind: "vod" as const, now: NOW, chunkSize: 64 * 1024 };
  publicPub = await packageHls(out, { ...base, publication: "public-vod" });
  privatePub = await packageHls(out, { ...base, publication: "private-vod", key: privateKey });

  const out2 = await build({
    entryPoints: [fileURLToPath(new URL("./entry.ts", import.meta.url))],
    bundle: true,
    format: "iife",
    globalName: "TS",
    platform: "browser",
    target: "es2022",
    write: false,
  });
  bundle = out2.outputFiles[0]?.text ?? "";

  http = createServer((req, res) => {
    if (req.url === "/bundle.js") {
      res.writeHead(200, { "content-type": "text/javascript" });
      return res.end(bundle);
    }
    // CMS KEY-RELEASE TEST FIXTURE: entitlement is a cookie; the real CMS contract is pending.
    const m = /^\/cms\/keys\/([\w-]+)$/.exec(req.url ?? "");
    if (m && req.method === "POST") {
      const allowed = /(?:^|;\s*)session=entitled(?:;|$)/.test(req.headers.cookie ?? "");
      keyRequests.push({ publication: m[1] as string, allowed });
      if (!allowed || m[1] !== "private-vod") {
        res.writeHead(403);
        return res.end();
      }
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      return res.end(JSON.stringify({ key: toHex(privateKey), keyEpoch: 0 }));
    }
    res.writeHead(200, { "content-type": "text/html" });
    res.end('<!doctype html><div id="app"></div><script src="/bundle.js"></script>');
  });
  await new Promise<void>((r2) => http.listen(0, "127.0.0.1", r2));
  origin = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
}, 180_000);

afterAll(async () => {
  await new Promise<void>((r) => (http ? http.close(() => r()) : r()));
  if (workDir) await rm(workDir, { recursive: true, force: true });
  shutdownWebRtc();
});

const sourceOf = (
  pubs: PreparedPublication[],
  tamper?: (b: Uint8Array) => Uint8Array,
): ChunkSource => {
  const m = new Map<string, Uint8Array>();
  for (const p of pubs) for (const c of p.chunkData) m.set(toHex(hash(c)), c);
  return { get: async (id) => (m.has(id) ? (tamper ? tamper(m.get(id)!) : m.get(id)!) : null) };
};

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

async function withPage<T>(
  channel: string,
  fn: (page: Page) => Promise<T>,
  entitled = false,
): Promise<T> {
  const browser: Browser = await chromium.launch({
    channel,
    headless: true,
    args: ["--autoplay-policy=no-user-gesture-required"],
  });
  try {
    const ctx = await browser.newContext();
    if (entitled) {
      await ctx.addCookies([{ name: "session", value: "entitled", url: origin }]);
    }
    const page = await ctx.newPage();
    await page.goto(origin);
    await page.waitForFunction(() => "TS" in window);
    return await fn(page);
  } finally {
    await browser.close();
  }
}

interface PlayArgs {
  signalingUrl: string;
  agents: string[];
  manifestHex: string;
  rootHex: string;
  delegationHex: string;
  origin: string;
  seekTo: number;
}

interface PlayResult {
  error?: string;
  state?: string;
  reachedTime?: number;
  afterSeek?: number;
  levels?: number;
  levelPaths?: string[];
  rejectedChunks?: number;
  loaded?: string[];
  untrustedLoads?: number;
}

function play(page: Page, a: PlayArgs): Promise<PlayResult> {
  return page.evaluate(async (a) => {
    type Mod = typeof import("./entry.js");
    const { core, player } = (window as unknown as { TS: Mod }).TS;
    const loaded: string[] = [];
    const peers = [];
    for (const k of a.agents)
      peers.push(await core.AgentPeer.connect({ signalingUrl: a.signalingUrl, agentKey: k }));
    const pool = new core.PeerPool(peers);
    let manifest;
    try {
      manifest = core.verifyManifest(core.fromHex(a.manifestHex), {
        root: core.fromHex(a.rootHex),
        delegations: [core.fromHex(a.delegationHex)],
      });
    } catch (e) {
      return { error: `manifest: ${(e as Error).message}` };
    }
    const p = await player.TeamSharePlayer.create(document.getElementById("app")!, {
      manifest,
      pool,
      keyProvider: core.httpKeyProvider((id) => `${a.origin}/cms/keys/${id}`),
      onLoaded: (path) => loaded.push(path),
    });
    const wait = async (cond: () => boolean, ms: number): Promise<boolean> => {
      const end = performance.now() + ms;
      while (performance.now() < end) {
        if (cond()) return true;
        if (p.root.getAttribute("data-state") === "error") return false;
        await new Promise((r) => setTimeout(r, 100));
      }
      return cond();
    };
    try {
      if (p.root.getAttribute("data-state") === "error") {
        return { error: p.root.getAttribute("data-error") ?? "error", state: "error", loaded };
      }
      p.video.muted = true;
      await wait(() => p.root.getAttribute("data-state") === "ready", 20_000);
      p.toggle();
      await wait(() => p.video.currentTime > 2, 25_000);
      const reachedTime = p.video.currentTime;
      p.seekTo(a.seekTo);
      await wait(() => p.video.currentTime > a.seekTo + 1, 25_000);
      const afterSeek = p.video.currentTime;
      // Force a rendition that has not been used yet and wait until one of its segments arrives.
      const levels = p.hls?.levels ?? [];
      const used = new Set(loaded.filter((x) => x.endsWith(".m4s")).map((x) => x.split("/")[0]!));
      const target = levels.findIndex(
        (l) => !used.has(player.pathFromUrl(manifest, l.uri).split("/")[0]!),
      );
      const lowName =
        target >= 0
          ? `${player.pathFromUrl(manifest, levels[target]!.uri).split("/")[0]}/`
          : "none";
      p.setLevel(target);
      p.seekTo(1);
      await wait(() => loaded.some((x) => x.startsWith(lowName) && x.endsWith(".m4s")), 25_000);
      const levelPaths = [
        ...new Set(loaded.filter((x) => x.endsWith(".m4s")).map((x) => x.split("/")[0]!)),
      ];
      return {
        state: p.root.getAttribute("data-state") ?? "",
        ...(p.root.getAttribute("data-error") ? { error: p.root.getAttribute("data-error")! } : {}),
        reachedTime,
        afterSeek,
        levels: levels.length,
        levelPaths,
        rejectedChunks: pool.report.rejectedChunks,
        loaded,
      };
    } finally {
      p.destroy();
      for (const peer of peers) peer.close();
    }
  }, a);
}

const corrupt = (b: Uint8Array): Uint8Array => {
  const c = b.slice();
  c[c.length - 1] = (c[c.length - 1] as number) ^ 1;
  return c;
};

describe.runIf(haveFfmpeg)("Phase 3: HLS playback through verified Agents", () => {
  it("plays, seeks and switches quality for a public publication in every available browser", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    for (const channel of channels) {
      await withAgents([sourceOf([publicPub]), sourceOf([publicPub])], async (sig, agents) => {
        const res = await withPage(channel, (page) =>
          play(page, {
            signalingUrl: sig.url,
            agents: agents.map((x) => x.key),
            manifestHex: signManifest(publicPub, server),
            rootHex: toHex(root.publicKey),
            delegationHex: toHex(delegation),
            origin,
            seekTo: 9,
          }),
        );
        expect(res.error, channel).toBeUndefined();
        expect(res.reachedTime, channel).toBeGreaterThan(2);
        expect(res.afterSeek, channel).toBeGreaterThan(10);
        expect(res.levels, channel).toBe(2);
        expect(res.levelPaths?.sort(), channel).toEqual(["v0", "v1"]);
        expect(res.loaded?.[0]).toBe("master.m3u8");
        console.log(
          `[${channel}] public: reached ${res.reachedTime?.toFixed(1)}s, after seek ${res.afterSeek?.toFixed(1)}s, files ${res.loaded?.length}, agents served ${agents.reduce((n, x) => n + x.stats.bytesServed, 0)} B`,
        );
      });
    }
  });

  it("plays a private publication for an entitled viewer and denies others", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0]!;
    await withAgents([sourceOf([privatePub])], async (sig, agents) => {
      const args = {
        signalingUrl: sig.url,
        agents: agents.map((x) => x.key),
        manifestHex: signManifest(privatePub, server),
        rootHex: toHex(root.publicKey),
        delegationHex: toHex(delegation),
        origin,
        seekTo: 5,
      };
      keyRequests.length = 0;
      const denied = await withPage(channel, (page) => play(page, args), false);
      expect(denied.error).toMatch(/do not have access/);
      expect(denied.loaded).toEqual([]);
      const ok = await withPage(channel, (page) => play(page, args), true);
      expect(ok.error).toBeUndefined();
      expect(ok.afterSeek).toBeGreaterThan(6);
      expect(keyRequests).toEqual([
        { publication: "private-vod", allowed: false },
        { publication: "private-vod", allowed: true },
      ]);
    });
    // The Agent only ever held ciphertext: no chunk equals any plaintext file chunk.
    const plain = new Set(publicPub.chunkData.map((c) => toHex(hash(c))));
    expect(privatePub.chunkData.some((c) => plain.has(toHex(hash(c))))).toBe(false);
  });

  it("rejects a corrupting Agent and keeps playing from an honest one", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const channel = channels[0]!;
    await withAgents(
      [sourceOf([publicPub], corrupt), sourceOf([publicPub])],
      async (sig, agents) => {
        const res = await withPage(channel, (page) =>
          play(page, {
            signalingUrl: sig.url,
            agents: agents.map((x) => x.key),
            manifestHex: signManifest(publicPub, server),
            rootHex: toHex(root.publicKey),
            delegationHex: toHex(delegation),
            origin,
            seekTo: 6,
          }),
        );
        expect(res.error).toBeUndefined();
        expect(res.rejectedChunks).toBeGreaterThanOrEqual(1);
        expect(res.afterSeek).toBeGreaterThan(7);
      },
    );
  });

  it("downloads a private file with verification, interruption and resume", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    const data = randomBytes(600 * 1024 + 123);
    const filePub = preparePackage(
      [{ path: "docs/report.bin", contentType: "application/octet-stream", bytes: data }],
      {
        creator: root.publicKey,
        publication: "private-file",
        kind: "file",
        now: NOW,
        chunkSize: 64 * 1024,
        key: privateKey,
      },
    );
    const digest = createHash("sha256").update(data).digest("hex");
    await withAgents([sourceOf([filePub])], async (sig, agents) => {
      const res = await withPage(channels[0]!, (page) =>
        page.evaluate(
          async (a) => {
            type Mod = typeof import("./entry.js");
            const { core, player } = (window as unknown as { TS: Mod }).TS;
            const peer = await core.AgentPeer.connect({
              signalingUrl: a.signalingUrl,
              agentKey: a.agent,
            });
            const pool = new core.PeerPool([peer]);
            const manifest = core.verifyManifest(core.fromHex(a.manifestHex), {
              root: core.fromHex(a.rootHex),
              delegations: [core.fromHex(a.delegationHex)],
            });
            const key = core.fromHex(a.keyHex);
            const buf = new Uint8Array(manifest.size);
            let writes = 0;
            const sink = {
              write: async (off: number, b: Uint8Array) => {
                buf.set(b, off);
                writes++;
              },
              close: async () => undefined,
            };
            const ac = new AbortController();
            let completed: number[] = [];
            let interrupted = false;
            try {
              await player.downloadFile({
                manifest,
                pool,
                path: "docs/report.bin",
                sink,
                key,
                signal: ac.signal,
                parallel: 1,
                onProgress: (p) => {
                  completed = p.completed;
                  if (p.completed.length >= 3) ac.abort();
                },
              });
            } catch (e) {
              interrupted = true;
              completed = (e as { completed?: number[] }).completed ?? completed;
            }
            const firstWrites = writes;
            const result = await player.downloadFile({
              manifest,
              pool,
              path: "docs/report.bin",
              sink,
              key,
              resume: completed,
            });
            const sha = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
            peer.close();
            return {
              interrupted,
              resumedFrom: completed.length,
              firstWrites,
              totalWrites: writes,
              chunks: result.completed.length,
              sha: core.toHex(sha),
            };
          },
          {
            signalingUrl: sig.url,
            agent: agents[0]!.key,
            manifestHex: signManifest(filePub, server),
            rootHex: toHex(root.publicKey),
            delegationHex: toHex(delegation),
            keyHex: toHex(privateKey),
          },
        ),
      );
      expect(res.interrupted).toBe(true);
      expect(res.resumedFrom).toBeGreaterThanOrEqual(3);
      expect(res.chunks).toBe(10);
      // Resume writes only the chunks missing after the interruption.
      expect(res.totalWrites).toBe(10);
      expect(res.sha).toBe(digest);
    });
  });

  it("refuses a manifest signed by an undelegated key", async (ctx) => {
    if (channels.length === 0) ctx.skip();
    await withAgents([sourceOf([publicPub])], async (sig, agents) => {
      const res = await withPage(channels[0]!, (page) =>
        play(page, {
          signalingUrl: sig.url,
          agents: agents.map((x) => x.key),
          manifestHex: signManifest(publicPub, generateKeyPair()),
          rootHex: toHex(root.publicKey),
          delegationHex: toHex(delegation),
          origin,
          seekTo: 1,
        }),
      );
      expect(res.error).toMatch(/not delegated/);
    });
  });
});
