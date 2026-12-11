import { spawn, type ChildProcess } from "node:child_process";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPair, randomBytes, type KeyPair } from "@teamshare/crypto";
import { run, toolsAvailable, type Tools } from "@teamshare/media";
import {
  liveScopes,
  signObject,
  TrustStore,
  type Delegation,
  type Signed,
} from "@teamshare/protocol";

const require = createRequire(import.meta.url);
export const tools: Tools = {
  ffmpeg: require("ffmpeg-static") as string,
  ffprobe: (require("ffprobe-static") as { path: string }).path,
};

export const requireFfmpeg = process.env["TEAMSHARE_REQUIRE_FFMPEG"] === "1";
export const requireBrowser = process.env["TEAMSHARE_REQUIRE_BROWSER"] === "1";

export async function haveFfmpeg(): Promise<boolean> {
  const ok = await toolsAvailable(tools);
  if (!ok && requireFfmpeg) throw new Error("TEAMSHARE_REQUIRE_FFMPEG=1 but ffmpeg is unavailable");
  return ok;
}

/**
 * FFmpeg used for the SRT test (listener and pusher). ffmpeg-static's Linux build accepts SRT
 * connections as a listener but never delivers data, so on Linux a distro build must be supplied via
 * TEAMSHARE_SRT_FFMPEG (CI installs one); production containers use Debian's ffmpeg.
 */
export const srtFfmpeg: string | null =
  process.env["TEAMSHARE_SRT_FFMPEG"] ?? (process.platform === "linux" ? null : tools.ffmpeg);

export async function haveSrt(): Promise<boolean> {
  const required = process.env["TEAMSHARE_REQUIRE_SRT"] === "1";
  const r = srtFfmpeg
    ? await run(srtFfmpeg, ["-hide_banner", "-protocols"]).catch(() => null)
    : null;
  const ok = !!r && /^\s*srt\s*$/m.test(r.stdout);
  if (!ok && required) throw new Error("TEAMSHARE_REQUIRE_SRT=1 but no SRT-capable FFmpeg is set");
  return ok;
}

/** Work directories live under packages/live/.data (git-ignored), never in the OS temp dir. */
export const dataDir = (name: string): string =>
  join(
    fileURLToPath(new URL("..", import.meta.url)),
    ".data",
    `${name}-${process.pid}-${Date.now()}`,
  );

export interface Creator {
  root: KeyPair;
  live: KeyPair;
  delegation: Signed<Delegation>;
  trust(): TrustStore;
}

export function makeCreator(stream: string, scoped = true): Creator {
  const root = generateKeyPair();
  const live = generateKeyPair();
  const now = Math.floor(Date.now() / 1000);
  const delegation = signObject<Delegation>(
    "delegation",
    {
      creator: root.publicKey,
      delegate: live.publicKey,
      role: "live",
      scopes: [scoped ? (liveScopes(stream)[1] as string) : "live"],
      epoch: 1,
      notBefore: now - 60,
      expires: now + 3600,
    },
    root,
  );
  return {
    root,
    live,
    delegation,
    trust: () => {
      const t = new TrustStore(root.publicKey);
      t.addDelegation(delegation);
      return t;
    },
  };
}

export const streamKey = (): string => Buffer.from(randomBytes(24)).toString("base64url");

/** A second FFmpeg acting as OBS: real-time lavfi test pattern + tone pushed over RTMP or SRT. */
export function startPush(
  url: string,
  seconds: number,
  ffmpeg: string = tools.ffmpeg,
): { child: ChildProcess; done: Promise<number | null>; stderr: () => string } {
  const child = spawn(
    ffmpeg,
    [
      "-hide_banner",
      "-nostdin",
      "-loglevel",
      "error",
      "-re",
      "-f",
      "lavfi",
      "-i",
      "testsrc2=size=640x360:rate=30",
      "-re",
      "-f",
      "lavfi",
      "-i",
      "sine=frequency=440:sample_rate=48000",
      "-t",
      String(seconds),
      "-c:v",
      "libx264",
      "-preset",
      "veryfast",
      "-tune",
      "zerolatency",
      "-g",
      "60",
      "-pix_fmt",
      "yuv420p",
      "-b:v",
      "800k",
      "-c:a",
      "aac",
      "-b:a",
      "96k",
      "-f",
      url.startsWith("srt:") ? "mpegts" : "flv",
      url,
    ],
    { stdio: ["ignore", "ignore", "pipe"], windowsHide: true },
  );
  let err = "";
  child.stderr?.on("data", (b: Buffer) => (err = (err + b.toString()).slice(-2000)));
  const done = new Promise<number | null>((resolve) => {
    child.on("error", () => resolve(-1));
    child.on("close", (code) => resolve(code));
  });
  return { child, done, stderr: () => err };
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export async function waitFor(cond: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(100);
  }
}

/** Small two-rung ladder at low bitrates so tests stay fast and quotas small. */
export const testLadder = [
  { name: "v0", height: 360, videoKbps: 600, audioKbps: 64 },
  { name: "v1", height: 240, videoKbps: 300, audioKbps: 64 },
];
