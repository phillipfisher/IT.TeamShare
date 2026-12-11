// Test fixtures (TEST ONLY). Keys here are generated per run; nothing is read from other repos.
import { createRequire } from "node:module";
import { mkdir, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { generateKeyPair, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import { run, toolsAvailable, type Tools } from "@teamshare/media";
import {
  TrustStore,
  decodeSigned,
  encodeSigned,
  signObject,
  type Delegation,
  type Role,
} from "@teamshare/protocol";

const here = dirname(fileURLToPath(import.meta.url));
export const repoRoot = join(here, "..", "..", "..");

/** Scratch dir under <package>/test/.data (gitignored); never the OS temp dir. */
export async function scratch(testDir: string, name: string): Promise<string> {
  const d = join(testDir, ".data", `${name}-${toHex(randomBytes(4))}`);
  await mkdir(d, { recursive: true });
  return d;
}

export async function removeDir(d: string): Promise<void> {
  await rm(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

const require = createRequire(import.meta.url);
export const tools: Tools = {
  ffmpeg: require("ffmpeg-static") as string,
  ffprobe: (require("ffprobe-static") as { path: string }).path,
};
export const haveTools = await toolsAvailable(tools);
if (!haveTools && process.env["TEAMSHARE_REQUIRE_FFMPEG"] === "1")
  throw new Error("FFmpeg is required (TEAMSHARE_REQUIRE_FFMPEG=1) but unavailable");

/** A tiny real H.264/AAC source (lavfi test pattern). */
export async function makeVideo(path: string, seconds = 2): Promise<void> {
  const r = await run(tools.ffmpeg, [
    "-hide_banner",
    "-loglevel",
    "error",
    "-y",
    "-f",
    "lavfi",
    "-i",
    "testsrc2=size=320x180:rate=15",
    "-f",
    "lavfi",
    "-i",
    "sine=frequency=440:sample_rate=48000",
    "-t",
    String(seconds),
    "-c:v",
    "libx264",
    "-pix_fmt",
    "yuv420p",
    "-c:a",
    "aac",
    "-shortest",
    path,
  ]);
  if (r.code !== 0) throw new Error(r.stderr);
}

export interface Creator {
  root: KeyPair;
  server: KeyPair;
  desktop: KeyPair;
  /** Encoded signed delegations: server (catalog/publish/assign) and desktop (publish). */
  delegations: Uint8Array[];
  trust: (clock?: () => number) => TrustStore;
}

export function makeCreator(): Creator {
  const root = generateKeyPair();
  const server = generateKeyPair();
  const desktop = generateKeyPair();
  const now = Math.floor(Date.now() / 1000);
  const del = (k: KeyPair, role: Role, scopes: string[]): Uint8Array =>
    encodeSigned(
      signObject<Delegation>(
        "delegation",
        {
          creator: root.publicKey,
          delegate: k.publicKey,
          role,
          scopes,
          epoch: 1,
          notBefore: now - 3600,
          expires: now + 30 * 86_400,
        },
        root,
      ),
    );
  const delegations = [
    del(server, "server", ["catalog", "publish", "assign"]),
    del(desktop, "desktop", ["publish"]),
  ];
  return {
    root,
    server,
    desktop,
    delegations,
    trust: (clock) => {
      const t = new TrustStore(root.publicKey, clock);
      for (const d of delegations) t.addDelegation(decodeSigned<Delegation>(d, "delegation"));
      return t;
    },
  };
}

export interface Testnet {
  bootstrap: { host: string; port: number }[];
  destroy(): Promise<void>;
}

/** The real hyperdht testnet (local bootstrap nodes on localhost UDP). */
export async function createTestnet(size = 4): Promise<Testnet> {
  const req = createRequire(join(repoRoot, "packages", "native-network", "package.json"));
  const mod = (await import(pathToFileURL(req.resolve("hyperdht/testnet.js")).href)) as {
    default: (size: number) => Promise<Testnet>;
  };
  return mod.default(size);
}

export async function waitFor(
  cond: () => boolean | Promise<boolean>,
  timeoutMs = 30_000,
  what = "condition",
): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}
