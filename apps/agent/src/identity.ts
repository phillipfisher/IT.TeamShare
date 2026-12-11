import { timingSafeEqual } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import {
  equalBytes,
  fromHex,
  generateKeyPair,
  randomBytes,
  sign,
  toHex,
  verify,
  type KeyPair,
} from "@teamshare/crypto";
import { readIfExists, writeFileAtomic } from "./fsutil.js";

export const IDENTITY_FILE = "identity.json";
export const TOKEN_FILE = "control.token";

/** Creates the data directory with owner-only permissions where the OS supports it. */
export async function ensureDataDir(dir: string): Promise<void> {
  await mkdir(dir, { recursive: true, mode: 0o700 });
}

/**
 * Persistent Ed25519 identity of this Agent. The same key authenticates HyperDHT (Noise) connections,
 * signaling registration and WebRTC answer proofs, so peers see one stable identity.
 */
export async function loadOrCreateIdentity(dataDir: string): Promise<KeyPair> {
  const path = join(dataDir, IDENTITY_FILE);
  const raw = await readIfExists(path);
  if (raw) {
    const j = JSON.parse(raw.toString("utf8")) as { publicKey?: string; secretKey?: string };
    if (typeof j.publicKey !== "string" || typeof j.secretKey !== "string")
      throw new Error("identity file is malformed");
    const kp = { publicKey: fromHex(j.publicKey), secretKey: fromHex(j.secretKey) };
    const probe = randomBytes(32);
    if (
      kp.publicKey.length !== 32 ||
      kp.secretKey.length !== 64 ||
      !equalBytes(kp.secretKey.subarray(32), kp.publicKey) ||
      !verify(
        "teamshare/agent-identity-check",
        probe,
        sign("teamshare/agent-identity-check", probe, kp.secretKey),
        kp.publicKey,
      )
    )
      throw new Error("identity file is inconsistent; refusing to start with a corrupted identity");
    return kp;
  }
  const kp = generateKeyPair();
  await writeFileAtomic(
    path,
    JSON.stringify({ v: 1, publicKey: toHex(kp.publicKey), secretKey: toHex(kp.secretKey) }),
    0o600,
  );
  return kp;
}

/** Random 256-bit bearer token for the local control API, stored owner-only in the data dir. */
export async function loadOrCreateToken(dataDir: string): Promise<string> {
  const path = join(dataDir, TOKEN_FILE);
  const raw = await readIfExists(path);
  if (raw) {
    const t = raw.toString("utf8").trim();
    if (/^[0-9a-f]{64}$/.test(t)) return t;
  }
  const token = toHex(randomBytes(32));
  await writeFileAtomic(path, `${token}\n`, 0o600);
  return token;
}

export async function readToken(dataDir: string): Promise<string | null> {
  const raw = await readIfExists(join(dataDir, TOKEN_FILE));
  return raw ? raw.toString("utf8").trim() : null;
}

/** Constant-time comparison of a presented bearer token. */
export function tokenMatches(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}
