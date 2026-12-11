import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { fromHex, keyPairFromSeed, type KeyPair } from "@teamshare/crypto";
import type { JWK } from "jose";

/** Reads `NAME`, or the contents of the file named by `NAME_FILE` (Docker/K8s secrets). */
export function envOrFile(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const f = env[`${name}_FILE`];
  if (f) return readFileSync(f, "utf8").trim();
  const v = env[name];
  return v === undefined || v === "" ? undefined : v.trim();
}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const v = envOrFile(env, name);
  if (!v) throw new Error(`missing required setting ${name} (or ${name}_FILE)`);
  return v;
}

const hex32 = (v: string, name: string): Uint8Array => {
  if (!/^[0-9a-fA-F]{64}$/.test(v)) throw new Error(`${name} must be 64 hex characters`);
  return fromHex(v.toLowerCase());
};

const list = (v: string | undefined): string[] =>
  (v ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

export interface ServerConfig {
  dataDir: string;
  host: string;
  port: number;
  creator: Uint8Array;
  signer: KeyPair;
  delegations: Uint8Array[];
  revocations: Uint8Array[];
  /** `TEAMSHARE_DELEGATIONS_FILE` / `TEAMSHARE_REVOCATIONS_FILE`, re-read by POST /api/trust/reload. */
  trustFiles: { delegations?: string; revocations?: string };
  cmsJwk: JWK;
  jwtAudience?: string;
  jwtMaxAgeSeconds?: number;
  publicOrigin: string;
  allowedOrigins: string[];
  keyReleaseOrigins: string[];
  csrfSecret: Uint8Array;
  kek?: Uint8Array;
  importRoot?: string;
  dhtSeed?: Uint8Array;
  bootstrap?: string[];
  dhtName: string;
  quotaBytes: number;
  maxUploadBytes: number;
  storageLowBytes: number;
  handoffUrl?: string;
  handoffSecret?: Uint8Array;
}

/** Base64 signed objects separated by commas or whitespace. */
export const parseB64List = (v: string | undefined): Uint8Array[] =>
  list(v).map((s) => new Uint8Array(Buffer.from(s, "base64")));

/** Re-reads the configured trust files (missing entries yield empty lists). */
export function readTrustFiles(files: ServerConfig["trustFiles"]): {
  delegations: Uint8Array[];
  revocations: Uint8Array[];
} {
  const read = (f?: string) => (f ? parseB64List(readFileSync(f, "utf8")) : []);
  return { delegations: read(files.delegations), revocations: read(files.revocations) };
}

/** All configuration comes from the environment; secrets may be given as `*_FILE`. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const num = (name: string, dflt: number): number => {
    const v = envOrFile(env, name);
    if (v === undefined) return dflt;
    const n = Number(v);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new Error(`${name} must be a non-negative integer`);
    return n;
  };
  const b64list = (name: string): Uint8Array[] => parseB64List(envOrFile(env, name));
  const delegationsFile = env["TEAMSHARE_DELEGATIONS_FILE"];
  const revocationsFile = env["TEAMSHARE_REVOCATIONS_FILE"];
  const audience = envOrFile(env, "TEAMSHARE_JWT_AUDIENCE");
  const maxAge = num("TEAMSHARE_JWT_MAX_AGE_SECONDS", 0);
  const kek = envOrFile(env, "TEAMSHARE_KEK");
  const importRoot = envOrFile(env, "TEAMSHARE_IMPORT_ROOT");
  const dhtSeed = envOrFile(env, "TEAMSHARE_DHT_SEED");
  const bootstrap = list(envOrFile(env, "TEAMSHARE_BOOTSTRAP"));
  const handoffUrl = envOrFile(env, "TEAMSHARE_HANDOFF_URL");
  const handoffSecret = envOrFile(env, "TEAMSHARE_HANDOFF_SECRET");
  const csrf = envOrFile(env, "TEAMSHARE_CSRF_SECRET");
  if (handoffUrl && !handoffSecret)
    throw new Error("TEAMSHARE_HANDOFF_URL needs TEAMSHARE_HANDOFF_SECRET");
  return {
    dataDir: envOrFile(env, "TEAMSHARE_DATA_DIR") ?? "/data",
    host: envOrFile(env, "TEAMSHARE_HOST") ?? "127.0.0.1",
    port: num("TEAMSHARE_PORT", 8080),
    creator: hex32(required(env, "TEAMSHARE_CREATOR_ROOT"), "TEAMSHARE_CREATOR_ROOT"),
    signer: keyPairFromSeed(
      hex32(required(env, "TEAMSHARE_SERVER_KEY_SEED"), "TEAMSHARE_SERVER_KEY_SEED"),
    ),
    delegations: b64list("TEAMSHARE_DELEGATIONS"),
    revocations: b64list("TEAMSHARE_REVOCATIONS"),
    trustFiles: {
      ...(delegationsFile ? { delegations: delegationsFile } : {}),
      ...(revocationsFile ? { revocations: revocationsFile } : {}),
    },
    cmsJwk: JSON.parse(required(env, "TEAMSHARE_CMS_JWK")) as JWK,
    ...(audience ? { jwtAudience: audience } : {}),
    ...(maxAge > 0 ? { jwtMaxAgeSeconds: maxAge } : {}),
    publicOrigin: required(env, "TEAMSHARE_PUBLIC_ORIGIN"),
    allowedOrigins: list(envOrFile(env, "TEAMSHARE_ALLOWED_ORIGINS")),
    keyReleaseOrigins: list(envOrFile(env, "TEAMSHARE_KEY_RELEASE_ORIGINS")),
    // A random per-process secret only invalidates outstanding CSRF tokens on restart.
    csrfSecret: csrf ? hex32(csrf, "TEAMSHARE_CSRF_SECRET") : new Uint8Array(randomBytes(32)),
    ...(kek ? { kek: hex32(kek, "TEAMSHARE_KEK") } : {}),
    ...(importRoot ? { importRoot } : {}),
    ...(dhtSeed ? { dhtSeed: hex32(dhtSeed, "TEAMSHARE_DHT_SEED") } : {}),
    ...(bootstrap.length ? { bootstrap } : {}),
    dhtName: envOrFile(env, "TEAMSHARE_DHT_NAME") ?? "public",
    quotaBytes: num("TEAMSHARE_QUOTA_BYTES", 500 * 2 ** 30),
    maxUploadBytes: num("TEAMSHARE_MAX_UPLOAD_BYTES", 50 * 2 ** 30),
    storageLowBytes: num("TEAMSHARE_STORAGE_LOW_BYTES", 5 * 2 ** 30),
    ...(handoffUrl ? { handoffUrl } : {}),
    ...(handoffSecret ? { handoffSecret: new Uint8Array(Buffer.from(handoffSecret, "utf8")) } : {}),
  };
}
