import { readFileSync } from "node:fs";
import type { PeerPolicyOptions } from "./net-policy.js";
import type { SignalingLimits } from "./signaling-gate.js";
import type { TurnQuotas } from "./turn.js";
import type { DhtMode } from "./dht.js";

export interface RelayConfig {
  /** 32-byte operator seed (hex). Prefer env TEAMSHARE_RELAY_OPERATOR_SEED(_FILE). */
  operatorSeed?: string;
  /** Host/IP advertised in announcements and URLs. */
  publicHost: string;
  /** Announcement region hint, e.g. "eu" or "na-east". */
  region: string;
  /**
   * Development/test only: sign/accept announcements with private endpoints and permit private
   * TURN peers. Never enable on a public deployment.
   */
  development?: boolean;
  dht?: {
    enabled: boolean;
    mode: DhtMode;
    host: string;
    port: number;
    bootstrap?: string[];
    networkName?: string;
  };
  signaling?: {
    enabled: boolean;
    host: string;
    port: number;
    tls?: { keyFile: string; certFile: string };
    /** Public https/wss URL if TLS is terminated by a reverse proxy in front of this service. */
    publicUrl?: string;
    limits?: Partial<SignalingLimits>;
  };
  turn?: {
    enabled: boolean;
    /** "embedded" runs node-turn (dev/test); "external" issues credentials for coturn. */
    mode: "embedded" | "external";
    /** Shared REST secret; prefer env TEAMSHARE_RELAY_TURN_SECRET(_FILE). */
    secret?: string;
    realm?: string;
    host?: string;
    port?: number;
    relayIp?: string;
    externalIp?: string;
    minPort?: number;
    maxPort?: number;
    quotas?: Partial<TurnQuotas>;
    peerPolicy?: PeerPolicyOptions;
    /** turn:/turns: URIs of the external coturn deployment (mode "external"). */
    urls?: string[];
    credentialTtlSeconds?: number;
    credentialsPerIpPerMinute?: number;
    /** Optional bearer token required to obtain credentials; env TEAMSHARE_RELAY_TURN_ACCESS_TOKEN. */
    accessToken?: string;
  };
  http: {
    host: string;
    port: number;
    tls?: { keyFile: string; certFile: string };
    /** Admin bearer token; env TEAMSHARE_RELAY_ADMIN_TOKEN(_FILE). Unset disables admin routes. */
    adminToken?: string;
    requestsPerIpPerMinute?: number;
  };
  announcements?: {
    enabled: boolean;
    lifetimeMs?: number;
    intervalMs?: number;
    capacity?: { maxSessions: number; bandwidthMbps: number };
    serviceIdPrefix?: string;
  };
  contribution?: { enabled: boolean; deadlineMs?: number };
  publicStats?: {
    /** Accept and aggregate other nodes' voluntary reports. */
    collect: boolean;
    /** Whether THIS relay reports itself (off by default). */
    optIn?: boolean;
    k?: number;
    epsilon?: number;
    statsRegion?: "af" | "an" | "as" | "eu" | "na" | "oc" | "sa";
  };
  analytics?: { enabled: boolean };
  /**
   * Directory for crash-safe persistent state (receipts/replay protection, challenge tokens and
   * outcomes, stats reports and opt-outs, creator analytics, TURN usage) and, if no operator seed
   * is configured, a generated operator seed. Env TEAMSHARE_RELAY_DATA_DIR. Unset = in memory only.
   */
  dataDir?: string;
  state?: {
    /** Compact the append-only log into the snapshot above this size (default 16 MiB). */
    maxLogBytes?: number;
    /** fsync interval for non-security records and TURN usage saves (default 2000 ms). */
    flushIntervalMs?: number;
    /** Newest analytics events kept per creator (default 100000). */
    maxAnalyticsEventsPerCreator?: number;
  };
}

/** Reads `NAME` or, if unset, the file named by `NAME_FILE` (Docker/Kubernetes secrets). */
export function secretFromEnv(
  name: string,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const direct = env[name];
  if (direct !== undefined && direct !== "") return direct.trim();
  const file = env[`${name}_FILE`];
  if (file) return readFileSync(file, "utf8").trim();
  return undefined;
}

const envInt = (v: string | undefined): number | undefined =>
  v === undefined || v === "" ? undefined : Number.parseInt(v, 10);

/** Loads JSON config (optional) and applies environment overrides and secrets. */
export function loadConfig(
  path: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): RelayConfig {
  const base: Partial<RelayConfig> = path
    ? (JSON.parse(readFileSync(path, "utf8")) as Partial<RelayConfig>)
    : {};
  const cfg: RelayConfig = {
    publicHost: env.TEAMSHARE_RELAY_PUBLIC_HOST ?? base.publicHost ?? "127.0.0.1",
    region: env.TEAMSHARE_RELAY_REGION ?? base.region ?? "eu",
    http: { host: "0.0.0.0", port: 8080, ...base.http },
    ...(base.development !== undefined ? { development: base.development } : {}),
    ...(base.dht ? { dht: base.dht } : {}),
    ...(base.signaling ? { signaling: base.signaling } : {}),
    ...(base.turn ? { turn: { ...base.turn } } : {}),
    ...(base.announcements ? { announcements: base.announcements } : {}),
    ...(base.contribution ? { contribution: base.contribution } : {}),
    ...(base.publicStats ? { publicStats: base.publicStats } : {}),
    ...(base.analytics ? { analytics: base.analytics } : {}),
    ...(base.state ? { state: base.state } : {}),
  };
  const dataDir = env.TEAMSHARE_RELAY_DATA_DIR || base.dataDir;
  if (dataDir) cfg.dataDir = dataDir;
  const httpPort = envInt(env.TEAMSHARE_RELAY_HTTP_PORT);
  if (httpPort !== undefined) cfg.http.port = httpPort;
  const seed = secretFromEnv("TEAMSHARE_RELAY_OPERATOR_SEED", env) ?? base.operatorSeed;
  if (seed !== undefined) cfg.operatorSeed = seed;
  const admin = secretFromEnv("TEAMSHARE_RELAY_ADMIN_TOKEN", env) ?? base.http?.adminToken;
  if (admin !== undefined) cfg.http.adminToken = admin;
  if (cfg.turn) {
    const s = secretFromEnv("TEAMSHARE_RELAY_TURN_SECRET", env) ?? cfg.turn.secret;
    if (s !== undefined) cfg.turn.secret = s;
    const t = secretFromEnv("TEAMSHARE_RELAY_TURN_ACCESS_TOKEN", env) ?? cfg.turn.accessToken;
    if (t !== undefined) cfg.turn.accessToken = t;
  }
  return cfg;
}

export const readPem = (path: string): string => readFileSync(path, "utf8");
