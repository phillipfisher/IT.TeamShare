import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { Bootstrap } from "@teamshare/native-network";
import { DEFAULT_SCHEDULER_PARAMS, type SchedulerParams } from "@teamshare/replication";
import type { LogLevel } from "./log.js";

export interface WebRtcConfig {
  /** Signaling servers this Agent registers with so browsers can reach it. Empty = disabled. */
  signalingUrls: string[];
  /** e.g. "stun:host:port". TURN is opt-in and configured by the operator. */
  iceServers: string[];
  maxPeers: number;
}

export interface TeamShareConfig {
  /** Module-wide allocations; per-creator allocations must fit inside them. */
  storageBytes: number;
  liveBytes: number;
  /** Grace period for coordinated reclamation and allocation shrink, seconds. */
  graceSeconds: number;
  /** Overrides for `@teamshare/replication` planRound parameters (seconds). */
  scheduler: Partial<SchedulerParams>;
  /** The scheduler's `nextScanSeconds` is clamped to this range (ms) before the next round. */
  minRoundDelayMs: number;
  maxRoundDelayMs: number;
  discoveryIntervalMs: number;
  announceIntervalMs: number;
  /** How often each peer's inventory claim is spot-checked with a hash-verified fetch. */
  verifyIntervalMs: number;
  verifySamples: number;
  requestTimeoutMs: number;
  connectTimeoutMs: number;
  fetchConcurrency: number;
  maxPeers: number;
  maxManifestsPerCreator: number;
  /** Upload bandwidth limit shared by native and browser serving; 0 = unlimited. */
  uploadBytesPerSecond: number;
  /** Window over which served requests count as recent demand. */
  demandWindowSeconds: number;
  /** Background re-verification of every stored chunk (shortened after corruption is found). */
  integrityScanIntervalMs: number;
  webrtc: WebRtcConfig;
}

export interface AgentConfig {
  dataDir: string;
  /** Coarse self-declared region used only for best-effort replica diversity. */
  region: string;
  logLevel: LogLevel;
  control: { enabled: boolean; host: string; port: number };
  network: { name: string; bootstrap: Bootstrap };
  modules: { teamshare: TeamShareConfig };
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

const GiB = 1024 * 1024 * 1024;

export function defaultConfig(): AgentConfig {
  return {
    dataDir: join(homedir(), ".teamshare-agent"),
    region: "unknown",
    logLevel: "info",
    control: { enabled: true, host: "127.0.0.1", port: 47_621 },
    network: { name: "teamshare", bootstrap: [] },
    modules: {
      teamshare: {
        storageBytes: 10 * GiB,
        liveBytes: 1 * GiB,
        graceSeconds: 7 * 86_400,
        scheduler: {},
        minRoundDelayMs: 1_000,
        maxRoundDelayMs: DEFAULT_SCHEDULER_PARAMS.maxScanSeconds * 1000,
        discoveryIntervalMs: 60_000,
        announceIntervalMs: 10 * 60_000,
        verifyIntervalMs: 10 * 60_000,
        verifySamples: 2,
        requestTimeoutMs: 15_000,
        connectTimeoutMs: 10_000,
        fetchConcurrency: 4,
        maxPeers: 64,
        maxManifestsPerCreator: 100_000,
        uploadBytesPerSecond: 0,
        demandWindowSeconds: 86_400,
        integrityScanIntervalMs: 6 * 3600_000,
        webrtc: { signalingUrls: [], iceServers: [], maxPeers: 64 },
      },
    },
  };
}

const UNITS: Record<string, number> = {
  "": 1,
  b: 1,
  kb: 1e3,
  mb: 1e6,
  gb: 1e9,
  tb: 1e12,
  kib: 1024,
  mib: 1024 ** 2,
  gib: 1024 ** 3,
  tib: 1024 ** 4,
};

/** Accepts a non-negative integer or a string such as "500MB" or "20GiB". */
export function parseBytes(v: unknown): number {
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return v;
  if (typeof v === "string") {
    const m = /^\s*(\d+(?:\.\d+)?)\s*([kmgt]i?b|b)?\s*$/i.exec(v);
    const unit = UNITS[(m?.[2] ?? "").toLowerCase()];
    if (m && unit !== undefined) {
      const n = Math.floor(Number(m[1]) * unit);
      if (Number.isSafeInteger(n)) return n;
    }
  }
  throw new ConfigError(`invalid byte size: ${JSON.stringify(v)}`);
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

function merge(base: Json, over: Json): Json {
  const out: Json = { ...base };
  for (const [k, v] of Object.entries(over)) {
    if (v === undefined) continue;
    out[k] = isObj(v) && isObj(base[k]) ? merge(base[k] as Json, v) : v;
  }
  return out;
}

/** Only loopback IP literals are accepted: the control API must never be reachable remotely. */
export function isLoopbackHost(host: string): boolean {
  if (host === "::1") return true;
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return !!m && m.slice(1).every((x) => Number(x) <= 255);
}

const ENV_MAP: [string, (c: Json, v: string) => void][] = [
  ["TEAMSHARE_DATA_DIR", (c, v) => (c.dataDir = v)],
  ["TEAMSHARE_REGION", (c, v) => (c.region = v)],
  ["TEAMSHARE_LOG_LEVEL", (c, v) => (c.logLevel = v)],
  ["TEAMSHARE_CONTROL_HOST", (c, v) => ((c.control as Json).host = v)],
  ["TEAMSHARE_CONTROL_PORT", (c, v) => ((c.control as Json).port = Number(v))],
  ["TEAMSHARE_NETWORK_NAME", (c, v) => ((c.network as Json).name = v)],
  [
    "TEAMSHARE_BOOTSTRAP",
    (c, v) =>
      ((c.network as Json).bootstrap = v
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)),
  ],
  ["TEAMSHARE_STORAGE_BYTES", (c, v) => (ts(c).storageBytes = v)],
  ["TEAMSHARE_LIVE_BYTES", (c, v) => (ts(c).liveBytes = v)],
  [
    "TEAMSHARE_SIGNALING_URLS",
    (c, v) =>
      ((ts(c).webrtc as Json).signalingUrls = v
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)),
  ],
];
const ts = (c: Json): Json => (c.modules as Json).teamshare as Json;

export interface LoadOptions {
  /** JSON config file; missing file is fine when `required` is false. */
  file?: string;
  required?: boolean;
  env?: Record<string, string | undefined>;
  overrides?: unknown;
}

/** Defaults, then the JSON file, then environment variables, then explicit overrides. */
export function loadConfig(opts: LoadOptions = {}): AgentConfig {
  let c = defaultConfig() as unknown as Json;
  if (opts.file) {
    let text: string | null = null;
    try {
      text = readFileSync(opts.file, "utf8");
    } catch (e) {
      if (opts.required || (e as NodeJS.ErrnoException).code !== "ENOENT")
        throw new ConfigError(`cannot read config ${opts.file}: ${(e as Error).message}`);
    }
    if (text !== null) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch (e) {
        throw new ConfigError(`config ${opts.file} is not valid JSON: ${(e as Error).message}`);
      }
      if (!isObj(parsed)) throw new ConfigError("config root must be an object");
      c = merge(c, parsed);
    }
  }
  const env = opts.env ?? {};
  for (const [name, apply] of ENV_MAP) {
    const v = env[name];
    if (v !== undefined && v !== "") apply(c, v);
  }
  if (opts.overrides !== undefined) {
    if (!isObj(opts.overrides)) throw new ConfigError("overrides must be an object");
    c = merge(c, opts.overrides);
  }
  return validateConfig(c);
}

const posInt = (v: unknown, name: string, min = 0): number => {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min)
    throw new ConfigError(`${name} must be an integer >= ${min}`);
  return v;
};
const strList = (v: unknown, name: string): string[] => {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string"))
    throw new ConfigError(`${name} must be an array of strings`);
  return v as string[];
};

/** Validates and normalises a merged config object. Throws ConfigError. */
export function validateConfig(raw: unknown): AgentConfig {
  if (!isObj(raw)) throw new ConfigError("config must be an object");
  const c = raw as unknown as AgentConfig;
  if (typeof c.dataDir !== "string" || c.dataDir.length === 0)
    throw new ConfigError("dataDir is required");
  const dataDir = isAbsolute(c.dataDir) ? c.dataDir : resolve(c.dataDir);
  if (typeof c.region !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(c.region))
    throw new ConfigError("region must be 1-64 characters [A-Za-z0-9._-]");
  if (!["debug", "info", "warn", "error"].includes(c.logLevel))
    throw new ConfigError("logLevel must be debug|info|warn|error");
  if (!isObj(c.control)) throw new ConfigError("control must be an object");
  if (typeof c.control.host !== "string" || !isLoopbackHost(c.control.host))
    throw new ConfigError(
      `control.host must be a loopback address (127.0.0.0/8 or ::1), got ${JSON.stringify(c.control.host)}`,
    );
  posInt(c.control.port, "control.port");
  if (c.control.port > 65_535) throw new ConfigError("control.port out of range");
  if (!isObj(c.network) || typeof c.network.name !== "string")
    throw new ConfigError("network.name is required");
  if (!Array.isArray(c.network.bootstrap))
    throw new ConfigError("network.bootstrap must be a list");
  for (const b of c.network.bootstrap) {
    const ok =
      (typeof b === "string" && /^[^\s:]+:\d{1,5}$/.test(b)) ||
      (isObj(b) && typeof b.host === "string" && Number.isInteger(b.port));
    if (!ok) throw new ConfigError(`bad bootstrap entry ${JSON.stringify(b)}`);
  }
  const t = c.modules?.teamshare;
  if (!isObj(t)) throw new ConfigError("modules.teamshare must be an object");
  t.storageBytes = parseBytes(t.storageBytes);
  t.liveBytes = parseBytes(t.liveBytes);
  posInt(t.graceSeconds, "graceSeconds");
  if (!isObj(t.scheduler)) throw new ConfigError("scheduler must be an object");
  for (const [k, v] of Object.entries(t.scheduler)) {
    if (!(k in DEFAULT_SCHEDULER_PARAMS)) throw new ConfigError(`unknown scheduler param ${k}`);
    const def = DEFAULT_SCHEDULER_PARAMS[k as keyof SchedulerParams];
    if (typeof v !== typeof def) throw new ConfigError(`scheduler.${k} has the wrong type`);
  }
  posInt(t.minRoundDelayMs, "minRoundDelayMs", 10);
  posInt(t.maxRoundDelayMs, "maxRoundDelayMs", t.minRoundDelayMs);
  posInt(t.discoveryIntervalMs, "discoveryIntervalMs", 100);
  posInt(t.announceIntervalMs, "announceIntervalMs", 100);
  posInt(t.verifyIntervalMs, "verifyIntervalMs", 10);
  posInt(t.verifySamples, "verifySamples", 1);
  posInt(t.requestTimeoutMs, "requestTimeoutMs", 100);
  posInt(t.connectTimeoutMs, "connectTimeoutMs", 100);
  posInt(t.fetchConcurrency, "fetchConcurrency", 1);
  posInt(t.maxPeers, "maxPeers", 1);
  posInt(t.maxManifestsPerCreator, "maxManifestsPerCreator", 1);
  posInt(t.uploadBytesPerSecond, "uploadBytesPerSecond");
  posInt(t.demandWindowSeconds, "demandWindowSeconds", 1);
  posInt(t.integrityScanIntervalMs, "integrityScanIntervalMs", 1000);
  if (!isObj(t.webrtc)) throw new ConfigError("webrtc must be an object");
  for (const u of strList(t.webrtc.signalingUrls, "webrtc.signalingUrls"))
    if (!/^wss?:\/\//.test(u)) throw new ConfigError(`signaling URL must be ws(s)://: ${u}`);
  strList(t.webrtc.iceServers, "webrtc.iceServers");
  posInt(t.webrtc.maxPeers, "webrtc.maxPeers", 1);
  return { ...c, dataDir };
}
