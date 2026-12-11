import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import type { HyperDHT } from "@teamshare/native-network";
import {
  InfrastructurePool,
  isNonPublicAddress,
  type CreatorServicePolicy,
  type PoolEntry,
  type PoolOptions,
  type Rng,
  type ServiceKind,
  type SignedAnnouncement,
  type SubmitResult,
} from "@teamshare/verification";
import { envelopeFromBase64, fetchDhtAnnouncements } from "./announcer.js";
import { TurnClient } from "./stun.js";

export interface ProbeResult {
  ok: boolean;
  latencyMs?: number;
  reason?: string;
  /** No probe was possible; the outcome is not recorded. */
  skipped?: boolean;
}

export type Prober = (entry: PoolEntry, endpoint: string) => Promise<ProbeResult>;

export interface DirectoryOptions {
  pool?: InfrastructurePool;
  poolOptions?: PoolOptions;
  /** Development only: accept and probe private endpoints. */
  allowPrivateAddresses?: boolean;
  /** Operators this node never uses, regardless of creator policy. */
  localBlockOperators?: string[];
  /** Consecutive probe failures that open the circuit breaker. */
  failureThreshold?: number;
  /** How long an open breaker excludes a service before it may be retried. */
  cooldownMs?: number;
  probeTimeoutMs?: number;
  /** Replaces the built-in kind-specific probes (tests, custom transports). */
  prober?: Prober;
  clock?: () => number;
}

interface Health {
  consecutiveFailures: number;
  openUntil: number;
  lastProbe: number;
}

export interface IngestReport {
  accepted: number;
  rejected: { source: string; reason: string }[];
}

const MAX_HTTP_BODY = 512 * 1024;

/**
 * Client-side view of the shared infrastructure pool: ingests announcements from the DHT and HTTP
 * mirrors, validates them (signature, expiry, replay, private endpoints) through
 * InfrastructurePool, probes services and selects healthy ones subject to local reputation, local
 * operator blocks and creator restrictions.
 */
export class InfrastructureDirectory {
  readonly pool: InfrastructurePool;
  private readonly health = new Map<string, Health>();
  private readonly clock: () => number;
  private readonly o: DirectoryOptions;

  constructor(o: DirectoryOptions = {}) {
    this.o = o;
    this.clock = o.clock ?? Date.now;
    this.pool =
      o.pool ??
      new InfrastructurePool({
        clock: this.clock,
        ...o.poolOptions,
        ...(o.allowPrivateAddresses !== undefined
          ? { allowPrivateAddresses: o.allowPrivateAddresses }
          : {}),
      });
  }

  ingest(env: SignedAnnouncement, source: string): SubmitResult {
    return this.pool.submit(env, source);
  }

  async refreshFromDht(dht: HyperDHT): Promise<IngestReport> {
    const report: IngestReport = { accepted: 0, rejected: [] };
    for (const { envelope, source } of await fetchDhtAnnouncements(dht)) {
      const r = this.ingest(envelope, source);
      if (r.ok) report.accepted++;
      else report.rejected.push({ source, reason: r.reason });
    }
    return report;
  }

  /** Pulls `{announcements: base64[]}` from a relay's /v1/announcements endpoint. */
  async refreshFromHttp(url: string): Promise<IngestReport> {
    const report: IngestReport = { accepted: 0, rejected: [] };
    const source = `http:${new URL(url).host}`;
    const res = await fetch(url, { signal: AbortSignal.timeout(this.o.probeTimeoutMs ?? 5000) });
    const text = await res.text();
    if (!res.ok || text.length > MAX_HTTP_BODY) throw new Error(`bad response from ${url}`);
    const body = JSON.parse(text) as { announcements?: unknown };
    const list = Array.isArray(body.announcements) ? body.announcements.slice(0, 256) : [];
    for (const item of list) {
      if (typeof item !== "string") continue;
      let env: SignedAnnouncement;
      try {
        env = envelopeFromBase64(item);
      } catch {
        report.rejected.push({ source, reason: "undecodable" });
        continue;
      }
      const r = this.ingest(env, source);
      if (r.ok) report.accepted++;
      else report.rejected.push({ source, reason: r.reason });
    }
    return report;
  }

  private healthOf(key: string): Health {
    let h = this.health.get(key);
    if (!h) this.health.set(key, (h = { consecutiveFailures: 0, openUntil: 0, lastProbe: 0 }));
    return h;
  }

  isHealthy(key: string): boolean {
    return this.healthOf(key).openUntil <= this.clock();
  }

  /** Records an externally observed outcome (e.g. a real WebRTC session via this TURN server). */
  recordOutcome(key: string, r: ProbeResult): void {
    this.pool.recordOutcome(key, {
      success: r.ok,
      ...(r.latencyMs !== undefined ? { latencyMs: r.latencyMs } : {}),
    });
    const h = this.healthOf(key);
    h.lastProbe = this.clock();
    if (r.ok) {
      h.consecutiveFailures = 0;
      h.openUntil = 0;
    } else if (++h.consecutiveFailures >= (this.o.failureThreshold ?? 3)) {
      h.openUntil = this.clock() + (this.o.cooldownMs ?? 10 * 60_000);
    }
  }

  /** Probes every endpoint of every (or one kind of) pooled service once. */
  async probeAll(kind?: ServiceKind): Promise<Map<string, ProbeResult>> {
    const out = new Map<string, ProbeResult>();
    await Promise.all(
      this.pool.list(kind).map(async (e) => {
        let result: ProbeResult = { ok: false, reason: "no endpoints" };
        for (const ep of e.announcement.body.endpoints) {
          result = await (this.o.prober ?? this.defaultProbe)(e, ep).catch((err: unknown) => ({
            ok: false,
            reason: String(err),
          }));
          if (result.ok) break;
        }
        if (!result.skipped) this.recordOutcome(e.key, result);
        out.set(e.key, result);
      }),
    );
    return out;
  }

  /**
   * Reputation-weighted selection after creator restrictions and local blocks, excluding services
   * whose breaker is open. Unprobed services stay eligible (the pool's prior explores them).
   */
  selectHealthy(
    kind: ServiceKind,
    opts: { count?: number; policy?: CreatorServicePolicy; region?: string; rng?: Rng } = {},
  ): PoolEntry[] {
    const policy: CreatorServicePolicy = {
      ...opts.policy,
      blockOperators: [
        ...(opts.policy?.blockOperators ?? []),
        ...(this.o.localBlockOperators ?? []),
      ],
    };
    const ranked = this.pool.select(kind, {
      count: Number.MAX_SAFE_INTEGER,
      policy,
      ...(opts.region !== undefined ? { region: opts.region } : {}),
      ...(opts.rng !== undefined ? { rng: opts.rng } : {}),
    });
    return ranked.filter((e) => this.isHealthy(e.key)).slice(0, opts.count ?? 3);
  }

  /** Refuses hostnames that resolve to non-public addresses (DNS rebinding of announced names). */
  private async resolvePublic(host: string): Promise<{ ok: true; ip: string } | ProbeResult> {
    const bare = host.replace(/^\[|\]$/g, "");
    const ips = isIP(bare) ? [bare] : (await lookup(bare, { all: true })).map((a) => a.address);
    if (ips.length === 0) return { ok: false, reason: "unresolvable" };
    if (!this.o.allowPrivateAddresses && ips.some((ip) => isNonPublicAddress(ip)))
      return { ok: false, reason: "endpoint resolves to a non-public address" };
    return { ok: true, ip: ips[0] as string };
  }

  private readonly defaultProbe: Prober = async (entry, endpoint) => {
    const kind = entry.announcement.body.kind;
    const timeout = this.o.probeTimeoutMs ?? 5000;
    const started = this.clock();
    if (kind === "signaling") {
      const u = new URL(endpoint);
      const r = await this.resolvePublic(u.hostname);
      if (!("ip" in r)) return r;
      const wsUrl = endpoint.replace(/^https:/, "wss:");
      const ok = await new Promise<boolean>((resolve) => {
        const ws = new WebSocket(wsUrl);
        const t = setTimeout(() => {
          ws.close();
          resolve(false);
        }, timeout);
        ws.onmessage = (ev) => {
          clearTimeout(t);
          let welcome = false;
          try {
            welcome = (JSON.parse(String(ev.data)) as { t?: unknown }).t === "welcome";
          } catch {
            welcome = false;
          }
          ws.close();
          resolve(welcome);
        };
        ws.onerror = () => {
          clearTimeout(t);
          resolve(false);
        };
      });
      return ok ? { ok, latencyMs: this.clock() - started } : { ok, reason: "no welcome" };
    }
    if (kind === "turn") {
      const m = /^turns?:(\[[^\]]+\]|[^:?]+)(?::(\d+))?(?:\?transport=(udp|tcp))?$/i.exec(endpoint);
      if (!m) return { ok: false, reason: "bad turn uri" };
      if (endpoint.startsWith("turns:") || m[3]?.toLowerCase() === "tcp")
        return { ok: false, reason: "only UDP TURN probing is implemented" };
      const r = await this.resolvePublic(m[1] as string);
      if (!("ip" in r)) return r;
      const c = new TurnClient({
        server: { address: r.ip, port: Number(m[2] ?? 3478) },
        timeoutMs: timeout,
      });
      try {
        await c.binding();
        return { ok: true, latencyMs: this.clock() - started };
      } finally {
        c.close();
      }
    }
    // Bootstrap: checking reachability needs a throwaway DHT node; treat as unknown (no penalty).
    return { ok: false, skipped: true, reason: "bootstrap probing not implemented" };
  };
}
