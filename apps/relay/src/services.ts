import {
  generateKeyPair,
  hash,
  keyPairFromSeed,
  fromHex,
  toHex,
  type KeyPair,
} from "@teamshare/crypto";
import { encode } from "@teamshare/protocol";
import { STATS_REGIONS, TurnCredentialIssuer, type StatsRegion } from "@teamshare/verification";
import { Announcer, type ServiceDescriptor } from "./announcer.js";
import { readPem, type RelayConfig } from "./config.js";
import { ContributionService } from "./contribution.js";
import { coturnConfig } from "./coturn.js";
import { startDhtNode, type DhtNode } from "./dht.js";
import { startHttpApi, type HttpApi } from "./http-api.js";
import { loadOrCreateSeed } from "./persistence.js";
import { RelayState } from "./state.js";
import { startSignalingService, type SignalingService } from "./signaling-gate.js";
import { CreatorAnalyticsHub, PublicStatsCollector, relayStatsReport } from "./stats.js";
import { startTurnService, type TurnService } from "./turn.js";

export interface RelayServices {
  operator: KeyPair;
  operatorId: string;
  dht: DhtNode | null;
  signaling: SignalingService | null;
  turn: TurnService | null;
  /** Client-facing TURN URIs (embedded node-turn or external coturn). */
  turnUrls: string[];
  http: HttpApi;
  announcer: Announcer | null;
  contribution: ContributionService | null;
  stats: PublicStatsCollector | null;
  analytics: CreatorAnalyticsHub | null;
  /** Persistent state (null unless cfg.dataDir is set). */
  state: RelayState | null;
  /** coturn config matching this relay's TURN secret/realm (external mode), else null. */
  coturnConfig(): string | null;
  close(): Promise<void>;
}

export interface RelayRuntimeOptions {
  log?: (msg: string) => void;
  clock?: () => number;
}

function operatorKey(cfg: RelayConfig, log: (m: string) => void): KeyPair {
  if (cfg.operatorSeed) {
    if (!/^[0-9a-f]{64}$/i.test(cfg.operatorSeed))
      throw new Error("operator seed must be 32 bytes of hex");
    return keyPairFromSeed(fromHex(cfg.operatorSeed.toLowerCase()));
  }
  if (cfg.dataDir) {
    const { seed, created } = loadOrCreateSeed(cfg.dataDir);
    if (created) log(`relay: no operator seed configured; generated one in ${cfg.dataDir}`);
    return keyPairFromSeed(fromHex(seed));
  }
  log("relay: no operator seed configured; using an ephemeral operator identity");
  return generateKeyPair();
}

/** coturn config matching the relay's TURN secret, realm and quotas (external mode only). */
export function coturnConfigFor(cfg: RelayConfig): string | null {
  const t = cfg.turn;
  if (!t?.enabled || t.mode !== "external" || !t.secret) return null;
  return coturnConfig({
    realm: t.realm ?? "teamshare",
    secret: t.secret,
    ...(t.relayIp ? { relayIp: t.relayIp } : {}),
    ...(t.externalIp ? { externalIp: t.externalIp } : {}),
    ...(t.minPort !== undefined ? { minPort: t.minPort } : {}),
    ...(t.maxPort !== undefined ? { maxPort: t.maxPort } : {}),
    ...(t.quotas?.maxAllocationsPerUser !== undefined
      ? { userQuota: t.quotas.maxAllocationsPerUser }
      : {}),
    ...(t.quotas?.maxAllocations !== undefined ? { totalQuota: t.quotas.maxAllocations } : {}),
    ...(t.quotas?.maxBpsPerAllocation !== undefined
      ? { maxBps: t.quotas.maxBpsPerAllocation }
      : {}),
    ...(t.quotas?.maxAllocationLifetimeSec !== undefined
      ? { maxAllocateLifetimeSec: t.quotas.maxAllocationLifetimeSec }
      : {}),
  });
}

const hostPart = (h: string): string => (h.includes(":") ? `[${h}]` : h);

/**
 * Starts every enabled community-infrastructure service. Embeddable (e.g. by the Agent): no
 * process-level side effects, everything is torn down by close().
 */
export async function startRelayServices(
  cfg: RelayConfig,
  rt: RelayRuntimeOptions = {},
): Promise<RelayServices> {
  const log = rt.log ?? (() => undefined);
  const baseClock = rt.clock ?? Date.now;
  // During state restore the clock reports each record's original acceptance time.
  let replayAt: number | null = null;
  const clock = (): number => replayAt ?? baseClock();
  const dev = cfg.development ?? false;
  const operator = operatorKey(cfg, log);
  const started: { close(): Promise<void> }[] = [];
  const closeAll = async (): Promise<void> => {
    const all = started.splice(0).reverse();
    for (const s of all) await s.close().catch(() => undefined);
  };

  try {
    const state = cfg.dataDir
      ? RelayState.open(cfg.dataDir, { ...cfg.state, log, clock: baseClock })
      : null;
    if (state) started.push(state);

    let dht: DhtNode | null = null;
    if (cfg.dht?.enabled) {
      dht = await startDhtNode({
        mode: cfg.dht.mode,
        host: cfg.dht.host,
        port: cfg.dht.port,
        publicHost: cfg.publicHost,
        ...(cfg.dht.bootstrap ? { bootstrap: cfg.dht.bootstrap } : {}),
        ...(cfg.dht.networkName ? { networkName: cfg.dht.networkName } : {}),
      });
      started.push(dht);
      log(`relay: DHT ${dht.mode} node up (${dht.bootstrapEndpoint ?? "public network"})`);
    }

    let signaling: SignalingService | null = null;
    if (cfg.signaling?.enabled) {
      const tls = cfg.signaling.tls
        ? { key: readPem(cfg.signaling.tls.keyFile), cert: readPem(cfg.signaling.tls.certFile) }
        : undefined;
      signaling = await startSignalingService({
        host: cfg.signaling.host,
        port: cfg.signaling.port,
        publicHost: cfg.publicHost,
        ...(tls ? { tls } : {}),
        ...(cfg.signaling.limits ? { limits: cfg.signaling.limits } : {}),
        clock,
      });
      started.push(signaling);
      log(`relay: signaling at ${signaling.url}`);
    }

    let turn: TurnService | null = null;
    let turnUrls: string[] = [];
    let issuer: TurnCredentialIssuer | null = null;
    const t = cfg.turn;
    if (t?.enabled) {
      if (!t.secret || t.secret.length < 16)
        throw new Error("TURN requires a shared secret of at least 16 characters");
      const ttl = t.credentialTtlSeconds ?? 600;
      issuer = new TurnCredentialIssuer({
        secret: t.secret,
        clock,
        defaultTtlSeconds: ttl,
        maxTtlSeconds: ttl,
      });
      if (t.mode === "embedded") {
        log(
          "relay: embedded node-turn is a development/test TURN server; use coturn in production",
        );
        const turnInitial = state?.turnState();
        turn = await startTurnService({
          secret: t.secret,
          ...(t.realm ? { realm: t.realm } : {}),
          listenHost: t.host ?? "0.0.0.0",
          port: t.port ?? 3478,
          ...(t.relayIp ? { relayIp: t.relayIp } : {}),
          ...(t.externalIp ? { externalIp: t.externalIp } : {}),
          ...(t.minPort !== undefined ? { minPort: t.minPort } : {}),
          ...(t.maxPort !== undefined ? { maxPort: t.maxPort } : {}),
          ...(t.quotas ? { quotas: t.quotas } : {}),
          peerPolicy: { ...(dev ? { allowPrivatePeers: true } : {}), ...t.peerPolicy },
          maxCredentialTtlSeconds: ttl,
          ...(turnInitial ? { initialState: turnInitial } : {}),
          clock,
          log,
        });
        started.push(turn);
        turnUrls = [`turn:${hostPart(cfg.publicHost)}:${turn.port}?transport=udp`];
      } else {
        turnUrls = t.urls ?? [];
        if (turnUrls.length === 0) throw new Error("external TURN mode needs turn.urls");
      }
    }

    const contribution = cfg.contribution?.enabled
      ? new ContributionService({
          verifierKey: keyPairFromSeed(
            hash(encode(["teamshare/relay-verifier/v1", operator.secretKey])),
          ),
          clock,
          ...(cfg.contribution.deadlineMs !== undefined
            ? { deadlineMs: cfg.contribution.deadlineMs }
            : {}),
        })
      : null;
    const ps = cfg.publicStats;
    const stats = ps?.collect
      ? new PublicStatsCollector({
          clock,
          ...(ps.k !== undefined ? { k: ps.k } : {}),
          ...(ps.epsilon !== undefined ? { epsilon: ps.epsilon } : {}),
        })
      : null;
    const analytics = cfg.analytics?.enabled ? new CreatorAnalyticsHub({ clock }) : null;

    if (state) {
      state.restore({ contribution, stats, analytics, turn }, (at) => {
        replayAt = at;
      });
      state.attach();
    }

    let announcer: Announcer | null = null;
    const capacity = cfg.announcements?.capacity ?? { maxSessions: 1000, bandwidthMbps: 100 };
    if (cfg.announcements?.enabled) {
      const prefix = cfg.announcements.serviceIdPrefix ?? "relay";
      const services: ServiceDescriptor[] = [];
      const common = { region: cfg.region, capacity };
      if (dht?.bootstrapEndpoint)
        services.push({
          kind: "bootstrap",
          serviceId: `${prefix}-bootstrap`,
          endpoints: [dht.bootstrapEndpoint],
          capabilities: ["hyperdht", `network:${dht.network.name}`],
          ...common,
        });
      const sigUrl =
        cfg.signaling?.publicUrl ?? (signaling?.url.startsWith("wss:") ? signaling.url : null);
      if (signaling && sigUrl)
        services.push({
          kind: "signaling",
          serviceId: `${prefix}-signaling`,
          endpoints: [sigUrl],
          capabilities: ["teamshare-signal-v1"],
          ...common,
        });
      else if (signaling) log("relay: signaling not announced (announcements require wss/https)");
      if (turnUrls.length > 0)
        services.push({
          kind: "turn",
          serviceId: `${prefix}-turn`,
          endpoints: turnUrls,
          capabilities: ["rest-auth", "udp"],
          ...common,
        });
      if (services.length > 0) {
        announcer = new Announcer({
          operator,
          services,
          ...(cfg.announcements.lifetimeMs !== undefined
            ? { lifetimeMs: cfg.announcements.lifetimeMs }
            : {}),
          ...(cfg.announcements.intervalMs !== undefined
            ? { intervalMs: cfg.announcements.intervalMs }
            : {}),
          ...(dht ? { dht: dht.dht } : {}),
          allowPrivateAddresses: dev,
          clock,
          log,
        });
        // DHT publication proceeds in the background; HTTP mirrors serve announcements immediately.
        void announcer.start();
        const a = announcer;
        started.push({ close: () => a.stop() });
      }
    }

    // The relay's own public-stats report exists only if the operator opted in.
    const statsRegion: StatsRegion =
      ps?.statsRegion ?? STATS_REGIONS.find((r) => cfg.region.startsWith(r)) ?? "eu";
    const submitSelf = (): void => {
      if (!stats) return;
      const r = relayStatsReport(
        { optIn: ps?.optIn ?? false },
        {
          region: statsRegion,
          capacityBytes: 0,
          usedBytes: 0,
          relayBandwidthBps: capacity.bandwidthMbps * 125_000,
        },
        operator,
        clock(),
      );
      if (r) stats.submit(r);
    };
    submitSelf();
    const selfTimer = setInterval(submitSelf, 3600_000);
    selfTimer.unref();
    started.push({ close: async () => clearInterval(selfTimer) });

    const httpTls = cfg.http.tls
      ? { key: readPem(cfg.http.tls.keyFile), cert: readPem(cfg.http.tls.certFile) }
      : undefined;
    const http = await startHttpApi(
      {
        ...(announcer ? { announcements: () => (announcer as Announcer).current() } : {}),
        ...(issuer
          ? {
              turn: {
                issuer,
                urls: turnUrls,
                ttlSeconds: t?.credentialTtlSeconds ?? 600,
                perIpPerMinute: t?.credentialsPerIpPerMinute ?? 10,
                ...(t?.accessToken ? { accessToken: t.accessToken } : {}),
              },
            }
          : {}),
        ...(contribution ? { contribution } : {}),
        ...(stats ? { stats } : {}),
        ...(analytics ? { analytics } : {}),
        health: () => ({
          operator: toHex(operator.publicKey),
          dht: dht ? { mode: dht.mode, bootstrap: dht.bootstrapEndpoint } : null,
          signaling: signaling ? { url: signaling.url, active: signaling.gate.active } : null,
          turn: turnUrls.length ? { urls: turnUrls, mode: t?.mode } : null,
        }),
      },
      {
        host: cfg.http.host,
        port: cfg.http.port,
        ...(httpTls ? { tls: httpTls } : {}),
        ...(cfg.http.adminToken ? { adminToken: cfg.http.adminToken } : {}),
        ...(cfg.http.requestsPerIpPerMinute !== undefined
          ? { requestsPerIpPerMinute: cfg.http.requestsPerIpPerMinute }
          : {}),
        clock,
      },
    );
    started.push(http);
    log(`relay: HTTP API at ${http.url}`);

    return {
      operator,
      operatorId: toHex(operator.publicKey),
      dht,
      signaling,
      turn,
      turnUrls,
      http,
      announcer,
      contribution,
      stats,
      analytics,
      state,
      coturnConfig: () => coturnConfigFor(cfg),
      close: closeAll,
    };
  } catch (e) {
    await closeAll();
    throw e;
  }
}
