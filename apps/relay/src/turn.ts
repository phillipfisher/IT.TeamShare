import type { RemoteInfo, Socket } from "node:dgram";
import { randomBytes } from "node:crypto";
import NodeTurnServer, {
  type NodeTurnAddress,
  type NodeTurnAllocation,
  type NodeTurnMessage,
} from "node-turn/lib/server.js";
import { RateLimiter, turnPassword, type TurnRelayAuthorizer } from "@teamshare/verification";
import { createPeerPolicy, type PeerPolicyOptions, type PolicyResult } from "./net-policy.js";

export interface TurnQuotas {
  /** Concurrent allocations per credential scope (one scope = one issued credential/session). */
  maxAllocationsPerUser: number;
  /** Concurrent allocations per client source IP (limits credential farming). */
  maxAllocationsPerClientIp: number;
  /** Concurrent allocations for the whole server. */
  maxAllocations: number;
  /** Total relayed bytes (both directions) per credential scope over the server's lifetime. */
  maxBytesPerUser: number;
  /** Sustained relayed bytes/second per allocation (token bucket, 1 s burst, both directions). */
  maxBpsPerAllocation: number;
  /** Upper bound on allocation lifetime; also capped by the credential's expiry. */
  maxAllocationLifetimeSec: number;
  defaultAllocationLifetimeSec: number;
  maxPermissionsPerAllocation: number;
  /** STUN/TURN requests (not data indications) per source IP per minute. */
  requestsPerIpPerMinute: number;
}

export const DEFAULT_TURN_QUOTAS: TurnQuotas = {
  maxAllocationsPerUser: 4,
  maxAllocationsPerClientIp: 16,
  maxAllocations: 1000,
  maxBytesPerUser: 2 * 1024 ** 3,
  maxBpsPerAllocation: 2_500_000,
  maxAllocationLifetimeSec: 3600,
  defaultAllocationLifetimeSec: 600,
  maxPermissionsPerAllocation: 8,
  requestsPerIpPerMinute: 600,
};

export interface TurnServiceOptions {
  /** Shared secret for TURN REST credentials; at least 16 bytes. */
  secret: string | Uint8Array;
  realm?: string;
  /** IP literal to listen on (UDP). */
  listenHost: string;
  port: number;
  /** Local IP used for relay sockets (defaults to listenHost). */
  relayIp?: string;
  /** Public IP advertised in XOR-RELAYED-ADDRESS when behind 1:1 NAT. */
  externalIp?: string;
  minPort?: number;
  maxPort?: number;
  quotas?: Partial<TurnQuotas>;
  peerPolicy?: PeerPolicyOptions;
  /** Credentials whose expiry is further away than this are refused (bounds stolen-credential use). */
  maxCredentialTtlSeconds?: number;
  /** Optional strict mode: allocations/peers/bytes must also pass a signaling-registered session. */
  authorizer?: TurnRelayAuthorizer;
  /** Usage and counters restored from disk (see exportState). */
  initialState?: TurnPersistedState;
  clock?: () => number;
  log?: (msg: string) => void;
}

/** Persistable TURN state: per-scope byte usage until the scope's credential expires, and counters. */
export interface TurnPersistedState {
  /** [scope, relayed bytes, credential expiry (unix seconds)]. */
  usage: [string, number, number][];
  stats: Partial<Omit<TurnStats, "allocations">>;
}

export interface TurnStats {
  allocations: number;
  allocationsCreated: number;
  allocationsRefused: number;
  permissionsRefused: number;
  sendsDropped: number;
  /** Peer datagrams dropped because node-turn cannot parse them safely (< 4 bytes). */
  peerDatagramsDropped: number;
  bytesClientToPeer: number;
  bytesPeerToClient: number;
  quotaTerminations: number;
  rateLimited: number;
}

export interface TurnService {
  host: string;
  port: number;
  /** turn: URI suitable for an announcement (uses externalIp when configured). */
  url: string;
  stats: TurnStats;
  /** Bytes relayed so far for a credential scope. */
  usage(scope: string): number;
  /** Usage of unexpired scopes and lifetime counters; also prunes expired scopes from memory. */
  exportState(): TurnPersistedState;
  checkPeer(address: string): PolicyResult;
  close(): Promise<void>;
}

const USER_RE = /^(\d{1,12}):([A-Za-z0-9._-]{1,128})$/;

function parseUser(username: string): { expiresAt: number; scope: string } | null {
  const m = USER_RE.exec(username);
  return m ? { expiresAt: Number(m[1]), scope: m[2] as string } : null;
}

class TokenBucket {
  private tokens: number;
  private last: number;
  constructor(
    private readonly rate: number,
    private readonly clock: () => number,
  ) {
    this.tokens = Math.max(rate, 64 * 1024);
    this.last = clock();
  }
  take(n: number): boolean {
    const now = this.clock();
    const cap = Math.max(this.rate, 64 * 1024);
    this.tokens = Math.min(cap, this.tokens + ((now - this.last) / 1000) * this.rate);
    this.last = now;
    if (n > this.tokens) return false;
    this.tokens -= n;
    return true;
  }
}

interface AllocState {
  scope: string;
  username: string;
  clientIp: string;
  bucket: TokenBucket;
}

/**
 * TURN service built on node-turn 0.0.6 with a policy layer that node-turn lacks: REST shared-secret
 * credentials verified on every request, per-scope/IP/server allocation quotas, byte and rate
 * quotas, lifetime caps (never beyond credential expiry), destination (open-proxy) filtering on
 * CreatePermission/ChannelBind/Send, secure nonces, and socket cleanup on expiry.
 *
 * node-turn is a development/test fixture (DECISION-LOG D-9, RELAY.md): UDP only, no TLS/TCP, no
 * client ChannelData. Production deployments should point the relay at coturn instead.
 */
export async function startTurnService(opts: TurnServiceOptions): Promise<TurnService> {
  const clock = opts.clock ?? Date.now;
  const log = opts.log ?? (() => undefined);
  const q: TurnQuotas = { ...DEFAULT_TURN_QUOTAS, ...opts.quotas };
  if (opts.secret.length < 16) throw new Error("TURN secret must be at least 16 bytes");
  const relayIp = opts.relayIp ?? opts.listenHost;
  const policy = createPeerPolicy({
    ...opts.peerPolicy,
    selfAddresses: [
      opts.listenHost,
      relayIp,
      ...(opts.externalIp ? [opts.externalIp] : []),
      ...(opts.peerPolicy?.selfAddresses ?? []),
    ],
  });
  const stats: TurnStats = {
    allocations: 0,
    allocationsCreated: 0,
    allocationsRefused: 0,
    permissionsRefused: 0,
    sendsDropped: 0,
    peerDatagramsDropped: 0,
    bytesClientToPeer: 0,
    bytesPeerToClient: 0,
    quotaTerminations: 0,
    rateLimited: 0,
  };
  const usage = new Map<string, number>();
  const scopeExpiry = new Map<string, number>();
  const live = new Map<NodeTurnAllocation, AllocState>();
  const pendingByScope = new Map<string, number>();
  const requestLimiter = new RateLimiter(q.requestsPerIpPerMinute, 60_000, clock);

  const restoredAtSec = Math.floor(clock() / 1000);
  for (const entry of opts.initialState?.usage ?? []) {
    if (!Array.isArray(entry)) continue;
    const [scope, bytes, exp] = entry;
    if (
      typeof scope !== "string" ||
      !Number.isSafeInteger(bytes) ||
      bytes < 0 ||
      !Number.isSafeInteger(exp) ||
      exp <= restoredAtSec
    )
      continue;
    usage.set(scope, bytes);
    scopeExpiry.set(scope, exp);
  }
  for (const [k, v] of Object.entries(opts.initialState?.stats ?? {})) {
    const key = k as keyof TurnStats;
    if (key !== "allocations" && key in stats && Number.isSafeInteger(v) && (v as number) >= 0)
      stats[key] += v as number;
  }

  const server = new NodeTurnServer({
    listeningPort: opts.port,
    listeningIps: [opts.listenHost],
    relayIps: [relayIp],
    externalIps: opts.externalIp ?? null,
    ...(opts.minPort !== undefined ? { minPort: opts.minPort } : {}),
    ...(opts.maxPort !== undefined ? { maxPort: opts.maxPort } : {}),
    authMech: "long-term",
    realm: opts.realm ?? "teamshare",
    maxAllocateLifetime: q.maxAllocationLifetimeSec,
    defaultAllocatetLifetime: Math.min(q.defaultAllocationLifetimeSec, q.maxAllocationLifetimeSec),
    debugLevel: "OFF",
    log: (m) => log(String(m)),
  });

  const nowSec = (): number => Math.floor(clock() / 1000);
  const passwordFor = (username: string): string | undefined => {
    const u = parseUser(username);
    if (!u || u.expiresAt <= nowSec()) return undefined;
    if (
      opts.maxCredentialTtlSeconds !== undefined &&
      u.expiresAt - nowSec() > opts.maxCredentialTtlSeconds
    )
      return undefined;
    return turnPassword(opts.secret, username);
  };

  // node-turn looks passwords up by username; deriving them on demand implements the REST scheme
  // and makes expired or forged usernames indistinguishable from unknown users (401).
  server.authentification.credentials = new Proxy({} as Record<string, string>, {
    get: (_t, prop) => (typeof prop === "string" ? passwordFor(prop) : undefined),
    has: (_t, prop) => typeof prop === "string" && passwordFor(prop) !== undefined,
    set: () => true,
    deleteProperty: () => true,
  });

  // Replace Math.random nonces and per-nonce 1 h timers with CSPRNG nonces in a bounded map.
  const nonces = new Map<string, number>();
  const NONCE_TTL_MS = 10 * 60_000;
  server.authentification.generateNonce = () => {
    const n = randomBytes(16).toString("hex");
    nonces.set(n, clock() + NONCE_TTL_MS);
    if (nonces.size > 50_000) {
      const now = clock();
      for (const [k, exp] of nonces) if (exp <= now || nonces.size > 40_000) nonces.delete(k);
    }
    return n;
  };
  server.authentification.checkNonce = (n: string) => (nonces.get(n) ?? 0) > clock();

  const terminate = (a: NodeTurnAllocation): void => {
    clearTimeout(a.timer);
    a.permissions = {};
    delete server.allocations[a.fiveTuple];
  };

  const charge = (st: AllocState, bytes: number): "ok" | "rate" | "quota" => {
    const used = (usage.get(st.scope) ?? 0) + bytes;
    if (used > q.maxBytesPerUser) return "quota";
    if (opts.authorizer) {
      const pw = passwordFor(st.username);
      if (!pw || !opts.authorizer.chargeBytes(st.username, pw, bytes).ok) return "quota";
    }
    if (!st.bucket.take(bytes)) return "rate";
    usage.set(st.scope, used);
    return "ok";
  };

  const onPeerDatagram = (a: NodeTurnAllocation, original: ((...args: unknown[]) => void)[]) =>
    function (this: Socket, data: Buffer, rinfo: RemoteInfo): void {
      const st = live.get(a);
      if (!st) return;
      const perm = a.permissions[rinfo.address];
      if (!perm || perm < Date.now()) return;
      const r = charge(st, data.length);
      if (r === "rate") {
        stats.rateLimited++;
        return;
      }
      if (r === "quota") {
        stats.quotaTerminations++;
        log(`turn: byte quota exhausted for scope ${st.scope}; terminating allocation`);
        terminate(a);
        return;
      }
      // node-turn parses every peer datagram as possible ChannelData and throws (uncaught, in a
      // socket handler: process crash) on datagrams < 4 bytes. WebRTC never sends such datagrams.
      if (data.length < 4) {
        stats.peerDatagramsDropped++;
        return;
      }
      stats.bytesPeerToClient += data.length;
      try {
        for (const fn of original) fn.call(this, data, rinfo);
      } catch (e) {
        stats.peerDatagramsDropped++;
        log(`turn: node-turn failed relaying a peer datagram: ${String(e)}`);
      }
    };

  // Lifecycle hooks: node-turn registers/removes allocations in this plain object.
  server.allocations = new Proxy({} as Record<string, NodeTurnAllocation>, {
    set(target, key, value: NodeTurnAllocation) {
      if (typeof key !== "string") return false;
      const prev = target[key];
      target[key] = value;
      if (prev === value) return true;
      const username = value.user?.username ?? "";
      const u = parseUser(username);
      const st: AllocState = {
        scope: u?.scope ?? "",
        username,
        clientIp: value.transport.dst.address,
        bucket: new TokenBucket(q.maxBpsPerAllocation, clock),
      };
      live.set(value, st);
      if (u) scopeExpiry.set(u.scope, Math.max(scopeExpiry.get(u.scope) ?? 0, u.expiresAt));
      stats.allocations = live.size;
      stats.allocationsCreated++;
      const cap = Math.max(
        1,
        Math.min(
          q.maxAllocationLifetimeSec,
          u ? u.expiresAt - nowSec() : q.maxAllocationLifetimeSec,
        ),
      );
      // node-turn arms the expiry timer from `lifetime` right after this assignment returns.
      if (value.lifetime > cap) value.lifetime = cap;
      // node-turn attaches its relay-socket listener right after registering; wrap it afterwards.
      queueMicrotask(() => {
        for (const s of value.sockets) {
          const original = s.listeners("message") as ((...args: unknown[]) => void)[];
          s.removeAllListeners("message");
          s.on("message", onPeerDatagram(value, original));
          s.on("error", () => undefined);
        }
      });
      return true;
    },
    deleteProperty(target, key) {
      if (typeof key !== "string") return false;
      const a = target[key];
      delete target[key];
      if (a) {
        clearTimeout(a.timer);
        const st = live.get(a);
        live.delete(a);
        stats.allocations = live.size;
        if (st && opts.authorizer) opts.authorizer.releaseAllocation(st.username);
        for (const s of a.sockets) {
          try {
            s.close();
          } catch {
            // already closed
          }
        }
      }
      return true;
    },
  });

  const wrap = (
    event: string,
    gate: (msg: NodeTurnMessage, reply: NodeTurnMessage, next: () => void) => void,
  ): void => {
    const original = server.listeners(event) as ((...args: unknown[]) => void)[];
    server.removeAllListeners(event);
    server.on(event, (msg: NodeTurnMessage, reply: NodeTurnMessage) =>
      gate(msg, reply, () => {
        for (const fn of original) fn.call(server, msg, reply);
      }),
    );
  };

  wrap("message", (msg, _reply, next) => {
    // Indications (Send) are per-packet data and are metered by the byte/rate quotas instead.
    if (msg.class === 0x00 && !requestLimiter.allow(msg.transport.src.address)) {
      stats.rateLimited++;
      return;
    }
    next();
  });

  wrap("allocate", (msg, reply, next) => {
    // node-turn never sets msg.allocation for Allocate, so a second Allocate on the same 5-tuple
    // would silently replace (and leak) the first allocation.
    if (server.allocations[msg.transport.get5Tuple()])
      return reply.reject(437, "Allocation Mismatch");
    const username = msg.user?.username ?? "";
    const u = parseUser(username);
    const refuse = (code: number, reason: string): void => {
      stats.allocationsRefused++;
      log(`turn: allocation refused (${reason}) for ${msg.transport.src.address}`);
      reply.reject(code, reason);
    };
    if (!u) return refuse(401, "Unauthorized");
    const pending = pendingByScope.get(u.scope) ?? 0;
    let perUser = pending;
    let perIp = 0;
    for (const st of live.values()) {
      if (st.scope === u.scope) perUser++;
      if (st.clientIp === msg.transport.src.address) perIp++;
    }
    if (live.size >= q.maxAllocations) return refuse(508, "Insufficient Capacity");
    if (perUser >= q.maxAllocationsPerUser) return refuse(486, "Allocation Quota Reached");
    if (perIp >= q.maxAllocationsPerClientIp) return refuse(486, "Allocation Quota Reached");
    if ((usage.get(u.scope) ?? 0) >= q.maxBytesPerUser)
      return refuse(486, "Allocation Quota Reached");
    if (opts.authorizer) {
      const pw = passwordFor(username);
      const r = pw ? opts.authorizer.authorizeAllocation(username, pw) : { ok: false };
      if (!r.ok) return refuse(403, "Forbidden");
    }
    pendingByScope.set(u.scope, pending + 1);
    const release = (): void => {
      const n = (pendingByScope.get(u.scope) ?? 1) - 1;
      if (n <= 0) pendingByScope.delete(u.scope);
      else pendingByScope.set(u.scope, n);
    };
    const resolve = reply.resolve.bind(reply);
    const reject = reply.reject.bind(reply);
    reply.resolve = () => {
      release();
      resolve();
    };
    reply.reject = (code, reason) => {
      release();
      stats.allocationsRefused++;
      if (opts.authorizer) opts.authorizer.releaseAllocation(username);
      reject(code, reason);
    };
    next();
  });

  const peerAllowed = (msg: NodeTurnMessage, peer: NodeTurnAddress | undefined): PolicyResult => {
    if (!peer || typeof peer.address !== "string") return { ok: false, reason: "bad peer" };
    const r = policy(peer.address);
    if (!r.ok) return r;
    if (opts.authorizer && msg.user) {
      const pw = passwordFor(msg.user.username);
      if (!pw) return { ok: false, reason: "credential expired" };
      return opts.authorizer.authorizePeer(msg.user.username, pw, peer.address);
    }
    return r;
  };

  wrap("create_permission", (msg, reply, next) => {
    const peers = msg.getAttributes("xor-peer-address") as NodeTurnAddress[];
    const a = msg.allocation;
    if (!a) return reply.reject(437, "Allocation Mismatch");
    const distinct = new Set([...Object.keys(a.permissions), ...peers.map((p) => p?.address)]);
    if (distinct.size > q.maxPermissionsPerAllocation) {
      stats.permissionsRefused++;
      return reply.reject(508, "Insufficient Capacity");
    }
    for (const p of peers) {
      const r = peerAllowed(msg, p);
      if (!r.ok) {
        stats.permissionsRefused++;
        log(`turn: permission refused for ${String(p?.address)}: ${r.reason}`);
        return reply.reject(403, "Forbidden");
      }
    }
    next();
  });

  wrap("channel_bind", (msg, reply, next) => {
    const r = peerAllowed(msg, msg.getAttribute("xor-peer-address") as NodeTurnAddress | undefined);
    if (!r.ok) {
      stats.permissionsRefused++;
      log(`turn: channel bind refused: ${r.reason}`);
      return reply.reject(403, "Forbidden");
    }
    next();
  });

  wrap("send", (msg, reply, next) => {
    const a = msg.allocation;
    const st = a ? live.get(a) : undefined;
    const dst = msg.getAttribute("xor-peer-address") as NodeTurnAddress | undefined;
    const data = msg.getAttribute("data") as Buffer | undefined;
    if (!a || !st || !dst || !data || !policy(dst.address).ok) {
      stats.sendsDropped++;
      return reply.discard();
    }
    const perm = a.permissions[dst.address];
    if (!perm || perm < Date.now()) {
      stats.sendsDropped++;
      return reply.discard();
    }
    const c = charge(st, data.length);
    if (c !== "ok") {
      stats.sendsDropped++;
      if (c === "rate") stats.rateLimited++;
      else {
        stats.quotaTerminations++;
        log(`turn: byte quota exhausted for scope ${st.scope}; terminating allocation`);
        terminate(a);
      }
      return reply.discard();
    }
    stats.bytesClientToPeer += data.length;
    next();
  });

  // node-turn 0.0.6's Refresh reads undefined config fields (lifetime becomes NaN); reimplemented.
  server.removeAllListeners("refresh");
  server.on("refresh", (msg: NodeTurnMessage, reply: NodeTurnMessage) => {
    const a = msg.allocation;
    if (!a) return reply.reject(437, "Allocation Mismatch");
    const requested = msg.getAttribute("lifetime");
    let lifetime: number;
    if (requested === 0) {
      lifetime = 0;
      terminate(a);
    } else {
      const u = parseUser(a.user?.username ?? "");
      lifetime = Math.max(
        1,
        Math.min(
          typeof requested === "number" ? requested : q.defaultAllocationLifetimeSec,
          q.maxAllocationLifetimeSec,
          u ? u.expiresAt - nowSec() : q.maxAllocationLifetimeSec,
        ),
      );
      a.lifetime = lifetime;
      a.update(lifetime);
    }
    reply.addAttribute("lifetime", lifetime);
    reply.addAttribute("message-integrity");
    reply.resolve();
  });

  server.start();
  const sock = server.network.sockets[0];
  if (!sock) throw new Error("TURN: no listening socket");
  await new Promise<void>((resolve, reject) => {
    const onError = (e: Error): void => {
      sock.off("listening", onListening);
      reject(e);
    };
    const onListening = (): void => {
      sock.off("error", onError);
      resolve();
    };
    sock.once("error", onError);
    sock.once("listening", onListening);
  });
  const port = sock.address().port;
  const advertised = opts.externalIp ?? opts.listenHost;
  const hostPart = advertised.includes(":") ? `[${advertised}]` : advertised;

  return {
    host: opts.listenHost,
    port,
    url: `turn:${hostPart}:${port}?transport=udp`,
    stats,
    usage: (scope) => usage.get(scope) ?? 0,
    exportState() {
      const now = nowSec();
      const liveScopes = new Set([...live.values()].map((s) => s.scope));
      const out: [string, number, number][] = [];
      for (const [scope, bytes] of usage) {
        const exp = scopeExpiry.get(scope) ?? 0;
        if (exp <= now && !liveScopes.has(scope)) {
          usage.delete(scope);
          scopeExpiry.delete(scope);
        } else out.push([scope, bytes, exp]);
      }
      const counters: Partial<TurnStats> = { ...stats };
      delete counters.allocations;
      return { usage: out, stats: counters };
    },
    checkPeer: policy,
    async close() {
      for (const a of [...live.keys()]) terminate(a);
      await Promise.all(
        server.network.sockets.map(
          (s) =>
            new Promise<void>((res) => {
              try {
                s.close(() => res());
              } catch {
                res();
              }
            }),
        ),
      );
      nonces.clear();
    },
  };
}

/** Credential scope encoded in a REST-style TURN username ("<expiry>:<scope>"). */
export function scopeOfUsername(username: string): string | null {
  return parseUser(username)?.scope ?? null;
}
