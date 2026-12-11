import { createHmac, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { fail, isNonPublicAddress, ok, systemClock, type Clock, type Result } from "./common.js";

/**
 * TURN REST API style ephemeral credentials (draft-uberti-behave-turn-rest, as implemented by
 * coturn `use-auth-secret`): username = "<unix-expiry-seconds>:<scope>",
 * credential = base64(HMAC-SHA1(sharedSecret, username)).
 * HMAC-SHA1 is mandated by that convention and by TURN long-term credential interop; the secret is
 * shared only between the credential issuer (signaling) and the TURN server.
 */
export interface TurnCredential {
  username: string;
  credential: string;
  scope: string;
  expiresAt: number;
  ttlSeconds: number;
}

const SCOPE_RE = /^[A-Za-z0-9._-]{1,128}$/;

export function turnPassword(secret: Uint8Array | string, username: string): string {
  return createHmac("sha1", secret).update(username, "utf8").digest("base64");
}

export interface TurnIssuerOptions {
  secret: Uint8Array | string;
  clock?: Clock;
  defaultTtlSeconds?: number;
  maxTtlSeconds?: number;
}

export class TurnCredentialIssuer {
  private readonly clock: Clock;
  private readonly defaultTtl: number;
  private readonly maxTtl: number;

  constructor(private readonly opts: TurnIssuerOptions) {
    if (opts.secret.length < 16) throw new Error("TURN secret must be at least 16 bytes");
    this.clock = opts.clock ?? systemClock;
    this.defaultTtl = opts.defaultTtlSeconds ?? 600;
    this.maxTtl = opts.maxTtlSeconds ?? 3600;
  }

  /** `scope` names one signaling session (e.g. a session id); it is bound into the username. */
  issue(scope: string, ttlSeconds = this.defaultTtl): TurnCredential {
    if (!SCOPE_RE.test(scope)) throw new Error("invalid scope");
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > this.maxTtl)
      throw new Error("invalid ttl");
    const expiresAt = Math.floor(this.clock() / 1000) + ttlSeconds;
    const username = `${expiresAt}:${scope}`;
    return {
      username,
      credential: turnPassword(this.opts.secret, username),
      scope,
      expiresAt,
      ttlSeconds,
    };
  }
}

export type TurnVerifyResult =
  { ok: true; scope: string; expiresAt: number } | { ok: false; reason: string };

export function verifyTurnCredential(
  secret: Uint8Array | string,
  username: string,
  credential: string,
  opts: { now: number; expectedScope?: string; maxTtlSeconds?: number },
): TurnVerifyResult {
  const m = /^(\d{1,12}):([A-Za-z0-9._-]{1,128})$/.exec(username);
  if (!m) return fail("malformed username");
  const expiresAt = Number(m[1]);
  const scope = m[2] as string;
  const expected = Buffer.from(turnPassword(secret, username), "utf8");
  const given = Buffer.from(credential, "utf8");
  if (expected.length !== given.length || !timingSafeEqual(expected, given))
    return fail("bad credential");
  const nowSec = Math.floor(opts.now / 1000);
  if (expiresAt <= nowSec) return fail("expired");
  if (opts.maxTtlSeconds !== undefined && expiresAt - nowSec > opts.maxTtlSeconds)
    return fail("lifetime exceeds maximum");
  if (opts.expectedScope !== undefined && scope !== opts.expectedScope) return fail("wrong scope");
  return { ok: true, scope, expiresAt };
}

export interface RelaySessionOptions {
  /** Addresses (IP literals) of the agents the viewer is allowed to reach in this session. */
  peers: string[];
  byteBudget: number;
  maxAllocations?: number;
}

interface RelaySession {
  peers: Set<string>;
  remaining: number;
  allocations: number;
  maxAllocations: number;
}

export interface RelayAuthorizerOptions {
  secret: Uint8Array | string;
  clock?: Clock;
  maxTtlSeconds?: number;
  /** Development only: allow relaying to private/loopback peers. */
  allowPrivatePeers?: boolean;
  maxSessions?: number;
}

const normalizeIp = (addr: string): string => addr.toLowerCase().replace(/^\[|\]$/g, "");

/**
 * Policy hooks a TURN server integration calls. A scope (session) must be registered by signaling
 * with the exact peer addresses involved; allocations, CreatePermission/ChannelBind and relayed
 * bytes are refused otherwise. This is what prevents the relay acting as an open proxy.
 */
export class TurnRelayAuthorizer {
  private readonly clock: Clock;
  private readonly sessions = new Map<string, RelaySession>();

  constructor(private readonly opts: RelayAuthorizerOptions) {
    this.clock = opts.clock ?? systemClock;
  }

  registerSession(scope: string, s: RelaySessionOptions): Result {
    if (!SCOPE_RE.test(scope)) return fail("invalid scope");
    if (!Number.isSafeInteger(s.byteBudget) || s.byteBudget <= 0) return fail("invalid budget");
    if (this.sessions.size >= (this.opts.maxSessions ?? 10_000) && !this.sessions.has(scope))
      return fail("too many sessions");
    const peers = new Set<string>();
    for (const p of s.peers) {
      const ip = normalizeIp(p);
      if (!isIP(ip)) return fail("peer must be an IP literal");
      if (!this.opts.allowPrivatePeers && isNonPublicAddress(ip)) return fail("non-public peer");
      peers.add(ip);
    }
    if (peers.size === 0) return fail("no peers");
    this.sessions.set(scope, {
      peers,
      remaining: s.byteBudget,
      allocations: 0,
      maxAllocations: s.maxAllocations ?? 4,
    });
    return ok;
  }

  endSession(scope: string): void {
    this.sessions.delete(scope);
  }

  private auth(username: string, credential: string): TurnVerifyResult {
    const v = verifyTurnCredential(this.opts.secret, username, credential, {
      now: this.clock(),
      ...(this.opts.maxTtlSeconds !== undefined ? { maxTtlSeconds: this.opts.maxTtlSeconds } : {}),
    });
    if (!v.ok) return v;
    if (!this.sessions.has(v.scope)) return fail("unknown session");
    return v;
  }

  authorizeAllocation(username: string, credential: string): Result {
    const v = this.auth(username, credential);
    if (!v.ok) return v;
    const s = this.sessions.get(v.scope) as RelaySession;
    if (s.allocations >= s.maxAllocations) return fail("allocation quota exceeded");
    s.allocations++;
    return ok;
  }

  releaseAllocation(username: string): void {
    const scope = username.split(":")[1];
    const s = scope === undefined ? undefined : this.sessions.get(scope);
    if (s && s.allocations > 0) s.allocations--;
  }

  /** CreatePermission / ChannelBind check: destination must be a registered peer of the session. */
  authorizePeer(username: string, credential: string, peerAddress: string): Result {
    const v = this.auth(username, credential);
    if (!v.ok) return v;
    const ip = normalizeIp(peerAddress);
    if (!isIP(ip)) return fail("peer must be an IP literal");
    if (!this.opts.allowPrivatePeers && isNonPublicAddress(ip)) return fail("non-public peer");
    const s = this.sessions.get(v.scope) as RelaySession;
    if (!s.peers.has(ip)) return fail("destination not registered for session");
    return ok;
  }

  /** Charges relayed bytes; refuses (and the server should stop relaying) once the budget is spent. */
  chargeBytes(
    username: string,
    credential: string,
    bytes: number,
  ): { ok: boolean; remaining: number; reason?: string } {
    const v = this.auth(username, credential);
    if (!v.ok) return { ok: false, remaining: 0, reason: v.reason };
    if (!Number.isSafeInteger(bytes) || bytes < 0)
      return { ok: false, remaining: 0, reason: "bad byte count" };
    const s = this.sessions.get(v.scope) as RelaySession;
    if (bytes > s.remaining) {
      s.remaining = 0;
      return { ok: false, remaining: 0, reason: "byte quota exceeded" };
    }
    s.remaining -= bytes;
    return { ok: true, remaining: s.remaining };
  }
}
