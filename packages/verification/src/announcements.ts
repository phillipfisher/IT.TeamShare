import { hash, toHex, type KeyPair } from "@teamshare/crypto";
import { encode, type CborValue } from "@teamshare/protocol";
import {
  checkHost,
  envelopeSize,
  fail,
  isInt,
  isStr,
  keyId,
  ok,
  signEnvelope,
  systemClock,
  systemRng,
  verifyEnvelope,
  type Clock,
  type Envelope,
  type Result,
  type Rng,
} from "./common.js";
import { LocalReputation, RateLimiter, type Observation } from "./reputation.js";

export const ANNOUNCEMENT_TYPE = "service-announcement";
export const SERVICE_KINDS = ["bootstrap", "signaling", "turn"] as const;
export type ServiceKind = (typeof SERVICE_KINDS)[number];

export const ANNOUNCEMENT_LIMITS = {
  maxBytes: 4096,
  maxEndpoints: 8,
  maxEndpointLength: 255,
  maxCapabilities: 16,
  maxLifetimeMs: 24 * 3600_000,
  maxClockSkewMs: 5 * 60_000,
} as const;

export interface ServiceAnnouncement {
  kind: ServiceKind;
  /** Operator-chosen stable id; one operator may run several services. */
  serviceId: string;
  endpoints: string[];
  capabilities: string[];
  /** Coarse region hint, e.g. "eu", "na-east". Self-declared and unverified. */
  region: string;
  capacity: { maxSessions: number; bandwidthMbps: number };
  issuedAt: number;
  expiresAt: number;
  /** Strictly increasing per (operator, serviceId). */
  sequence: number;
}

export type SignedAnnouncement = Envelope<ServiceAnnouncement>;

export function createAnnouncement(
  body: ServiceAnnouncement,
  operator: KeyPair,
): SignedAnnouncement {
  return signEnvelope(ANNOUNCEMENT_TYPE, body, operator);
}

export interface AnnouncementValidationOptions {
  now: number;
  /** Development only: permit loopback/private/link-local endpoints. */
  allowPrivateAddresses?: boolean;
  maxLifetimeMs?: number;
  maxClockSkewMs?: number;
}

const ID_RE = /^[a-z0-9][a-z0-9._-]*$/i;
const BODY_KEYS = new Set([
  "kind",
  "serviceId",
  "endpoints",
  "capabilities",
  "region",
  "capacity",
  "issuedAt",
  "expiresAt",
  "sequence",
]);
const CAP_RE = /^[a-z0-9][a-z0-9.:_-]*$/;
const REGION_RE = /^[a-z]{2}(-[a-z0-9]{1,12})?$/;
const BOOTSTRAP_RE = /^(\[[0-9a-f:.]+\]|[^:[\]/?#@\s]+):(\d{1,5})$/i;
const TURN_RE =
  /^(turns?):(\[[0-9a-f:.]+\]|[^:[\]/?#@\s]+)(?::(\d{1,5}))?(\?transport=(udp|tcp))?$/i;

const validPort = (p: string | undefined): boolean =>
  p === undefined || (Number(p) >= 1 && Number(p) <= 65535);

/** Returns the host of a valid endpoint for `kind`, or a failure. */
export function checkEndpoint(
  kind: ServiceKind,
  endpoint: string,
  allowPrivate: boolean,
): { ok: true; host: string } | { ok: false; reason: string } {
  if (endpoint.length > ANNOUNCEMENT_LIMITS.maxEndpointLength) return fail("endpoint too long");
  let host: string;
  if (kind === "signaling") {
    let u: URL;
    try {
      u = new URL(endpoint);
    } catch {
      return fail("endpoint not a URL");
    }
    if (u.protocol !== "https:" && u.protocol !== "wss:")
      return fail("signaling must use https/wss");
    if (u.username || u.password) return fail("credentials in endpoint");
    host = u.hostname;
  } else if (kind === "bootstrap") {
    const m = BOOTSTRAP_RE.exec(endpoint);
    if (!m || !validPort(m[2])) return fail("bootstrap endpoint must be host:port");
    host = m[1] as string;
  } else {
    const m = TURN_RE.exec(endpoint);
    if (!m || !validPort(m[3])) return fail("turn endpoint must be a turn:/turns: URI");
    host = m[2] as string;
  }
  const h = checkHost(host, allowPrivate);
  if (!h.ok) return h;
  return { ok: true, host: host.toLowerCase().replace(/^\[|\]$/g, "") };
}

/** Stateless validation: shape, size, signature, time window and endpoint sanity. */
export function validateAnnouncement(
  env: SignedAnnouncement,
  opts: AnnouncementValidationOptions,
): Result {
  let size: number;
  try {
    size = envelopeSize(env);
  } catch {
    return fail("malformed");
  }
  if (size > ANNOUNCEMENT_LIMITS.maxBytes) return fail("too large");
  const b = env.body as Partial<ServiceAnnouncement> | null;
  if (typeof b !== "object" || b === null) return fail("malformed");
  if (!SERVICE_KINDS.includes(b.kind as ServiceKind)) return fail("unknown kind");
  if (Object.keys(b).some((k) => !BODY_KEYS.has(k))) return fail("malformed");
  if (
    !isStr(b.serviceId, 64, ID_RE) ||
    !Array.isArray(b.endpoints) ||
    b.endpoints.length === 0 ||
    b.endpoints.length > ANNOUNCEMENT_LIMITS.maxEndpoints ||
    !Array.isArray(b.capabilities) ||
    b.capabilities.length > ANNOUNCEMENT_LIMITS.maxCapabilities ||
    !b.capabilities.every((c) => isStr(c, 64, CAP_RE)) ||
    !isStr(b.region, 16, REGION_RE) ||
    typeof b.capacity !== "object" ||
    b.capacity === null ||
    !isInt(b.capacity.maxSessions, 0, 10_000_000) ||
    !isInt(b.capacity.bandwidthMbps, 0, 10_000_000) ||
    !isInt(b.issuedAt) ||
    !isInt(b.expiresAt) ||
    !isInt(b.sequence)
  )
    return fail("malformed");
  if (!verifyEnvelope(env, ANNOUNCEMENT_TYPE)) return fail("bad signature");
  const skew = opts.maxClockSkewMs ?? ANNOUNCEMENT_LIMITS.maxClockSkewMs;
  const maxLife = opts.maxLifetimeMs ?? ANNOUNCEMENT_LIMITS.maxLifetimeMs;
  if (b.issuedAt > opts.now + skew) return fail("not yet valid");
  if (b.expiresAt <= opts.now) return fail("expired");
  if (b.expiresAt <= b.issuedAt || b.expiresAt - b.issuedAt > maxLife)
    return fail("lifetime exceeds maximum");
  for (const e of b.endpoints) {
    if (typeof e !== "string") return fail("malformed");
    const r = checkEndpoint(b.kind as ServiceKind, e, opts.allowPrivateAddresses ?? false);
    if (!r.ok) return fail(`bad endpoint: ${r.reason}`);
  }
  return ok;
}

/** Creator restrictions applied when choosing shared infrastructure for that creator's viewers. */
export interface CreatorServicePolicy {
  /** If non-empty, only these operator keys (hex) may be used. */
  allowOperators?: string[];
  blockOperators?: string[];
  blockHosts?: string[];
  disabledKinds?: ServiceKind[];
}

export interface PoolEntry {
  key: string;
  operator: string;
  announcement: SignedAnnouncement;
  hosts: string[];
  receivedAt: number;
}

export type SubmitResult =
  { ok: true; status: "added" | "updated" | "duplicate" } | { ok: false; reason: string };

export interface PoolOptions {
  clock?: Clock;
  reputation?: LocalReputation;
  allowPrivateAddresses?: boolean;
  maxLifetimeMs?: number;
  maxEntries?: number;
  maxServicesPerOperator?: number;
  /** Distinct operator keys allowed to announce the same endpoint host (identity flooding). */
  maxOperatorsPerHost?: number;
  /** Distinct operator keys accepted via a single network source (identity flooding). */
  maxOperatorsPerSource?: number;
  operatorRatePerMinute?: number;
  sourceRatePerMinute?: number;
}

/**
 * Network-wide pool of community bootstrap/signaling/TURN services. Not per creator: creators only
 * filter it via CreatorServicePolicy. `source` identifies where an announcement arrived from (e.g.
 * the remote peer's /24 or /48 prefix) and is used only for local abuse limits.
 */
export class InfrastructurePool {
  private readonly clock: Clock;
  readonly reputation: LocalReputation;
  private readonly o: Required<Omit<PoolOptions, "clock" | "reputation">>;
  private readonly entries = new Map<string, PoolEntry>();
  private readonly highWater = new Map<string, { seq: number; digest: string; until: number }>();
  private readonly hostOperators = new Map<string, Set<string>>();
  private readonly sourceOperators = new Map<string, Set<string>>();
  private readonly operatorLimiter: RateLimiter;
  private readonly sourceLimiter: RateLimiter;

  constructor(opts: PoolOptions = {}) {
    this.clock = opts.clock ?? systemClock;
    this.reputation = opts.reputation ?? new LocalReputation({ clock: this.clock });
    this.o = {
      allowPrivateAddresses: opts.allowPrivateAddresses ?? false,
      maxLifetimeMs: opts.maxLifetimeMs ?? ANNOUNCEMENT_LIMITS.maxLifetimeMs,
      maxEntries: opts.maxEntries ?? 2000,
      maxServicesPerOperator: opts.maxServicesPerOperator ?? 8,
      maxOperatorsPerHost: opts.maxOperatorsPerHost ?? 2,
      maxOperatorsPerSource: opts.maxOperatorsPerSource ?? 16,
      operatorRatePerMinute: opts.operatorRatePerMinute ?? 10,
      sourceRatePerMinute: opts.sourceRatePerMinute ?? 120,
    };
    this.operatorLimiter = new RateLimiter(this.o.operatorRatePerMinute, 60_000, this.clock);
    this.sourceLimiter = new RateLimiter(this.o.sourceRatePerMinute, 60_000, this.clock);
  }

  submit(env: SignedAnnouncement, source = "unknown"): SubmitResult {
    const now = this.clock();
    if (!this.sourceLimiter.allow(source)) return fail("source rate limited");
    const v = validateAnnouncement(env, {
      now,
      allowPrivateAddresses: this.o.allowPrivateAddresses,
      maxLifetimeMs: this.o.maxLifetimeMs,
    });
    if (!v.ok) {
      // Penalise the delivering source, not the claimed operator: anyone can forge a bad signature.
      this.reputation.record(`source:${source}`, { success: false });
      return v;
    }
    const operator = keyId(env.signer);
    const body = env.body;
    const key = `${operator}/${body.serviceId}`;
    const digest = toHex(hash(encode(body as unknown as CborValue)));
    const hw = this.highWater.get(key);
    if (hw && body.sequence < hw.seq) return fail("sequence rollback/replay");
    if (hw && body.sequence === hw.seq) {
      return hw.digest === digest
        ? { ok: true, status: "duplicate" }
        : fail("conflicting announcement for same sequence");
    }
    if (!this.operatorLimiter.allow(operator)) return fail("operator rate limited");

    const existing = this.entries.get(key);
    if (!existing) {
      const count = [...this.entries.values()].filter((e) => e.operator === operator).length;
      if (count >= this.o.maxServicesPerOperator) return fail("too many services for operator");
      const srcOps = this.sourceOperators.get(source);
      if (
        srcOps &&
        !srcOps.has(operator) &&
        srcOps.size >= this.o.maxOperatorsPerSource &&
        source !== "unknown"
      )
        return fail("too many identities from source");
      if (this.entries.size >= this.o.maxEntries) {
        this.evictExpired();
        if (this.entries.size >= this.o.maxEntries) return fail("pool full");
      }
    }
    const hosts: string[] = [];
    for (const e of body.endpoints) {
      const r = checkEndpoint(body.kind, e, this.o.allowPrivateAddresses);
      if (r.ok) hosts.push(r.host);
    }
    for (const h of hosts) {
      const ops = this.hostOperators.get(h);
      if (ops && !ops.has(operator) && ops.size >= this.o.maxOperatorsPerHost)
        return fail("too many identities for endpoint host");
    }

    if (existing) this.unindex(existing);
    const entry: PoolEntry = { key, operator, announcement: env, hosts, receivedAt: now };
    this.entries.set(key, entry);
    for (const h of hosts) this.addTo(this.hostOperators, h, operator);
    this.addTo(this.sourceOperators, source, operator);
    this.highWater.set(key, {
      seq: body.sequence,
      digest,
      until: body.expiresAt + this.o.maxLifetimeMs,
    });
    return { ok: true, status: existing ? "updated" : "added" };
  }

  private addTo(m: Map<string, Set<string>>, k: string, v: string): void {
    let s = m.get(k);
    if (!s) m.set(k, (s = new Set()));
    s.add(v);
  }

  private unindex(e: PoolEntry): void {
    for (const h of e.hosts) {
      const stillUsed = [...this.entries.values()].some(
        (o) => o !== e && o.operator === e.operator && o.hosts.includes(h),
      );
      if (!stillUsed) {
        const s = this.hostOperators.get(h);
        s?.delete(e.operator);
        if (s?.size === 0) this.hostOperators.delete(h);
      }
    }
  }

  /** Drops expired announcements; returns how many were removed. */
  evictExpired(): number {
    const now = this.clock();
    let n = 0;
    for (const [k, e] of this.entries) {
      if (e.announcement.body.expiresAt <= now) {
        this.entries.delete(k);
        this.unindex(e);
        n++;
      }
    }
    for (const [k, h] of this.highWater) if (h.until <= now) this.highWater.delete(k);
    return n;
  }

  list(kind?: ServiceKind): PoolEntry[] {
    const now = this.clock();
    return [...this.entries.values()].filter(
      (e) => e.announcement.body.expiresAt > now && (!kind || e.announcement.body.kind === kind),
    );
  }

  static permits(policy: CreatorServicePolicy | undefined, e: PoolEntry): boolean {
    if (!policy) return true;
    if (policy.disabledKinds?.includes(e.announcement.body.kind)) return false;
    if (policy.blockOperators?.includes(e.operator)) return false;
    if (e.hosts.some((h) => policy.blockHosts?.includes(h))) return false;
    if (policy.allowOperators && policy.allowOperators.length > 0)
      return policy.allowOperators.includes(e.operator);
    return true;
  }

  /**
   * Reputation-weighted sampling without replacement, after applying creator restrictions.
   * Region match doubles the weight; it never excludes other regions.
   */
  select(
    kind: ServiceKind,
    opts: { count?: number; policy?: CreatorServicePolicy; region?: string; rng?: Rng } = {},
  ): PoolEntry[] {
    const rng = opts.rng ?? systemRng;
    const candidates = this.list(kind).filter((e) => InfrastructurePool.permits(opts.policy, e));
    candidates.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    const weights = candidates.map(
      (e) =>
        this.reputation.weight(`service:${e.key}`) *
        (opts.region && e.announcement.body.region === opts.region ? 2 : 1),
    );
    const out: PoolEntry[] = [];
    const want = Math.min(opts.count ?? 3, candidates.length);
    while (out.length < want) {
      const total = weights.reduce((a, b) => a + b, 0);
      let r = rng.nextFloat() * total;
      let i = 0;
      for (; i < weights.length - 1; i++) {
        r -= weights[i] as number;
        if (r < 0) break;
      }
      out.push(candidates[i] as PoolEntry);
      candidates.splice(i, 1);
      weights.splice(i, 1);
    }
    return out;
  }

  recordOutcome(entryKey: string, obs: Observation): void {
    this.reputation.record(`service:${entryKey}`, obs);
  }
}
