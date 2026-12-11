import { hash, toHex } from "@teamshare/crypto";
import type { AgentAllocations, Holdings, Pool } from "./allocation.js";
import {
  chunkBytes,
  chunkCount,
  poolOf,
  type CurrentAssignment,
  type PublicationPolicy,
} from "./assignment.js";
import { ReplicaIndex, minOf, type FreshnessParams, type PeerReport } from "./health.js";
import { HOURS, marginalAvailability, type UptimePredictor } from "./uptime.js";

export interface SchedulerParams extends FreshnessParams {
  /**
   * Count fresh but not independently verified claims when deciding to acquire. Off by default so
   * false claims (or Sybil inventories) cannot suppress repair; deletion never trusts them.
   */
  trustUnverifiedClaims: boolean;
  /** Extra verified copies tolerated above the desired count before extras are dropped. */
  hysteresis: number;
  /** Bounded transfers: bytes this Agent may schedule per round across all creators. */
  maxFetchBytesPerRound: number;
  /** Recent requests that justify one demand replica above the minimum. */
  demandPerExtraReplica: number;
  /**
   * New copies of one publication started per round across the swarm (rendezvous width). Small
   * values fill the rarest content evenly when capacity is short; larger values converge faster.
   */
  maxAcquirersPerRound: number;
  /** Additional rendezvous ranks allowed to fetch (trades overshoot for speed). */
  rendezvousSlack: number;
  /** Minimum used for reclamation safety when a held publication has no known policy. */
  fallbackMinReplicas: number;
  minScanSeconds: number;
  baseScanSeconds: number;
  maxScanSeconds: number;
  /** Relative +/- jitter applied to the next scan interval. */
  jitter: number;
  /** Fraction of stale/rejected peer reports that forces the fastest scan interval. */
  staleFractionForFastScan: number;
}

export const DEFAULT_SCHEDULER_PARAMS: SchedulerParams = {
  reportFreshSeconds: 900,
  verifyFreshSeconds: 3600,
  maxClockSkewSeconds: 60,
  trustUnverifiedClaims: false,
  hysteresis: 1,
  maxFetchBytesPerRound: 1024 * 1024 * 1024,
  demandPerExtraReplica: 100,
  maxAcquirersPerRound: 1,
  rendezvousSlack: 0,
  fallbackMinReplicas: 3,
  minScanSeconds: 60,
  baseScanSeconds: 600,
  maxScanSeconds: 3600,
  jitter: 0.1,
  staleFractionForFastScan: 0.25,
};

export interface PlanInput {
  self: { id: string; region: string };
  now: number;
  /** Last verified assignment per creator (hex root key). */
  assignments: ReadonlyMap<string, CurrentAssignment>;
  /** Tombstones learned from the authoritative catalog, in addition to assignment tombstones. */
  catalogTombstones?: ReadonlyMap<string, ReadonlySet<string>>;
  allocations: AgentAllocations;
  holdings: Holdings;
  reports: readonly PeerReport[];
  uptime?: UptimePredictor;
  /** Recent request count for a publication (from locally observed demand). */
  demand?: (creator: string, publication: string) => number;
  rng: () => number;
  params?: Partial<SchedulerParams>;
  /**
   * `${creator}\n${publication}` keys this Agent has already advertised as releasing. Graceful
   * releases only happen after the announcement, so concurrent releasers never count each other.
   */
  announcedReleases?: ReadonlySet<string>;
}

export type FetchReason = "preservation" | "demand" | "repair";
export type DropReason =
  | "tombstone"
  | "not-member"
  | "reclaim-confirmed"
  | "reclaim-deadline"
  | "excess"
  | "over-allocation"
  | "over-allocation-deadline";

export interface FetchAction {
  creator: string;
  publication: string;
  pool: Pool;
  chunks: number[];
  bytes: number;
  reason: FetchReason;
}

export interface DropAction {
  creator: string;
  publication: string;
  /** Chunks this Agent removes; for whole-publication drops all held chunks. */
  chunks: number[];
  reason: DropReason;
}

export interface CreatorStatus {
  creator: string;
  hasPolicy: boolean;
  /** Operating on an expired (last verified) policy, e.g. while the Publisher is offline. */
  policyExpired: boolean;
  reclaiming: boolean;
  /** Assigned publications below their preservation minimum (fresh peers plus self). */
  underReplicated: string[];
  /** Assigned publications below their desired (minimum plus extras) count. */
  belowDesired: string[];
  /** Preservation work this Agent wanted but its allocation for this creator cannot hold. */
  insufficientCapacity: boolean;
  shortBytes: number;
  /** Held publications whose release waits for fresh verified replacement copies. */
  pendingRelease: string[];
  freshReports: number;
  staleReports: number;
  rejectedReports: number;
  worstReplicas: number;
  averageReplicas: number;
}

export interface Plan {
  participating: boolean;
  fetch: FetchAction[];
  drop: DropAction[];
  creators: CreatorStatus[];
  nextScanSeconds: number;
}

interface Candidate {
  creator: string;
  policy: PublicationPolicy;
  pool: Pool;
  tier: 0 | 1;
  rarity: number;
  geoNew: boolean;
  gain: number;
  reason: FetchReason;
  /** Missing chunks that are below target, rarest first. */
  chunks: { index: number; count: number; bytes: number }[];
  preservationChunks: number;
  key: string;
}

const enc = new TextEncoder();
const rendezvous = (agent: string, creator: string, pub: string): string =>
  toHex(hash(enc.encode(`${agent}\n${creator}\n${pub}`)));

/** Desired replicas: preservation minimum plus recent-window/demand extras (never below minimum). */
export function desiredReplicas(
  policy: PublicationPolicy,
  now: number,
  demand: number,
  per: number,
): number {
  const recent = now < policy.recentUntil ? policy.maxExtraReplicas : 0;
  const byDemand = per > 0 ? Math.floor(Math.max(0, demand) / per) : 0;
  return policy.minReplicas + Math.min(policy.maxExtraReplicas, Math.max(recent, byDemand));
}

function tombstonesFor(input: PlanInput, creator: string): Set<string> {
  const out = new Set(input.assignments.get(creator)?.assignment.tombstones ?? []);
  for (const t of input.catalogTombstones?.get(creator) ?? []) out.add(t);
  return out;
}

/**
 * One deterministic scheduling round for a single Agent. Pure: reads its inputs, never mutates
 * them, and returns fetches, drops and status. Works purely from signed assignments plus peer
 * reports, so it is unaffected by the Publisher being offline.
 */
export function planRound(input: PlanInput): Plan {
  const p: SchedulerParams = { ...DEFAULT_SCHEDULER_PARAMS, ...input.params };
  const { self, now, allocations, holdings } = input;
  const participating = allocations.isParticipating(now);
  const demandOf = input.demand ?? (() => 0);
  const selfProfile = input.uptime?.profile(self.id) ?? new Array<number>(HOURS).fill(0.5);

  const fetch: FetchAction[] = [];
  const drop: DropAction[] = [];
  const statuses: CreatorStatus[] = [];
  const candidates: Candidate[] = [];
  const statusOf = new Map<string, CreatorStatus>();
  const freeOf = new Map<string, number>();
  const announced = (creator: string, pub: string): boolean =>
    input.announcedReleases?.has(`${creator}\n${pub}`) ?? false;
  const creators = [...new Set([...allocations.creators(), ...holdings.creators()])].sort();

  for (const creator of creators) {
    const alloc = allocations.get(creator);
    const current = input.assignments.get(creator);
    const policies = new Map((current?.assignment.policies ?? []).map((x) => [x.publication, x]));
    const tomb = tombstonesFor(input, creator);
    const index = new ReplicaIndex(creator, input.reports, policies, now, p, self.id);
    const held = holdings.publications(creator);
    const status: CreatorStatus = {
      creator,
      hasPolicy: current !== undefined,
      policyExpired: current?.expired ?? false,
      reclaiming: alloc?.state === "reclaiming",
      underReplicated: [],
      belowDesired: [],
      insufficientCapacity: false,
      shortBytes: 0,
      pendingRelease: [],
      freshReports: index.count("fresh"),
      staleReports: index.count("stale"),
      rejectedReports: index.count("rejected"),
      worstReplicas: 0,
      averageReplicas: 0,
    };
    statuses.push(status);
    statusOf.set(creator, status);
    const dropped = new Set<string>();
    const dropAll = (pub: string, reason: DropReason): void => {
      dropped.add(pub);
      drop.push({ creator, publication: pub, chunks: [...holdings.chunks(creator, pub)], reason });
    };
    const verifiedOthers = (pub: string): number => {
      const policy = policies.get(pub);
      if (!policy) return 0;
      const c = index.counts(policy);
      return minOf([...holdings.chunks(creator, pub)].map((i) => c.verified[i] ?? 0));
    };

    // Releases: membership, tombstones, reclamation.
    for (const pub of [...held.keys()].sort()) {
      if (!alloc) dropAll(pub, "not-member");
      else if (tomb.has(pub)) dropAll(pub, "tombstone");
    }
    if (!alloc) continue;
    if (alloc.state === "reclaiming") {
      for (const pub of [...held.keys()].sort()) {
        if (dropped.has(pub)) continue;
        const need = policies.get(pub)?.minReplicas ?? p.fallbackMinReplicas;
        if (announced(creator, pub) && verifiedOthers(pub) >= need)
          dropAll(pub, "reclaim-confirmed");
        else if (alloc.reclaimDeadline !== null && now >= alloc.reclaimDeadline)
          dropAll(pub, "reclaim-deadline");
        else status.pendingRelease.push(pub);
      }
      continue;
    }

    // Health of assigned publications and excess extras.
    const mins: number[] = [];
    for (const policy of [...policies.values()].sort((a, b) =>
      a.publication < b.publication ? -1 : 1,
    )) {
      const pub = policy.publication;
      const pool = poolOf(policy.kind);
      const n = chunkCount(policy);
      const mine = holdings.chunks(creator, pub);
      const c = index.counts(policy);
      const desired = desiredReplicas(policy, now, demandOf(creator, pub), p.demandPerExtraReplica);
      const have = p.trustUnverifiedClaims ? c.stored : c.verified;
      const counted = c.holders.filter((h) => h.verified || p.trustUnverifiedClaims);
      const withSelf = have.map((x, i) => x + (mine.has(i) ? 1 : 0));
      const worst = minOf(withSelf);
      mins.push(worst);
      if (worst < policy.minReplicas) status.underReplicated.push(pub);
      if (worst < desired) status.belowDesired.push(pub);

      if (mine.size > 0) {
        // Two-phase release: first announce (peers stop counting this copy), then drop only if
        // the copies that are *not* being released still meet the desired count. Releasers never
        // count each other, so concurrent releases cannot undercut the target.
        const others = minOf([...mine].map((i) => c.verified[i] ?? 0));
        const excess = others + 1 - desired;
        if (announced(creator, pub)) {
          const over = holdings.used(creator, pool) > allocations.limit(creator, pool);
          if (others >= desired) dropAll(pub, over ? "over-allocation" : "excess");
        } else if (excess > p.hysteresis) {
          // Rendezvous order among verified holders of everything we hold picks who sheds extras.
          const covering = c.holders
            .filter(
              (h) => h.verified && [...mine].every((i) => h.chunks === "all" || h.chunks.has(i)),
            )
            .map((h) => h.agent);
          const order = [...covering, self.id].sort((a, b) =>
            rendezvous(a, creator, pub) < rendezvous(b, creator, pub) ? -1 : 1,
          );
          const below = order.length - 1 - order.indexOf(self.id);
          if (below < excess && others - below >= desired) status.pendingRelease.push(pub);
        }
      }
      if (dropped.has(pub) || mine.size >= n) continue;

      const missing: Candidate["chunks"] = [];
      let preservationChunks = 0;
      for (let i = 0; i < n; i++) {
        const count = have[i] as number;
        if (mine.has(i) || count >= desired) continue;
        if (count < policy.minReplicas) preservationChunks++;
        missing.push({ index: i, count, bytes: chunkBytes(policy, i) });
      }
      if (missing.length === 0) continue;
      missing.sort((a, b) => a.count - b.count || a.index - b.index);
      const rarity = (missing[0] as { count: number }).count;
      const replicaRegions = new Set(counted.map((h) => h.region));
      const profiles = counted.map((h) => input.uptime?.profile(h.agent) ?? selfProfile);
      candidates.push({
        creator,
        policy,
        pool,
        tier: preservationChunks > 0 ? 0 : 1,
        rarity,
        geoNew: !replicaRegions.has(self.region),
        gain: marginalAvailability(selfProfile, profiles),
        reason: mine.size > 0 ? "repair" : preservationChunks > 0 ? "preservation" : "demand",
        chunks: missing,
        preservationChunks,
        key: rendezvous(self.id, creator, pub),
      });
    }
    status.worstReplicas = mins.length ? minOf(mins) : 0;
    status.averageReplicas = mins.length ? mins.reduce((a, b) => a + b, 0) / mins.length : 0;

    // Over-allocation (limit lowered below use): shed the most redundant safe copies first.
    for (const pool of ["storage", "live"] as const) {
      const all = [...held]
        .filter(([, h]) => h.pool === pool)
        .map(([pub, h]) => ({
          pub,
          bytes: [...h.chunks.values()].reduce((a, b) => a + b, 0),
          v: verifiedOthers(pub),
          announced: announced(creator, pub),
        }));
      let over =
        holdings.used(creator, pool) -
        allocations.limit(creator, pool) -
        all.filter((x) => dropped.has(x.pub)).reduce((a, x) => a + x.bytes, 0);
      // Already-announced releases first so the chosen set stays stable across rounds.
      const pubs = all
        .filter((x) => !dropped.has(x.pub))
        .sort(
          (a, b) =>
            Number(b.announced) - Number(a.announced) || b.v - a.v || (a.pub < b.pub ? -1 : 1),
        );
      const forced = alloc.shrinkDeadline !== null && now >= alloc.shrinkDeadline;
      for (const x of pubs) {
        if (over <= 0) break;
        const need = policies.get(x.pub)?.minReplicas ?? p.fallbackMinReplicas;
        if (x.announced && x.v >= need) dropAll(x.pub, "over-allocation");
        else if (forced) dropAll(x.pub, "over-allocation-deadline");
        else status.pendingRelease.push(x.pub);
        over -= x.bytes;
      }
    }
    status.pendingRelease = [...new Set(status.pendingRelease)].filter((x) => !dropped.has(x));

    // Bytes freed by drops are only counted once the drop has actually happened.
    for (const pool of ["storage", "live"] as const) {
      freeOf.set(
        `${creator}\n${pool}`,
        Math.max(0, allocations.limit(creator, pool) - holdings.used(creator, pool)),
      );
    }

    // Fetch gate: only the top-ranked capable agents act on a deficit, so peers that share the
    // same view do not all fetch the same publication.
    if (participating) {
      for (const cand of candidates.filter((x) => x.creator === creator)) {
        if (cand.reason === "repair") continue;
        const free = freeOf.get(`${creator}\n${cand.pool}`) ?? 0;
        const smallest = minOf(cand.chunks.map((x) => x.bytes));
        const whole = cand.chunks.reduce((a, x) => a + x.bytes, 0);
        const needFree = cand.tier === 0 ? smallest : whole;
        const pub = cand.policy.publication;
        const peers = index
          .freshReports()
          .filter((r) => {
            const rFree = cand.pool === "live" ? r.freeLiveBytes : r.freeBytes;
            return (
              r.accepting && rFree >= needFree && !r.holdings.some((h) => h.publication === pub)
            );
          })
          .map((r) => r.agent);
        const ranked = (free >= needFree ? [...peers, self.id] : peers)
          .map((agent) => ({ agent, key: rendezvous(agent, creator, pub) }))
          .sort((a, b) => (a.key < b.key ? -1 : 1))
          .map((x) => x.agent);
        const deficit =
          desiredReplicas(cand.policy, now, demandOf(creator, pub), p.demandPerExtraReplica) -
          cand.rarity;
        const width = Math.min(deficit, p.maxAcquirersPerRound) + p.rendezvousSlack;
        const rank = ranked.indexOf(self.id);
        if (rank < 0 || rank >= width) {
          // Not our turn. If too few capable agents exist at all, report the shortage.
          if (rank < 0 && cand.tier === 0 && ranked.length < deficit) {
            status.insufficientCapacity = true;
            status.shortBytes += whole - free;
          }
          cand.chunks = [];
        }
      }
    }
  }

  // Allocate per-creator budgets and the per-round transfer bound, preservation first.
  let roundBudget = participating ? p.maxFetchBytesPerRound : 0;
  candidates.sort(
    (a, b) =>
      a.tier - b.tier ||
      a.rarity - b.rarity ||
      Number(b.geoNew) - Number(a.geoNew) ||
      b.gain - a.gain ||
      b.policy.priority - a.policy.priority ||
      (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
  );
  for (const cand of candidates) {
    if (cand.chunks.length === 0 || roundBudget <= 0) continue;
    const fk = `${cand.creator}\n${cand.pool}`;
    let free = freeOf.get(fk) ?? 0;
    const whole = cand.chunks.reduce((a, x) => a + x.bytes, 0);
    let pick: typeof cand.chunks;
    if (whole <= free) pick = cand.chunks;
    else if (cand.tier === 0) {
      // Partial copy of the rarest under-target chunks when a complete copy will not fit.
      pick = [];
      let room = free;
      for (const ch of cand.chunks) {
        if (ch.count >= cand.policy.minReplicas) break;
        if (ch.bytes <= room) {
          pick.push(ch);
          room -= ch.bytes;
        }
      }
      const status = statusOf.get(cand.creator) as CreatorStatus;
      status.insufficientCapacity = true;
      status.shortBytes += whole - free;
    } else continue;
    // The per-round bound defers work to the next round; it is not a capacity shortage.
    const bounded: typeof pick = [];
    for (const ch of pick) {
      if (ch.bytes > roundBudget) break;
      bounded.push(ch);
      roundBudget -= ch.bytes;
      free -= ch.bytes;
    }
    freeOf.set(fk, free);
    if (bounded.length === 0) continue;
    fetch.push({
      creator: cand.creator,
      publication: cand.policy.publication,
      pool: cand.pool,
      chunks: bounded.map((x) => x.index).sort((a, b) => a - b),
      bytes: bounded.reduce((a, x) => a + x.bytes, 0),
      reason: cand.reason,
    });
  }

  return {
    participating,
    fetch,
    drop,
    creators: statuses,
    nextScanSeconds: nextScan(p, participating, statuses, fetch.length > 0, input.rng),
  };
}

function nextScan(
  p: SchedulerParams,
  participating: boolean,
  statuses: readonly CreatorStatus[],
  busy: boolean,
  rng: () => number,
): number {
  let base: number;
  const bad = statuses.reduce((a, s) => a + s.staleReports + s.rejectedReports, 0);
  const total = bad + statuses.reduce((a, s) => a + s.freshReports, 0);
  const staleFrac = total > 0 ? bad / total : 0;
  if (!participating) base = p.maxScanSeconds;
  else if (
    busy ||
    statuses.some(
      (s) => s.underReplicated.length > 0 || s.insufficientCapacity || s.pendingRelease.length > 0,
    ) ||
    (bad > 0 && staleFrac >= p.staleFractionForFastScan)
  )
    base = p.minScanSeconds;
  else if (statuses.every((s) => s.belowDesired.length === 0)) base = p.maxScanSeconds;
  else base = p.baseScanSeconds;
  const j = 1 + p.jitter * (2 * rng() - 1);
  return Math.max(1, Math.round(base * j));
}
