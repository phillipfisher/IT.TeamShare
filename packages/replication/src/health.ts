import { chunkBytes, chunkCount, type PublicationPolicy } from "./assignment.js";

/**
 * A peer's inventory claim for one creator, as received by the local Agent over an
 * authenticated connection. `verifiedAt` is set by the *observer* (the last time it
 * independently confirmed this peer actually stores the data, e.g. a storage challenge or a
 * hash-verified fetch); a peer cannot set it for itself.
 */
export interface PeerReport {
  agent: string;
  creator: string;
  region: string;
  reportedAt: number;
  verifiedAt: number | null;
  /** The peer's declared storage+live allocation for this creator; caps plausible claims. */
  allocationBytes: number;
  freeBytes: number;
  freeLiveBytes: number;
  /** Peer currently participates (not paused, inside schedule, creator not being reclaimed). */
  accepting: boolean;
  holdings: { publication: string; chunks: number[] | "all" }[];
  /** Publications the peer is about to release (reclamation); they do not count as replicas. */
  releasing: string[];
}

export interface FreshnessParams {
  /** Reports older than this count as zero replicas. */
  reportFreshSeconds: number;
  /** Deletion decisions only count holders verified within this window. */
  verifyFreshSeconds: number;
  /** Reports from further in the future than this are rejected. */
  maxClockSkewSeconds: number;
}

export interface Holder {
  agent: string;
  region: string;
  verified: boolean;
  full: boolean;
  chunks: ReadonlySet<number> | "all";
}

export interface PublicationCounts {
  /** Fresh claimed holders per chunk (each agent counted at most once). */
  stored: number[];
  /** Fresh and independently verified holders per chunk. */
  verified: number[];
  holders: Holder[];
}

export type ReportClass = "fresh" | "stale" | "rejected";

export const minOf = (xs: readonly number[]): number =>
  xs.reduce((m, x) => (x < m ? x : m), Number.POSITIVE_INFINITY);

const holds = (h: Holder, i: number): boolean => h.chunks === "all" || h.chunks.has(i);

/**
 * Index of peer claims for one creator, excluding the local Agent. Stale reports count zero,
 * an agent counts at most once per chunk regardless of how often it reports, and implausible
 * reports (claims beyond the peer's allocation or outside the manifest) are rejected entirely.
 */
export class ReplicaIndex {
  readonly classes = new Map<string, ReportClass>();
  private byPublication = new Map<string, Holder[]>();
  private reports = new Map<string, PeerReport>();

  constructor(
    readonly creator: string,
    reports: readonly PeerReport[],
    private readonly policies: ReadonlyMap<string, PublicationPolicy>,
    readonly now: number,
    private readonly params: FreshnessParams,
    exclude: string,
  ) {
    const newest = new Map<string, PeerReport>();
    for (const r of reports) {
      if (r.creator !== creator || r.agent === exclude) continue;
      const prev = newest.get(r.agent);
      if (!prev || r.reportedAt > prev.reportedAt) newest.set(r.agent, r);
    }
    for (const [agent, r] of [...newest].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const cls = this.classify(r);
      this.classes.set(agent, cls);
      if (cls !== "fresh") continue;
      this.reports.set(agent, r);
      const verified =
        r.verifiedAt !== null &&
        r.verifiedAt <= now + params.maxClockSkewSeconds &&
        now - r.verifiedAt <= params.verifyFreshSeconds;
      const releasing = new Set(r.releasing);
      for (const h of r.holdings) {
        if (releasing.has(h.publication)) continue;
        const policy = policies.get(h.publication);
        const n = policy ? chunkCount(policy) : 0;
        const chunks = h.chunks === "all" ? "all" : new Set(h.chunks);
        const full = chunks === "all" || (n > 0 && chunks.size >= n);
        let list = this.byPublication.get(h.publication);
        if (!list) this.byPublication.set(h.publication, (list = []));
        list.push({ agent, region: r.region, verified, full, chunks: full ? "all" : chunks });
      }
    }
  }

  private classify(r: PeerReport): ReportClass {
    const p = this.params;
    if (r.reportedAt > this.now + p.maxClockSkewSeconds) return "rejected";
    if (this.now - r.reportedAt > p.reportFreshSeconds) return "stale";
    let claimed = 0;
    const seen = new Set<string>();
    for (const h of r.holdings) {
      if (seen.has(h.publication)) return "rejected";
      seen.add(h.publication);
      const policy = this.policies.get(h.publication);
      if (!policy) continue;
      const n = chunkCount(policy);
      if (h.chunks === "all") claimed += policy.size;
      else {
        if (new Set(h.chunks).size !== h.chunks.length) return "rejected";
        for (const c of h.chunks) {
          if (!Number.isSafeInteger(c) || c < 0 || c >= n) return "rejected";
          claimed += chunkBytes(policy, c);
        }
      }
    }
    return claimed > r.allocationBytes ? "rejected" : "fresh";
  }

  freshReports(): PeerReport[] {
    return [...this.reports.values()];
  }

  count(cls: ReportClass): number {
    let n = 0;
    for (const c of this.classes.values()) if (c === cls) n++;
    return n;
  }

  counts(policy: PublicationPolicy): PublicationCounts {
    const n = chunkCount(policy);
    const holders = this.byPublication.get(policy.publication) ?? [];
    const stored = new Array<number>(n).fill(0);
    const verified = new Array<number>(n).fill(0);
    for (const h of holders) {
      if (h.chunks === "all") {
        for (let i = 0; i < n; i++) {
          stored[i]!++;
          if (h.verified) verified[i]!++;
        }
      } else {
        for (const i of h.chunks) {
          stored[i]!++;
          if (h.verified) verified[i]!++;
        }
      }
    }
    return { stored, verified, holders };
  }
}

export interface PublicationHealth {
  publication: string;
  /** Preservation metric: minimum fresh replica count across all chunks (Publisher excluded). */
  minReplicas: number;
  minVerifiedReplicas: number;
  /** Holders with a complete single-node copy. */
  completeReplicas: number;
  /** Holders reported online now (subset of stored). */
  onlineCompleteReplicas: number;
  target: number;
}

/** Network-wide preservation view for one creator from fresh peer reports (plus optional self). */
export function assessCreator(
  creator: string,
  policies: readonly PublicationPolicy[],
  reports: readonly PeerReport[],
  now: number,
  params: FreshnessParams,
  online: (agent: string) => boolean = () => true,
): {
  publications: PublicationHealth[];
  underReplicated: string[];
  worst: number;
  average: number;
  staleReports: number;
  rejectedReports: number;
  libraryBytes: number;
} {
  const map = new Map(policies.map((p) => [p.publication, p]));
  const idx = new ReplicaIndex(creator, reports, map, now, params, "");
  const pubs: PublicationHealth[] = policies.map((p) => {
    const c = idx.counts(p);
    const complete = c.holders.filter((h) => h.full);
    return {
      publication: p.publication,
      minReplicas: minOf(c.stored),
      minVerifiedReplicas: minOf(c.verified),
      completeReplicas: complete.length,
      onlineCompleteReplicas: complete.filter((h) => online(h.agent)).length,
      target: p.minReplicas,
    };
  });
  const mins = pubs.map((p) => p.minReplicas);
  return {
    publications: pubs,
    underReplicated: pubs.filter((p) => p.minReplicas < p.target).map((p) => p.publication),
    worst: mins.length ? minOf(mins) : 0,
    average: mins.length ? mins.reduce((a, b) => a + b, 0) / mins.length : 0,
    staleReports: idx.count("stale"),
    rejectedReports: idx.count("rejected"),
    libraryBytes: policies.reduce((a, p) => a + p.size, 0),
  };
}

export { holds as holderHasChunk };
