import {
  AgentAllocations,
  AllocationError,
  AssignmentBook,
  Holdings,
  UptimeEstimator,
  chunkBytes,
  chunkCount,
  planRound,
  poolOf,
  seededRandom,
  selfReport,
  type CurrentAssignment,
  type DropReason,
  type PeerReport,
  type Plan,
  type PublicationPolicy,
  type SchedulerParams,
  type SignedAssignment,
} from "../src/index.js";
import { NOW, creatorWorld, type CreatorWorld } from "./fixtures.js";

export interface AgentSpec {
  id: string;
  region: string;
  /** Per-creator manual allocations; omitted creators are not enrolled. */
  allocations: Record<string, { storageBytes: number; liveBytes: number }>;
  /** Probability of being online in a round (default 1). */
  uptime?: number;
  /** Claims every assigned publication without holding it; never passes verification. */
  liar?: boolean;
}

interface SimCreator {
  world: CreatorWorld;
  policies: PublicationPolicy[];
  tombstones: string[];
  seq: number;
  signed: SignedAssignment;
  publisherOnline: boolean;
  /** Seconds each newly issued assignment is valid for. */
  validity: number;
}

interface SimAgent {
  spec: AgentSpec;
  alloc: AgentAllocations;
  holdings: Holdings;
  book: AssignmentBook;
  online: boolean;
  forcedOffline: boolean;
  /** Reports are not delivered (simulates a partition or delayed gossip). */
  muted: boolean;
  rng: () => number;
  pending: Set<string>;
  announced: Set<string>;
  lastPlan: Plan | undefined;
}

export interface DropRecord {
  round: number;
  agent: string;
  creator: string;
  publication: string;
  chunks: number[];
  reason: DropReason;
}

export const SAFE_DROP_REASONS: readonly DropReason[] = [
  "excess",
  "over-allocation",
  "reclaim-confirmed",
];

/**
 * Deterministic multi-agent model. Each round: churn, assignment distribution (Publisher or
 * peer gossip), inventory reports, then every online Agent plans from the same report snapshot
 * and executes. Fetches succeed only if an online holder (or online Publisher) has the bytes.
 */
export class Simulation {
  now = NOW;
  round = 0;
  readonly creators = new Map<string, SimCreator>();
  readonly agents = new Map<string, SimAgent>();
  readonly board = new Map<string, PeerReport>();
  readonly drops: DropRecord[] = [];
  readonly violations: string[] = [];
  readonly fetchedBytes = new Map<string, number>();
  readonly uptime = new UptimeEstimator(0.3);
  private readonly rng: () => number;

  constructor(
    seed: number,
    readonly step = 300,
    readonly params: Partial<SchedulerParams> = {},
    readonly graceSeconds = 7200,
  ) {
    this.rng = seededRandom(seed);
  }

  addCreator(seed: number, policies: PublicationPolicy[], validity = 86_400): string {
    const world = creatorWorld(seed);
    const c: SimCreator = {
      world,
      policies,
      tombstones: [],
      seq: 0,
      signed: undefined as unknown as SignedAssignment,
      publisherOnline: true,
      validity,
    };
    this.creators.set(world.hex, c);
    this.reissue(world.hex);
    return world.hex;
  }

  private reissue(creator: string): void {
    const c = this.creators.get(creator) as SimCreator;
    c.seq++;
    c.signed = c.world.assign({
      seq: c.seq,
      issuedAt: this.now,
      expires: this.now + c.validity,
      policies: c.policies,
      tombstones: c.tombstones,
    });
  }

  /** Server-side policy change; only reaches Agents while the Publisher (or a peer) relays it. */
  updatePolicies(creator: string, f: (p: PublicationPolicy[]) => PublicationPolicy[]): void {
    const c = this.creators.get(creator) as SimCreator;
    c.policies = f(c.policies);
    this.reissue(creator);
  }

  tombstone(creator: string, publication: string): void {
    const c = this.creators.get(creator) as SimCreator;
    c.policies = c.policies.filter((p) => p.publication !== publication);
    c.tombstones = [...c.tombstones, publication];
    this.reissue(creator);
  }

  setPublisherOnline(creator: string, online: boolean): void {
    (this.creators.get(creator) as SimCreator).publisherOnline = online;
  }

  addAgent(spec: AgentSpec): void {
    const total = Object.values(spec.allocations);
    const alloc = new AgentAllocations({
      storageBytes: total.reduce((a, x) => a + x.storageBytes, 0),
      liveBytes: total.reduce((a, x) => a + x.liveBytes, 0),
      graceSeconds: this.graceSeconds,
    });
    const book = new AssignmentBook();
    for (const [creator, limits] of Object.entries(spec.allocations)) {
      alloc.setCreator(creator, limits, this.now);
      const c = this.creators.get(creator);
      if (c) book.addCreator(c.world.trust(() => this.now));
    }
    this.agents.set(spec.id, {
      spec,
      alloc,
      holdings: new Holdings(alloc),
      book,
      online: true,
      forcedOffline: false,
      muted: false,
      rng: seededRandom(Math.floor(this.rng() * 2 ** 32)),
      pending: new Set(),
      announced: new Set(),
      lastPlan: undefined,
    });
  }

  agent(id: string): SimAgent {
    const a = this.agents.get(id);
    if (!a) throw new Error(`no agent ${id}`);
    return a;
  }

  setOffline(id: string, offline: boolean): void {
    this.agent(id).forcedOffline = offline;
  }

  mute(id: string, muted: boolean): void {
    this.agent(id).muted = muted;
  }

  diskFailure(id: string): void {
    const a = this.agent(id);
    a.holdings.wipe();
    a.pending.clear();
    a.announced.clear();
  }

  policy(creator: string, publication: string): PublicationPolicy | undefined {
    return this.creators.get(creator)?.policies.find((p) => p.publication === publication);
  }

  /** Ground truth: honest agents actually storing the chunk (online or not). */
  stored(creator: string, publication: string, chunk: number, excludeAgent?: string): number {
    let n = 0;
    for (const [id, a] of this.agents)
      if (id !== excludeAgent && a.holdings.chunks(creator, publication).has(chunk)) n++;
    return n;
  }

  /** Ground-truth preservation metric for a publication: min stored copies over its chunks. */
  minStored(creator: string, publication: string): number {
    const p = this.policy(creator, publication);
    if (!p) return 0;
    let m = Infinity;
    for (let i = 0; i < chunkCount(p); i++) m = Math.min(m, this.stored(creator, publication, i));
    return m;
  }

  holdersAnywhere(creator: string, publication: string): string[] {
    return [...this.agents]
      .filter(([, a]) => a.holdings.chunks(creator, publication).size > 0)
      .map(([id]) => id);
  }

  run(rounds: number, hook?: (sim: Simulation) => void): void {
    for (let i = 0; i < rounds; i++) {
      hook?.(this);
      this.tick();
    }
  }

  tick(): void {
    this.round++;
    this.now += this.step;
    const ids = [...this.agents.keys()].sort();

    for (const id of ids) {
      const a = this.agent(id);
      a.online = !a.forcedOffline && this.rng() < (a.spec.uptime ?? 1);
      this.uptime.observe(id, this.now, a.online);
    }

    // Assignment distribution: from an online Publisher, else relayed by any online peer.
    for (const [creator, c] of this.creators) {
      const relayed = ids
        .map((id) => this.agent(id))
        .filter((a) => a.online)
        .map((a) => a.book.signed(creator))
        .filter((s): s is SignedAssignment => s !== undefined);
      for (const id of ids) {
        const a = this.agent(id);
        if (!a.online || !a.book.creators().includes(creator)) continue;
        for (const s of c.publisherOnline ? [c.signed, ...relayed] : relayed) {
          try {
            a.book.accept(s, this.now);
          } catch {
            // Expired or superseded assignments are ignored; the last verified one stays.
          }
        }
      }
    }

    for (const id of ids) {
      const a = this.agent(id);
      if (!a.online || a.muted) continue;
      // Creators reported earlier keep getting (possibly empty) reports, so departures are visible.
      const previously = [...this.board.keys()]
        .filter((k) => k.startsWith(`${id}\n`))
        .map((k) => k.slice(id.length + 1));
      const creators = new Set([...a.alloc.creators(), ...a.holdings.creators(), ...previously]);
      for (const creator of creators) {
        const releasing = [...a.pending]
          .filter((k) => k.startsWith(`${creator}\n`))
          .map((k) => k.slice(creator.length + 1));
        const r = selfReport(
          { id, region: a.spec.region },
          creator,
          a.alloc,
          a.holdings,
          this.now,
          releasing,
        );
        if (a.spec.liar) {
          const policies = this.creators.get(creator)?.policies ?? [];
          r.holdings = policies.map((p) => ({
            publication: p.publication,
            chunks: "all" as const,
          }));
          r.allocationBytes = Number.MAX_SAFE_INTEGER;
        } else {
          // Observers' storage challenges succeed for honest, reachable agents.
          r.verifiedAt = this.now;
        }
        this.board.set(`${id}\n${creator}`, r);
      }
      a.announced = new Set(a.pending);
    }
    const reports = [...this.board.values()];

    const safeDrops: DropRecord[] = [];
    for (const id of ids) {
      const a = this.agent(id);
      if (!a.online) continue;
      const assignments = new Map<string, CurrentAssignment>();
      for (const creator of a.book.creators()) {
        const cur = a.book.get(creator, this.now);
        if (cur) assignments.set(creator, cur);
      }
      const plan = planRound({
        self: { id, region: a.spec.region },
        now: this.now,
        assignments,
        allocations: a.alloc,
        holdings: a.holdings,
        reports,
        uptime: this.uptime,
        rng: a.rng,
        params: this.params,
        announcedReleases: a.announced,
      });
      a.lastPlan = plan;
      for (const d of plan.drop) {
        a.holdings.remove(d.creator, d.publication, d.chunks);
        const rec = { round: this.round, agent: id, ...d };
        this.drops.push(rec);
        if (SAFE_DROP_REASONS.includes(d.reason)) safeDrops.push(rec);
      }
      if (a.spec.liar) continue;
      for (const f of plan.fetch) {
        const c = this.creators.get(f.creator);
        const policy = c?.policies.find((p) => p.publication === f.publication);
        if (!c || !policy) continue;
        for (const chunk of f.chunks) {
          const source =
            c.publisherOnline ||
            ids.some(
              (o) =>
                o !== id &&
                this.agent(o).online &&
                this.agent(o).holdings.chunks(f.creator, f.publication).has(chunk),
            );
          if (!source) continue;
          try {
            a.holdings.add(
              f.creator,
              f.publication,
              poolOf(policy.kind),
              chunk,
              chunkBytes(policy, chunk),
            );
            this.fetchedBytes.set(id, (this.fetchedBytes.get(id) ?? 0) + chunkBytes(policy, chunk));
          } catch (e) {
            if (e instanceof AllocationError)
              this.violations.push(`round ${this.round}: ${id} exceeded allocation: ${e.message}`);
            else throw e;
          }
        }
      }
      a.pending = new Set(
        plan.creators.flatMap((s) => s.pendingRelease.map((p) => `${s.creator}\n${p}`)),
      );
      for (const creator of a.alloc.creators()) {
        const al = a.alloc.get(creator);
        if (al?.state === "reclaiming" && !a.holdings.creators().includes(creator)) {
          a.alloc.finishRemoval(creator);
          a.book.removeCreator(creator);
        }
        if (
          al?.shrinkDeadline != null &&
          a.holdings.used(creator, "storage") <= al.storageBytes &&
          a.holdings.used(creator, "live") <= al.liveBytes
        )
          a.alloc.clearShrink(creator);
      }
    }
    this.checkInvariants(safeDrops);
  }

  private checkInvariants(safeDrops: DropRecord[]): void {
    for (const [id, a] of this.agents) {
      for (const creator of a.holdings.creators()) {
        const al = a.alloc.get(creator);
        // Offline agents cannot purge until they reconnect; reclaim/shrink have a grace period.
        const grace =
          al === undefined ? !a.online : al.state === "reclaiming" || al.shrinkDeadline !== null;
        for (const pool of ["storage", "live"] as const) {
          const used = a.holdings.used(creator, pool);
          const limit = pool === "live" ? (al?.liveBytes ?? 0) : (al?.storageBytes ?? 0);
          if (used > limit && !grace)
            this.violations.push(
              `round ${this.round}: ${id} holds ${used} ${pool} bytes for ${creator.slice(0, 6)} over ${limit}`,
            );
        }
      }
    }
    for (const d of safeDrops) {
      const p = this.policy(d.creator, d.publication);
      if (!p) continue;
      for (const chunk of d.chunks) {
        const left = this.stored(d.creator, d.publication, chunk);
        if (left < p.minReplicas)
          this.violations.push(
            `round ${this.round}: ${d.agent} ${d.reason} drop left ${d.publication}#${chunk} with ${left} < ${p.minReplicas}`,
          );
      }
    }
  }

  statuses(creator: string): Plan["creators"] {
    return [...this.agents.values()].flatMap(
      (a) => a.lastPlan?.creators.filter((s) => s.creator === creator) ?? [],
    );
  }

  /** Stable digest of the full holding state, for determinism checks. */
  fingerprint(): string {
    const parts: string[] = [];
    for (const id of [...this.agents.keys()].sort()) {
      const a = this.agent(id);
      for (const c of a.holdings.creators())
        for (const [pub, h] of [...a.holdings.publications(c)].sort(([x], [y]) => (x < y ? -1 : 1)))
          parts.push(
            `${id}/${c.slice(0, 8)}/${pub}:${[...h.chunks.keys()].sort((x, y) => x - y).join(",")}`,
          );
    }
    return parts.join(";");
  }
}
