import { describe, expect, it } from "vitest";
import { chunkCount, type PublicationPolicy } from "../src/index.js";
import { policy } from "./fixtures.js";
import { Simulation, type AgentSpec } from "./harness.js";

const REGIONS = ["eu", "us", "ap"];

function pubs(
  prefix: string,
  n: number,
  over: Partial<PublicationPolicy> = {},
): PublicationPolicy[] {
  return Array.from({ length: n }, (_, i) => policy(`${prefix}${i}`, over));
}

function agents(
  sim: Simulation,
  n: number,
  allocations: AgentSpec["allocations"],
  extra: Partial<AgentSpec> = {},
): string[] {
  const ids: string[] = [];
  for (let i = 0; i < n; i++) {
    const id = `agent-${String(i).padStart(2, "0")}`;
    sim.addAgent({ id, region: REGIONS[i % REGIONS.length] as string, allocations, ...extra });
    ids.push(id);
  }
  return ids;
}

/** Every chunk of every assigned publication, with its ground-truth stored copy count. */
function chunkCopies(
  sim: Simulation,
  creator: string,
): { pub: PublicationPolicy; counts: number[] }[] {
  const policies = (sim.creators.get(creator)?.policies ?? []) as PublicationPolicy[];
  return policies.map((pub) => ({
    pub,
    counts: Array.from({ length: chunkCount(pub) }, (_, i) =>
      sim.stored(creator, pub.publication, i),
    ),
  }));
}

function expectConverged(sim: Simulation, creator: string, hysteresis = 1): void {
  for (const { pub, counts } of chunkCopies(sim, creator)) {
    for (const c of counts) {
      expect(c, pub.publication).toBeGreaterThanOrEqual(pub.minReplicas);
      expect(c, pub.publication).toBeLessThanOrEqual(
        pub.minReplicas + pub.maxExtraReplicas + hysteresis,
      );
    }
  }
}

function churnNetwork(seed: number) {
  const sim = new Simulation(seed);
  const a = sim.addCreator(
    1,
    [
      ...pubs("a", 8, { minReplicas: 3 }),
      policy("live0", { kind: "live", size: 300, minReplicas: 2 }),
    ],
    3600,
  );
  const b = sim.addCreator(2, pubs("b", 6, { minReplicas: 2 }), 3600);
  const ids = agents(
    sim,
    12,
    { [a]: { storageBytes: 2_000, liveBytes: 600 }, [b]: { storageBytes: 1_500, liveBytes: 0 } },
    { uptime: 0.7 },
  );
  sim.addAgent({
    id: "liar",
    region: "eu",
    liar: true,
    allocations: { [a]: { storageBytes: 10_000, liveBytes: 0 } },
  });
  return { sim, a, b, ids };
}

describe("replication simulation", () => {
  it("converges to target under churn with an offline Publisher, expired policy and a lying agent", () => {
    const { sim, a, b, ids } = churnNetwork(42);
    sim.run(3);
    sim.setPublisherOnline(a, false);
    sim.setPublisherOnline(b, false);
    sim.run(60);
    // Churn stops: everything settles to [min, min + hysteresis] with no Publisher involvement.
    for (const id of ids) sim.agent(id).spec.uptime = 1;
    sim.run(30);

    expect(sim.violations).toEqual([]);
    expectConverged(sim, a);
    expectConverged(sim, b);
    expect(sim.statuses(a).every((s) => s.policyExpired)).toBe(true);
    expect(sim.statuses(a).some((s) => s.underReplicated.length > 0)).toBe(false);
    // The live publication only ever used live allocations.
    for (const id of ids) expect(sim.agent(id).holdings.used(a, "live")).toBeLessThanOrEqual(600);
    expect(sim.agent("liar").holdings.totalUsed()).toBe(0);

    // Best-effort geographic diversity: most publications span more than one region.
    const all = [...chunkCopies(sim, a), ...chunkCopies(sim, b)];
    const diverse = all.filter(({ pub }) => {
      const creator = pub.publication.startsWith("b") ? b : a;
      const regions = new Set(
        sim.holdersAnywhere(creator, pub.publication).map((id) => sim.agent(id).spec.region),
      );
      return regions.size > 1;
    });
    expect(diverse.length / all.length).toBeGreaterThanOrEqual(0.75);
  });

  it("is deterministic for a given seed", () => {
    const run = (seed: number) => {
      const { sim } = churnNetwork(seed);
      sim.run(20);
      return sim.fingerprint();
    };
    expect(run(7)).toBe(run(7));
    expect(run(7)).not.toBe(run(8));
  });

  it("repairs after disk failure", () => {
    const sim = new Simulation(3);
    const a = sim.addCreator(1, pubs("p", 5, { minReplicas: 3 }));
    agents(sim, 8, { [a]: { storageBytes: 2_000, liveBytes: 0 } });
    sim.run(10);
    expectConverged(sim, a);
    const victims = sim.holdersAnywhere(a, "p0").slice(0, 2);
    for (const v of victims) sim.diskFailure(v);
    sim.setPublisherOnline(a, false);
    expect(sim.minStored(a, "p0")).toBeLessThan(3);
    const before = new Map(victims.map((v) => [v, sim.fetchedBytes.get(v) ?? 0]));
    sim.run(15);
    expect(sim.violations).toEqual([]);
    expectConverged(sim, a);
    // The failed agents plan re-fetches for their (still allocated) creator.
    expect(victims.some((v) => (sim.fetchedBytes.get(v) ?? 0) > (before.get(v) ?? 0))).toBe(true);
  });

  it("never deletes below target on stale claims, even when the claims are false", () => {
    const sim = new Simulation(5);
    const a = sim.addCreator(1, pubs("p", 4, { minReplicas: 2, maxExtraReplicas: 2 }));
    agents(sim, 8, { [a]: { storageBytes: 1_600, liveBytes: 0 } });
    // Demand extras first: 4 copies each.
    sim.updatePolicies(a, (ps) => ps.map((p) => ({ ...p, recentUntil: sim.now + 4_500 })));
    sim.run(10);
    expect(sim.minStored(a, "p0")).toBe(4);
    // Some holders silently lose their disks and stop reporting; their old claims age out.
    const silent = sim.holdersAnywhere(a, "p0").slice(0, 2);
    for (const s of silent) {
      sim.mute(s, true);
      sim.diskFailure(s);
    }
    // The recent window ends, so extras should be shed — but only against fresh verified copies.
    // extras are shed only against fresh verified copies and the lost copies are re-created.
    sim.run(30);
    expect(sim.violations).toEqual([]);
    for (const p of ["p0", "p1", "p2", "p3"]) expect(sim.minStored(a, p)).toBeGreaterThanOrEqual(2);
    for (const s of silent) sim.mute(s, false);
    sim.run(10);
    expect(sim.violations).toEqual([]);
    expectConverged(sim, a);
  });

  it("degrades gracefully with a clear insufficient-capacity status and no cross-creator borrowing", () => {
    const sim = new Simulation(9);
    const a = sim.addCreator(1, pubs("p", 10, { minReplicas: 3 }));
    const b = sim.addCreator(2, pubs("q", 1, { minReplicas: 1 }));
    // Creator A needs 12 000 bytes but only gets 5 x 1 300; creator B's 50 000 sit almost unused.
    const ids = agents(sim, 5, {
      [a]: { storageBytes: 1_300, liveBytes: 0 },
      [b]: { storageBytes: 50_000, liveBytes: 0 },
    });
    sim.run(40);
    expect(sim.violations).toEqual([]);
    for (const { counts } of chunkCopies(sim, a))
      for (const c of counts) expect(c).toBeGreaterThanOrEqual(1);
    expect(sim.statuses(a).some((s) => s.insufficientCapacity)).toBe(true);
    expect(sim.statuses(b).some((s) => s.insufficientCapacity)).toBe(false);
    for (const id of ids) {
      const h = sim.agent(id).holdings;
      expect(h.used(a, "storage")).toBeLessThanOrEqual(1_300);
      expect(h.used(a, "storage")).toBeGreaterThanOrEqual(1_200);
      expect(h.used(b, "storage")).toBeLessThanOrEqual(400);
    }
  });

  it("releases tombstoned publications and never reintroduces them", () => {
    const sim = new Simulation(11);
    const a = sim.addCreator(1, pubs("p", 3, { minReplicas: 3 }));
    agents(sim, 6, { [a]: { storageBytes: 2_000, liveBytes: 0 } });
    sim.run(8);
    expect(sim.minStored(a, "p1")).toBeGreaterThanOrEqual(3);
    sim.tombstone(a, "p1");
    sim.run(2);
    expect(sim.holdersAnywhere(a, "p1")).toEqual([]);
    sim.setPublisherOnline(a, false);
    sim.run(10);
    expect(sim.holdersAnywhere(a, "p1")).toEqual([]);
    expect(
      sim.drops.filter((d) => d.publication === "p1").every((d) => d.reason === "tombstone"),
    ).toBe(true);
    expect(sim.violations).toEqual([]);
  });

  it("handles volunteer withdrawal: graceful coordinated reclamation, immediate purge and allocation shrink", () => {
    const sim = new Simulation(13);
    const a = sim.addCreator(1, pubs("p", 4, { minReplicas: 3 }));
    const ids = agents(sim, 7, { [a]: { storageBytes: 2_000, liveBytes: 0 } });
    sim.run(10);
    expectConverged(sim, a);
    const [graceful, immediate, shrink] = ids
      .filter((id) => sim.agent(id).holdings.used(a, "storage") >= 800)
      .slice(0, 3) as [string, string, string];
    expect(shrink).toBeDefined();

    sim.agent(graceful).alloc.removeCreator(a, sim.now);
    sim.agent(immediate).alloc.removeCreator(a, sim.now, "immediate");
    const s = sim.agent(shrink);
    s.alloc.setCreator(a, { storageBytes: 400, liveBytes: 0 }, sim.now, s.holdings);
    sim.run(1);
    expect(sim.agent(immediate).holdings.creators()).toEqual([]);
    expect(
      sim.drops.filter((d) => d.agent === immediate).every((d) => d.reason === "not-member"),
    ).toBe(true);

    sim.run(15);
    expect(sim.violations).toEqual([]);
    expect(sim.agent(graceful).holdings.creators()).toEqual([]);
    expect(sim.agent(graceful).alloc.get(a)).toBeUndefined();
    expect(
      sim.drops.filter((d) => d.agent === graceful).every((d) => d.reason === "reclaim-confirmed"),
    ).toBe(true);
    expect(s.holdings.used(a, "storage")).toBeLessThanOrEqual(400);
    expect(s.alloc.get(a)?.shrinkDeadline).toBeNull();
    expect(
      sim.drops.filter((d) => d.agent === shrink).every((d) => d.reason === "over-allocation"),
    ).toBe(true);
    expectConverged(sim, a);
  });

  // Randomised sweep over seeds mixing every failure mode at once; earlier versions of the
  // scheduler failed this on specific seeds (a drop-then-offline agent left a fresh false claim).
  it("holds all invariants across a seed sweep mixing churn, withdrawal, disk failure and silence", () => {
    const bad: string[] = [];
    for (let seed = 1; seed <= 12; seed++) {
      const sim = new Simulation(seed);
      const a = sim.addCreator(
        seed,
        pubs("p", 6, { minReplicas: 3, maxExtraReplicas: 2, recentUntil: 1_800_000_000 + 3000 }),
      );
      for (let i = 0; i < 10; i++) {
        sim.addAgent({
          id: `a${i}`,
          region: REGIONS[i % 2] as string,
          uptime: 0.75,
          allocations: { [a]: { storageBytes: 2000 + (i % 3) * 500, liveBytes: 0 } },
        });
      }
      sim.run(8);
      sim.agent("a1").alloc.removeCreator(a, sim.now);
      sim.agent("a2").alloc.removeCreator(a, sim.now, "immediate");
      sim
        .agent("a3")
        .alloc.setCreator(
          a,
          { storageBytes: 400, liveBytes: 0 },
          sim.now,
          sim.agent("a3").holdings,
        );
      sim.diskFailure("a4");
      sim.mute("a5", true);
      sim.run(20);
      sim.setPublisherOnline(a, false);
      sim.mute("a5", false);
      sim.run(30);
      for (let i = 0; i < 10; i++) sim.agent(`a${i}`).spec.uptime = 1;
      sim.run(20);
      bad.push(...sim.violations.map((v) => `seed ${seed}: ${v}`));
      for (let i = 0; i < 6; i++) {
        const n = sim.minStored(a, `p${i}`);
        if (n < 3) bad.push(`seed ${seed}: p${i} has ${n} copies`);
      }
    }
    expect(bad).toEqual([]);
  }, 120_000);
});
