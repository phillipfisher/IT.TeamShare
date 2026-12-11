import { describe, expect, it } from "vitest";
import {
  AgentAllocations,
  Holdings,
  UptimeEstimator,
  planRound,
  seededRandom,
  type Assignment,
  type CurrentAssignment,
  type PeerReport,
  type PlanInput,
  type PublicationPolicy,
} from "../src/index.js";
import { NOW, creatorWorld, policy } from "./fixtures.js";

const w = creatorWorld(1);
const C = w.hex;

function report(
  agent: string,
  holdings: Record<string, number[] | "all">,
  over: Partial<PeerReport> = {},
): PeerReport {
  return {
    agent,
    creator: C,
    region: "eu",
    reportedAt: NOW - 10,
    verifiedAt: NOW - 10,
    allocationBytes: 100_000,
    freeBytes: 50_000,
    freeLiveBytes: 5_000,
    accepting: true,
    holdings: Object.entries(holdings).map(([publication, chunks]) => ({ publication, chunks })),
    releasing: [],
    ...over,
  };
}

function setup(
  policies: PublicationPolicy[],
  over: Partial<Assignment> = {},
  storageBytes = 10_000,
) {
  const alloc = new AgentAllocations({
    storageBytes: 1_000_000,
    liveBytes: 100_000,
    graceSeconds: 3600,
  });
  alloc.setCreator(C, { storageBytes, liveBytes: 1_000 }, NOW);
  const holdings = new Holdings(alloc);
  const a = w.assign({ policies, ...over }).body;
  const assignments = new Map<string, CurrentAssignment>([
    [C, { assignment: a, id: "id", expired: false }],
  ]);
  const input = (extra: Partial<PlanInput> = {}): PlanInput => ({
    self: { id: "self", region: "eu" },
    now: NOW,
    assignments,
    allocations: alloc,
    holdings,
    reports: [],
    rng: seededRandom(1),
    ...extra,
  });
  const holdAll = (pub: string, n = 4) => {
    for (let i = 0; i < n; i++) holdings.add(C, pub, "storage", i, 100);
  };
  return { alloc, holdings, assignments, input, holdAll };
}

describe("scheduler safety", () => {
  it("never drops a copy based on stale claims; drops excess only with fresh verified copies", () => {
    const s = setup([policy("p", { minReplicas: 2 })]);
    s.holdAll("p");
    const peers = ["a", "b", "c", "d"];
    const stale = peers.map((x) =>
      report(x, { p: "all" }, { reportedAt: NOW - 10_000, verifiedAt: NOW - 10_000 }),
    );
    expect(planRound(s.input({ reports: stale })).drop).toEqual([]);

    const unverified = peers.map((x) => report(x, { p: "all" }, { verifiedAt: null }));
    expect(planRound(s.input({ reports: unverified })).drop).toEqual([]);

    const staleVerification = peers.map((x) =>
      report(x, { p: "all" }, { verifiedAt: NOW - 10_000 }),
    );
    expect(planRound(s.input({ reports: staleVerification })).drop).toEqual([]);

    // Fresh, verified: 4 others + self = 5 vs desired 2, excess 3 > hysteresis 1. Exactly the
    // three lowest-ranked holders announce a release; every holder computes the same split.
    const fresh = [...peers, "self"].map((x) => report(x, { p: "all" }));
    const releasers = [...peers, "self"].filter((id) => {
      const plan = planRound(s.input({ self: { id, region: "eu" }, reports: fresh }));
      expect(plan.drop).toEqual([]);
      return plan.creators[0]?.pendingRelease.includes("p");
    });
    expect(releasers).toHaveLength(3);
    // Once announced, a releaser drops only if the copies not being released meet the target.
    const announced = fresh.map((r) =>
      releasers.includes(r.agent) ? { ...r, releasing: ["p"] } : r,
    );
    const announcedReleases = new Set([`${C}\np`]);
    for (const id of releasers) {
      const plan = planRound(
        s.input({ self: { id, region: "eu" }, reports: announced, announcedReleases }),
      );
      expect(plan.drop.map((d) => d.reason)).toEqual(["excess"]);
    }
    const tooFew = announced.filter((r) => r.agent !== peers.find((x) => !releasers.includes(x)));
    const lone = releasers[0] as string;
    const plan = planRound(
      s.input({ self: { id: lone, region: "eu" }, reports: tooFew, announcedReleases }),
    );
    expect(plan.drop).toEqual([]);
  });

  it("counts each agent once and rejects implausible or future claims", () => {
    const s = setup([policy("p", { minReplicas: 2 })]);
    s.holdAll("p");
    const dup = [1, 2, 3, 4].map((i) => report("a", { p: "all" }, { reportedAt: NOW - i }));
    const inflated = report("b", { p: "all" }, { allocationBytes: 100 });
    const future = report("c", { p: "all" }, { reportedAt: NOW + 3600 });
    const outOfRange = report("d", { p: [0, 1, 99] });
    const plan = planRound(s.input({ reports: [...dup, inflated, future, outOfRange] }));
    expect(plan.drop).toEqual([]);
    const st = plan.creators[0];
    expect(st?.rejectedReports).toBe(3);
    expect(st?.worstReplicas).toBe(2); // self + "a"
  });

  it("does not count peers announcing a release", () => {
    const s = setup([policy("p", { minReplicas: 2 })]);
    const reports = ["a", "b"].map((x) => report(x, { p: "all" }, { releasing: ["p"] }));
    const plan = planRound(s.input({ reports }));
    expect(plan.creators[0]?.underReplicated).toEqual(["p"]);
    expect(plan.fetch.map((f) => f.publication)).toEqual(["p"]);
  });

  it("releases tombstoned publications and data of creators that are no longer members", () => {
    const s = setup([policy("p")], { tombstones: ["gone"] });
    s.holdAll("gone", 2);
    s.holdAll("p", 1);
    const plan = planRound(s.input({ catalogTombstones: new Map([[C, new Set(["p"])]]) }));
    expect(plan.drop.map((d) => [d.publication, d.reason]).sort()).toEqual([
      ["gone", "tombstone"],
      ["p", "tombstone"],
    ]);
    s.alloc.removeCreator(C, NOW, "immediate");
    expect(planRound(s.input()).drop.every((d) => d.reason === "not-member")).toBe(true);
  });

  it("reclaims gracefully: announce, wait for verified replacements, or the grace deadline", () => {
    const s = setup([policy("p", { minReplicas: 2 })]);
    s.holdAll("p");
    s.alloc.removeCreator(C, NOW);
    const one = [report("a", { p: "all" })];
    const two = [report("a", { p: "all" }), report("b", { p: "all" })];
    let plan = planRound(s.input({ reports: two }));
    expect(plan.drop).toEqual([]);
    expect(plan.creators[0]?.pendingRelease).toEqual(["p"]);
    expect(plan.fetch).toEqual([]);
    const announcedReleases = new Set([`${C}\np`]);
    plan = planRound(s.input({ reports: one, announcedReleases }));
    expect(plan.drop).toEqual([]);
    plan = planRound(s.input({ reports: two, announcedReleases }));
    expect(plan.drop.map((d) => d.reason)).toEqual(["reclaim-confirmed"]);
    plan = planRound(s.input({ reports: [], now: NOW + 3600 }));
    expect(plan.drop.map((d) => d.reason)).toEqual(["reclaim-deadline"]);
  });

  it("sheds over-allocation only with confirmed copies until the shrink grace ends", () => {
    const s = setup([policy("p", { minReplicas: 2 }), policy("q", { minReplicas: 2 })]);
    s.holdAll("p");
    s.holdAll("q");
    s.alloc.setCreator(C, { storageBytes: 400, liveBytes: 1_000 }, NOW, s.holdings);
    const reports = [report("a", { p: "all" }), report("b", { p: "all" })];
    let plan = planRound(s.input({ reports }));
    expect(plan.drop).toEqual([]);
    expect(plan.creators[0]?.pendingRelease).toEqual(["p"]);
    plan = planRound(s.input({ reports, announcedReleases: new Set([`${C}\np`]) }));
    expect(plan.drop.map((d) => [d.publication, d.reason])).toEqual([["p", "over-allocation"]]);
    plan = planRound(s.input({ reports: [], now: NOW + 3600 }));
    expect(plan.drop.map((d) => d.reason)).toEqual(["over-allocation-deadline"]);
  });
});

describe("scheduler planning", () => {
  it("re-fetches after disk failure and repairs partial loss", () => {
    const s = setup([policy("p", { minReplicas: 3 })]);
    s.holdAll("p");
    const reports = [report("a", { p: "all" }), report("b", { p: "all" })];
    expect(planRound(s.input({ reports })).fetch).toEqual([]);
    s.holdings.remove(C, "p", [1, 3]);
    let plan = planRound(s.input({ reports }));
    expect(plan.fetch).toEqual([
      expect.objectContaining({ publication: "p", chunks: [1, 3], reason: "repair" }),
    ]);
    s.holdings.wipe();
    plan = planRound(s.input({ reports }));
    expect(plan.fetch).toEqual([
      expect.objectContaining({ publication: "p", chunks: [0, 1, 2, 3], reason: "preservation" }),
    ]);
  });

  it("puts preservation of under-replicated content before demand extras", () => {
    const s = setup(
      [
        policy("hot", { minReplicas: 1, maxExtraReplicas: 3, recentUntil: NOW + 100 }),
        policy("rare", { minReplicas: 3 }),
      ],
      {},
      400,
    );
    const reports = [report("a", { hot: "all", rare: "all" })];
    const plan = planRound(s.input({ reports }));
    expect(plan.fetch.map((f) => [f.publication, f.reason])).toEqual([["rare", "preservation"]]);
    expect(plan.creators[0]?.insufficientCapacity).toBe(false);
  });

  it("adds demand extras for recent or popular content and none for cold content", () => {
    const s = setup([
      policy("cold", { minReplicas: 1, maxExtraReplicas: 2 }),
      policy("pop", { minReplicas: 1, maxExtraReplicas: 2 }),
    ]);
    const reports = [report("a", { cold: "all", pop: "all" })];
    const plan = planRound(s.input({ reports, demand: (_c, p) => (p === "pop" ? 250 : 0) }));
    expect(plan.fetch.map((f) => [f.publication, f.reason])).toEqual([["pop", "demand"]]);
  });

  it("prefers geographic diversity and complementary uptime among equally rare publications", () => {
    const s = setup(
      [policy("local", { minReplicas: 2 }), policy("remote", { minReplicas: 2 })],
      {},
      400,
    );
    const geo = [
      report("a", { local: "all" }, { region: "eu" }),
      report("b", { remote: "all" }, { region: "us" }),
    ];
    const params = { rendezvousSlack: 100 };
    expect(planRound(s.input({ reports: geo, params })).fetch.map((f) => f.publication)).toEqual([
      "remote",
    ]);

    const uptime = new UptimeEstimator(0.5);
    for (let d = 0; d < 10; d++)
      for (let h = 0; h < 24; h++) {
        const t = NOW + d * 86_400 + h * 3600;
        const day = (t / 3600) % 24 >= 6 && (t / 3600) % 24 < 18;
        uptime.observe("self", t, day);
        uptime.observe("dayPeer", t, day);
        uptime.observe("nightPeer", t, !day);
      }
    const up = [report("dayPeer", { local: "all" }), report("nightPeer", { remote: "all" })];
    // Self is a day node: it complements the night peer's copy.
    expect(
      planRound(s.input({ reports: up, uptime, params })).fetch.map((f) => f.publication),
    ).toEqual(["remote"]);
  });

  it("uses rendezvous ranking so only enough capable agents act on a deficit", () => {
    const s = setup([policy("p", { minReplicas: 2 })]);
    const ids = ["a", "b", "c", "d", "e", "f"];
    const reports = [report("h", { p: "all" }), ...ids.map((x) => report(x, {}))];
    const fetchers = ids.filter(
      (id) => planRound(s.input({ self: { id, region: "eu" }, reports })).fetch.length > 0,
    );
    expect(fetchers).toHaveLength(1);
  });

  it("reports insufficient capacity and stores a partial copy of the rarest chunks", () => {
    const s = setup([policy("big", { minReplicas: 2, size: 1000, chunkSize: 100 })], {}, 350);
    const reports = [report("a", { big: [0, 1, 2, 3, 4] }), report("b", { big: [5, 6, 7, 8, 9] })];
    const plan = planRound(s.input({ reports }));
    expect(plan.creators[0]?.insufficientCapacity).toBe(true);
    expect(plan.fetch[0]?.bytes).toBe(300);
  });

  it("uses only the independent live allocation for live publications", () => {
    const s = setup([
      policy("live", { kind: "live", minReplicas: 2, size: 2_000 }),
      policy("vod", { minReplicas: 2 }),
    ]);
    const plan = planRound(s.input({ reports: [] }));
    const live = plan.fetch.find((f) => f.publication === "live");
    expect(live?.pool).toBe("live");
    expect(live?.bytes).toBeLessThanOrEqual(1_000);
    expect(plan.fetch.find((f) => f.publication === "vod")?.bytes).toBe(400);
  });

  it("keeps working from the last verified policy after expiry and stops fetching while paused", () => {
    const s = setup([policy("p")]);
    const cur = s.assignments.get(C) as CurrentAssignment;
    s.assignments.set(C, { ...cur, expired: true });
    let plan = planRound(s.input({ now: NOW + 1_000_000 }));
    expect(plan.creators[0]?.policyExpired).toBe(true);
    expect(plan.fetch).toHaveLength(1);
    s.alloc.pause();
    plan = planRound(s.input());
    expect(plan.participating).toBe(false);
    expect(plan.fetch).toEqual([]);
  });

  it("adapts the scan interval to health and report staleness", () => {
    const params = { jitter: 0 };
    const s = setup([policy("p", { minReplicas: 2 })]);
    expect(planRound(s.input({ params })).nextScanSeconds).toBe(60);
    s.holdAll("p");
    const healthy = [report("a", { p: "all" })];
    expect(planRound(s.input({ reports: healthy, params })).nextScanSeconds).toBe(3600);
    const stale = [...healthy, report("b", {}, { reportedAt: NOW - 5000 })];
    expect(planRound(s.input({ reports: stale, params })).nextScanSeconds).toBe(60);
    const jittered = planRound(s.input({ reports: healthy })).nextScanSeconds;
    expect(jittered).toBeGreaterThanOrEqual(3240);
    expect(jittered).toBeLessThanOrEqual(3960);
  });
});
