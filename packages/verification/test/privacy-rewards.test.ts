import { describe, expect, it } from "vitest";
import {
  CreatorAnalytics,
  DEFAULT_PUBLIC_STATS,
  RewardsBindingVerifier,
  aggregatePublicStats,
  createStatsReport,
  seededRng,
  signRewardsBinding,
  type PlaybackEvent,
  type RewardsBinding,
  type StatsRegion,
} from "../src/index.js";
import { T0, hex, key, manualClock } from "./helpers.js";

const HOUR = 3600_000;

describe("optional CMS rewards association", () => {
  const issuer = "https://cms.example.org";
  const agent = key("agent");
  const binding = (nonce: string, over: Partial<RewardsBinding> = {}): RewardsBinding => ({
    agent: agent.publicKey,
    cmsIssuer: issuer,
    cmsUserId: "user-42",
    cmsNonce: nonce,
    issuedAt: T0,
    expiresAt: T0 + 30 * 24 * HOUR,
    ...over,
  });

  it("is disabled by default", () => {
    const v = new RewardsBindingVerifier({}, manualClock());
    expect(() => v.issueNonce("user-42")).toThrow(/disabled/);
    expect(v.verify(signRewardsBinding(binding("x"), agent))).toMatchObject({
      reason: "rewards association disabled",
    });
  });

  it("verifies an agent-signed binding to a CMS-issued single-use nonce", () => {
    const clock = manualClock();
    const v = new RewardsBindingVerifier(
      { enabled: true, cmsIssuer: issuer },
      clock,
      seededRng("n"),
    );
    const nonce = v.issueNonce("user-42");
    const signed = signRewardsBinding(binding(nonce), agent);
    expect(v.verify(signed)).toEqual({ ok: true, agent: hex(agent), cmsUserId: "user-42" });
    expect(v.verify(signed)).toMatchObject({ reason: "unknown, used or expired nonce" });

    const n2 = v.issueNonce("user-42");
    expect(v.verify(signRewardsBinding(binding(n2, { cmsUserId: "user-7" }), agent))).toMatchObject(
      {
        reason: "nonce issued to a different user",
      },
    );
    expect(v.verify(signRewardsBinding(binding(n2), key("thief")))).toMatchObject({
      reason: "signer is not the agent",
    });
    expect(
      v.verify(signRewardsBinding(binding(n2, { cmsIssuer: "https://other.example" }), agent)),
    ).toMatchObject({ reason: "wrong issuer" });
    clock.advance(11 * 60_000);
    expect(v.verify(signRewardsBinding(binding(n2), agent))).toMatchObject({
      reason: "unknown, used or expired nonce",
    });
  });
});

describe("creator analytics controls", () => {
  const ev = (over: Partial<PlaybackEvent> = {}): PlaybackEvent => ({
    publication: "pub-1",
    kind: "view",
    country: "DE",
    bytes: 1000,
    quality: "720p",
    bufferingMs: 100,
    completed: true,
    at: T0,
    ...over,
  });

  it("stores nothing when disabled and deletes data when disabled later", () => {
    const off = new CreatorAnalytics({ mode: "disabled" }, manualClock());
    expect(off.record(ev())).toBe(false);
    expect(off.storedEvents()).toBe(0);
    const a = new CreatorAnalytics({}, manualClock());
    expect(a.mode).toBe("anonymous");
    expect(a.record(ev())).toBe(true);
    a.disable();
    expect(a.storedEvents()).toBe(0);
    expect(a.record(ev())).toBe(false);
  });

  it("never retains viewer identifiers and suppresses small geography cells", () => {
    const a = new CreatorAnalytics({ minGeoCell: 5 }, manualClock());
    for (let i = 0; i < 6; i++) a.record(ev());
    for (let i = 0; i < 2; i++)
      a.record({
        ...ev({ country: "IS", completed: false }),
        ip: "198.51.100.7",
        viewerId: "u1",
      } as PlaybackEvent);
    a.record(ev({ kind: "download", country: "zz" }));
    const s = a.summary();
    expect(s).toMatchObject({ views: 8, downloads: 1, bytes: 9000 });
    expect(s.countries).toEqual({ DE: 6, other: 3 });
    expect(s.completionRate).toBeCloseTo(7 / 9);
    expect(JSON.stringify(s)).not.toMatch(/198\.51|u1/);
    expect(JSON.stringify((a as unknown as { events: unknown }).events)).not.toMatch(
      /198\.51|viewerId/,
    );
  });

  it("purges events past retention", () => {
    const clock = manualClock();
    const a = new CreatorAnalytics({ retentionMs: HOUR }, clock);
    a.record(ev());
    clock.advance(2 * HOUR);
    a.record(ev({ at: clock() }));
    expect(a.purgeExpired()).toBe(1);
    expect(a.summary().views).toBe(1);
  });
});

describe("voluntary public aggregate statistics", () => {
  const report = (i: number, region: StatsRegion, now = T0) =>
    createStatsReport(
      { optIn: true },
      {
        region,
        capacityBytes: 1_000_000_000 + i * 1_234_567,
        usedBytes: 500_000_000,
        relayBandwidthBps: 0,
      },
      key(`node-${i}`),
      now,
    );

  it("is opt-in", () => {
    expect(DEFAULT_PUBLIC_STATS.optIn).toBe(false);
    expect(
      createStatsReport(
        DEFAULT_PUBLIC_STATS,
        { region: "eu", capacityBytes: 1, usedBytes: 0, relayBandwidthBps: 0 },
        key("n"),
        T0,
      ),
    ).toBeNull();
  });

  it("suppresses results below k distinct reporters and ignores duplicates/forgeries", () => {
    const reports = Array.from({ length: 9 }, (_, i) => report(i, "eu")).filter((r) => r !== null);
    // Same node reporting repeatedly does not add a contributor.
    const dupes = Array.from({ length: 5 }, (_, j) => report(0, "eu", T0 + j)).filter(
      (r) => r !== null,
    );
    const forged = report(99, "eu");
    if (!forged) throw new Error("unexpected");
    const tampered = { ...forged, body: { ...forged.body, capacityBytes: 1e15 } };
    const out = aggregatePublicStats([...reports, ...dupes, tampered], { now: T0 + 10, k: 10 });
    expect(out.suppressed).toBe(true);
    expect(out.activeNodes).toBeUndefined();
    expect(out.rejectedReports).toBe(1);
  });

  it("publishes rounded totals and only regions meeting k, merging small cells", () => {
    const reports = [
      ...Array.from({ length: 12 }, (_, i) => report(i, "eu")),
      ...Array.from({ length: 3 }, (_, i) => report(100 + i, "na")),
    ].filter((r) => r !== null);
    const out = aggregatePublicStats(reports, { now: T0, k: 10 });
    expect(out.suppressed).toBe(false);
    expect(out.activeNodes).toBe(15);
    // "na" (3) cannot be shown and must not be derivable as total minus eu, so eu merges into other.
    expect(Object.keys(out.regions)).toEqual(["other"]);
    expect(out.regions.other?.nodes).toBe(15);
    expect(String(out.totalCapacityBytes)).toMatch(/^\d{2}0+$/);

    const bigger = [
      ...reports,
      ...Array.from({ length: 10 }, (_, i) => report(200 + i, "as")),
      ...Array.from({ length: 10 }, (_, i) => report(300 + i, "sa")),
    ].filter((r) => r !== null);
    const out2 = aggregatePublicStats(bigger, { now: T0, k: 10 });
    expect(Object.keys(out2.regions).sort()).toEqual(["eu", "other", "sa"].sort());
  });

  it("adds reproducible Laplace noise with a seeded RNG and expires reports", () => {
    const reports = Array.from({ length: 40 }, (_, i) => report(i, "eu")).filter((r) => r !== null);
    const a = aggregatePublicStats(reports, { now: T0, epsilon: 0.5, rng: seededRng("dp") });
    const b = aggregatePublicStats(reports, { now: T0, epsilon: 0.5, rng: seededRng("dp") });
    expect(a).toEqual(b);
    expect((a.activeNodes ?? 0) % 5).toBe(0);
    expect(Math.abs((a.activeNodes ?? 0) - 40)).toBeLessThanOrEqual(20);
    expect(aggregatePublicStats(reports, { now: T0 + 7 * HOUR }).suppressed).toBe(true);
  });
});
