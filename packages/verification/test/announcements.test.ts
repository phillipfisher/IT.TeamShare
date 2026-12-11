import { describe, expect, it } from "vitest";
import {
  InfrastructurePool,
  LocalReputation,
  createAnnouncement,
  decodeEnvelope,
  encodeEnvelope,
  isNonPublicAddress,
  seededRng,
  validateAnnouncement,
  ANNOUNCEMENT_TYPE,
  type ServiceAnnouncement,
  type ServiceKind,
} from "../src/index.js";
import { T0, hex, key, manualClock } from "./helpers.js";

const HOUR = 3600_000;

function body(over: Partial<ServiceAnnouncement> = {}): ServiceAnnouncement {
  return {
    kind: "signaling",
    serviceId: "sig-1",
    endpoints: ["wss://signal.example.org/ws"],
    capabilities: ["webrtc-signaling-v1"],
    region: "eu",
    capacity: { maxSessions: 1000, bandwidthMbps: 100 },
    issuedAt: T0,
    expiresAt: T0 + 6 * HOUR,
    sequence: 1,
    ...over,
  };
}

const op = key("operator-a");

describe("address classification", () => {
  it.each([
    ["127.0.0.1", true],
    ["10.1.2.3", true],
    ["172.20.0.1", true],
    ["192.168.1.1", true],
    ["169.254.10.1", true],
    ["100.64.0.1", true],
    ["0.0.0.0", true],
    ["224.0.0.1", true],
    ["::1", true],
    ["::", true],
    ["fe80::1", true],
    ["fd00::1", true],
    ["::ffff:192.168.0.1", true],
    ["::ffff:8.8.8.8", false],
    ["8.8.8.8", false],
    ["2606:4700::1111", false],
    ["172.32.0.1", false],
  ])("%s non-public=%s", (ip, expected) => {
    expect(isNonPublicAddress(ip)).toBe(expected);
  });
});

describe("service announcement validation", () => {
  it("accepts a valid announcement and round-trips through canonical CBOR", () => {
    const a = createAnnouncement(body(), op);
    expect(validateAnnouncement(a, { now: T0 })).toEqual({ ok: true });
    const decoded = decodeEnvelope<ServiceAnnouncement>(encodeEnvelope(a), ANNOUNCEMENT_TYPE, 4096);
    expect(validateAnnouncement(decoded, { now: T0 })).toEqual({ ok: true });
  });

  it("rejects tampered body, expired, future and over-long lifetimes", () => {
    const a = createAnnouncement(body(), op);
    const tampered = { ...a, body: { ...a.body, endpoints: ["wss://evil.example.net/ws"] } };
    expect(validateAnnouncement(tampered, { now: T0 })).toMatchObject({ reason: "bad signature" });
    expect(validateAnnouncement(a, { now: T0 + 7 * HOUR })).toMatchObject({ reason: "expired" });
    const future = createAnnouncement(body({ issuedAt: T0 + HOUR, expiresAt: T0 + 2 * HOUR }), op);
    expect(validateAnnouncement(future, { now: T0 })).toMatchObject({ reason: "not yet valid" });
    const long = createAnnouncement(body({ expiresAt: T0 + 25 * HOUR }), op);
    expect(validateAnnouncement(long, { now: T0 })).toMatchObject({
      reason: "lifetime exceeds maximum",
    });
  });

  it("enforces endpoint sanity per kind", () => {
    const cases: [ServiceKind, string, boolean][] = [
      ["signaling", "https://signal.example.org/", true],
      ["signaling", "http://signal.example.org/", false],
      ["signaling", "ws://signal.example.org/", false],
      ["signaling", "wss://user:pw@signal.example.org/", false],
      ["signaling", "wss://127.0.0.1/", false],
      ["signaling", "wss://localhost/", false],
      ["signaling", "wss://router.lan/", false],
      ["bootstrap", "dht.example.org:49737", true],
      ["bootstrap", "[2606:4700::1111]:49737", true],
      ["bootstrap", "10.0.0.5:49737", false],
      ["bootstrap", "dht.example.org:70000", false],
      ["bootstrap", "https://dht.example.org", false],
      ["turn", "turn:turn.example.org:3478?transport=udp", true],
      ["turn", "turns:turn.example.org:5349", true],
      ["turn", "turn:[fe80::1]:3478", false],
      ["turn", "stun:turn.example.org", false],
    ];
    for (const [kind, ep, good] of cases) {
      const a = createAnnouncement(body({ kind, endpoints: [ep] }), op);
      expect(validateAnnouncement(a, { now: T0 }).ok, `${kind} ${ep}`).toBe(good);
    }
    const dev = createAnnouncement(body({ endpoints: ["wss://127.0.0.1:8443/"] }), op);
    expect(validateAnnouncement(dev, { now: T0, allowPrivateAddresses: true }).ok).toBe(true);
  });

  it("rejects unknown kinds, oversized and malformed announcements", () => {
    const unknown = createAnnouncement(body({ kind: "proxy" as ServiceKind }), op);
    expect(validateAnnouncement(unknown, { now: T0 })).toMatchObject({ reason: "unknown kind" });
    const many = createAnnouncement(
      body({ endpoints: Array.from({ length: 9 }, (_, i) => `wss://s${i}.example.org/`) }),
      op,
    );
    expect(validateAnnouncement(many, { now: T0 })).toMatchObject({ reason: "malformed" });
    const huge = createAnnouncement(
      body({ capabilities: Array.from({ length: 16 }, (_, i) => `cap-${i}-${"x".repeat(56)}`) }),
      op,
    );
    expect(validateAnnouncement(huge, { now: T0 }).ok).toBe(true);
    const tooBig = createAnnouncement(
      { ...body(), junk: "x".repeat(5000) } as ServiceAnnouncement,
      op,
    );
    expect(validateAnnouncement(tooBig, { now: T0 })).toMatchObject({ reason: "too large" });
    expect(() => decodeEnvelope(encodeEnvelope(tooBig), ANNOUNCEMENT_TYPE, 4096)).toThrow(
      /too large/,
    );
    const extra = createAnnouncement({ ...body(), extra: 1 } as ServiceAnnouncement, op);
    expect(validateAnnouncement(extra, { now: T0 })).toMatchObject({ reason: "malformed" });
  });
});

describe("infrastructure pool", () => {
  it("collects, refreshes, rejects replay/rollback and evicts expired announcements", () => {
    const clock = manualClock();
    const pool = new InfrastructurePool({ clock });
    const a1 = createAnnouncement(body(), op);
    expect(pool.submit(a1, "src1")).toEqual({ ok: true, status: "added" });
    expect(pool.submit(a1, "src2")).toEqual({ ok: true, status: "duplicate" });
    const a2 = createAnnouncement(body({ sequence: 2, expiresAt: T0 + 12 * HOUR }), op);
    expect(pool.submit(a2, "src1")).toEqual({ ok: true, status: "updated" });
    expect(pool.submit(a1, "src1")).toMatchObject({ reason: "sequence rollback/replay" });
    const equivocation = createAnnouncement(body({ sequence: 2, region: "na" }), op);
    expect(pool.submit(equivocation, "src1")).toMatchObject({
      reason: "conflicting announcement for same sequence",
    });
    expect(pool.list("signaling")).toHaveLength(1);
    clock.advance(13 * HOUR);
    expect(pool.list()).toHaveLength(0);
    expect(pool.evictExpired()).toBe(1);
    // An old announcement replayed after eviction is still refused (expired and high-water kept).
    expect(pool.submit(a1, "src1").ok).toBe(false);
  });

  it("limits identity flooding per endpoint host and per source, and rate limits operators", () => {
    const clock = manualClock();
    const pool = new InfrastructurePool({
      clock,
      maxOperatorsPerHost: 2,
      maxOperatorsPerSource: 3,
    });
    const results = Array.from({ length: 5 }, (_, i) =>
      pool.submit(createAnnouncement(body(), key(`sybil-${i}`)), `sybil-src-${i}`),
    );
    expect(results.filter((r) => r.ok)).toHaveLength(2);
    expect(results[2]).toMatchObject({ reason: "too many identities for endpoint host" });

    const fromOneSource = Array.from({ length: 5 }, (_, i) =>
      pool.submit(
        createAnnouncement(body({ endpoints: [`wss://h${i}.example.org/`] }), key(`flood-${i}`)),
        "one-source",
      ),
    );
    expect(fromOneSource.filter((r) => r.ok)).toHaveLength(3);
    expect(fromOneSource[3]).toMatchObject({ reason: "too many identities from source" });

    const busy = key("busy");
    const rl = Array.from({ length: 12 }, (_, i) =>
      pool.submit(
        createAnnouncement(body({ endpoints: ["wss://busy.example.org/"], sequence: i + 1 }), busy),
        `busy-${i}`,
      ),
    );
    expect(rl.filter((r) => r.ok)).toHaveLength(10);
    expect(rl[10]).toMatchObject({ reason: "operator rate limited" });
    clock.advance(61_000);
    expect(
      pool.submit(
        createAnnouncement(body({ endpoints: ["wss://busy.example.org/"], sequence: 20 }), busy),
        "busy-x",
      ).ok,
    ).toBe(true);
  });

  it("penalises sources delivering forged announcements and rate limits sources", () => {
    const clock = manualClock();
    const pool = new InfrastructurePool({ clock, sourceRatePerMinute: 5 });
    const a = createAnnouncement(body(), op);
    const forged = { ...a, body: { ...a.body, region: "na" } };
    for (let i = 0; i < 5; i++) expect(pool.submit(forged, "bad-src").ok).toBe(false);
    expect(pool.submit(a, "bad-src")).toMatchObject({ reason: "source rate limited" });
    expect(pool.reputation.snapshot("source:bad-src").reliability).toBeLessThan(0.2);
    expect(pool.list()).toHaveLength(0);
  });

  it("applies creator allow/block restrictions and reputation-weighted selection", () => {
    const clock = manualClock();
    const reputation = new LocalReputation({ clock });
    const pool = new InfrastructurePool({ clock, reputation });
    const ops = ["good", "bad", "blocked", "other"].map((n) => key(`op-${n}`));
    ops.forEach((k, i) =>
      pool.submit(
        createAnnouncement(body({ endpoints: [`wss://s${i}.example.org/`] }), k),
        `src-${i}`,
      ),
    );
    const [good, bad, blocked, other] = ops.map(hex) as [string, string, string, string];
    for (let i = 0; i < 50; i++) {
      pool.recordOutcome(`${good}/sig-1`, { success: true, latencyMs: 40 });
      pool.recordOutcome(`${bad}/sig-1`, { success: false });
    }

    const blockedSel = pool.select("signaling", {
      count: 10,
      policy: { blockOperators: [blocked] },
      rng: seededRng("x"),
    });
    expect(blockedSel.map((e) => e.operator)).not.toContain(blocked);
    expect(blockedSel).toHaveLength(3);

    const allowSel = pool.select("signaling", {
      count: 10,
      policy: { allowOperators: [other] },
      rng: seededRng("x"),
    });
    expect(allowSel.map((e) => e.operator)).toEqual([other]);
    expect(pool.select("signaling", { policy: { disabledKinds: ["signaling"] } })).toHaveLength(0);
    expect(
      pool.select("signaling", { policy: { blockHosts: ["s0.example.org"] }, count: 10 }),
    ).toHaveLength(3);

    const rng = seededRng("selection");
    const firstPicks = new Map<string, number>();
    for (let i = 0; i < 400; i++) {
      const [first] = pool.select("signaling", { count: 1, rng });
      if (first) firstPicks.set(first.operator, (firstPicks.get(first.operator) ?? 0) + 1);
    }
    expect(firstPicks.get(good) ?? 0).toBeGreaterThan(firstPicks.get(bad) ?? 0);
    expect(firstPicks.get(bad) ?? 0).toBeLessThan(30);
  });
});

describe("local reputation", () => {
  it("decays old evidence and penalises malicious events", () => {
    const clock = manualClock();
    const rep = new LocalReputation({ clock, halfLifeMs: HOUR });
    for (let i = 0; i < 20; i++) rep.record("a", { success: false });
    expect(rep.snapshot("a").reliability).toBeLessThan(0.1);
    clock.advance(10 * HOUR);
    expect(rep.snapshot("a").reliability).toBeGreaterThan(0.45);
    rep.record("b", { success: true, latencyMs: 50 });
    rep.penalize("b");
    expect(rep.snapshot("b").reliability).toBeLessThan(0.2);
    expect(rep.snapshot("unknown").score).toBeGreaterThan(0);
  });
});
