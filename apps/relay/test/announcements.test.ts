import { describe, expect, it } from "vitest";
import { generateKeyPair, toHex } from "@teamshare/crypto";
import {
  LocalReputation,
  createAnnouncement,
  type ServiceAnnouncement,
  type SignedAnnouncement,
} from "@teamshare/verification";
import {
  Announcer,
  envelopeFromBase64,
  envelopeToBase64,
  type ServiceDescriptor,
} from "../src/announcer.js";
import { InfrastructureDirectory } from "../src/directory.js";

const turnService = (id: string, host: string): ServiceDescriptor => ({
  kind: "turn",
  serviceId: id,
  endpoints: [`turn:${host}:3478?transport=udp`],
  region: "eu",
  capacity: { maxSessions: 100, bandwidthMbps: 50 },
});

function makeClock(start = 1_700_000_000_000): {
  now: () => number;
  advance: (ms: number) => void;
} {
  let t = start;
  return { now: () => t, advance: (ms) => (t += ms) };
}

describe("signed expiring service announcements", () => {
  it("re-announces with increasing sequence numbers and a bounded lifetime", async () => {
    const clock = makeClock();
    const a = new Announcer({
      operator: generateKeyPair(),
      services: [turnService("t1", "turn-a.example.net")],
      lifetimeMs: 10 * 60_000,
      intervalMs: 60_000,
      clock: clock.now,
    });
    const first = a.current()[0]!;
    expect(first.body.expiresAt - first.body.issuedAt).toBe(10 * 60_000);
    clock.advance(1);
    await a.publish();
    const second = a.current()[0]!;
    expect(second.body.sequence).toBeGreaterThan(first.body.sequence);
    const round = envelopeFromBase64(envelopeToBase64(second));
    expect(round.body).toEqual(second.body);
    expect(toHex(round.sig)).toBe(toHex(second.sig));
    expect(
      () =>
        new Announcer({
          operator: generateKeyPair(),
          services: [],
          lifetimeMs: 1000,
          intervalMs: 1000,
        }),
    ).toThrow(/interval/);
  });

  it("refuses to sign announcements with private endpoints outside development", () => {
    const make = (): Announcer =>
      new Announcer({ operator: generateKeyPair(), services: [turnService("t1", "10.1.2.3")] });
    expect(make).toThrow(/invalid: bad endpoint/);
  });
});

describe("shared infrastructure pool (client side)", () => {
  it("rejects forged, expired, replayed and private-endpoint announcements", async () => {
    const clock = makeClock();
    const operator = generateKeyPair();
    const announcer = new Announcer({
      operator,
      services: [turnService("t1", "turn-a.example.net")],
      clock: clock.now,
    });
    const dir = new InfrastructureDirectory({ clock: clock.now });

    const original = announcer.current()[0]!;
    // Forged: endpoint swapped after signing (e.g. a mirror redirecting clients to its own TURN).
    const tampered: SignedAnnouncement = {
      ...original,
      body: { ...original.body, endpoints: ["turn:evil.example.org:3478"] },
    };
    expect(dir.ingest(tampered, "http:mirror")).toEqual({ ok: false, reason: "bad signature" });
    // Forged: attacker signs with its own key but claims the operator's identity.
    const attacker = generateKeyPair();
    const impersonated = {
      ...createAnnouncement(original.body, attacker),
      signer: operator.publicKey,
    };
    expect(dir.ingest(impersonated, "http:mirror")).toEqual({ ok: false, reason: "bad signature" });

    expect(dir.ingest(original, "dht:a").ok).toBe(true);

    // Replay of an older sequence after a newer one was accepted.
    clock.advance(1000);
    await announcer.publish();
    const newer = announcer.current()[0]!;
    expect(dir.ingest(newer, "dht:a").ok).toBe(true);
    expect(dir.ingest(original, "dht:b")).toEqual({
      ok: false,
      reason: "sequence rollback/replay",
    });

    // Expired: still correctly signed but past expiresAt.
    clock.advance(newer.body.expiresAt - clock.now() + 1);
    const late = new InfrastructureDirectory({ clock: clock.now });
    expect(late.ingest(newer, "dht:c")).toEqual({ ok: false, reason: "expired" });
    // ...and an already-pooled entry disappears from selection when it expires.
    expect(dir.selectHealthy("turn")).toHaveLength(0);

    // Private endpoint signed by a (misconfigured or malicious) operator.
    const now = clock.now();
    const body: ServiceAnnouncement = {
      kind: "turn",
      serviceId: "inner",
      endpoints: ["turn:192.168.1.1:3478"],
      capabilities: [],
      region: "eu",
      capacity: { maxSessions: 1, bandwidthMbps: 1 },
      issuedAt: now,
      expiresAt: now + 60_000,
      sequence: 1,
    };
    const r = late.ingest(createAnnouncement(body, generateKeyPair()), "dht:d");
    expect(r.ok).toBe(false);
    expect(!r.ok && r.reason).toMatch(/^bad endpoint/);
    for (const host of [
      "127.0.0.1",
      "169.254.169.254",
      "[::1]",
      "localhost",
      "metadata.internal",
    ]) {
      const bad = createAnnouncement(
        { ...body, serviceId: `x${host.length}`, endpoints: [`turn:${host}:3478`] },
        generateKeyPair(),
      );
      const res = late.ingest(bad, "dht:e");
      expect(res.ok, host).toBe(false);
    }
  });

  it("applies creator restrictions, local blocks, reputation and health", () => {
    const clock = makeClock();
    const ops = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
    const ids = ops.map((o) => toHex(o.publicKey));
    const reputation = new LocalReputation({ clock: clock.now });
    const dir = new InfrastructureDirectory({
      clock: clock.now,
      poolOptions: { reputation },
      localBlockOperators: [ids[2]!],
      failureThreshold: 2,
      cooldownMs: 60_000,
    });
    ops.forEach((op, i) => {
      const a = new Announcer({
        operator: op,
        services: [turnService(`t${i}`, `turn-${i}.example.net`)],
        clock: clock.now,
      });
      expect(dir.ingest(a.current()[0]!, `dht:${i}`).ok).toBe(true);
    });
    const opsOf = (entries: { operator: string }[]): string[] =>
      entries.map((e) => e.operator).sort();

    // Local block: operator 2 is never selected.
    expect(opsOf(dir.selectHealthy("turn", { count: 10 }))).toEqual([ids[0], ids[1]].sort());
    // Creator allow-list and deny-list.
    expect(
      opsOf(dir.selectHealthy("turn", { count: 10, policy: { allowOperators: [ids[1]!] } })),
    ).toEqual([ids[1]]);
    expect(
      opsOf(dir.selectHealthy("turn", { count: 10, policy: { blockOperators: [ids[0]!] } })),
    ).toEqual([ids[1]]);
    expect(
      dir.selectHealthy("turn", { count: 10, policy: { disabledKinds: ["turn"] } }),
    ).toHaveLength(0);

    // Health: two consecutive failures open the breaker for operator 0's service.
    const key0 = dir.pool.list("turn").find((e) => e.operator === ids[0])!.key;
    dir.recordOutcome(key0, { ok: false, reason: "timeout" });
    expect(dir.isHealthy(key0)).toBe(true);
    dir.recordOutcome(key0, { ok: false, reason: "timeout" });
    expect(dir.isHealthy(key0)).toBe(false);
    expect(opsOf(dir.selectHealthy("turn", { count: 10 }))).toEqual([ids[1]]);
    clock.advance(60_001);
    expect(dir.isHealthy(key0)).toBe(true);

    // Reputation: a reliable operator is preferred over one with a failure history.
    const key1 = dir.pool.list("turn").find((e) => e.operator === ids[1])!.key;
    for (let i = 0; i < 20; i++) dir.recordOutcome(key1, { ok: true, latencyMs: 20 });
    let first1 = 0;
    for (let i = 0; i < 200; i++) {
      if (dir.selectHealthy("turn", { count: 1 })[0]?.operator === ids[1]) first1++;
    }
    expect(first1).toBeGreaterThan(120);
  });

  it("probes with a pluggable prober and does not record skipped probes", async () => {
    const op = generateKeyPair();
    const dir = new InfrastructureDirectory({
      failureThreshold: 1,
      prober: async (entry) =>
        entry.announcement.body.kind === "bootstrap"
          ? { ok: false, skipped: true, reason: "no probe" }
          : { ok: false, reason: "refused" },
    });
    const a = new Announcer({
      operator: op,
      services: [
        turnService("t", "turn.example.net"),
        { ...turnService("b", "x"), kind: "bootstrap", endpoints: ["boot.example.net:49737"] },
      ],
    });
    for (const env of a.current()) expect(dir.ingest(env, "dht").ok).toBe(true);
    const results = await dir.probeAll();
    expect([...results.values()].map((r) => r.reason).sort()).toEqual(["no probe", "refused"]);
    expect(dir.selectHealthy("turn")).toHaveLength(0);
    expect(dir.selectHealthy("bootstrap")).toHaveLength(1);
  });
});
