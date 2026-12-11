import { describe, expect, it } from "vitest";
import { generateKeyPair, hash, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  encodeEnvelope,
  precomputeChallengeTokens,
  respondToChallenge,
  signReceipt,
} from "@teamshare/verification";
import { ContributionService } from "../src/contribution.js";

/**
 * Collusion simulation against the relay's contribution verification. Confidence scoring is an
 * economic bound, not proof: these tests show how far each strategy gets, not that collusion is
 * impossible.
 */
describe("contribution verification: collusion simulation", () => {
  const HOUR = 3600_000;
  const setup = (): {
    svc: ContributionService;
    clock: { now: number };
    challenge: (agent: KeyPair, chunk: Uint8Array, holdsData: boolean) => boolean;
    receipt: (server: KeyPair, client: KeyPair, bytes: number, chunkIds: Uint8Array[]) => void;
  } => {
    const clock = { now: 1_700_000_000_000 };
    const svc = new ContributionService({ verifierKey: generateKeyPair(), clock: () => clock.now });
    const counters = new Map<string, number>();
    return {
      svc,
      clock,
      challenge(agent, chunk, holdsData) {
        const chunkId = hash(chunk);
        svc.addTokens(
          precomputeChallengeTokens(chunkId, chunk, 1, { rangeLength: 512 }),
          chunk.length,
        );
        const ch = svc.issue(toHex(agent.publicKey), toHex(chunkId));
        const answerFrom = holdsData ? chunk : randomBytes(chunk.length);
        const res = respondToChallenge(ch, answerFrom, agent, clock.now);
        return svc.respond(encodeEnvelope(res)).ok;
      },
      receipt(server, client, bytes, chunkIds) {
        const pair = toHex(server.publicKey) + toHex(client.publicKey);
        const counter = (counters.get(pair) ?? 0) + 1;
        counters.set(pair, counter);
        const env = signReceipt(
          {
            receiptId: randomBytes(16),
            server: server.publicKey,
            client: client.publicKey,
            sessionId: `s${counter}`,
            counter,
            bytes,
            chunkCount: Math.max(1, chunkIds.length),
            chunkIds,
            windowStart: clock.now - HOUR,
            windowEnd: clock.now,
          },
          client,
        );
        const r = svc.submitReceipt(encodeEnvelope(env));
        expect(r.ok, r.ok ? "" : r.reason).toBe(true);
      },
    };
  };

  it("a ring of colluding agents issuing receipts to each other gains little confidence", () => {
    const { svc, clock, challenge, receipt } = setup();
    const ring = Array.from({ length: 6 }, () => generateKeyPair());
    const honest = generateKeyPair();
    const chunks = Array.from({ length: 3 }, () => randomBytes(32 * 1024));

    // Honest agent: stores data, passes periodic challenges, serves 12 independent clients.
    for (let round = 0; round < 4; round++) {
      for (const c of chunks) expect(challenge(honest, c, true)).toBe(true);
      clock.now += HOUR;
    }
    for (let i = 0; i < 12; i++)
      receipt(honest, generateKeyPair(), 200_000_000, [hash(chunks[i % 3]!)]);

    // Ring: everyone claims to have served 50 GB to every other member; no data is stored.
    for (const server of ring)
      for (const client of ring)
        if (server !== client) receipt(server, client, 50_000_000_000, [randomBytes(32)]);
    // They are challenged on real chunks they claim to hold and cannot answer.
    for (const a of ring) expect(challenge(a, chunks[0]!, false)).toBe(false);

    const h = svc.confidence(toHex(honest.publicKey));
    expect(h.flags).toEqual([]);
    expect(h.score).toBeGreaterThan(0.5);
    for (const a of ring) {
      const r = svc.confidence(toHex(a.publicKey));
      expect(r.claimedBytes).toBe(250_000_000_000);
      expect(r.score).toBeLessThanOrEqual(0.2);
      expect(r.flags).toEqual(
        expect.arrayContaining([
          "insufficient-challenges",
          "reciprocal-receipts",
          "uncorroborated-receipts",
          "suspicious",
          "failing-challenges",
        ]),
      );
      // Credible bytes are bounded by reciprocity and corroboration discounts.
      expect(r.credibleBytes).toBeLessThan(r.claimedBytes / 30);
      expect(r.score).toBeLessThan(h.score / 2);
    }
  });

  it("a smarter ring that stores one real chunk and cites it is still bounded", () => {
    const { svc, clock, challenge, receipt } = setup();
    const ring = Array.from({ length: 6 }, () => generateKeyPair());
    const honest = generateKeyPair();
    const shared = randomBytes(32 * 1024);
    const sharedId = hash(shared);
    for (let round = 0; round < 4; round++) {
      for (const a of [...ring, honest]) expect(challenge(a, shared, true)).toBe(true);
      clock.now += HOUR;
    }
    for (let i = 0; i < 12; i++) receipt(honest, generateKeyPair(), 200_000_000, [sharedId]);
    for (const server of ring)
      for (const client of ring)
        if (server !== client) receipt(server, client, 50_000_000_000, [sharedId]);

    const h = svc.confidence(toHex(honest.publicKey));
    for (const a of ring) {
      const r = svc.confidence(toHex(a.publicKey));
      expect(r.flags).toContain("reciprocal-receipts");
      expect(r.flags).toContain("suspicious");
      // Each reciprocal counterparty counts as 1/4 and is capped at 1 GB of credit.
      expect(r.effectiveCounterparties).toBeCloseTo(5 * 0.25);
      expect(r.credibleBytes).toBeLessThanOrEqual(5 * 1_000_000_000);
      expect(r.receiptScore).toBeLessThan(h.receiptScore / 4);
      expect(r.score).toBeLessThan(h.score);
    }
    // Verified storage is what the ring actually holds (one 32 KiB chunk), not what it claims.
    const ringStorage = svc.scorer.verifiedByteHours(toHex(ring[0]!.publicKey));
    expect(ringStorage).toBeCloseTo((32 * 1024 * 3 * HOUR) / HOUR);
  });

  it("refuses self-receipts and replayed receipts", () => {
    const { svc, clock } = setup();
    const a = generateKeyPair();
    const b = generateKeyPair();
    const body = {
      receiptId: randomBytes(16),
      server: a.publicKey,
      client: a.publicKey,
      sessionId: "x",
      counter: 1,
      bytes: 1000,
      chunkCount: 1,
      chunkIds: [],
      windowStart: clock.now - 1000,
      windowEnd: clock.now,
    };
    expect(svc.submitReceipt(encodeEnvelope(signReceipt(body, a)))).toEqual({
      ok: false,
      reason: "self-receipt",
    });
    const good = encodeEnvelope(signReceipt({ ...body, client: b.publicKey }, b));
    expect(svc.submitReceipt(good).ok).toBe(true);
    expect(svc.submitReceipt(good)).toEqual({ ok: false, reason: "duplicate receipt id" });
    const rollback = signReceipt({ ...body, client: b.publicKey, receiptId: randomBytes(16) }, b);
    expect(svc.submitReceipt(encodeEnvelope(rollback))).toEqual({
      ok: false,
      reason: "counter replay/rollback",
    });
  });
});
