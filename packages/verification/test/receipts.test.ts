import { describe, expect, it } from "vitest";
import { hash, toHex, type KeyPair } from "@teamshare/crypto";
import {
  ContributionScorer,
  ReceiptLedger,
  StorageVerifier,
  countersignReceipt,
  respondToChallenge,
  seededRng,
  signReceipt,
  type ServiceReceipt,
} from "../src/index.js";
import { T0, hex, key, manualClock, type ManualClock } from "./helpers.js";

const GB = 1_000_000_000;
const MIN = 60_000;
const rng = seededRng("receipts");

function receipt(
  server: KeyPair,
  client: KeyPair,
  counter: number,
  over: Partial<ServiceReceipt> = {},
): ServiceReceipt {
  return {
    receiptId: rng.bytes(16),
    server: server.publicKey,
    client: client.publicKey,
    sessionId: "sess",
    counter,
    bytes: 10_000_000,
    chunkCount: 1,
    chunkIds: [],
    windowStart: T0 - 10 * MIN,
    windowEnd: T0 - MIN,
    ...over,
  };
}

describe("signed receipts", () => {
  it("accepts valid receipts and aggregates per counterparty", () => {
    const ledger = new ReceiptLedger({ clock: manualClock() });
    const agent = key("agent");
    const viewers = [key("v1"), key("v2")];
    for (const v of viewers) {
      expect(ledger.submit(signReceipt(receipt(agent, v, 1), v)).ok).toBe(true);
      expect(ledger.submit(signReceipt(receipt(agent, v, 2), v)).ok).toBe(true);
    }
    const agg = ledger.aggregate(hex(agent));
    expect(agg).toMatchObject({ receipts: 4, bytes: 40_000_000, distinctCounterparties: 2 });
  });

  it("rejects forged, replayed, rolled-back, self, stale and implausible receipts", () => {
    const clock = manualClock();
    const ledger = new ReceiptLedger({ clock });
    const agent = key("agent");
    const viewer = key("viewer");
    const r1 = signReceipt(receipt(agent, viewer, 5), viewer);
    expect(ledger.submit(r1).ok).toBe(true);
    expect(ledger.submit(r1)).toMatchObject({ reason: "duplicate receipt id" });
    expect(ledger.submit(signReceipt(receipt(agent, viewer, 5), viewer))).toMatchObject({
      reason: "counter replay/rollback",
    });
    expect(ledger.submit(signReceipt(receipt(agent, viewer, 3), viewer))).toMatchObject({
      reason: "counter replay/rollback",
    });
    // Agent forging a receipt in the viewer's name.
    expect(ledger.submit(signReceipt(receipt(agent, viewer, 6), agent))).toMatchObject({
      reason: "signer is not the client",
    });
    const inflated = { ...r1, body: { ...r1.body, bytes: 50 * GB, counter: 7 } };
    expect(ledger.submit(inflated)).toMatchObject({ reason: "bad signature" });
    expect(ledger.submit(signReceipt(receipt(agent, agent, 1), agent))).toMatchObject({
      reason: "self-receipt",
    });
    expect(
      ledger.submit(
        signReceipt(
          receipt(agent, viewer, 8, {
            windowStart: T0 - 48 * 60 * MIN,
            windowEnd: T0 - 47 * 60 * MIN,
          }),
          viewer,
        ),
      ),
    ).toMatchObject({ reason: "too old" });
    expect(
      ledger.submit(signReceipt(receipt(agent, viewer, 9, { bytes: 1000 * GB }), viewer)),
    ).toMatchObject({ reason: "implausible byte count" });
    expect(
      ledger.submit(
        signReceipt(
          receipt(agent, viewer, 10, { windowStart: T0, windowEnd: T0 + 60 * MIN }),
          viewer,
        ),
      ),
    ).toMatchObject({ reason: "window in the future" });
  });

  it("supports and can require agent countersignatures", () => {
    const ledger = new ReceiptLedger({ clock: manualClock(), requireCountersignature: true });
    const agent = key("agent");
    const viewer = key("viewer");
    const r = signReceipt(receipt(agent, viewer, 1), viewer);
    expect(ledger.submit(r)).toMatchObject({ reason: "countersignature required" });
    expect(ledger.submit(r, countersignReceipt(r, key("other")))).toMatchObject({
      reason: "bad countersignature",
    });
    expect(ledger.submit(r, countersignReceipt(r, agent)).ok).toBe(true);
    expect(ledger.receiptsFor(hex(agent))[0]?.countersigned).toBe(true);
  });
});

describe("contribution confidence and collusion resistance", () => {
  const verifierKey = key("trusted-verifier");

  function challengeRounds(
    clock: ManualClock,
    scorer: ContributionScorer,
    agent: KeyPair,
    chunk: Uint8Array,
    rounds: number,
    honest = true,
  ): void {
    const v = new StorageVerifier({ keyPair: verifierKey, clock, rng: seededRng(hex(agent)) });
    for (let i = 0; i < rounds; i++) {
      const c = v.issue(agent.publicKey, hash(chunk), chunk.length, { rangeLength: 1024 });
      const held = honest ? chunk : new Uint8Array(chunk.length);
      scorer.addChallengeOutcome(v.verify(respondToChallenge(c, held, agent, clock()), chunk));
      clock.advance(60 * MIN);
    }
  }

  it("gives an honest agent with verified storage and diverse viewers high confidence", () => {
    const clock = manualClock(T0 - 8 * 60 * MIN);
    const scorer = new ContributionScorer({ trustedVerifiers: [hex(verifierKey)] });
    const ledger = new ReceiptLedger({ clock });
    const agent = key("honest");
    const chunk = seededRng("honest-chunk").bytes(64 * 1024);
    challengeRounds(clock, scorer, agent, chunk, 8);
    for (let i = 0; i < 30; i++) {
      const v = key(`viewer-${i}`);
      ledger.submit(signReceipt(receipt(agent, v, 1, { chunkIds: [hash(chunk)] }), v));
    }
    const rep = scorer.confidence(hex(agent), ledger);
    expect(rep.challengesPassed).toBe(8);
    expect(rep.score).toBeGreaterThan(0.6);
    expect(rep.flags).toEqual([]);
    expect(rep.credibleBytes).toBe(rep.claimedBytes);
    expect(rep.verifiedByteHours).toBeCloseTo((64 * 1024 * 7 * 60 * MIN) / 3600_000);
    expect(rep.availability).toBe(1);
  });

  it("bounds a ring of colluding identities exchanging fake receipts", () => {
    const clock = manualClock();
    const scorer = new ContributionScorer({ trustedVerifiers: [hex(verifierKey)] });
    const ledger = new ReceiptLedger({ clock, maxBytesPerSecond: 10 * GB });
    const ring = Array.from({ length: 10 }, (_, i) => key(`ring-${i}`));
    const fakeChunk = rng.bytes(32);
    for (const server of ring)
      for (const client of ring) {
        if (server === client) continue;
        for (let n = 1; n <= 5; n++)
          ledger.submit(
            signReceipt(
              receipt(server, client, n, { bytes: 10 * GB, chunkIds: [fakeChunk], chunkCount: 1 }),
              client,
            ),
          );
      }
    for (const member of ring) {
      const r = scorer.confidence(hex(member), ledger);
      expect(r.claimedBytes).toBe(9 * 5 * 10 * GB);
      expect(r.score).toBeLessThanOrEqual(0.2);
      // Uncorroborated (x0.1) and reciprocal (x0.25): credible is a tiny fraction of the claim.
      expect(r.credibleBytes).toBeLessThanOrEqual(9 * 1 * GB);
      expect(r.credibleBytes / r.claimedBytes).toBeLessThan(0.03);
      expect(r.flags).toEqual(
        expect.arrayContaining(["insufficient-challenges", "reciprocal-receipts", "suspicious"]),
      );
    }
  });

  it("caps credit for a non-reciprocal ring that genuinely stores one chunk", () => {
    const clock = manualClock(T0 - 5 * 60 * MIN);
    const scorer = new ContributionScorer({ trustedVerifiers: [hex(verifierKey)] });
    const ledger = new ReceiptLedger({ clock, maxBytesPerSecond: 10 * GB });
    const chunk = seededRng("real").bytes(4096);
    const target = key("ring-target");
    challengeRounds(clock, scorer, target, chunk, 5);
    const sybils = Array.from({ length: 5 }, (_, i) => key(`sybil-${i}`));
    for (const s of sybils)
      for (let n = 1; n <= 20; n++)
        ledger.submit(
          signReceipt(receipt(target, s, n, { bytes: 10 * GB, chunkIds: [hash(chunk)] }), s),
        );
    const r = scorer.confidence(hex(target), ledger);
    expect(r.claimedBytes).toBe(5 * 20 * 10 * GB);
    expect(r.credibleBytes).toBe(5 * GB);
    expect(r.flags).toContain("suspicious");
    // Few distinct counterparties keep the receipt component low even when corroborated.
    expect(r.receiptScore).toBeLessThan(0.45);
  });

  it("ignores self-verification and untrusted verifiers; failures lower confidence", () => {
    const clock = manualClock();
    const scorer = new ContributionScorer({ trustedVerifiers: [hex(verifierKey)] });
    const agent = key("cheater");
    const chunk = seededRng("c").bytes(2048);
    const selfV = new StorageVerifier({ keyPair: agent, clock });
    const c = selfV.issue(agent.publicKey, hash(chunk), chunk.length);
    expect(
      scorer.addChallengeOutcome(selfV.verify(respondToChallenge(c, chunk, agent, T0), chunk)),
    ).toBe(false);
    const rogue = new StorageVerifier({ keyPair: key("rogue"), clock });
    const c2 = rogue.issue(agent.publicKey, hash(chunk), chunk.length);
    expect(
      scorer.addChallengeOutcome(rogue.verify(respondToChallenge(c2, chunk, agent, T0), chunk)),
    ).toBe(false);
    challengeRounds(clock, scorer, agent, chunk, 6, false);
    const r = scorer.confidence(hex(agent), new ReceiptLedger({ clock }));
    expect(r.challengesFailed).toBe(6);
    expect(r.score).toBeLessThanOrEqual(0.2);
    expect(r.flags).toContain("failing-challenges");
    expect(r.availability).toBe(0);
    expect(toHex(hash(chunk))).toHaveLength(64);
  });
});
