import { describe, expect, it } from "vitest";
import { hash, toHex } from "@teamshare/crypto";
import {
  CHALLENGE_RESPONSE_TYPE,
  StorageVerifier,
  signEnvelope,
  precomputeChallengeTokens,
  respondToChallenge,
  seededRng,
  type SignedChallengeResponse,
} from "../src/index.js";
import { T0, hex, key, manualClock } from "./helpers.js";

const verifierKey = key("verifier");
const agent = key("agent");
const chunk = seededRng("chunk").bytes(256 * 1024);
const chunkId = hash(chunk);

function setup(deadlineMs = 5000) {
  const clock = manualClock();
  const v = new StorageVerifier({ keyPair: verifierKey, clock, rng: seededRng("v"), deadlineMs });
  return { clock, v };
}

describe("storage challenges", () => {
  it("accepts a correct full-chunk proof once and rejects replay", () => {
    const { v, clock } = setup();
    const c = v.issue(agent.publicKey, chunkId, chunk.length);
    expect(c.offset).toBe(0);
    expect(c.length).toBe(chunk.length);
    clock.advance(120);
    const r = respondToChallenge(c, chunk, agent, T0 + 120);
    const out = v.verify(r, chunk);
    expect(out).toMatchObject({
      ok: true,
      agent: hex(agent),
      chunkId: toHex(chunkId),
      latencyMs: 120,
    });
    expect(v.verify(r, chunk)).toMatchObject({
      ok: false,
      reason: "unknown or already used challenge",
    });
  });

  it("uses unpredictable nonces so earlier answers cannot be reused", () => {
    const { v } = setup();
    const c1 = v.issue(agent.publicKey, chunkId, chunk.length);
    const c2 = v.issue(agent.publicKey, chunkId, chunk.length);
    expect(toHex(c1.nonce)).not.toBe(toHex(c2.nonce));
    const r1 = respondToChallenge(c1, chunk, agent, T0);
    const forged: SignedChallengeResponse = { ...r1, body: { ...r1.body, challengeId: c2.id } };
    expect(v.verify(forged, chunk)).toMatchObject({ ok: false, reason: "bad signature" });
  });

  it("rejects wrong bytes, hash-only claims, wrong responder and missed deadlines", () => {
    const { v, clock } = setup();
    const corrupt = chunk.slice();
    corrupt[1000] = (corrupt[1000] as number) ^ 1;
    const c1 = v.issue(agent.publicKey, chunkId, chunk.length);
    expect(v.verify(respondToChallenge(c1, corrupt, agent, T0), chunk)).toMatchObject({
      reason: "wrong proof",
    });

    // An agent that only kept the chunk hash cannot compute a nonce-keyed proof.
    const c2 = v.issue(agent.publicKey, chunkId, chunk.length);
    const r2 = respondToChallenge(c2, chunk, agent, T0);
    const guess = signEnvelope(
      CHALLENGE_RESPONSE_TYPE,
      { ...r2.body, proof: hash(chunkId, c2.nonce) },
      agent,
    );
    expect(v.verify(guess, chunk)).toMatchObject({ reason: "wrong proof" });

    const c3 = v.issue(agent.publicKey, chunkId, chunk.length);
    expect(v.verify(respondToChallenge(c3, chunk, key("impostor"), T0), chunk)).toMatchObject({
      reason: "wrong responder",
    });

    const c4 = v.issue(agent.publicKey, chunkId, chunk.length);
    clock.advance(5001);
    expect(v.verify(respondToChallenge(c4, chunk, agent, T0), chunk)).toMatchObject({
      reason: "deadline missed",
    });
  });

  it("range spot-checks detect an agent that kept only part of the chunk", () => {
    const { v } = setup();
    const partial = chunk.slice();
    partial.fill(0, chunk.length / 2);
    let passed = 0;
    const trials = 200;
    for (let i = 0; i < trials; i++) {
      const c = v.issue(agent.publicKey, chunkId, chunk.length, { rangeLength: 4096 });
      expect(c.length).toBe(4096);
      expect(c.offset + c.length).toBeLessThanOrEqual(chunk.length);
      if (v.verify(respondToChallenge(c, partial, agent, T0), chunk).ok) passed++;
    }
    // Roughly half of the ranges fall in the retained half.
    expect(passed / trials).toBeGreaterThan(0.35);
    expect(passed / trials).toBeLessThan(0.65);
  });

  it("precomputed tokens let a verifier without the bytes challenge, single use", () => {
    const tokens = precomputeChallengeTokens(chunkId, chunk, 3, {
      rng: seededRng("tokens"),
      rangeLength: 1024,
    });
    const { v } = setup();
    const [t1, t2] = tokens as [(typeof tokens)[0], (typeof tokens)[0]];
    const c1 = v.issueFromToken(agent.publicKey, t1, chunk.length);
    const r1 = respondToChallenge(c1, chunk, agent, T0);
    expect(v.verify(r1)).toMatchObject({ ok: true });
    expect(v.verify(r1).ok).toBe(false);
    const c2 = v.issueFromToken(agent.publicKey, t2, chunk.length);
    const bad = chunk.slice();
    bad.fill(7, t2.offset, t2.offset + t2.length);
    expect(v.verify(respondToChallenge(c2, bad, agent, T0))).toMatchObject({
      reason: "wrong proof",
    });
    const c3 = v.issue(agent.publicKey, chunkId, chunk.length);
    expect(v.verify(respondToChallenge(c3, chunk, agent, T0))).toMatchObject({
      reason: "verifier lacks chunk bytes",
    });
  });

  it("bounds outstanding challenges and expires stale ones", () => {
    const clock = manualClock();
    const v = new StorageVerifier({
      keyPair: verifierKey,
      clock,
      maxOutstanding: 2,
      deadlineMs: 100,
    });
    v.issue(agent.publicKey, chunkId, chunk.length);
    v.issue(agent.publicKey, chunkId, chunk.length);
    expect(() => v.issue(agent.publicKey, chunkId, chunk.length)).toThrow();
    clock.advance(101);
    v.issue(agent.publicKey, chunkId, chunk.length);
    expect(v.outstandingCount()).toBe(1);
  });
});
