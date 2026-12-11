import type { ChallengeOutcome } from "./challenges.js";
import type { ReceiptLedger } from "./receipts.js";
import type { LocalReputation } from "./reputation.js";

export interface ScorerOptions {
  /** If set, only outcomes from these verifier keys (hex) count. */
  trustedVerifiers?: Iterable<string>;
  /** Passed challenges needed before confidence can exceed `unverifiedCap`. */
  minChallenges?: number;
  unverifiedCap?: number;
  /** Maximum credible bytes attributable to any single counterparty. */
  perCounterpartyByteCap?: number;
  /** Weight of bytes in receipts not corroborated by a passed challenge on a listed chunk. */
  uncorroboratedWeight?: number;
  /** Weight of a counterparty that the agent itself has signed receipts for (reciprocal pair). */
  reciprocalWeight?: number;
  /** Effective counterparties for diversity ~63%. */
  diversityTarget?: number;
  /** Max gap between consecutive passed challenges credited as continuous storage. */
  maxCreditGapMs?: number;
  /** claimed/credible ratio above which the agent is flagged suspicious. */
  suspiciousRatio?: number;
}

export interface ConfidenceReport {
  /** 0..1 confidence that claimed contribution is real. Not proof; see docs. */
  score: number;
  challengeScore: number;
  receiptScore: number;
  reputationScore: number;
  challengesPassed: number;
  challengesFailed: number;
  distinctVerifiers: number;
  availability: number | null;
  verifiedByteHours: number;
  claimedBytes: number;
  credibleBytes: number;
  corroboratedFraction: number;
  distinctCounterparties: number;
  effectiveCounterparties: number;
  flags: string[];
}

/**
 * Combines independent challenge outcomes, signed receipts and local reputation into a bounded
 * confidence score. Defences against fabricated receipts are economic bounds (per-counterparty
 * caps, diversity, corroboration, reciprocity discount), not cryptographic proof.
 */
export class ContributionScorer {
  private readonly o: Required<Omit<ScorerOptions, "trustedVerifiers">>;
  private readonly trusted: Set<string> | null;
  private readonly outcomes = new Map<string, ChallengeOutcome[]>();

  constructor(opts: ScorerOptions = {}) {
    this.trusted = opts.trustedVerifiers ? new Set(opts.trustedVerifiers) : null;
    this.o = {
      minChallenges: opts.minChallenges ?? 3,
      unverifiedCap: opts.unverifiedCap ?? 0.2,
      perCounterpartyByteCap: opts.perCounterpartyByteCap ?? 1_000_000_000,
      uncorroboratedWeight: opts.uncorroboratedWeight ?? 0.1,
      reciprocalWeight: opts.reciprocalWeight ?? 0.25,
      diversityTarget: opts.diversityTarget ?? 10,
      maxCreditGapMs: opts.maxCreditGapMs ?? 6 * 3600_000,
      suspiciousRatio: opts.suspiciousRatio ?? 10,
    };
  }

  /** Returns false if the outcome was ignored (self-verification or untrusted verifier). */
  addChallengeOutcome(o: ChallengeOutcome): boolean {
    if (!o.agent || o.verifier === o.agent) return false;
    if (this.trusted && !this.trusted.has(o.verifier)) return false;
    let list = this.outcomes.get(o.agent);
    if (!list) this.outcomes.set(o.agent, (list = []));
    list.push(o);
    return true;
  }

  /** Sum over chunks of size * time between consecutive passed challenges (gaps above max ignored). */
  verifiedByteHours(agent: string): number {
    const byChunk = new Map<string, ChallengeOutcome[]>();
    for (const o of this.outcomes.get(agent) ?? []) {
      if (!o.ok) continue;
      const l = byChunk.get(o.chunkId) ?? [];
      l.push(o);
      byChunk.set(o.chunkId, l);
    }
    let total = 0;
    for (const l of byChunk.values()) {
      l.sort((a, b) => a.at - b.at);
      for (let i = 1; i < l.length; i++) {
        const prev = l[i - 1] as ChallengeOutcome;
        const cur = l[i] as ChallengeOutcome;
        const gap = cur.at - prev.at;
        if (gap <= this.o.maxCreditGapMs) total += (cur.chunkSize * gap) / 3600_000;
      }
    }
    return total;
  }

  confidence(agent: string, ledger: ReceiptLedger, reputation?: LocalReputation): ConfidenceReport {
    const flags: string[] = [];
    const outs = this.outcomes.get(agent) ?? [];
    const passed = outs.filter((o) => o.ok);
    const failed = outs.length - passed.length;
    const verifiers = new Set(outs.map((o) => o.verifier));
    const verifiedChunks = new Set(passed.map((o) => o.chunkId));
    const n = outs.length;
    const challengeScore =
      ((passed.length + 1) / (n + 2)) *
      (n / (n + this.o.minChallenges)) *
      (passed.length > 0 ? 1 : 0);

    let claimedBytes = 0;
    let corroboratedBytes = 0;
    const perCp = new Map<string, number>();
    for (const r of ledger.receiptsFor(agent)) {
      claimedBytes += r.bytes;
      const corroborated = r.chunkIds.some((c) => verifiedChunks.has(c));
      if (corroborated) corroboratedBytes += r.bytes;
      const w = corroborated ? 1 : this.o.uncorroboratedWeight;
      perCp.set(r.client, (perCp.get(r.client) ?? 0) + r.bytes * w);
    }
    let credibleBytes = 0;
    let effectiveCounterparties = 0;
    let reciprocal = 0;
    for (const [cp, weighted] of perCp) {
      const recip = ledger.hasReceipt(agent, cp);
      if (recip) reciprocal++;
      const f = recip ? this.o.reciprocalWeight : 1;
      credibleBytes += Math.min(weighted * f, this.o.perCounterpartyByteCap);
      effectiveCounterparties += f;
    }
    const corroboratedFraction = claimedBytes > 0 ? corroboratedBytes / claimedBytes : 0;
    const diversity = 1 - Math.exp(-effectiveCounterparties / this.o.diversityTarget);
    const receiptScore = diversity * corroboratedFraction;
    const reputationScore = reputation ? reputation.snapshot(agent).score : 0.5;

    let score = 0.5 * challengeScore + 0.35 * receiptScore + 0.15 * reputationScore;
    if (passed.length < this.o.minChallenges) {
      flags.push("insufficient-challenges");
      score = Math.min(score, this.o.unverifiedCap);
    }
    if (reciprocal > 0 && reciprocal >= perCp.size / 2) flags.push("reciprocal-receipts");
    if (claimedBytes > 0 && corroboratedFraction < 0.5) flags.push("uncorroborated-receipts");
    if (claimedBytes > Math.max(1, credibleBytes) * this.o.suspiciousRatio)
      flags.push("suspicious");
    if (failed > passed.length) flags.push("failing-challenges");

    return {
      score: Math.max(0, Math.min(1, score)),
      challengeScore,
      receiptScore,
      reputationScore,
      challengesPassed: passed.length,
      challengesFailed: failed,
      distinctVerifiers: verifiers.size,
      availability: n > 0 ? passed.length / n : null,
      verifiedByteHours: this.verifiedByteHours(agent),
      claimedBytes,
      credibleBytes,
      corroboratedFraction,
      distinctCounterparties: perCp.size,
      effectiveCounterparties,
      flags,
    };
  }
}
