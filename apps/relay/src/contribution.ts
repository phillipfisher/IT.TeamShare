import { fromHex, toHex, type KeyPair } from "@teamshare/crypto";
import { decode, encode, type CborValue } from "@teamshare/protocol";
import {
  CHALLENGE_RESPONSE_TYPE,
  ContributionScorer,
  LocalReputation,
  RECEIPT_TYPE,
  ReceiptLedger,
  StorageVerifier,
  decodeEnvelope,
  isBytes,
  isInt,
  type ChallengeOutcome,
  type ChallengeResponseBody,
  type ChallengeToken,
  type ConfidenceReport,
  type ReceiptLedgerOptions,
  type Result,
  type ScorerOptions,
  type ServiceReceipt,
  type StorageChallenge,
} from "@teamshare/verification";

export const MAX_ENVELOPE_BYTES = 8 * 1024;

export interface ContributionOptions {
  /** Verifier identity (signs nothing itself; its public key is embedded in challenges). */
  verifierKey: KeyPair;
  deadlineMs?: number;
  ledger?: ReceiptLedgerOptions;
  scorer?: ScorerOptions;
  /** Bound on stored, unused challenge tokens. */
  maxTokens?: number;
  clock?: () => number;
}

interface StoredToken {
  token: ChallengeToken;
  chunkSize: number;
}

export const toB64 = (v: unknown): string => Buffer.from(encode(v as CborValue)).toString("base64");
export const fromB64 = (s: string, max = MAX_ENVELOPE_BYTES): unknown => {
  if (s.length > Math.ceil((max * 4) / 3) + 4) throw new Error("too large");
  return decode(Buffer.from(s, "base64"));
};

/**
 * Contribution verification hosted by a relay: storage challenges (token-based, because the relay
 * does not hold content), receipt ingestion with replay protection, and confidence scoring. All
 * cryptographic checks are delegated to @teamshare/verification.
 */
export class ContributionService {
  readonly verifier: StorageVerifier;
  readonly ledger: ReceiptLedger;
  readonly scorer: ContributionScorer;
  readonly reputation: LocalReputation;
  private readonly tokens = new Map<string, StoredToken[]>();
  private tokenCount = 0;
  private readonly maxTokens: number;
  private readonly clock: () => number;

  constructor(o: ContributionOptions) {
    this.clock = o.clock ?? Date.now;
    this.verifier = new StorageVerifier({
      keyPair: o.verifierKey,
      clock: this.clock,
      ...(o.deadlineMs !== undefined ? { deadlineMs: o.deadlineMs } : {}),
    });
    this.ledger = new ReceiptLedger({ clock: this.clock, ...o.ledger });
    this.scorer = new ContributionScorer({
      // Only this relay's own challenge outcomes are trusted by its scorer.
      trustedVerifiers: [toHex(o.verifierKey.publicKey)],
      ...o.scorer,
    });
    this.reputation = new LocalReputation({ clock: this.clock });
    this.maxTokens = o.maxTokens ?? 100_000;
  }

  /**
   * Stores single-use tokens prepared by a party holding the bytes (creator/Publisher). Must be
   * called over an authenticated, confidential channel: a leaked token lets an agent answer
   * without the data.
   */
  addTokens(tokens: ChallengeToken[], chunkSize: number): number {
    if (!isInt(chunkSize, 1)) throw new Error("bad chunk size");
    let added = 0;
    for (const t of tokens) {
      if (
        !isBytes(t.chunkId, 32) ||
        !isBytes(t.nonce, 32) ||
        !isBytes(t.expectedProof, 32) ||
        !isInt(t.offset) ||
        !isInt(t.length, 1) ||
        t.offset + t.length > chunkSize
      )
        throw new Error("malformed token");
      if (this.tokenCount >= this.maxTokens) break;
      const k = toHex(t.chunkId);
      const list = this.tokens.get(k) ?? [];
      list.push({ token: t, chunkSize });
      this.tokens.set(k, list);
      this.tokenCount++;
      added++;
    }
    return added;
  }

  tokensAvailable(chunkId: string): number {
    return this.tokens.get(chunkId)?.length ?? 0;
  }

  /** Issues a challenge for `agent` (hex) on `chunkId` (hex), consuming one token. */
  issue(agent: string, chunkId: string): StorageChallenge {
    const list = this.tokens.get(chunkId);
    const st = list?.shift();
    if (!st) throw new Error("no challenge tokens for chunk");
    this.tokenCount--;
    if (list && list.length === 0) this.tokens.delete(chunkId);
    return this.verifier.issueFromToken(fromHex(agent), st.token, st.chunkSize);
  }

  /** Verifies an agent's signed response; each challenge id is single-use (replay-safe). */
  respond(encodedResponse: Uint8Array): ChallengeOutcome {
    const env = decodeEnvelope<ChallengeResponseBody>(
      encodedResponse,
      CHALLENGE_RESPONSE_TYPE,
      MAX_ENVELOPE_BYTES,
    );
    const outcome = this.verifier.verify(env);
    if (outcome.chunkId) {
      this.scorer.addChallengeOutcome(outcome);
      this.reputation.record(outcome.agent, { success: outcome.ok, latencyMs: outcome.latencyMs });
    }
    return outcome;
  }

  /** Ingests a client-signed receipt (optionally countersigned by the serving agent). */
  submitReceipt(encodedReceipt: Uint8Array, countersignature?: Uint8Array): Result {
    let env;
    try {
      env = decodeEnvelope<ServiceReceipt>(encodedReceipt, RECEIPT_TYPE, MAX_ENVELOPE_BYTES);
    } catch (e) {
      return { ok: false, reason: `undecodable: ${(e as Error).message}` };
    }
    return this.ledger.submit(env, countersignature);
  }

  confidence(agent: string): ConfidenceReport {
    return this.scorer.confidence(agent, this.ledger, this.reputation);
  }

  now(): number {
    return this.clock();
  }
}
