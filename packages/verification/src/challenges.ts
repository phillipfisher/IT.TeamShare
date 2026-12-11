import { equalBytes, hash, toHex, type KeyPair } from "@teamshare/crypto";
import { encode } from "@teamshare/protocol";
import {
  isBytes,
  isInt,
  signEnvelope,
  systemClock,
  systemRng,
  verifyEnvelope,
  type Clock,
  type Envelope,
  type Rng,
} from "./common.js";

export const CHALLENGE_RESPONSE_TYPE = "storage-challenge-response";

/**
 * Proof-of-possession challenge for one stored chunk. The nonce is unpredictable, so the agent
 * cannot precompute answers and a hash-only claim cannot answer at all. `offset`/`length` select
 * the byte range covered (the whole chunk for a full challenge).
 */
export interface StorageChallenge {
  id: Uint8Array;
  verifier: Uint8Array;
  agent: Uint8Array;
  /** Opaque chunk identifier as used by the storage layer (normally its BLAKE2b hash). */
  chunkId: Uint8Array;
  nonce: Uint8Array;
  offset: number;
  length: number;
  issuedAt: number;
  deadline: number;
}

export interface ChallengeResponseBody {
  challengeId: Uint8Array;
  challengeDigest: Uint8Array;
  proof: Uint8Array;
  respondedAt: number;
}

export type SignedChallengeResponse = Envelope<ChallengeResponseBody>;

export const challengeDigest = (c: StorageChallenge): Uint8Array =>
  hash(
    encode({
      id: c.id,
      verifier: c.verifier,
      agent: c.agent,
      chunkId: c.chunkId,
      nonce: c.nonce,
      offset: c.offset,
      length: c.length,
      issuedAt: c.issuedAt,
      deadline: c.deadline,
    }),
  );

function u64(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** BLAKE2b keyed by the challenge nonce over chunkId || offset || length || bytes[range]. */
export function computeProof(
  chunkId: Uint8Array,
  nonce: Uint8Array,
  offset: number,
  length: number,
  chunk: Uint8Array,
): Uint8Array {
  if (offset < 0 || length <= 0 || offset + length > chunk.length)
    throw new Error("range out of bounds");
  const range = chunk.subarray(offset, offset + length);
  const msg = new Uint8Array(chunkId.length + 16 + range.length);
  msg.set(chunkId, 0);
  msg.set(u64(offset), chunkId.length);
  msg.set(u64(length), chunkId.length + 8);
  msg.set(range, chunkId.length + 16);
  return hash(msg, nonce);
}

/** Agent side: answer a challenge from locally stored bytes. */
export function respondToChallenge(
  challenge: StorageChallenge,
  chunk: Uint8Array,
  agentKey: KeyPair,
  now: number,
): SignedChallengeResponse {
  return signEnvelope(
    CHALLENGE_RESPONSE_TYPE,
    {
      challengeId: challenge.id,
      challengeDigest: challengeDigest(challenge),
      proof: computeProof(
        challenge.chunkId,
        challenge.nonce,
        challenge.offset,
        challenge.length,
        chunk,
      ),
      respondedAt: now,
    },
    agentKey,
  );
}

/**
 * Single-use answer prepared offline by a party that holds the bytes (e.g. the Publisher), so a
 * lightweight verifier holding only the chunk id can still challenge. Supply is finite; tokens
 * must be kept secret until used and never reused.
 */
export interface ChallengeToken {
  chunkId: Uint8Array;
  nonce: Uint8Array;
  offset: number;
  length: number;
  expectedProof: Uint8Array;
}

export function precomputeChallengeTokens(
  chunkId: Uint8Array,
  chunk: Uint8Array,
  count: number,
  opts: { rng?: Rng; rangeLength?: number } = {},
): ChallengeToken[] {
  const rng = opts.rng ?? systemRng;
  const out: ChallengeToken[] = [];
  for (let i = 0; i < count; i++) {
    const { offset, length } = pickRange(chunk.length, opts.rangeLength, rng);
    const nonce = rng.bytes(32);
    out.push({
      chunkId,
      nonce,
      offset,
      length,
      expectedProof: computeProof(chunkId, nonce, offset, length, chunk),
    });
  }
  return out;
}

function pickRange(chunkLength: number, rangeLength: number | undefined, rng: Rng) {
  if (!isInt(chunkLength, 1)) throw new Error("bad chunk length");
  if (rangeLength === undefined) return { offset: 0, length: chunkLength };
  const length = Math.min(Math.max(1, rangeLength), chunkLength);
  const offset = Math.floor(rng.nextFloat() * (chunkLength - length + 1));
  return { offset, length };
}

export interface ChallengeOutcome {
  ok: boolean;
  reason?: string;
  verifier: string;
  agent: string;
  chunkId: string;
  /** Bytes the challenge stands for (the whole chunk size, for storage byte-hour accounting). */
  chunkSize: number;
  at: number;
  latencyMs: number;
}

interface Outstanding {
  challenge: StorageChallenge;
  chunkSize: number;
  expectedProof?: Uint8Array;
}

export interface StorageVerifierOptions {
  keyPair: KeyPair;
  clock?: Clock;
  rng?: Rng;
  deadlineMs?: number;
  maxOutstanding?: number;
}

/**
 * Issues challenges and checks responses. Each challenge id is consumed by its first response
 * (pass or fail), so responses cannot be replayed; late responses fail the deadline.
 */
export class StorageVerifier {
  private readonly clock: Clock;
  private readonly rng: Rng;
  private readonly deadlineMs: number;
  private readonly maxOutstanding: number;
  private readonly outstanding = new Map<string, Outstanding>();

  constructor(private readonly opts: StorageVerifierOptions) {
    this.clock = opts.clock ?? systemClock;
    this.rng = opts.rng ?? systemRng;
    this.deadlineMs = opts.deadlineMs ?? 10_000;
    this.maxOutstanding = opts.maxOutstanding ?? 10_000;
  }

  get publicKey(): Uint8Array {
    return this.opts.keyPair.publicKey;
  }

  private register(o: Outstanding): StorageChallenge {
    this.expire();
    if (this.outstanding.size >= this.maxOutstanding)
      throw new Error("too many outstanding challenges");
    this.outstanding.set(toHex(o.challenge.id), o);
    return o.challenge;
  }

  private base(agent: Uint8Array, chunkId: Uint8Array) {
    const issuedAt = this.clock();
    return {
      id: this.rng.bytes(16),
      verifier: this.opts.keyPair.publicKey,
      agent,
      chunkId,
      issuedAt,
      deadline: issuedAt + this.deadlineMs,
    };
  }

  /**
   * Verifier must hold the chunk bytes at verification time. With `rangeLength`, only a random
   * range is covered (cheaper; an agent holding a fraction p of the chunk passes with probability
   * about p per challenge, so repeat challenges).
   */
  issue(
    agent: Uint8Array,
    chunkId: Uint8Array,
    chunkLength: number,
    opts: { rangeLength?: number } = {},
  ): StorageChallenge {
    const { offset, length } = pickRange(chunkLength, opts.rangeLength, this.rng);
    return this.register({
      challenge: { ...this.base(agent, chunkId), nonce: this.rng.bytes(32), offset, length },
      chunkSize: chunkLength,
    });
  }

  issueFromToken(agent: Uint8Array, token: ChallengeToken, chunkSize: number): StorageChallenge {
    return this.register({
      challenge: {
        ...this.base(agent, token.chunkId),
        nonce: token.nonce,
        offset: token.offset,
        length: token.length,
      },
      chunkSize,
      expectedProof: token.expectedProof,
    });
  }

  private expire(): void {
    const now = this.clock();
    for (const [k, o] of this.outstanding)
      if (o.challenge.deadline < now) this.outstanding.delete(k);
  }

  verify(response: SignedChallengeResponse, chunk?: Uint8Array): ChallengeOutcome {
    const now = this.clock();
    const b = response.body as Partial<ChallengeResponseBody>;
    const idHex = isBytes(b?.challengeId, 16) ? toHex(b.challengeId) : "";
    const o = this.outstanding.get(idHex);
    const verifier = toHex(this.opts.keyPair.publicKey);
    if (!o) {
      return {
        ok: false,
        reason: "unknown or already used challenge",
        verifier,
        agent: isBytes(response.signer) ? toHex(response.signer) : "",
        chunkId: "",
        chunkSize: 0,
        at: now,
        latencyMs: 0,
      };
    }
    this.outstanding.delete(idHex);
    const c = o.challenge;
    const outcome = (reason?: string): ChallengeOutcome => ({
      ok: reason === undefined,
      ...(reason !== undefined ? { reason } : {}),
      verifier,
      agent: toHex(c.agent),
      chunkId: toHex(c.chunkId),
      chunkSize: o.chunkSize,
      at: now,
      latencyMs: now - c.issuedAt,
    });
    if (!equalBytes(response.signer, c.agent)) return outcome("wrong responder");
    if (!verifyEnvelope(response, CHALLENGE_RESPONSE_TYPE)) return outcome("bad signature");
    if (!isBytes(b.challengeDigest, 32) || !equalBytes(b.challengeDigest, challengeDigest(c)))
      return outcome("challenge mismatch");
    if (now > c.deadline) return outcome("deadline missed");
    let expected = o.expectedProof;
    if (!expected) {
      if (!chunk) return outcome("verifier lacks chunk bytes");
      try {
        expected = computeProof(c.chunkId, c.nonce, c.offset, c.length, chunk);
      } catch {
        return outcome("verifier chunk too short");
      }
    }
    if (!isBytes(b.proof) || !equalBytes(b.proof, expected)) return outcome("wrong proof");
    return outcome();
  }

  outstandingCount(): number {
    return this.outstanding.size;
  }
}
