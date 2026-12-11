import { equalBytes, sign, toHex, verify, type KeyPair } from "@teamshare/crypto";
import {
  encodeEnvelope,
  envelopeDomain,
  fail,
  isBytes,
  isInt,
  isStr,
  ok,
  signEnvelope,
  systemClock,
  verifyEnvelope,
  type Clock,
  type Envelope,
  type Result,
} from "./common.js";

export const RECEIPT_TYPE = "service-receipt";
const COSIGN_DOMAIN = envelopeDomain("service-receipt-countersign");

/**
 * Signed by the counterparty that RECEIVED bytes (viewer or peer agent) about the agent that served
 * them. A receipt is a claim by its signer, not proof of serving: colluding identities can sign
 * anything. See ContributionScorer for how receipts are discounted.
 */
export interface ServiceReceipt {
  receiptId: Uint8Array;
  /** Serving agent public key. */
  server: Uint8Array;
  /** Receiving counterparty public key; must equal the envelope signer. */
  client: Uint8Array;
  sessionId: string;
  /** Strictly increasing per (client, server) pair. */
  counter: number;
  bytes: number;
  chunkCount: number;
  /** Optional sample (max 64) of chunk ids served, used for corroboration with storage challenges. */
  chunkIds: Uint8Array[];
  windowStart: number;
  windowEnd: number;
}

export type SignedReceipt = Envelope<ServiceReceipt>;

export const MAX_RECEIPT_CHUNK_IDS = 64;

export function signReceipt(body: ServiceReceipt, clientKey: KeyPair): SignedReceipt {
  return signEnvelope(RECEIPT_TYPE, body, clientKey);
}

/** Optional server countersignature: the agent attests it agrees with the client's receipt. */
export function countersignReceipt(receipt: SignedReceipt, serverKey: KeyPair): Uint8Array {
  return sign(COSIGN_DOMAIN, encodeEnvelope(receipt), serverKey.secretKey);
}

export function verifyCountersignature(receipt: SignedReceipt, sig: Uint8Array): boolean {
  try {
    return verify(COSIGN_DOMAIN, encodeEnvelope(receipt), sig, receipt.body.server);
  } catch {
    return false;
  }
}

export interface AcceptedReceipt {
  receiptId: string;
  server: string;
  client: string;
  bytes: number;
  chunkIds: string[];
  windowEnd: number;
  countersigned: boolean;
}

export interface ReceiptLedgerOptions {
  clock?: Clock;
  /** Receipts whose window ended longer ago than this are rejected (bounds replay memory). */
  maxAgeMs?: number;
  maxClockSkewMs?: number;
  maxWindowMs?: number;
  /** Plausibility bound on claimed throughput. */
  maxBytesPerSecond?: number;
  requireCountersignature?: boolean;
  maxReceipts?: number;
}

export class ReceiptLedger {
  private readonly clock: Clock;
  private readonly o: Required<Omit<ReceiptLedgerOptions, "clock">>;
  private readonly seen = new Map<string, number>();
  private readonly pairCounters = new Map<string, number>();
  private readonly accepted: AcceptedReceipt[] = [];

  constructor(opts: ReceiptLedgerOptions = {}) {
    this.clock = opts.clock ?? systemClock;
    this.o = {
      maxAgeMs: opts.maxAgeMs ?? 24 * 3600_000,
      maxClockSkewMs: opts.maxClockSkewMs ?? 5 * 60_000,
      maxWindowMs: opts.maxWindowMs ?? 3600_000,
      maxBytesPerSecond: opts.maxBytesPerSecond ?? 125_000_000,
      requireCountersignature: opts.requireCountersignature ?? false,
      maxReceipts: opts.maxReceipts ?? 1_000_000,
    };
  }

  submit(receipt: SignedReceipt, serverSig?: Uint8Array): Result {
    const now = this.clock();
    const b = receipt.body as Partial<ServiceReceipt> | null;
    if (
      typeof b !== "object" ||
      b === null ||
      !isBytes(b.receiptId, 16) ||
      !isBytes(b.server, 32) ||
      !isBytes(b.client, 32) ||
      !isStr(b.sessionId, 128) ||
      !isInt(b.counter, 1) ||
      !isInt(b.bytes) ||
      !isInt(b.chunkCount) ||
      !Array.isArray(b.chunkIds) ||
      b.chunkIds.length > MAX_RECEIPT_CHUNK_IDS ||
      b.chunkIds.length > b.chunkCount ||
      !b.chunkIds.every((c) => isBytes(c, 32)) ||
      !isInt(b.windowStart) ||
      !isInt(b.windowEnd)
    )
      return fail("malformed");
    if (!isBytes(receipt.signer) || !equalBytes(receipt.signer, b.client))
      return fail("signer is not the client");
    if (equalBytes(b.server, b.client)) return fail("self-receipt");
    if (!verifyEnvelope(receipt, RECEIPT_TYPE)) return fail("bad signature");
    if (serverSig !== undefined && !verifyCountersignature(receipt, serverSig))
      return fail("bad countersignature");
    if (this.o.requireCountersignature && serverSig === undefined)
      return fail("countersignature required");
    if (b.windowEnd < b.windowStart || b.windowEnd - b.windowStart > this.o.maxWindowMs)
      return fail("bad window");
    if (b.windowEnd > now + this.o.maxClockSkewMs) return fail("window in the future");
    if (b.windowEnd < now - this.o.maxAgeMs) return fail("too old");
    const seconds = Math.max(1, (b.windowEnd - b.windowStart) / 1000);
    if (b.bytes > this.o.maxBytesPerSecond * seconds) return fail("implausible byte count");

    this.prune(now);
    const id = toHex(b.receiptId);
    if (this.seen.has(id)) return fail("duplicate receipt id");
    const server = toHex(b.server);
    const client = toHex(b.client);
    const pair = `${client}>${server}`;
    if ((this.pairCounters.get(pair) ?? 0) >= b.counter) return fail("counter replay/rollback");
    if (this.accepted.length >= this.o.maxReceipts) return fail("ledger full");

    this.seen.set(id, b.windowEnd);
    this.pairCounters.set(pair, b.counter);
    this.accepted.push({
      receiptId: id,
      server,
      client,
      bytes: b.bytes,
      chunkIds: b.chunkIds.map(toHex),
      windowEnd: b.windowEnd,
      countersigned: serverSig !== undefined,
    });
    return ok;
  }

  private prune(now: number): void {
    const cutoff = now - this.o.maxAgeMs;
    for (const [id, end] of this.seen) if (end < cutoff) this.seen.delete(id);
  }

  receiptsFor(server: string): AcceptedReceipt[] {
    return this.accepted.filter((r) => r.server === server);
  }

  /** True if `a` has signed at least one accepted receipt for `b` (used to detect reciprocity). */
  hasReceipt(client: string, server: string): boolean {
    return this.pairCounters.has(`${client}>${server}`);
  }

  aggregate(server: string): {
    receipts: number;
    bytes: number;
    distinctCounterparties: number;
    byCounterparty: Map<string, number>;
  } {
    const byCounterparty = new Map<string, number>();
    let bytes = 0;
    const rs = this.receiptsFor(server);
    for (const r of rs) {
      bytes += r.bytes;
      byCounterparty.set(r.client, (byCounterparty.get(r.client) ?? 0) + r.bytes);
    }
    return {
      receipts: rs.length,
      bytes,
      distinctCounterparties: byCounterparty.size,
      byCounterparty,
    };
  }
}
