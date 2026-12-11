import { readFile } from "node:fs/promises";
import { equalBytes, toHex } from "@teamshare/crypto";
import {
  TrustStore,
  decodeSigned,
  encodeSigned,
  type Delegation,
  type Revocation,
  type Signed,
} from "@teamshare/protocol";
import { InputError, atomicWriteFile, fromB64, toB64, type Clock } from "@teamshare/publisher-core";

/** Same cap as the Agent's per-creator trust lists: objects beyond it would never reach Agents. */
export const MAX_TRUST_OBJECTS = 256;

export interface TrustLists {
  delegations: Uint8Array[];
  revocations: Uint8Array[];
}

export interface TrustUpdate {
  delegations: number;
  revocations: number;
}

interface TrustFile {
  v: 1;
  delegations: string[];
  revocations: string[];
}

/** Strict decode: the bytes must be the canonical encoding of a signed object of `type`. */
function decodeCanonical<T>(bytes: Uint8Array, type: "delegation" | "revocation"): Signed<T> {
  let s: Signed<T>;
  try {
    s = decodeSigned<T>(bytes, type);
  } catch (e) {
    throw new InputError(`bad ${type}: ${(e as Error).message}`);
  }
  if (!equalBytes(encodeSigned(s), bytes)) throw new InputError(`non-canonical ${type}`);
  return s;
}

const byEpoch = (a: Uint8Array, b: Uint8Array): number =>
  decodeSigned<Delegation>(a, "delegation").body.epoch -
  decodeSigned<Delegation>(b, "delegation").body.epoch;

/**
 * The Publisher Server's live trust state: root-signed delegations and revocations from the
 * configuration plus those added at runtime (admin API or file reload). Runtime additions are
 * persisted crash-safely in `file` and applied to the shared `TrustStore` in place, so the catalog
 * writer, package receiver and pipeline see them at once. Trust only grows: a revocation is
 * permanent and nothing is ever removed.
 */
export class TrustManager {
  private dels: Uint8Array[] = [];
  private revs: Uint8Array[] = [];
  private added: TrustLists = { delegations: [], revocations: [] };
  private seen = new Set<string>();
  private lock: Promise<unknown> = Promise.resolve();

  private constructor(
    readonly store: TrustStore,
    private readonly file: string,
    private readonly clock: Clock,
  ) {}

  /**
   * Loads configured objects (invalid ones throw, as before) and the persisted runtime additions
   * (invalid ones are skipped and logged). Delegations are applied in epoch order, then revocations.
   */
  static async open(
    root: Uint8Array,
    configured: TrustLists,
    file: string,
    clock: Clock,
    log: (m: string) => void = () => undefined,
  ): Promise<TrustManager> {
    const t = new TrustManager(new TrustStore(root, clock), file, clock);
    let persisted: TrustLists = { delegations: [], revocations: [] };
    try {
      const j = JSON.parse(await readFile(file, "utf8")) as Partial<TrustFile>;
      persisted = {
        delegations: (j.delegations ?? []).map(fromB64),
        revocations: (j.revocations ?? []).map(fromB64),
      };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT")
        log(`trust file ${file} unreadable, ignored: ${(e as Error).message}`);
    }
    const conf = new Set(configured.delegations.map(toHex));
    const kept = new Set([...persisted.delegations, ...persisted.revocations].map(toHex));
    const dels = [...configured.delegations, ...persisted.delegations].filter((d) => {
      try {
        decodeCanonical(d, "delegation");
        return true;
      } catch (e) {
        if (conf.has(toHex(d))) throw e;
        log(`persisted delegation skipped: ${(e as Error).message}`);
        return false;
      }
    });
    for (const d of dels.sort(byEpoch)) {
      if (t.seen.has(toHex(d))) continue;
      try {
        t.store.addDelegation(decodeSigned<Delegation>(d, "delegation"));
      } catch (e) {
        if (conf.has(toHex(d))) throw e;
        log(`persisted delegation skipped: ${(e as Error).message}`);
        continue;
      }
      t.record(d, "delegations", kept.has(toHex(d)));
    }
    const confRev = new Set(configured.revocations.map(toHex));
    for (const r of [...configured.revocations, ...persisted.revocations]) {
      if (t.seen.has(toHex(r))) continue;
      try {
        t.store.addRevocation(decodeCanonical<Revocation>(r, "revocation"));
      } catch (e) {
        if (confRev.has(toHex(r))) throw e;
        log(`persisted revocation skipped: ${(e as Error).message}`);
        continue;
      }
      t.record(r, "revocations", kept.has(toHex(r)));
    }
    return t;
  }

  private record(b: Uint8Array, kind: keyof TrustLists, runtime: boolean): void {
    this.seen.add(toHex(b));
    (kind === "delegations" ? this.dels : this.revs).push(b);
    if (runtime) this.added[kind].push(b);
  }

  get delegations(): Uint8Array[] {
    return [...this.dels];
  }

  get revocations(): Uint8Array[] {
    return [...this.revs];
  }

  /**
   * Verifies `incoming` against the creator root (all or nothing), persists the new objects, then
   * applies them to the live `TrustStore`. Objects already known are ignored. Throws `InputError`
   * for anything unsigned, forged, for another creator, non-canonical, a stale epoch or a
   * delegation of a revoked key.
   */
  add(incoming: TrustLists): Promise<TrustUpdate> {
    const run = this.lock.then(() => this.addLocked(incoming));
    this.lock = run.catch(() => undefined);
    return run;
  }

  private async addLocked(incoming: TrustLists): Promise<TrustUpdate> {
    const fresh = (list: Uint8Array[]) => {
      const keep = new Map<string, Uint8Array>();
      for (const b of list) if (!this.seen.has(toHex(b))) keep.set(toHex(b), b);
      return [...keep.values()];
    };
    const newRevs = fresh(incoming.revocations).map((b) => ({
      b,
      s: decodeCanonical<Revocation>(b, "revocation"),
    }));
    const newDels = fresh(incoming.delegations)
      .map((b) => ({ b, s: decodeCanonical<Delegation>(b, "delegation") }))
      .sort((x, y) => x.s.body.epoch - y.s.body.epoch);
    if (
      this.revs.length + newRevs.length > MAX_TRUST_OBJECTS ||
      this.dels.length + newDels.length > MAX_TRUST_OBJECTS
    )
      throw new InputError(`at most ${MAX_TRUST_OBJECTS} delegations and revocations each`);
    if (!newRevs.length && !newDels.length) return { delegations: 0, revocations: 0 };

    // Dry run on a scratch store replaying the current state, so a bad batch changes nothing.
    const scratch = new TrustStore(this.store.root, this.clock);
    for (const d of [...this.dels].sort(byEpoch))
      scratch.addDelegation(decodeSigned<Delegation>(d, "delegation"));
    for (const r of this.revs) scratch.addRevocation(decodeSigned<Revocation>(r, "revocation"));
    const attempt = (f: () => void) => {
      try {
        f();
      } catch (e) {
        throw new InputError((e as Error).message);
      }
    };
    for (const { s } of newRevs) attempt(() => scratch.addRevocation(s));
    for (const { s } of newDels) attempt(() => scratch.addDelegation(s));

    const next: TrustFile = {
      v: 1,
      delegations: [...this.added.delegations, ...newDels.map((x) => x.b)].map(toB64),
      revocations: [...this.added.revocations, ...newRevs.map((x) => x.b)].map(toB64),
    };
    await atomicWriteFile(this.file, JSON.stringify(next));
    for (const { b, s } of newRevs) {
      this.store.addRevocation(s);
      this.record(b, "revocations", true);
    }
    for (const { b, s } of newDels) {
      this.store.addDelegation(s);
      this.record(b, "delegations", true);
    }
    return { delegations: newDels.length, revocations: newRevs.length };
  }
}

/** Parses `{delegations?: string[], revocations?: string[]}` (base64 signed objects). */
export function parseTrustBody(v: unknown): TrustLists {
  const b = v as { delegations?: unknown; revocations?: unknown } | null;
  if (typeof b !== "object" || b === null) throw new InputError("bad body");
  const list = (x: unknown, name: string): Uint8Array[] => {
    if (x === undefined) return [];
    if (!Array.isArray(x) || x.length > MAX_TRUST_OBJECTS)
      throw new InputError(`${name} must be an array of base64 strings`);
    return x.map(fromB64);
  };
  const out = {
    delegations: list(b.delegations, "delegations"),
    revocations: list(b.revocations, "revocations"),
  };
  if (!out.delegations.length && !out.revocations.length)
    throw new InputError("no delegations or revocations given");
  return out;
}
