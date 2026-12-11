import { equalBytes, toHex } from "@teamshare/crypto";
import { checkManifestShape } from "./chunking.js";
import {
  objectId,
  verifySignature,
  ZERO_HASH,
  type CatalogEntry,
  type Delegation,
  type Manifest,
  type Revocation,
  type Role,
  type Signed,
} from "./objects.js";

export class TrustError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

/** Root-key trust: delegations and revocations for one pinned creator. */
export class TrustStore {
  private delegations = new Map<string, Delegation>();
  private revoked = new Set<string>();
  private maxEpoch = 0;

  constructor(
    readonly root: Uint8Array,
    private readonly clock: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  addDelegation(d: Signed<Delegation>): void {
    if (d.type !== "delegation") throw new TrustError("bad-type", "not a delegation");
    if (!equalBytes(d.signer, this.root))
      throw new TrustError("wrong-signer", "delegation not signed by root");
    if (!verifySignature(d)) throw new TrustError("bad-signature", "delegation signature invalid");
    if (!equalBytes(d.body.creator, this.root))
      throw new TrustError("wrong-creator", "creator mismatch");
    if (d.body.epoch < this.maxEpoch)
      throw new TrustError("stale-epoch", "delegation epoch below current");
    const id = toHex(d.body.delegate);
    if (this.revoked.has(id)) throw new TrustError("revoked", "delegate already revoked");
    this.maxEpoch = Math.max(this.maxEpoch, d.body.epoch);
    this.delegations.set(id, d.body);
  }

  addRevocation(r: Signed<Revocation>): void {
    if (r.type !== "revocation") throw new TrustError("bad-type", "not a revocation");
    if (!equalBytes(r.signer, this.root))
      throw new TrustError("wrong-signer", "revocation not signed by root");
    if (!verifySignature(r)) throw new TrustError("bad-signature", "revocation signature invalid");
    if (!equalBytes(r.body.creator, this.root))
      throw new TrustError("wrong-creator", "creator mismatch");
    const id = toHex(r.body.delegate);
    this.revoked.add(id);
    this.delegations.delete(id);
  }

  /** Whether `key` may sign for `role` with `scope` right now. The root key is always allowed. */
  authorizes(key: Uint8Array, role: Role, scope: string): boolean {
    if (equalBytes(key, this.root)) return true;
    const id = toHex(key);
    if (this.revoked.has(id)) return false;
    const d = this.delegations.get(id);
    if (!d || d.role !== role || !d.scopes.includes(scope)) return false;
    const now = this.clock();
    return now >= d.notBefore && now < d.expires;
  }
}

export interface ReplicaHead {
  seq: number;
  hash: Uint8Array;
}

/**
 * A replica of the authoritative single-writer catalog. Entries form a hash chain, so
 * replay, reordering, forks and rollbacks are detected.
 */
export class CatalogReplica {
  private seq = 0;
  private headHash: Uint8Array = ZERO_HASH;
  private manifests = new Map<string, Manifest>();
  private tombstones = new Set<string>();

  constructor(private readonly trust: TrustStore) {}

  get head(): ReplicaHead {
    return { seq: this.seq, hash: this.headHash };
  }

  hasPublication(id: string): boolean {
    return this.manifests.has(id);
  }

  isTombstoned(id: string): boolean {
    return this.tombstones.has(id);
  }

  getManifest(id: string): Manifest | undefined {
    return this.manifests.get(id);
  }

  append(entry: Signed<CatalogEntry>, manifest?: Signed<Manifest>): void {
    const e = entry.body;
    if (entry.type !== "catalog-entry") throw new TrustError("bad-type", "not a catalog entry");
    if (!equalBytes(e.creator, this.trust.root))
      throw new TrustError("wrong-creator", "creator mismatch");
    if (!verifySignature(entry)) throw new TrustError("bad-signature", "entry signature invalid");
    if (!this.trust.authorizes(entry.signer, "server", "catalog")) {
      throw new TrustError("unauthorized", "signer may not write the catalog");
    }
    if (e.seq <= this.seq) throw new TrustError("replay", `seq ${e.seq} <= head ${this.seq}`);
    if (e.seq !== this.seq + 1)
      throw new TrustError("gap", `expected seq ${this.seq + 1}, got ${e.seq}`);
    if (!equalBytes(e.prev, this.headHash))
      throw new TrustError("fork", "prev does not match head");

    if (e.op === "tombstone") {
      this.tombstones.add(e.publication);
      this.manifests.delete(e.publication);
    } else {
      if (this.tombstones.has(e.publication))
        throw new TrustError("tombstoned", "publication was deleted");
      if (!manifest || !e.manifestHash)
        throw new TrustError("missing-manifest", "publish needs a manifest");
      this.checkManifest(manifest, e);
      this.manifests.set(e.publication, manifest.body);
    }
    this.seq = e.seq;
    this.headHash = objectId(entry);
  }

  private checkManifest(manifest: Signed<Manifest>, e: CatalogEntry): void {
    if (manifest.type !== "manifest") throw new TrustError("bad-type", "not a manifest");
    if (!verifySignature(manifest))
      throw new TrustError("bad-signature", "manifest signature invalid");
    if (!e.manifestHash || !equalBytes(objectId(manifest), e.manifestHash)) {
      throw new TrustError("manifest-mismatch", "manifest hash does not match entry");
    }
    const m = manifest.body;
    if (!equalBytes(m.creator, this.trust.root))
      throw new TrustError("wrong-creator", "manifest creator mismatch");
    if (m.publication !== e.publication)
      throw new TrustError("manifest-mismatch", "publication id mismatch");
    const ok =
      this.trust.authorizes(manifest.signer, "server", "publish") ||
      this.trust.authorizes(manifest.signer, "desktop", "publish");
    if (!ok) throw new TrustError("unauthorized", "manifest signer not delegated to publish");
    try {
      checkManifestShape(m);
    } catch (err) {
      throw new TrustError("bad-manifest", (err as Error).message);
    }
  }

  /**
   * Compare a peer's advertised head with ours. A lower head is a rollback; an equal sequence
   * with a different hash is a fork; both must be rejected by a replica that has seen more.
   */
  checkPeerHead(peer: ReplicaHead): "ok" | "ahead" | "rollback" | "fork" {
    if (peer.seq < this.seq) return "rollback";
    if (peer.seq === this.seq) return equalBytes(peer.hash, this.headHash) ? "ok" : "fork";
    return "ahead";
  }
}
