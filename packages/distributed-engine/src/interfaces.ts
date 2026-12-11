import type { Manifest } from "@teamshare/protocol";

/**
 * Module boundaries for the shared engine. TeamShare is the first module; a future backup module can reuse
 * storage, transport and repair through these interfaces. Erasure coding and deduplication are intentionally
 * not part of this contract (spec: out of scope for TeamShare).
 */

/** Anything that can return bytes for a content id. Implementations need not be trusted; callers verify. */
export interface ObjectSource {
  readonly name: string;
  fetch(id: Uint8Array): Promise<Uint8Array | null>;
}

/** Local persistence used by modules. Matches the public surface of `@teamshare/storage` ChunkStore. */
export interface ObjectStore {
  put(namespace: string, collection: string, bytes: Uint8Array): Promise<string>;
  has(namespace: string, collection: string, id: string): boolean;
  get(namespace: string, collection: string, id: string): Promise<Uint8Array | null>;
  missing(namespace: string, collection: string, wanted: string[]): string[];
}

/** A unit of replicated content as seen by the engine: an ordered list of content-addressed objects. */
export interface ReplicaTarget {
  namespace: string;
  collection: string;
  objects: Uint8Array[];
}

export interface EngineModule {
  /** Stable module id used in capability negotiation, e.g. "teamshare/v1". */
  readonly id: string;
  /** Converts module-specific metadata (already signature-verified) into replication targets. */
  targets(): Promise<ReplicaTarget[]>;
}

export function targetFromManifest(creatorHex: string, m: Manifest): ReplicaTarget {
  return { namespace: creatorHex, collection: m.publication, objects: m.chunks };
}
