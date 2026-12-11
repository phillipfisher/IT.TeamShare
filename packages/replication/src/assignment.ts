import { equalBytes, hash, sign, toHex, verify } from "@teamshare/crypto";
import {
  PROTOCOL_VERSION,
  decode,
  encode,
  type CborValue,
  type TrustStore,
} from "@teamshare/protocol";

export const ASSIGNMENT_DOMAIN = `teamshare/v${PROTOCOL_VERSION}/assignment`;
export const ASSIGNMENT_SCOPE = "assign";
export const MAX_REPLICAS = 64;
export const MAX_POLICIES = 100_000;
export const MAX_CHUNKS_PER_PUBLICATION = 1_000_000;

export type PublicationKind = "vod" | "file" | "live";

/** Replication policy for one publication, as stated by the creator's server delegate. */
export interface PublicationPolicy {
  publication: string;
  kind: PublicationKind;
  /** Binds the policy to the catalog manifest whose chunk hashes the fetch layer verifies. */
  manifestHash: Uint8Array;
  size: number;
  chunkSize: number;
  /**
   * Stored chunk count when it differs from `ceil(size / chunkSize)`: multi-file packages chunk
   * every file separately. Omitted (and not encoded) for single-file publications.
   */
  chunkCount?: number;
  /** Preservation minimum: swarm copies excluding the Publisher. Never intentionally undercut. */
  minReplicas: number;
  /** Upper bound on demand/recent extras above the minimum. */
  maxExtraReplicas: number;
  /** Unix seconds; while `now < recentUntil` the publication receives all its extras. 0 = not recent. */
  recentUntil: number;
  /** Delivery priority hint; higher first. Only orders work within the same tier. */
  priority: number;
}

export interface Assignment {
  creator: Uint8Array;
  seq: number;
  issuedAt: number;
  expires: number;
  policies: PublicationPolicy[];
  /** Publications withdrawn by the creator; Agents release them. */
  tombstones: string[];
}

export interface SignedAssignment {
  v: number;
  type: "assignment";
  body: Assignment;
  signer: Uint8Array;
  sig: Uint8Array;
}

export class AssignmentError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

/** Chunk layout of a single-file or multi-file publication (policy or manifest body). */
export interface ChunkLayout {
  size: number;
  chunkSize: number;
  chunkCount?: number;
  files?: readonly { size: number; firstChunk: number; chunkCount: number }[] | null;
}

export const chunkCount = (p: ChunkLayout): number =>
  p.files
    ? p.files.reduce((n, f) => n + f.chunkCount, 0)
    : (p.chunkCount ?? Math.ceil(p.size / p.chunkSize));

/**
 * Plaintext bytes in chunk `index`. Exact for manifests (per-file layout) and single-file policies;
 * for multi-file policies, which carry only totals, it is the even share `ceil(size / chunkCount)`.
 */
export const chunkBytes = (p: ChunkLayout, index: number): number => {
  if (p.files) {
    const f = p.files.find((x) => index >= x.firstChunk && index < x.firstChunk + x.chunkCount);
    return f
      ? Math.max(0, Math.min(p.chunkSize, f.size - (index - f.firstChunk) * p.chunkSize))
      : 0;
  }
  if (p.chunkCount !== undefined) {
    if (index < 0 || index >= p.chunkCount) return 0;
    return Math.min(p.chunkSize, Math.ceil(p.size / p.chunkCount));
  }
  return Math.max(0, Math.min(p.chunkSize, p.size - index * p.chunkSize));
};

export const poolOf = (kind: PublicationKind): "storage" | "live" =>
  kind === "live" ? "live" : "storage";

function policyCbor(p: PublicationPolicy): CborValue {
  return {
    publication: p.publication,
    kind: p.kind,
    manifestHash: p.manifestHash,
    size: p.size,
    chunkSize: p.chunkSize,
    ...(p.chunkCount !== undefined ? { chunkCount: p.chunkCount } : {}),
    minReplicas: p.minReplicas,
    maxExtraReplicas: p.maxExtraReplicas,
    recentUntil: p.recentUntil,
    priority: p.priority,
  };
}

function bodyCbor(a: Assignment): CborValue {
  return {
    creator: a.creator,
    seq: a.seq,
    issuedAt: a.issuedAt,
    expires: a.expires,
    policies: a.policies.map(policyCbor),
    tombstones: [...a.tombstones],
  };
}

function payload(body: Assignment, signer: Uint8Array): Uint8Array {
  return encode({ v: PROTOCOL_VERSION, type: "assignment", body: bodyCbor(body), signer });
}

const isUint = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;

/** Structural validation shared by signing and verification. Throws AssignmentError("bad-assignment"). */
export function checkAssignmentShape(a: Assignment): void {
  const bad = (m: string): never => {
    throw new AssignmentError("bad-assignment", m);
  };
  if (!(a.creator instanceof Uint8Array) || a.creator.length !== 32) bad("creator");
  if (!isUint(a.seq) || a.seq < 1) bad("seq");
  if (!isUint(a.issuedAt) || !isUint(a.expires) || a.expires <= a.issuedAt) bad("validity");
  if (!Array.isArray(a.policies) || a.policies.length > MAX_POLICIES) bad("policies");
  if (!Array.isArray(a.tombstones) || a.tombstones.length > MAX_POLICIES) bad("tombstones");
  const seen = new Set<string>();
  for (const p of a.policies) {
    if (typeof p.publication !== "string" || p.publication.length === 0) bad("publication id");
    if (p.publication.length > 256) bad("publication id length");
    if (seen.has(p.publication)) bad(`duplicate policy ${p.publication}`);
    seen.add(p.publication);
    if (p.kind !== "vod" && p.kind !== "file" && p.kind !== "live") bad("kind");
    if (!(p.manifestHash instanceof Uint8Array) || p.manifestHash.length !== 32)
      bad("manifestHash");
    if (!isUint(p.size) || p.size < 1 || !isUint(p.chunkSize) || p.chunkSize < 1) bad("size");
    if (
      p.chunkCount !== undefined &&
      (!isUint(p.chunkCount) || p.chunkCount < Math.ceil(p.size / p.chunkSize))
    )
      bad("chunkCount");
    if (chunkCount(p) > MAX_CHUNKS_PER_PUBLICATION) bad("too many chunks");
    if (!isUint(p.minReplicas) || p.minReplicas < 1 || p.minReplicas > MAX_REPLICAS)
      bad("minReplicas");
    if (!isUint(p.maxExtraReplicas) || p.minReplicas + p.maxExtraReplicas > MAX_REPLICAS)
      bad("maxExtraReplicas");
    if (!isUint(p.recentUntil) || !isUint(p.priority)) bad("recentUntil/priority");
  }
  for (const t of a.tombstones) {
    if (typeof t !== "string" || t.length === 0 || t.length > 256) bad("tombstone id");
    if (seen.has(t)) bad(`publication ${t} both assigned and tombstoned`);
  }
}

export function signAssignment(
  body: Assignment,
  signer: { publicKey: Uint8Array; secretKey: Uint8Array },
): SignedAssignment {
  checkAssignmentShape(body);
  const sig = sign(ASSIGNMENT_DOMAIN, payload(body, signer.publicKey), signer.secretKey);
  return { v: PROTOCOL_VERSION, type: "assignment", body, signer: signer.publicKey, sig };
}

export function encodeAssignment(a: SignedAssignment): Uint8Array {
  return encode({ v: a.v, type: a.type, body: bodyCbor(a.body), signer: a.signer, sig: a.sig });
}

/** Content identifier used for deterministic conflict resolution between equal sequence numbers. */
export function assignmentId(a: SignedAssignment): string {
  return toHex(hash(encodeAssignment(a)));
}

type CborMap = { [k: string]: CborValue };
const isMap = (v: unknown): v is CborMap =>
  typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);

function decodePolicy(v: CborValue): PublicationPolicy {
  if (!isMap(v)) throw new AssignmentError("bad-encoding", "policy must be a map");
  return {
    publication: v.publication as string,
    kind: v.kind as PublicationKind,
    manifestHash: v.manifestHash as Uint8Array,
    size: v.size as number,
    chunkSize: v.chunkSize as number,
    ...(v.chunkCount !== undefined ? { chunkCount: v.chunkCount as number } : {}),
    minReplicas: v.minReplicas as number,
    maxExtraReplicas: v.maxExtraReplicas as number,
    recentUntil: v.recentUntil as number,
    priority: v.priority as number,
  };
}

/** Strict decoding; the result still needs `AssignmentBook.accept` before use. */
export function decodeAssignment(bytes: Uint8Array): SignedAssignment {
  let v: CborValue;
  try {
    v = decode(bytes);
  } catch (e) {
    throw new AssignmentError("bad-encoding", (e as Error).message);
  }
  if (!isMap(v)) throw new AssignmentError("bad-encoding", "assignment must be a map");
  if (v.v !== PROTOCOL_VERSION) throw new AssignmentError("bad-version", String(v.v));
  if (v.type !== "assignment") throw new AssignmentError("bad-type", String(v.type));
  const { body, signer, sig } = v;
  if (!(signer instanceof Uint8Array) || !(sig instanceof Uint8Array) || !isMap(body))
    throw new AssignmentError("bad-encoding", "bad signer/sig/body");
  if (!Array.isArray(body.policies) || !Array.isArray(body.tombstones))
    throw new AssignmentError("bad-encoding", "bad lists");
  const a: Assignment = {
    creator: body.creator as Uint8Array,
    seq: body.seq as number,
    issuedAt: body.issuedAt as number,
    expires: body.expires as number,
    policies: body.policies.map(decodePolicy),
    tombstones: body.tombstones as string[],
  };
  checkAssignmentShape(a);
  const out: SignedAssignment = { v: PROTOCOL_VERSION, type: "assignment", body: a, signer, sig };
  // Reject non-canonical variants (e.g. extra fields) so the content ID is unique.
  if (!equalBytes(encodeAssignment(out), bytes))
    throw new AssignmentError("bad-encoding", "non-canonical assignment");
  return out;
}

export type AcceptResult = "accepted" | "unchanged" | "conflict-replaced" | "conflict-kept";

export interface CurrentAssignment {
  assignment: Assignment;
  id: string;
  /** True once `expires` has passed: Agents keep operating on this last verified policy. */
  expired: boolean;
}

/**
 * Last verified assignment per creator. Expiry bounds when an assignment may be *introduced*
 * (so a captured old assignment cannot be replayed to a fresh Agent), but an accepted
 * assignment stays in force after expiry until superseded, because Agents must keep repairing
 * under the last verified policy while the Publisher is offline (spec section 7).
 */
export class AssignmentBook {
  private current = new Map<string, { a: SignedAssignment; id: string }>();
  private trusts = new Map<string, TrustStore>();

  /** Register the pinned trust store for an enrolled creator. */
  addCreator(trust: TrustStore): void {
    this.trusts.set(toHex(trust.root), trust);
  }

  removeCreator(creator: string): void {
    this.trusts.delete(creator);
    this.current.delete(creator);
  }

  creators(): string[] {
    return [...this.trusts.keys()];
  }

  accept(a: SignedAssignment, now: number): AcceptResult {
    if (a.v !== PROTOCOL_VERSION || a.type !== "assignment")
      throw new AssignmentError("bad-type", "not an assignment");
    checkAssignmentShape(a.body);
    const creator = toHex(a.body.creator);
    const trust = this.trusts.get(creator);
    if (!trust) throw new AssignmentError("wrong-creator", "creator not enrolled");
    if (!equalBytes(trust.root, a.body.creator))
      throw new AssignmentError("wrong-creator", "creator mismatch");
    let ok = false;
    try {
      ok = verify(ASSIGNMENT_DOMAIN, payload(a.body, a.signer), a.sig, a.signer);
    } catch {
      ok = false;
    }
    if (!ok) throw new AssignmentError("bad-signature", "assignment signature invalid");
    if (!trust.authorizes(a.signer, "server", ASSIGNMENT_SCOPE))
      throw new AssignmentError("unauthorized", "signer may not issue assignments");
    if (now < a.body.issuedAt) throw new AssignmentError("not-yet-valid", "issued in the future");
    if (now >= a.body.expires) throw new AssignmentError("expired", "assignment expired");

    const id = assignmentId(a);
    const cur = this.current.get(creator);
    if (cur) {
      if (a.body.seq < cur.a.body.seq)
        throw new AssignmentError("replay", `seq ${a.body.seq} < current ${cur.a.body.seq}`);
      if (a.body.seq === cur.a.body.seq) {
        if (id === cur.id) return "unchanged";
        // Equivocation by the server: every Agent converges on the lowest content ID.
        if (id < cur.id) {
          this.current.set(creator, { a, id });
          return "conflict-replaced";
        }
        return "conflict-kept";
      }
    }
    this.current.set(creator, { a, id });
    return "accepted";
  }

  get(creator: string, now: number): CurrentAssignment | undefined {
    const cur = this.current.get(creator);
    if (!cur) return undefined;
    return { assignment: cur.a.body, id: cur.id, expired: now >= cur.a.body.expires };
  }

  /** The signed object, so Agents can relay the policy to peers while the Publisher is offline. */
  signed(creator: string): SignedAssignment | undefined {
    return this.current.get(creator)?.a;
  }
}
