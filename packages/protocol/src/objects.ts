import { equalBytes, hash, sign, verify } from "@teamshare/crypto";
import { decode, encode, type CborValue } from "./cbor.js";

export const PROTOCOL_VERSION = 1;
export const ZERO_HASH = new Uint8Array(32);

export type ObjectType = "delegation" | "revocation" | "manifest" | "catalog-entry";
export type Role = "server" | "desktop" | "live";

export interface Delegation {
  creator: Uint8Array;
  delegate: Uint8Array;
  role: Role;
  scopes: string[];
  epoch: number;
  notBefore: number;
  expires: number;
}

export interface Revocation {
  creator: Uint8Array;
  delegate: Uint8Array;
  at: number;
}

export interface Encryption {
  alg: "xchacha20poly1305-ietf";
  keyEpoch: number;
}

/** One logical file inside a multi-file publication; its chunks never share bytes with another file. */
export interface FileEntry {
  path: string;
  contentType: string;
  size: number;
  firstChunk: number;
  chunkCount: number;
}

export interface Manifest {
  creator: Uint8Array;
  publication: string;
  kind: "vod" | "file" | "live";
  metadata: { [k: string]: CborValue };
  size: number;
  chunkSize: number;
  chunks: Uint8Array[];
  chunksRoot: Uint8Array;
  encryption: Encryption | null;
  createdAt: number;
  /** Present for multi-file publications (HLS packages, file bundles). */
  files?: FileEntry[];
}

export interface CatalogEntry {
  creator: Uint8Array;
  seq: number;
  prev: Uint8Array;
  op: "publish" | "tombstone";
  publication: string;
  manifestHash: Uint8Array | null;
  at: number;
}

export interface Signed<T> {
  v: number;
  type: ObjectType;
  body: T;
  signer: Uint8Array;
  sig: Uint8Array;
}

export const domainFor = (type: ObjectType): string => `teamshare/v${PROTOCOL_VERSION}/${type}`;

function signedPayload(type: ObjectType, body: unknown, signer: Uint8Array): Uint8Array {
  return encode({
    v: PROTOCOL_VERSION,
    type,
    body: body as CborValue,
    signer,
  });
}

export function signObject<T>(
  type: ObjectType,
  body: T,
  signer: { publicKey: Uint8Array; secretKey: Uint8Array },
): Signed<T> {
  const sig = sign(domainFor(type), signedPayload(type, body, signer.publicKey), signer.secretKey);
  return { v: PROTOCOL_VERSION, type, body, signer: signer.publicKey, sig };
}

export function verifySignature<T>(obj: Signed<T>): boolean {
  if (obj.v !== PROTOCOL_VERSION) return false;
  try {
    return verify(
      domainFor(obj.type),
      signedPayload(obj.type, obj.body, obj.signer),
      obj.sig,
      obj.signer,
    );
  } catch {
    return false;
  }
}

export function encodeSigned<T>(obj: Signed<T>): Uint8Array {
  return encode({
    v: obj.v,
    type: obj.type,
    body: obj.body as CborValue,
    signer: obj.signer,
    sig: obj.sig,
  });
}

export function decodeSigned<T>(bytes: Uint8Array, expected: ObjectType): Signed<T> {
  const v = decode(bytes);
  if (typeof v !== "object" || v === null || Array.isArray(v) || v instanceof Uint8Array) {
    throw new Error("signed object must be a map");
  }
  const { v: ver, type, body, signer, sig } = v as { [k: string]: CborValue };
  if (ver !== PROTOCOL_VERSION) throw new Error(`unsupported protocol version ${String(ver)}`);
  if (type !== expected) throw new Error(`expected ${expected}, got ${String(type)}`);
  if (!(signer instanceof Uint8Array) || !(sig instanceof Uint8Array))
    throw new Error("bad signer/sig");
  if (typeof body !== "object" || body === null) throw new Error("bad body");
  return { v: ver, type: expected, body: body as T, signer, sig };
}

/** Object ID: BLAKE2b-256 of the canonical encoding of the complete signed object. */
export function objectId<T>(obj: Signed<T>): Uint8Array {
  return hash(encodeSigned(obj));
}

export function chunksRootOf(chunks: Uint8Array[]): Uint8Array {
  const all = new Uint8Array(chunks.length * 32);
  chunks.forEach((c, i) => all.set(c, i * 32));
  return hash(all);
}

export const sameKey = equalBytes;
