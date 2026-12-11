import { equalBytes, hash, sign, verify } from "@teamshare/crypto";
import { decode, encode, type CborValue } from "./cbor.js";

export const PROTOCOL_VERSION = 1;
export const ZERO_HASH = new Uint8Array(32);

export type ObjectType =
  "delegation" | "revocation" | "manifest" | "catalog-entry" | "catalog-checkpoint" | "live-entry";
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

/**
 * Snapshot of the catalog state at `seq`, signed by a key currently delegated to write the
 * catalog. Replicas bootstrap from it instead of replaying history, which may be signed by
 * delegations that have since expired or been revoked, or reference tombstoned manifests.
 */
export interface CatalogCheckpoint {
  creator: Uint8Array;
  seq: number;
  /** objectId of catalog entry `seq` (ZERO_HASH when seq = 0). */
  head: Uint8Array;
  at: number;
  /** Active publications and the manifest hash committed for each. */
  publications: { publication: string; manifestHash: Uint8Array }[];
  tombstones: string[];
}

export const MAX_CHECKPOINT_PUBLICATIONS = 100_000;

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

/*
 * Live streams (ADR-008): an append-only log of individually signed entries. Every entry carries
 * the stream id and a strictly increasing log sequence number; integers only (milliseconds).
 */

export type LiveOp = "start" | "init" | "segment" | "window" | "policy" | "end";

export interface LiveRendition {
  name: string;
  width: number;
  height: number;
  /** Peak bits per second (video + audio) for HLS BANDWIDTH and capacity planning. */
  bandwidth: number;
}

export interface LiveEntry {
  creator: Uint8Array;
  stream: string;
  seq: number;
  op: LiveOp;
  /** Wall-clock milliseconds when the entry was appended. */
  at: number;
  /** start: rendition ladder, nominal segment length and encryption. */
  renditions?: LiveRendition[];
  segmentMs?: number;
  encryption?: Encryption | null;
  /** init and segment: rendition name, BLAKE2b-256 of the stored bytes and their size. */
  rendition?: string;
  hash?: Uint8Array;
  size?: number;
  /** segment: media sequence (aligned across renditions), timing and delivery deadline. */
  index?: number;
  durationMs?: number;
  discontinuity?: boolean;
  /** Program date time of the first frame (ms). */
  pdt?: number;
  /** After this wall-clock ms the segment is no longer useful at the live edge; drop push work. */
  deadline?: number;
  /** Hash of the init segment this segment depends on. */
  init?: Uint8Array;
  /** window: oldest retained media sequence after oldest-first eviction. */
  firstIndex?: number;
  /** policy: renditions currently offered (top renditions dropped first) and viewer admission. */
  allowed?: string[];
  admitting?: boolean;
  /** end: why the stream ended, its last media sequence and how long temporary data is kept. */
  reason?: "stopped" | "timeout" | "error";
  lastIndex?: number;
  retainUntil?: number;
}

const LIVE_FIELDS: Record<LiveOp, string[]> = {
  start: ["renditions", "segmentMs", "encryption"],
  init: ["rendition", "hash", "size"],
  segment: [
    "rendition",
    "hash",
    "size",
    "index",
    "durationMs",
    "discontinuity",
    "pdt",
    "deadline",
    "init",
  ],
  window: ["firstIndex"],
  policy: ["allowed", "admitting"],
  end: ["reason", "lastIndex", "retainUntil"],
};
const LIVE_COMMON = ["creator", "stream", "seq", "op", "at"];
const NAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
const STREAM_RE = /^[A-Za-z0-9._-]{1,128}$/;
export const MAX_LIVE_RENDITIONS = 8;
export const MAX_LIVE_OBJECT = 64 * 1024 * 1024;

const isUint = (x: unknown): x is number =>
  typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isHash = (x: unknown): x is Uint8Array => x instanceof Uint8Array && x.length === 32;

/** Self-consistency of one live log entry; exact field set per op so encodings stay canonical. */
export function checkLiveEntryShape(e: LiveEntry): void {
  const fields = LIVE_FIELDS[e.op];
  if (!fields) throw new Error("unknown live op");
  const allowed = new Set([...LIVE_COMMON, ...fields]);
  for (const k of Object.keys(e)) {
    if (!allowed.has(k)) throw new Error(`unexpected field ${k} for ${e.op}`);
  }
  for (const k of [...LIVE_COMMON, ...fields]) {
    if ((e as unknown as Record<string, unknown>)[k] === undefined) {
      throw new Error(`missing field ${k} for ${e.op}`);
    }
  }
  if (!(e.creator instanceof Uint8Array) || e.creator.length !== 32) throw new Error("bad creator");
  if (typeof e.stream !== "string" || !STREAM_RE.test(e.stream)) throw new Error("bad stream id");
  if (!isUint(e.seq) || e.seq < 1) throw new Error("bad seq");
  if (!isUint(e.at)) throw new Error("bad timestamp");
  switch (e.op) {
    case "start": {
      const r = e.renditions as LiveRendition[];
      if (!Array.isArray(r) || r.length === 0 || r.length > MAX_LIVE_RENDITIONS) {
        throw new Error("bad renditions");
      }
      const names = new Set<string>();
      for (const x of r) {
        if (typeof x !== "object" || x === null || Object.keys(x).length !== 4) {
          throw new Error("bad rendition");
        }
        if (!NAME_RE.test(x.name) || names.has(x.name)) throw new Error("bad rendition name");
        names.add(x.name);
        if (!isUint(x.width) || !isUint(x.height) || !isUint(x.bandwidth) || x.bandwidth === 0) {
          throw new Error("bad rendition");
        }
      }
      if (e.seq !== 1) throw new Error("start must be the first entry");
      if (!isUint(e.segmentMs) || e.segmentMs < 100) throw new Error("bad segment length");
      if (e.encryption !== null) {
        const enc = e.encryption as Encryption;
        if (enc.alg !== "xchacha20poly1305-ietf" || !isUint(enc.keyEpoch)) {
          throw new Error("bad encryption");
        }
      }
      break;
    }
    case "init":
    case "segment":
      if (typeof e.rendition !== "string" || !NAME_RE.test(e.rendition)) {
        throw new Error("bad rendition name");
      }
      if (!isHash(e.hash)) throw new Error("bad hash");
      if (!isUint(e.size) || e.size === 0 || e.size > MAX_LIVE_OBJECT) throw new Error("bad size");
      if (e.op === "segment") {
        if (!isUint(e.index)) throw new Error("bad index");
        if (!isUint(e.durationMs) || e.durationMs === 0) throw new Error("bad duration");
        if (typeof e.discontinuity !== "boolean") throw new Error("bad discontinuity");
        if (!isUint(e.pdt) || !isUint(e.deadline)) throw new Error("bad timing");
        if (!isHash(e.init)) throw new Error("bad init reference");
      }
      break;
    case "window":
      if (!isUint(e.firstIndex)) throw new Error("bad window");
      break;
    case "policy":
      if (!Array.isArray(e.allowed) || e.allowed.length === 0) throw new Error("bad policy");
      if (e.allowed.some((n) => typeof n !== "string" || !NAME_RE.test(n))) {
        throw new Error("bad policy rendition");
      }
      if (typeof e.admitting !== "boolean") throw new Error("bad policy");
      break;
    case "end":
      if (e.reason !== "stopped" && e.reason !== "timeout" && e.reason !== "error") {
        throw new Error("bad end reason");
      }
      if (!isUint(e.lastIndex) || !isUint(e.retainUntil)) throw new Error("bad end");
      break;
  }
}

/** Delegation scopes that may sign a stream's log: "live" (any stream) or "live:<stream>". */
export const liveScopes = (stream: string): string[] => ["live", `live:${stream}`];

/**
 * Content-independent lookup id for a live log slot. `seq` 0 is the mutable head pointer; bytes
 * served for a slot are trusted only after signature verification, never by this id.
 */
export function liveSlotId(creator: Uint8Array, stream: string, seq: number): Uint8Array {
  return hash(encode({ d: "teamshare/v1/live-slot", creator, stream, seq }));
}

/** AEAD associated data for a private live object; init segments use index 0 and kind "init". */
export function liveAad(
  creator: Uint8Array,
  stream: string,
  kind: "init" | "segment",
  rendition: string,
  index: number,
  keyEpoch: number,
): Uint8Array {
  return encode({ creator, stream, kind, rendition, index, keyEpoch });
}
