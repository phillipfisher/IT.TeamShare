import { decode, encode, type CborValue } from "@teamshare/cbor";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";

/** Browser-side mirror of @teamshare/protocol verification; must stay byte-for-byte compatible. */
export const PROTOCOL_VERSION = 1;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;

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
  encryption: { alg: "xchacha20poly1305-ietf"; keyEpoch: number } | null;
  createdAt: number;
  files?: FileEntry[];
}

export interface Delegation {
  creator: Uint8Array;
  delegate: Uint8Array;
  role: "server" | "desktop" | "live";
  scopes: string[];
  epoch: number;
  notBefore: number;
  expires: number;
}

export interface Signed<T> {
  v: number;
  type: string;
  body: T;
  signer: Uint8Array;
  sig: Uint8Array;
}

export const hash32 = (b: Uint8Array): Uint8Array => blake2b(b, { dkLen: 32 });

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
}

const te = new TextEncoder();

function domainMessage(domain: string, message: Uint8Array): Uint8Array {
  const d = te.encode(domain);
  const out = new Uint8Array(1 + d.length + message.length);
  out[0] = d.length;
  out.set(d, 1);
  out.set(message, 1 + d.length);
  return out;
}

export function decodeSigned<T>(bytes: Uint8Array, expected: string): Signed<T> {
  const v = decode(bytes);
  if (typeof v !== "object" || v === null || Array.isArray(v) || v instanceof Uint8Array) {
    throw new Error("signed object must be a map");
  }
  const { v: ver, type, body, signer, sig } = v as { [k: string]: CborValue };
  if (ver !== PROTOCOL_VERSION) throw new Error(`unsupported protocol version ${String(ver)}`);
  if (type !== expected) throw new Error(`expected ${expected}, got ${String(type)}`);
  if (!(signer instanceof Uint8Array) || !(sig instanceof Uint8Array))
    throw new Error("bad signer");
  if (typeof body !== "object" || body === null) throw new Error("bad body");
  return { v: ver, type, body: body as T, signer, sig };
}

export function verifySigned(obj: Signed<unknown>): boolean {
  if (obj.sig.length !== 64 || obj.signer.length !== 32) return false;
  const payload = encode({
    v: obj.v,
    type: obj.type,
    body: obj.body as CborValue,
    signer: obj.signer,
  });
  try {
    return ed25519.verify(
      obj.sig,
      domainMessage(`teamshare/v${PROTOCOL_VERSION}/${obj.type}`, payload),
      obj.signer,
      { zip215: false },
    );
  } catch {
    return false;
  }
}

export interface TrustBundle {
  /** Pinned creator root key (from the embed configuration or CMS). */
  root: Uint8Array;
  /** Encoded signed delegations and revocations from the creator. */
  delegations?: Uint8Array[];
  revocations?: Uint8Array[];
  now?: number;
}

const PATH_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

function checkShape(m: Manifest): void {
  if (!(m.chunkSize > 0 && m.chunkSize <= 4 * 1024 * 1024)) throw new Error("bad chunk size");
  if (!Array.isArray(m.chunks) || m.chunks.length === 0) throw new Error("no chunks");
  if (m.chunks.some((c) => !(c instanceof Uint8Array) || c.length !== 32)) {
    throw new Error("bad chunk hash");
  }
  const all = new Uint8Array(m.chunks.length * 32);
  m.chunks.forEach((c, i) => all.set(c, i * 32));
  if (!equalBytes(hash32(all), m.chunksRoot)) throw new Error("chunksRoot mismatch");
  const count = (size: number): number => Math.max(1, Math.ceil(size / m.chunkSize));
  if (!m.files) {
    if (m.chunks.length !== count(m.size)) throw new Error("size inconsistent with chunk count");
    return;
  }
  let next = 0;
  let total = 0;
  const seen = new Set<string>();
  for (const f of m.files) {
    if (!PATH_RE.test(f.path) || f.path.split("/").some((s) => s === "." || s === "..")) {
      throw new Error("bad file path");
    }
    if (seen.has(f.path)) throw new Error("duplicate file path");
    seen.add(f.path);
    if (f.firstChunk !== next || f.chunkCount !== count(f.size)) throw new Error("bad file table");
    next += f.chunkCount;
    total += f.size;
  }
  if (next !== m.chunks.length || total !== m.size) throw new Error("bad file table");
}

/**
 * Verifies a signed manifest against a pinned creator root: signature, delegation (role and
 * "publish" scope, validity window), revocation and self-consistency. Throws on any failure.
 */
export function verifyManifest(bytes: Uint8Array, trust: TrustBundle): Manifest {
  const now = trust.now ?? Math.floor(Date.now() / 1000);
  const revoked = new Set<string>();
  for (const r of trust.revocations ?? []) {
    const s = decodeSigned<{ creator: Uint8Array; delegate: Uint8Array }>(r, "revocation");
    if (!equalBytes(s.signer, trust.root) || !verifySigned(s)) throw new Error("bad revocation");
    revoked.add(toHexLocal(s.body.delegate));
  }
  const m = decodeSigned<Manifest>(bytes, "manifest");
  if (!verifySigned(m)) throw new Error("manifest signature invalid");
  if (!equalBytes(m.body.creator, trust.root)) throw new Error("manifest creator mismatch");
  if (!equalBytes(m.signer, trust.root)) {
    if (revoked.has(toHexLocal(m.signer))) throw new Error("manifest signer revoked");
    const ok = (trust.delegations ?? []).some((raw) => {
      const d = decodeSigned<Delegation>(raw, "delegation");
      return (
        equalBytes(d.signer, trust.root) &&
        verifySigned(d) &&
        equalBytes(d.body.creator, trust.root) &&
        equalBytes(d.body.delegate, m.signer) &&
        (d.body.role === "server" || d.body.role === "desktop" || d.body.role === "live") &&
        d.body.scopes.includes("publish") &&
        now >= d.body.notBefore &&
        now < d.body.expires
      );
    });
    if (!ok) throw new Error("manifest signer is not delegated to publish");
  }
  checkShape(m.body);
  return m.body;
}

const toHexLocal = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export function chunkAad(m: Manifest, index: number): Uint8Array {
  return encode({
    creator: m.creator,
    publication: m.publication,
    index,
    keyEpoch: m.encryption?.keyEpoch ?? 0,
  });
}

/** Decrypts one stored chunk (nonce || ciphertext || tag). The caller must have hash-verified it. */
export function decryptChunk(
  m: Manifest,
  index: number,
  stored: Uint8Array,
  key: Uint8Array,
): Uint8Array {
  if (!m.encryption) return stored;
  if (key.length !== 32) throw new Error("bad key length");
  if (stored.length < NONCE_BYTES + TAG_BYTES) throw new Error("ciphertext too short");
  try {
    return xchacha20poly1305(key, stored.subarray(0, NONCE_BYTES), chunkAad(m, index)).decrypt(
      stored.subarray(NONCE_BYTES),
    );
  } catch {
    throw new Error("decryption failed");
  }
}

export function findFile(m: Manifest, path: string): FileEntry {
  const f = m.files?.find((x) => x.path === path);
  if (!f) throw new Error(`no such file in publication: ${path}`);
  return f;
}

/** Expected plaintext length of chunk `j` of a file. */
export function plainChunkLength(m: Manifest, f: FileEntry, j: number): number {
  return Math.max(0, Math.min(m.chunkSize, f.size - j * m.chunkSize));
}
