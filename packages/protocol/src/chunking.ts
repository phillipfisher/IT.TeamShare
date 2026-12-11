import { AEAD_KEY_BYTES, aeadDecrypt, aeadEncrypt, equalBytes, hash } from "@teamshare/crypto";
import { encode } from "./cbor.js";
import { chunksRootOf, type Encryption, type FileEntry, type Manifest } from "./objects.js";

export const MAX_CHUNK_SIZE = 4 * 1024 * 1024;
export const DEFAULT_CHUNK_SIZE = 1024 * 1024;

export interface PreparedPublication {
  manifestBody: Manifest;
  /** Chunk bytes as stored/served: plaintext for public content, sealed for private content. */
  chunkData: Uint8Array[];
}

/** Associated data binding each chunk to its creator, publication, index and key epoch. */
export function chunkAad(
  creator: Uint8Array,
  publication: string,
  index: number,
  keyEpoch: number,
): Uint8Array {
  return encode({ creator, publication, index, keyEpoch });
}

export interface PrepareOptions {
  creator: Uint8Array;
  publication: string;
  kind: Manifest["kind"];
  metadata?: Manifest["metadata"];
  chunkSize?: number;
  /** When set, content is encrypted per chunk before it enters the swarm. */
  key?: Uint8Array;
  keyEpoch?: number;
  now: number;
}

export function preparePublication(data: Uint8Array, opts: PrepareOptions): PreparedPublication {
  const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK_SIZE;
  if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) throw new Error("chunk size out of bounds");
  if (opts.key && opts.key.length !== AEAD_KEY_BYTES) throw new Error("bad key length");
  const keyEpoch = opts.keyEpoch ?? 0;
  const chunkData: Uint8Array[] = [];
  const hashes: Uint8Array[] = [];
  const count = Math.max(1, Math.ceil(data.length / chunkSize));
  for (let i = 0; i < count; i++) {
    const plain = data.subarray(i * chunkSize, (i + 1) * chunkSize);
    const stored = opts.key
      ? aeadEncrypt(opts.key, plain, chunkAad(opts.creator, opts.publication, i, keyEpoch))
      : plain.slice();
    chunkData.push(stored);
    hashes.push(hash(stored));
  }
  const encryption: Encryption | null = opts.key
    ? { alg: "xchacha20poly1305-ietf", keyEpoch }
    : null;
  return {
    chunkData,
    manifestBody: {
      creator: opts.creator,
      publication: opts.publication,
      kind: opts.kind,
      metadata: opts.metadata ?? {},
      size: data.length,
      chunkSize,
      chunks: hashes,
      chunksRoot: chunksRootOf(hashes),
      encryption,
      createdAt: opts.now,
    },
  };
}

export interface PackageFile {
  path: string;
  contentType: string;
  bytes: Uint8Array;
}

const PATH_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;
export const MAX_FILES = 100_000;

/** Package paths are relative, normalized and cannot escape the publication root. */
export function checkPackagePath(path: string): void {
  if (path.length === 0 || path.length > 512 || !PATH_RE.test(path)) {
    throw new Error(`invalid package path: ${JSON.stringify(path)}`);
  }
  if (path.split("/").some((seg) => seg === "." || seg === "..")) {
    throw new Error(`invalid package path: ${JSON.stringify(path)}`);
  }
}

const chunkCountFor = (size: number, chunkSize: number): number =>
  Math.max(1, Math.ceil(size / chunkSize));

/** Multi-file publication: every file is chunked independently so it can be fetched on its own. */
export function preparePackage(files: PackageFile[], opts: PrepareOptions): PreparedPublication {
  const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK_SIZE;
  if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) throw new Error("chunk size out of bounds");
  if (opts.key && opts.key.length !== AEAD_KEY_BYTES) throw new Error("bad key length");
  if (files.length === 0 || files.length > MAX_FILES) throw new Error("bad file count");
  const seen = new Set<string>();
  for (const f of files) {
    checkPackagePath(f.path);
    if (seen.has(f.path)) throw new Error(`duplicate package path: ${f.path}`);
    seen.add(f.path);
  }
  const chunkData: Uint8Array[] = [];
  const hashes: Uint8Array[] = [];
  const entries: FileEntry[] = [];
  let size = 0;
  for (const f of files) {
    const firstChunk = chunkData.length;
    // Re-seal with global chunk indexes so a chunk cannot be moved between files.
    const n = chunkCountFor(f.bytes.length, chunkSize);
    for (let i = 0; i < n; i++) {
      const plain = f.bytes.subarray(i * chunkSize, (i + 1) * chunkSize);
      const stored = opts.key
        ? aeadEncrypt(
            opts.key,
            plain,
            chunkAad(opts.creator, opts.publication, firstChunk + i, opts.keyEpoch ?? 0),
          )
        : plain.slice();
      chunkData.push(stored);
      hashes.push(hash(stored));
    }
    entries.push({
      path: f.path,
      contentType: f.contentType,
      size: f.bytes.length,
      firstChunk,
      chunkCount: n,
    });
    size += f.bytes.length;
  }
  return {
    chunkData,
    manifestBody: {
      creator: opts.creator,
      publication: opts.publication,
      kind: opts.kind,
      metadata: opts.metadata ?? {},
      size,
      chunkSize,
      chunks: hashes,
      chunksRoot: chunksRootOf(hashes),
      encryption: opts.key ? { alg: "xchacha20poly1305-ietf", keyEpoch: opts.keyEpoch ?? 0 } : null,
      createdAt: opts.now,
      files: entries,
    },
  };
}

/** Self-consistency checks that do not need any trust state. */
export function checkManifestShape(m: Manifest): void {
  if (m.chunkSize <= 0 || m.chunkSize > MAX_CHUNK_SIZE) throw new Error("chunk size out of bounds");
  if (m.chunks.length === 0) throw new Error("manifest has no chunks");
  if (!equalBytes(m.chunksRoot, chunksRootOf(m.chunks))) throw new Error("chunksRoot mismatch");
  if (m.chunks.some((c) => c.length !== 32)) throw new Error("bad chunk hash length");
  if (m.size < 0) throw new Error("negative size");
  if (!m.files) {
    if (m.chunks.length !== chunkCountFor(m.size, m.chunkSize)) {
      throw new Error("size inconsistent with chunk count");
    }
    return;
  }
  if (m.files.length === 0 || m.files.length > MAX_FILES) throw new Error("bad file count");
  const seen = new Set<string>();
  let next = 0;
  let total = 0;
  for (const f of m.files) {
    checkPackagePath(f.path);
    if (seen.has(f.path)) throw new Error(`duplicate package path: ${f.path}`);
    seen.add(f.path);
    if (f.firstChunk !== next) throw new Error("file chunk ranges are not contiguous");
    if (f.size < 0 || f.chunkCount !== chunkCountFor(f.size, m.chunkSize)) {
      throw new Error("file size inconsistent with chunk count");
    }
    next += f.chunkCount;
    total += f.size;
  }
  if (next !== m.chunks.length) throw new Error("file chunks do not cover manifest");
  if (total !== m.size) throw new Error("file sizes do not sum to manifest size");
}

export function findFile(m: Manifest, path: string): FileEntry {
  const f = m.files?.find((x) => x.path === path);
  if (!f) throw new Error(`no such file: ${path}`);
  return f;
}

/** Verifies (and for private content decrypts) the chunks of a single file in a package. */
export function assembleFile(
  m: Manifest,
  path: string,
  chunks: Uint8Array[],
  key?: Uint8Array,
): Uint8Array {
  const f = findFile(m, path);
  if (chunks.length !== f.chunkCount) throw new Error("wrong chunk count");
  const out = new Uint8Array(f.size);
  let off = 0;
  chunks.forEach((c, j) => {
    const i = f.firstChunk + j;
    if (!verifyChunk(m, i, c)) throw new Error(`chunk ${i} failed hash verification`);
    let p = c;
    if (m.encryption) {
      if (!key) throw new Error("key required");
      p = decryptChunk(m, i, c, key);
    }
    if (off + p.length > out.length) throw new Error("assembled size exceeds file size");
    out.set(p, off);
    off += p.length;
  });
  if (off !== f.size) throw new Error("assembled size mismatch");
  return out;
}

/** Every referenced byte must hash to the manifest entry before it is used. */
export function verifyChunk(m: Manifest, index: number, bytes: Uint8Array): boolean {
  const expected = m.chunks[index];
  return expected !== undefined && equalBytes(hash(bytes), expected);
}

export function decryptChunk(
  m: Manifest,
  index: number,
  stored: Uint8Array,
  key: Uint8Array,
): Uint8Array {
  if (!m.encryption) throw new Error("publication is not encrypted");
  if (!verifyChunk(m, index, stored)) throw new Error("chunk failed hash verification");
  return aeadDecrypt(key, stored, chunkAad(m.creator, m.publication, index, m.encryption.keyEpoch));
}

export function assemble(m: Manifest, chunks: Uint8Array[], key?: Uint8Array): Uint8Array {
  if (chunks.length !== m.chunks.length) throw new Error("wrong chunk count");
  const parts = chunks.map((c, i) => {
    if (!verifyChunk(m, i, c)) throw new Error(`chunk ${i} failed hash verification`);
    if (m.encryption) {
      if (!key) throw new Error("key required");
      return decryptChunk(m, i, c, key);
    }
    return c;
  });
  const out = new Uint8Array(m.size);
  let off = 0;
  for (const p of parts) {
    if (off + p.length > out.length) throw new Error("assembled size exceeds manifest size");
    out.set(p, off);
    off += p.length;
  }
  if (off !== m.size) throw new Error("assembled size mismatch");
  return out;
}
