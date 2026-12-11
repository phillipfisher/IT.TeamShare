import { open, readFile, readdir, stat } from "node:fs/promises";
import { join, posix, relative, sep } from "node:path";
import { AEAD_KEY_BYTES, aeadEncrypt, hash } from "@teamshare/crypto";
import {
  DEFAULT_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  MAX_FILES,
  checkPackagePath,
  chunkAad,
  chunksRootOf,
  type FileEntry,
  type Manifest,
  type PrepareOptions,
  type PreparedPublication,
} from "@teamshare/protocol";
import { MASTER_PLAYLIST } from "./encode.js";

const CONTENT_TYPES: Record<string, string> = {
  ".m3u8": "application/vnd.apple.mpegurl",
  ".mp4": "video/mp4",
  ".m4s": "video/iso.segment",
  ".m4a": "audio/mp4",
  ".ts": "video/mp2t",
  ".aac": "audio/aac",
  ".vtt": "text/vtt",
};

export function contentTypeFor(path: string): string {
  return CONTENT_TYPES[posix.extname(path).toLowerCase()] ?? "application/octet-stream";
}

const MAX_PLAYLIST_BYTES = 4 * 1024 * 1024;

/** URIs referenced by a playlist: plain lines plus URI="..." attributes (EXT-X-MAP, EXT-X-MEDIA). */
export function playlistReferences(text: string): string[] {
  const refs: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#")) {
      if (/^#EXT-X-KEY|^#EXT-X-SESSION-KEY/.test(line)) {
        throw new Error("playlists must not use HLS encryption; TeamShare seals chunks itself");
      }
      for (const m of line.matchAll(/URI="([^"]*)"/g)) refs.push(m[1] as string);
      continue;
    }
    refs.push(line);
  }
  return refs;
}

function resolveRef(fromPath: string, ref: string): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(ref) || ref.startsWith("/") || ref.startsWith("//")) {
    throw new Error(`absolute URI not allowed in package: ${ref}`);
  }
  if (ref.includes("?") || ref.includes("#") || ref.includes("\\")) {
    throw new Error(`unsupported URI in package: ${ref}`);
  }
  const resolved = posix.normalize(posix.join(posix.dirname(fromPath), ref));
  checkPackagePath(resolved);
  return resolved;
}

export interface HlsInventory {
  /** Package-relative paths in a deterministic order, master playlist first. */
  files: string[];
  master: string;
}

/**
 * Validates a (possibly pre-encoded) HLS directory: every reference is relative, stays inside the
 * directory, exists, and nothing unreferenced is included.
 */
export async function validateHlsDirectory(
  dir: string,
  master = MASTER_PLAYLIST,
): Promise<HlsInventory> {
  checkPackagePath(master);
  const seen = new Set<string>([master]);
  const queue = [master];
  while (queue.length) {
    const p = queue.shift() as string;
    const full = join(dir, ...p.split("/"));
    const st = await stat(full).catch(() => null);
    if (!st?.isFile()) throw new Error(`referenced file missing: ${p}`);
    if (!p.endsWith(".m3u8")) continue;
    if (st.size > MAX_PLAYLIST_BYTES) throw new Error(`playlist too large: ${p}`);
    const text = await readFile(full, "utf8");
    if (!text.startsWith("#EXTM3U")) throw new Error(`not an HLS playlist: ${p}`);
    for (const ref of playlistReferences(text)) {
      const r = resolveRef(p, ref);
      if (!seen.has(r)) {
        seen.add(r);
        queue.push(r);
      }
    }
  }
  const files = [master, ...[...seen].filter((f) => f !== master).sort()];
  return { files, master };
}

/** Receives each stored chunk (sealed for private content) as soon as it is produced. */
export type ChunkSink = (index: number, stored: Uint8Array, hash: Uint8Array) => Promise<void>;

/** A package file that is read from disk while packaging instead of being held in memory. */
export interface PackageSourceFile {
  path: string;
  contentType: string;
  /** Local filesystem path of the file's bytes. */
  source: string;
}

/**
 * Streaming equivalent of `preparePackage`: files are read one chunk at a time, sealed and hashed
 * with global chunk indexes, and handed to `sink` before the next chunk is read. Only one chunk
 * buffer plus the 32-byte chunk hashes are kept, so memory does not grow with the package size.
 * For the same inputs and keys the manifest and public chunk bytes are identical to
 * `preparePackage` (sealed chunks differ only by their random nonces).
 */
export async function packageFilesStreaming(
  files: PackageSourceFile[],
  opts: PrepareOptions,
  sink: ChunkSink,
): Promise<Manifest> {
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
  const keyEpoch = opts.keyEpoch ?? 0;
  const buf = new Uint8Array(chunkSize);
  const hashes: Uint8Array[] = [];
  const entries: FileEntry[] = [];
  let total = 0;
  for (const f of files) {
    const firstChunk = hashes.length;
    let size = 0;
    const fh = await open(f.source, "r");
    try {
      for (let i = 0; ; i++) {
        let filled = 0;
        while (filled < chunkSize) {
          const { bytesRead } = await fh.read(buf, filled, chunkSize - filled, null);
          if (bytesRead === 0) break;
          filled += bytesRead;
        }
        // An empty file still has one (empty) chunk; a file ending on a boundary has no extra one.
        if (filled === 0 && i > 0) break;
        const index = hashes.length;
        const plain = buf.subarray(0, filled);
        // Seal with global chunk indexes so a chunk cannot be moved between files.
        const stored = opts.key
          ? aeadEncrypt(opts.key, plain, chunkAad(opts.creator, opts.publication, index, keyEpoch))
          : plain.slice();
        const h = hash(stored);
        await sink(index, stored, h);
        hashes.push(h);
        size += filled;
        if (filled < chunkSize) break;
      }
    } finally {
      await fh.close();
    }
    entries.push({
      path: f.path,
      contentType: f.contentType,
      size,
      firstChunk,
      chunkCount: hashes.length - firstChunk,
    });
    total += size;
  }
  return {
    creator: opts.creator,
    publication: opts.publication,
    kind: opts.kind,
    metadata: opts.metadata ?? {},
    size: total,
    chunkSize,
    chunks: hashes,
    chunksRoot: chunksRootOf(hashes),
    encryption: opts.key ? { alg: "xchacha20poly1305-ietf", keyEpoch } : null,
    createdAt: opts.now,
    files: entries,
  };
}

/**
 * Packages a validated HLS directory with bounded memory, streaming every stored chunk to `sink`
 * (for example a chunk store) and returning the manifest body ready for signing.
 */
export async function packageHlsStreaming(
  dir: string,
  opts: PrepareOptions,
  sink: ChunkSink,
  master = MASTER_PLAYLIST,
): Promise<Manifest> {
  const inv = await validateHlsDirectory(dir, master);
  return packageFilesStreaming(
    inv.files.map((path) => ({
      path,
      contentType: contentTypeFor(path),
      source: join(dir, ...path.split("/")),
    })),
    { ...opts, metadata: { ...(opts.metadata ?? {}), master: inv.master } },
    sink,
  );
}

/**
 * In-memory convenience wrapper around `packageHlsStreaming` for small packages (tests, short
 * archives): every stored chunk is collected and returned. Use the streaming form for VOD.
 */
export async function packageHls(
  dir: string,
  opts: PrepareOptions,
  master = MASTER_PLAYLIST,
): Promise<PreparedPublication> {
  const chunkData: Uint8Array[] = [];
  const manifestBody = await packageHlsStreaming(
    dir,
    opts,
    async (_i, stored) => void chunkData.push(stored),
    master,
  );
  return { manifestBody, chunkData };
}

export async function listFilesRecursive(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const e of await readdir(dir, { withFileTypes: true, recursive: true })) {
    if (e.isFile()) out.push(relative(dir, join(e.parentPath, e.name)).split(sep).join("/"));
  }
  return out.sort();
}

/**
 * Chunks a single large file with bounded memory: one chunk is held at a time and handed to
 * `sink` (for example a chunk store) before the next is read.
 */
export async function packageLargeFile(
  path: string,
  opts: PrepareOptions & { contentType?: string; fileName?: string },
  sink: ChunkSink,
): Promise<Manifest> {
  const { contentType, fileName, ...prepare } = opts;
  return packageFilesStreaming(
    [
      {
        path: fileName ?? "file",
        contentType: contentType ?? "application/octet-stream",
        source: path,
      },
    ],
    prepare,
    sink,
  );
}
