import { toHex } from "@teamshare/crypto";
import type { Manifest } from "@teamshare/protocol";
import type { ChunkStore } from "@teamshare/storage";

export interface ServerCopyReport {
  complete: boolean;
  chunks: number;
  missing: number[];
  verifiedAt: number;
}

/**
 * ADR-010/D-4 invariant: the server holds every chunk of the complete encoded publication.
 * `ChunkStore.get` re-hashes each file, so this verifies bytes on disk, not just index rows.
 * Chunks are fsynced and renamed atomically on write, so a verified copy is also durable.
 */
export async function verifyServerCopy(
  store: ChunkStore,
  creatorHex: string,
  m: Manifest,
  now: number,
): Promise<ServerCopyReport> {
  const missing: number[] = [];
  for (let i = 0; i < m.chunks.length; i++) {
    const bytes = await store.get(creatorHex, m.publication, toHex(m.chunks[i] as Uint8Array));
    if (!bytes) missing.push(i);
  }
  return { complete: missing.length === 0, chunks: m.chunks.length, missing, verifiedAt: now };
}
