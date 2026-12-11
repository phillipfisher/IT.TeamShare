import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { fromHex, hash, toHex, equalBytes, AEAD_KEY_BYTES } from "@teamshare/crypto";
import { decryptChunk, objectId, type Manifest } from "@teamshare/protocol";
import type { ChunkStore } from "@teamshare/storage";
import {
  checkMeta,
  verifyManifestForCommit,
  type CatalogWriter,
  type PublicationMeta,
  type PublicationRecord,
} from "./catalog.js";
import type { PublicationStatus } from "./cleanup.js";
import type { KeyStore } from "./keys.js";
import { verifyServerCopy } from "./servercopy.js";
import {
  ConflictError,
  InputError,
  RetryableError,
  fromB64,
  nowSec,
  toB64,
  type Clock,
} from "./util.js";

export interface PackageStatus {
  publication: string;
  manifestHash: string;
  chunkCount: number;
  missing: number[];
  committed: boolean;
  catalogSeq: number | null;
}

/** Request body of POST /api/packages. */
export interface BeginPackageRequest {
  manifest: string;
  meta: Omit<PublicationMeta, "origin">;
  /** Hex AEAD key for private publications (sent only over TLS to the server, never logged). */
  key?: string;
  keyEpoch?: number;
}

interface PkgRow {
  publication: string;
  manifestHash: string;
  manifest: Uint8Array;
  meta: string;
  owner: string;
}

/**
 * Receives desktop-prepared packages: chunk-level, hash-verified, idempotent PUTs that can resume
 * after any interruption, followed by a commit that requires the complete verified server copy.
 */
export class PackageReceiver {
  bytesReceived = 0;

  private constructor(
    private readonly db: DatabaseSync,
    private readonly catalog: CatalogWriter,
    private readonly store: ChunkStore,
    private readonly keys: KeyStore,
    private readonly clock: Clock,
  ) {}

  static async open(
    dir: string,
    catalog: CatalogWriter,
    store: ChunkStore,
    keys: KeyStore,
    clock: Clock = nowSec,
  ): Promise<PackageReceiver> {
    await mkdir(dir, { recursive: true });
    const db = new DatabaseSync(join(dir, "packages.sqlite"));
    db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS packages (publication TEXT PRIMARY KEY, manifestHash TEXT NOT NULL,
        manifest BLOB NOT NULL, meta TEXT NOT NULL, owner TEXT NOT NULL, createdAt INTEGER NOT NULL);`);
    return new PackageReceiver(db, catalog, store, keys, clock);
  }

  close(): void {
    this.db.close();
  }

  private row(publication: string): PkgRow | undefined {
    return this.db
      .prepare(
        "SELECT publication, manifestHash, manifest, meta, owner FROM packages WHERE publication=?",
      )
      .get(publication) as PkgRow | undefined;
  }

  private creatorHex(): string {
    return toHex(this.catalog.trust.root);
  }

  begin(req: BeginPackageRequest, owner: string): PackageStatus {
    const bytes = fromB64(req.manifest);
    const m = verifyManifestForCommit(bytes, this.catalog.trust);
    const meta = checkMeta({ ...req.meta, origin: "desktop" });
    const pub = m.body.publication;
    const mh = toHex(objectId(m));
    const rec = this.catalog.record(pub);
    if (rec) {
      if (rec.manifestHash !== mh) throw new ConflictError("publication id already used");
      return this.status(pub) as PackageStatus;
    }
    if (m.body.encryption) {
      if (typeof req.key !== "string" || !/^[0-9a-f]{64}$/.test(req.key))
        throw new InputError("private package requires a 32-byte hex key");
      if ((req.keyEpoch ?? 0) !== m.body.encryption.keyEpoch)
        throw new InputError("key epoch does not match manifest");
    } else if (req.key !== undefined) {
      throw new InputError("public package must not carry a key");
    }
    const existing = this.row(pub);
    if (existing && existing.manifestHash !== mh)
      throw new ConflictError("a different package for this publication is in progress");
    if (!existing) {
      this.db
        .prepare(
          "INSERT INTO packages (publication, manifestHash, manifest, meta, owner, createdAt) VALUES (?,?,?,?,?,?)",
        )
        .run(pub, mh, bytes, JSON.stringify(meta), owner, this.clock());
    }
    if (req.key) {
      const k = fromHex(req.key);
      if (k.length !== AEAD_KEY_BYTES) throw new InputError("bad key");
      this.keys.put(pub, k, m.body.encryption?.keyEpoch ?? 0);
    }
    return this.status(pub) as PackageStatus;
  }

  private manifestOf(row: PkgRow): Manifest {
    return verifyManifestForCommit(new Uint8Array(row.manifest), this.catalog.trust).body;
  }

  status(publication: string): PackageStatus | undefined {
    const rec = this.catalog.record(publication);
    const row = this.row(publication);
    if (!row) {
      if (!rec) return undefined;
      return {
        publication,
        manifestHash: rec.manifestHash,
        chunkCount: rec.chunkCount,
        missing: [],
        committed: rec.status === "active",
        catalogSeq: rec.committedSeq,
      };
    }
    const m = this.manifestOf(row);
    const c = this.creatorHex();
    const missing: number[] = [];
    m.chunks.forEach((h, i) => {
      if (!this.store.has(c, publication, toHex(h))) missing.push(i);
    });
    return {
      publication,
      manifestHash: row.manifestHash,
      chunkCount: m.chunks.length,
      missing,
      committed: rec?.status === "active" && rec.manifestHash === row.manifestHash,
      catalogSeq: rec?.committedSeq ?? null,
    };
  }

  /** Idempotent: re-sending a chunk that is already stored is a no-op. */
  async putChunk(publication: string, index: number, bytes: Uint8Array): Promise<void> {
    const row = this.row(publication);
    if (!row) throw new InputError("unknown package");
    const m = this.manifestOf(row);
    const expected = m.chunks[index];
    if (!Number.isSafeInteger(index) || !expected) throw new InputError("chunk index out of range");
    if (bytes.length > m.chunkSize + 64) throw new InputError("chunk too large");
    if (!equalBytes(hash(bytes), expected)) throw new InputError("chunk hash mismatch");
    await this.store.put(this.creatorHex(), publication, bytes);
    this.bytesReceived += bytes.length;
  }

  async commit(publication: string): Promise<PublicationRecord> {
    const row = this.row(publication);
    const rec = this.catalog.record(publication);
    if (rec && row && rec.manifestHash === row.manifestHash) return rec;
    if (!row) throw new InputError("unknown package");
    const bytes = new Uint8Array(row.manifest);
    const m = this.manifestOf(row);
    const report = await verifyServerCopy(this.store, this.creatorHex(), m, this.clock());
    if (!report.complete)
      throw new ConflictError(`server copy incomplete: ${report.missing.length} chunks missing`);
    if (m.encryption) {
      const k = this.keys.get(publication);
      if (!k) throw new ConflictError("missing key for private package");
      const c0 = await this.store.get(
        this.creatorHex(),
        publication,
        toHex(m.chunks[0] as Uint8Array),
      );
      try {
        decryptChunk(m, 0, c0 as Uint8Array, k.key);
      } catch {
        throw new InputError("supplied key does not decrypt the package");
      }
    }
    const meta = JSON.parse(row.meta) as PublicationMeta;
    const out = this.catalog.publish(bytes, meta);
    this.db.prepare("DELETE FROM packages WHERE publication=?").run(publication);
    return out;
  }
}

// ---------------------------------------------------------------- desktop-side client

export interface ServerClient {
  baseUrl: string;
  /** Returns a CMS-issued bearer credential (see pkce.ts). */
  token: () => Promise<string>;
  timeoutMs?: number;
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

async function call(
  c: ServerClient,
  method: string,
  path: string,
  body?: Uint8Array | object,
  signal?: AbortSignal,
): Promise<Response> {
  const headers: Record<string, string> = { authorization: `Bearer ${await c.token()}` };
  let payload: BodyInit | undefined;
  if (body instanceof Uint8Array) {
    headers["content-type"] = "application/octet-stream";
    payload = body as unknown as BodyInit;
  } else if (body !== undefined) {
    headers["content-type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const timeout = AbortSignal.timeout(c.timeoutMs ?? 30_000);
  let res: Response;
  try {
    res = await fetch(new URL(path, c.baseUrl), {
      method,
      headers,
      ...(payload !== undefined ? { body: payload } : {}),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new RetryableError(`server unreachable: ${(e as Error).message}`);
  }
  if (res.status >= 500 || res.status === 429)
    throw new RetryableError(`server error ${res.status}`);
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new HttpError(res.status, `server rejected ${method} ${path}: ${res.status} ${text}`);
  }
  return res;
}

export interface UploadOptions {
  manifestBytes: Uint8Array;
  publication: string;
  meta: Omit<PublicationMeta, "origin">;
  key?: { key: Uint8Array; epoch: number };
  readChunk: (index: number) => Promise<Uint8Array>;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
  /** Per-chunk retry attempts before the whole upload is reported as retryable. */
  retries?: number;
}

/**
 * Resumable desktop-to-server transfer. Asks the server which chunks are missing, PUTs only
 * those (each verified by the server), then commits. Safe to re-run after any interruption.
 */
export async function uploadPackage(
  c: ServerClient,
  o: UploadOptions,
): Promise<{ catalogSeq: number; manifestHash: string; uploaded: number }> {
  const req: BeginPackageRequest = {
    manifest: toB64(o.manifestBytes),
    meta: o.meta,
    ...(o.key ? { key: toHex(o.key.key), keyEpoch: o.key.epoch } : {}),
  };
  const st = (await (
    await call(c, "POST", "/api/packages", req, o.signal)
  ).json()) as PackageStatus;
  let uploaded = 0;
  const total = st.chunkCount;
  if (!st.committed) {
    let done = total - st.missing.length;
    for (const i of st.missing) {
      const bytes = await o.readChunk(i);
      for (let attempt = 0; ; attempt++) {
        try {
          await call(c, "PUT", `/api/packages/${o.publication}/chunks/${i}`, bytes, o.signal);
          break;
        } catch (e) {
          if (!(e instanceof RetryableError) || attempt >= (o.retries ?? 2)) throw e;
          await new Promise((r) => setTimeout(r, 200 * 2 ** attempt));
        }
      }
      uploaded++;
      o.onProgress?.(++done, total);
    }
  }
  const rec = (await (
    await call(c, "POST", `/api/packages/${o.publication}/commit`, {}, o.signal)
  ).json()) as PublicationRecord;
  return { catalogSeq: rec.committedSeq, manifestHash: rec.manifestHash, uploaded };
}

/** Fetches the server's view used by the desktop cleanup gate; null if unreachable. */
export async function fetchPublicationStatus(
  c: ServerClient,
  publication: string,
): Promise<PublicationStatus | null> {
  try {
    const res = await call(c, "GET", `/api/publications/${publication}/status`);
    return (await res.json()) as PublicationStatus;
  } catch (e) {
    if (e instanceof RetryableError) return null;
    if (e instanceof HttpError && e.status === 404) return null;
    throw e;
  }
}
