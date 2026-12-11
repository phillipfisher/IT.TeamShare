import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import {
  AEAD_KEY_BYTES,
  aeadDecrypt,
  aeadEncrypt,
  fromHex,
  randomBytes,
  toHex,
} from "@teamshare/crypto";
import type { AccessPolicy, PublicationRecord } from "./catalog.js";
import { isReleased } from "./schedule.js";

const enc = new TextEncoder();

/**
 * Per-publication AEAD keys. With a key-encryption key (KEK, e.g. from a Docker secret) the keys
 * are sealed at rest and bound to their publication id; without one they are stored in plaintext
 * in the data volume (documented risk).
 */
export class KeyStore {
  private constructor(
    private readonly db: DatabaseSync,
    private readonly kek: Uint8Array | null,
  ) {}

  static async open(dir: string, kek?: Uint8Array): Promise<KeyStore> {
    if (kek && kek.length !== AEAD_KEY_BYTES) throw new Error("KEK must be 32 bytes");
    await mkdir(dir, { recursive: true });
    const db = new DatabaseSync(join(dir, "keys.sqlite"));
    db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS keys (publication TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
        sealed INTEGER NOT NULL, bytes BLOB NOT NULL);`);
    return new KeyStore(db, kek ?? null);
  }

  close(): void {
    this.db.close();
  }

  private aad = (publication: string): Uint8Array => enc.encode(`teamshare/key/${publication}`);

  /** Returns the existing key or creates one; stable across job restarts. */
  getOrCreate(publication: string, epoch = 0): { key: Uint8Array; epoch: number } {
    const cur = this.get(publication);
    if (cur) return cur;
    const key = randomBytes(AEAD_KEY_BYTES);
    this.put(publication, key, epoch);
    return { key, epoch };
  }

  put(publication: string, key: Uint8Array, epoch: number): void {
    if (key.length !== AEAD_KEY_BYTES) throw new Error("bad key length");
    const bytes = this.kek ? aeadEncrypt(this.kek, key, this.aad(publication)) : key;
    this.db
      .prepare("INSERT OR REPLACE INTO keys (publication, epoch, sealed, bytes) VALUES (?,?,?,?)")
      .run(publication, epoch, this.kek ? 1 : 0, bytes);
  }

  get(publication: string): { key: Uint8Array; epoch: number } | undefined {
    const row = this.db
      .prepare("SELECT epoch, sealed, bytes FROM keys WHERE publication=?")
      .get(publication) as { epoch: number; sealed: number; bytes: Uint8Array } | undefined;
    if (!row) return undefined;
    const raw = new Uint8Array(row.bytes);
    if (row.sealed) {
      if (!this.kek) throw new Error("key store is sealed but no KEK configured");
      return { key: aeadDecrypt(this.kek, raw, this.aad(publication)), epoch: Number(row.epoch) };
    }
    return { key: raw, epoch: Number(row.epoch) };
  }

  delete(publication: string): void {
    this.db.prepare("DELETE FROM keys WHERE publication=?").run(publication);
  }
}

/** The subset of the authenticated viewer that entitlement decisions use. */
export interface Viewer {
  roles: string[];
  subscriptionLevel: number;
}

/** CMS roles that may publish (CMS `ROLE_CAN_PUBLISH`). */
export const PUBLISH_ROLES = ["owner", "admin", "con_publisher"] as const;
/** CMS roles that manage policy. */
export const ADMIN_ROLES = ["owner", "admin"] as const;

export function entitled(policy: AccessPolicy, v: Viewer): boolean {
  if (v.roles.some((r) => (PUBLISH_ROLES as readonly string[]).includes(r))) return true;
  const hasRoles = policy.roles !== undefined && policy.roles.length > 0;
  const hasLevel = policy.minSubscriptionLevel !== undefined;
  if (!hasRoles && !hasLevel) return true;
  if (hasRoles && v.roles.some((r) => policy.roles?.includes(r))) return true;
  if (hasLevel && v.subscriptionLevel >= (policy.minSubscriptionLevel as number)) return true;
  return false;
}

export type KeyDecision =
  { ok: true; key: string; keyEpoch: number } | { ok: false; status: 403 | 404; reason: string };

/**
 * Interim TeamShare-side key release (ADR-005(d) proposes moving this into the CMS). Keys are
 * withheld until release (schedule or readiness), then released only to entitled viewers.
 */
export function decideKeyRelease(
  rec: PublicationRecord | undefined,
  keys: KeyStore,
  viewer: Viewer,
  now: number,
): KeyDecision {
  if (!rec || rec.status !== "active") return { ok: false, status: 404, reason: "not-found" };
  if (!rec.private) return { ok: false, status: 404, reason: "public-publication" };
  if (!isReleased(rec, now)) return { ok: false, status: 403, reason: "not-released" };
  if (!entitled(rec.access, viewer)) return { ok: false, status: 403, reason: "not-entitled" };
  const k = keys.get(rec.publication);
  if (!k) return { ok: false, status: 404, reason: "no-key" };
  return { ok: true, key: toHex(k.key), keyEpoch: k.epoch };
}

export const parseKek = (hex: string): Uint8Array => {
  const k = fromHex(hex.trim());
  if (k.length !== AEAD_KEY_BYTES) throw new Error("KEK must be 64 hex characters");
  return k;
};
