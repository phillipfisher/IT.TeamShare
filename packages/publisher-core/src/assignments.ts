import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fromHex, type KeyPair } from "@teamshare/crypto";
import {
  MAX_REPLICAS,
  decodeAssignment,
  encodeAssignment,
  signAssignment,
  type PublicationPolicy,
  type SignedAssignment,
} from "@teamshare/replication";
import type { CatalogWriter } from "./catalog.js";
import { InputError, atomicWriteFile, nowSec, type Clock } from "./util.js";

/** Creator-wide replication settings driven by the dashboard sliders. */
export interface ReplicationSettings {
  /** Preservation minimum: desired swarm copies excluding the Publisher. */
  minReplicas: number;
  /** Extra replicas for recent publications. */
  maxExtraReplicas: number;
  recentWindowDays: number;
}

export const DEFAULT_REPLICATION: ReplicationSettings = {
  minReplicas: 3,
  maxExtraReplicas: 2,
  recentWindowDays: 14,
};

export function checkReplicationSettings(s: ReplicationSettings): ReplicationSettings {
  const int = (n: unknown, lo: number, hi: number): boolean =>
    Number.isSafeInteger(n) && (n as number) >= lo && (n as number) <= hi;
  if (!int(s.minReplicas, 1, MAX_REPLICAS)) throw new InputError("minReplicas out of range");
  if (!int(s.maxExtraReplicas, 0, MAX_REPLICAS - s.minReplicas))
    throw new InputError("maxExtraReplicas out of range");
  if (!int(s.recentWindowDays, 0, 365)) throw new InputError("recentWindowDays out of range");
  return {
    minReplicas: s.minReplicas,
    maxExtraReplicas: s.maxExtraReplicas,
    recentWindowDays: s.recentWindowDays,
  };
}

interface Persisted {
  seq: number;
  settings: ReplicationSettings;
  last: string | null;
  issuedAt: number;
}

/**
 * Issues signed replication assignments (packages/replication) from the authoritative catalog.
 * The sequence number is persisted so it stays monotonic across restarts.
 */
export class AssignmentIssuer {
  private dirty = true;
  private chain: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly file: string,
    private state: Persisted,
    private readonly catalog: CatalogWriter,
    private readonly signer: KeyPair,
    private readonly clock: Clock,
    private readonly lifetimeSeconds: number,
  ) {
    catalog.onChange(() => (this.dirty = true));
  }

  static async open(
    dir: string,
    catalog: CatalogWriter,
    signer: KeyPair,
    opts: { clock?: Clock; lifetimeSeconds?: number } = {},
  ): Promise<AssignmentIssuer> {
    const file = join(dir, "assignments.json");
    let state: Persisted = { seq: 0, settings: DEFAULT_REPLICATION, last: null, issuedAt: 0 };
    try {
      state = JSON.parse(await readFile(file, "utf8")) as Persisted;
    } catch {
      /* first start */
    }
    return new AssignmentIssuer(
      file,
      state,
      catalog,
      signer,
      opts.clock ?? nowSec,
      opts.lifetimeSeconds ?? 7 * 86_400,
    );
  }

  get settings(): ReplicationSettings {
    return this.state.settings;
  }

  async setSettings(s: ReplicationSettings): Promise<void> {
    this.state = { ...this.state, settings: checkReplicationSettings(s) };
    this.dirty = true;
    await this.persist();
  }

  private persist(): Promise<void> {
    return atomicWriteFile(this.file, JSON.stringify(this.state));
  }

  policies(now: number): PublicationPolicy[] {
    const s = this.state.settings;
    return this.catalog
      .records()
      .filter((r) => r.status === "active" && r.size > 0)
      .map((r) => {
        const recentUntil = r.createdAt + s.recentWindowDays * 86_400;
        return {
          publication: r.publication,
          kind: r.kind,
          manifestHash: fromHex(r.manifestHash),
          size: r.size,
          chunkSize: r.chunkSize,
          // Multi-file packages chunk each file separately, so they can hold more chunks.
          ...(r.chunkCount !== Math.ceil(r.size / r.chunkSize) ? { chunkCount: r.chunkCount } : {}),
          minReplicas: s.minReplicas,
          maxExtraReplicas: s.maxExtraReplicas,
          recentUntil: s.recentWindowDays > 0 ? recentUntil : 0,
          priority: recentUntil > now ? 1 : 0,
        };
      });
  }

  /** Current signed assignment, re-issued when the catalog or settings changed or it is aging. */
  current(): Promise<SignedAssignment> {
    // Serialized so concurrent callers never issue two assignments with the same sequence.
    const p = this.chain.then(() => this.issue());
    this.chain = p.catch(() => {
      this.dirty = true;
    });
    return p;
  }

  private async issue(): Promise<SignedAssignment> {
    const now = this.clock();
    const aging = now - this.state.issuedAt > this.lifetimeSeconds / 2;
    if (!this.dirty && !aging && this.state.last)
      return decodeAssignment(new Uint8Array(Buffer.from(this.state.last, "base64")));
    // Cleared before reading the catalog so a change during issuance triggers another one.
    this.dirty = false;
    const policies = this.policies(now);
    const live = new Set(policies.map((p) => p.publication));
    const tombstones = this.catalog
      .records()
      .filter((r) => r.status === "tombstoned" && !live.has(r.publication))
      .map((r) => r.publication);
    const signed = signAssignment(
      {
        creator: this.catalog.trust.root,
        seq: this.state.seq + 1,
        issuedAt: now,
        expires: now + this.lifetimeSeconds,
        policies,
        tombstones,
      },
      this.signer,
    );
    this.state = {
      ...this.state,
      seq: signed.body.seq,
      last: Buffer.from(encodeAssignment(signed)).toString("base64"),
      issuedAt: now,
    };
    await this.persist();
    return signed;
  }

  async currentBytes(): Promise<Uint8Array> {
    return encodeAssignment(await this.current());
  }
}
