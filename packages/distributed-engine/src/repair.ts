import { equalBytes, fromHex, hash, toHex } from "@teamshare/crypto";
import type { ObjectSource, ObjectStore, ReplicaTarget } from "./interfaces.js";

export interface RepairReport {
  wanted: number;
  alreadyPresent: number;
  repaired: number;
  unavailable: string[];
  rejectedFrom: Record<string, number>;
  failedFrom: Record<string, number>;
  quotaExceeded: boolean;
}

export interface RepairOptions {
  concurrency?: number;
  /** Hook for tests and metrics. */
  onRepaired?: (id: string, source: string) => void;
}

/**
 * Brings a local store up to the target's object set. Every byte is hash-verified before storage; a source that
 * returns wrong bytes is excluded for the rest of the run. Stops cleanly on quota exhaustion rather than evicting
 * anything (eviction is a scheduler decision, never a repair side effect).
 */
export async function repair(
  store: ObjectStore,
  target: ReplicaTarget,
  sources: ObjectSource[],
  opts: RepairOptions = {},
): Promise<RepairReport> {
  const unique = [...new Set(target.objects.map(toHex))];
  const missing = store.missing(target.namespace, target.collection, unique);
  const report: RepairReport = {
    wanted: unique.length,
    alreadyPresent: unique.length - missing.length,
    repaired: 0,
    unavailable: [],
    rejectedFrom: {},
    failedFrom: {},
    quotaExceeded: false,
  };
  const banned = new Set<ObjectSource>();
  const queue = [...missing];

  const one = async (id: string): Promise<void> => {
    const idBytes = fromHex(id);
    for (const src of sources) {
      if (banned.has(src) || report.quotaExceeded) continue;
      let bytes: Uint8Array | null;
      try {
        bytes = await src.fetch(idBytes);
      } catch {
        report.failedFrom[src.name] = (report.failedFrom[src.name] ?? 0) + 1;
        continue;
      }
      if (!bytes) continue;
      if (!equalBytes(hash(bytes), idBytes)) {
        report.rejectedFrom[src.name] = (report.rejectedFrom[src.name] ?? 0) + 1;
        banned.add(src);
        continue;
      }
      try {
        await store.put(target.namespace, target.collection, bytes);
      } catch (e) {
        if ((e as Error).name === "QuotaError") {
          report.quotaExceeded = true;
          break;
        }
        throw e;
      }
      report.repaired++;
      opts.onRepaired?.(id, src.name);
      return;
    }
    report.unavailable.push(id);
  };

  const worker = async (): Promise<void> => {
    for (let id = queue.shift(); id !== undefined; id = queue.shift()) await one(id);
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.concurrency ?? 4) }, worker));
  return report;
}
