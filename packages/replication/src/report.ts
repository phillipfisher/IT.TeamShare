import type { AgentAllocations, Holdings } from "./allocation.js";
import type { PeerReport } from "./health.js";

/**
 * The inventory claim an Agent advertises for one creator. Peers set `verifiedAt` themselves
 * after independently checking it, so it is always null here. Pass the previous plan's
 * `pendingRelease` as `releasing` so peers stop counting those copies before they are dropped.
 */
export function selfReport(
  self: { id: string; region: string },
  creator: string,
  allocations: AgentAllocations,
  holdings: Holdings,
  now: number,
  releasing: Iterable<string> = [],
): PeerReport {
  const a = allocations.get(creator);
  const storage = allocations.limit(creator, "storage");
  const live = allocations.limit(creator, "live");
  const held = [...holdings.publications(creator)].sort(([x], [y]) => (x < y ? -1 : 1));
  // An Agent no longer committed to the creator announces that none of its copies count.
  const all = a?.state !== "active" ? held.map(([pub]) => pub) : [];
  return {
    agent: self.id,
    creator,
    region: self.region,
    reportedAt: now,
    verifiedAt: null,
    allocationBytes: Math.max(
      (a?.storageBytes ?? 0) + (a?.liveBytes ?? 0),
      holdings.used(creator, "storage") + holdings.used(creator, "live"),
    ),
    freeBytes: Math.max(0, storage - holdings.used(creator, "storage")),
    freeLiveBytes: Math.max(0, live - holdings.used(creator, "live")),
    accepting: allocations.isParticipating(now) && a?.state === "active",
    holdings: held.map(([publication, h]) => ({
      publication,
      chunks: [...h.chunks.keys()].sort((x, y) => x - y),
    })),
    releasing: [...new Set([...releasing, ...all])].sort(),
  };
}
