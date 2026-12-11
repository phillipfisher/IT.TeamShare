import { describe, expect, it } from "vitest";
import { AgentAllocations, AllocationError, Holdings } from "../src/index.js";
import { NOW } from "./fixtures.js";

const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return (e as AllocationError).code;
  }
  return "none";
};

function agent() {
  const alloc = new AgentAllocations({
    storageBytes: 10_000,
    liveBytes: 2_000,
    graceSeconds: 3600,
  });
  const holdings = new Holdings(alloc);
  return { alloc, holdings };
}

describe("agent allocations", () => {
  it("keeps per-creator allocations inside the module allocation", () => {
    const { alloc } = agent();
    alloc.setCreator("a", { storageBytes: 6_000, liveBytes: 1_000 }, NOW);
    expect(code(() => alloc.setCreator("b", { storageBytes: 5_000, liveBytes: 0 }, NOW))).toBe(
      "over-module",
    );
    expect(code(() => alloc.setCreator("b", { storageBytes: 0, liveBytes: 1_500 }, NOW))).toBe(
      "over-module",
    );
    alloc.setCreator("b", { storageBytes: 4_000, liveBytes: 1_000 }, NOW);
    // Changing a creator's own allocation does not double count it.
    alloc.setCreator("a", { storageBytes: 5_000, liveBytes: 1_000 }, NOW);
  });

  it("never lets one creator or pool borrow another's unused allocation", () => {
    const { alloc, holdings } = agent();
    alloc.setCreator("a", { storageBytes: 300, liveBytes: 100 }, NOW);
    alloc.setCreator("b", { storageBytes: 5_000, liveBytes: 1_000 }, NOW);
    holdings.add("a", "p", "storage", 0, 200);
    holdings.add("a", "p", "storage", 1, 100);
    expect(code(() => holdings.add("a", "p", "storage", 2, 1))).toBe("quota");
    expect(code(() => holdings.add("a", "q", "storage", 0, 1))).toBe("quota");
    // Live space is independent and cannot be used for VOD (or vice versa).
    expect(code(() => holdings.add("a", "p", "live", 3, 1))).toBe("pool-mismatch");
    holdings.add("a", "l", "live", 0, 100);
    expect(code(() => holdings.add("a", "l", "live", 1, 1))).toBe("quota");
    expect(holdings.used("b", "storage")).toBe(0);
    expect(code(() => holdings.add("stranger", "x", "storage", 0, 1))).toBe("quota");
  });

  it("stops acquisition immediately on removal and records grace deadlines", () => {
    const { alloc, holdings } = agent();
    alloc.setCreator("a", { storageBytes: 300, liveBytes: 0 }, NOW);
    holdings.add("a", "p", "storage", 0, 200);
    alloc.removeCreator("a", NOW);
    expect(alloc.get("a")?.state).toBe("reclaiming");
    expect(alloc.get("a")?.reclaimDeadline).toBe(NOW + 3600);
    expect(code(() => holdings.add("a", "p", "storage", 1, 1))).toBe("quota");
    alloc.removeCreator("a", NOW, "immediate");
    expect(alloc.get("a")).toBeUndefined();

    alloc.setCreator("b", { storageBytes: 300, liveBytes: 0 }, NOW);
    holdings.add("b", "p", "storage", 0, 250);
    alloc.setCreator("b", { storageBytes: 100, liveBytes: 0 }, NOW + 5, holdings);
    expect(alloc.get("b")?.shrinkDeadline).toBe(NOW + 5 + 3600);
  });

  it("honours pause and UTC weekly schedules including windows across midnight", () => {
    const { alloc } = agent();
    // 2027-01-04 00:00 UTC is a Monday.
    const monday = Date.UTC(2027, 0, 4) / 1000;
    expect(alloc.isParticipating(monday)).toBe(true);
    alloc.setSchedule([{ days: [1], startMinute: 22 * 60, endMinute: 6 * 60 }]);
    expect(alloc.isParticipating(monday + 23 * 3600)).toBe(true);
    expect(alloc.isParticipating(monday + 24 * 3600 + 5 * 3600)).toBe(true); // Tuesday 05:00
    expect(alloc.isParticipating(monday + 12 * 3600)).toBe(false);
    expect(alloc.isParticipating(monday + 3 * 3600)).toBe(false); // Monday 03:00 belongs to Sunday
    alloc.setSchedule([]);
    alloc.pause();
    expect(alloc.isParticipating(monday)).toBe(false);
    alloc.resume();
    expect(alloc.isParticipating(monday)).toBe(true);
    expect(code(() => alloc.setSchedule([{ days: [7], startMinute: 0, endMinute: 10 }]))).toBe(
      "bad-schedule",
    );
  });
});
