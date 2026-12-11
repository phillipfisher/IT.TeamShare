import { join } from "node:path";
import type { ScheduleWindow } from "@teamshare/replication";
import { readIfExists, writeFileAtomic } from "../fsutil.js";

export const STATE_FILE = "state.json";
export const STATE_VERSION = 1;

/** Persistent per-creator enrollment. Everything signed is kept as hex of the canonical bytes. */
export interface CreatorRecord {
  name: string;
  origin: string | null;
  publisherKey: string | null;
  signalingUrls: string[];
  enrolledAt: number;
  storageBytes: number;
  liveBytes: number;
  state: "active" | "reclaiming";
  reclaimDeadline: number | null;
  shrinkDeadline: number | null;
  delegations: string[];
  revocations: string[];
  /** Last accepted signed assignment and the time it was accepted (so it can be restored). */
  assignment: { bytes: string; acceptedAt: number } | null;
}

export interface ModuleState {
  v: number;
  paused: boolean;
  schedule: ScheduleWindow[];
  blocked: string[];
  /** Website origin -> creator root key: an origin can never silently switch creator key. */
  pins: Record<string, string>;
  creators: Record<string, CreatorRecord>;
}

export const emptyState = (): ModuleState => ({
  v: STATE_VERSION,
  paused: false,
  schedule: [],
  blocked: [],
  pins: {},
  creators: {},
});

const HEX32 = /^[0-9a-f]{64}$/;

function check(cond: boolean, what: string): void {
  if (!cond) throw new Error(`state file is corrupt: ${what}`);
}

/** Loads and validates persisted state. A corrupt file stops the module instead of losing data. */
export async function loadState(dir: string): Promise<ModuleState> {
  const raw = await readIfExists(join(dir, STATE_FILE));
  if (!raw) return emptyState();
  const s = JSON.parse(raw.toString("utf8")) as ModuleState;
  check(s.v === STATE_VERSION, "version");
  check(typeof s.paused === "boolean", "paused");
  check(Array.isArray(s.schedule) && Array.isArray(s.blocked), "lists");
  check(typeof s.pins === "object" && s.pins !== null, "pins");
  check(typeof s.creators === "object" && s.creators !== null, "creators");
  for (const b of s.blocked) check(HEX32.test(b), "blocked key");
  for (const [k, c] of Object.entries(s.creators)) {
    check(HEX32.test(k), "creator key");
    check(c.state === "active" || c.state === "reclaiming", "creator state");
    check(Number.isSafeInteger(c.storageBytes) && Number.isSafeInteger(c.liveBytes), "limits");
    check(Array.isArray(c.delegations) && Array.isArray(c.revocations), "trust lists");
  }
  return s;
}

export async function saveState(dir: string, s: ModuleState): Promise<void> {
  await writeFileAtomic(join(dir, STATE_FILE), JSON.stringify(s, null, 2), 0o600);
}
