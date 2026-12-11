import { resolve, sep } from "node:path";

export interface CleanupPolicy {
  /** "after-verified" (default) or "never" (keep local encoded data). */
  mode: "after-verified" | "never";
  /** Verified swarm replicas (Publisher excluded) required before local encoded data is deleted. */
  minVerifiedReplicas: number;
  /** A server-copy verification older than this is not trusted for cleanup. */
  maxVerificationAgeSeconds: number;
}

export const DEFAULT_CLEANUP_POLICY: CleanupPolicy = {
  mode: "after-verified",
  minVerifiedReplicas: 2,
  maxVerificationAgeSeconds: 600,
};

/** What the server reports about a publication (GET /api/publications/:id/status). */
export interface PublicationStatus {
  publication: string;
  committed: boolean;
  manifestHash: string | null;
  serverCopy: { complete: boolean; verifiedAt: number; missing: number };
  verifiedReplicas: number;
}

export interface CleanupDecision {
  allowed: boolean;
  reasons: string[];
}

/**
 * Desktop cleanup gate (ADR-010/D-4): local *encoded* data may be removed only when the
 * publication is committed, the server holds a fresh, verified complete copy and at least N
 * independently verified swarm replicas exist. Never applies to the original source file.
 */
export function evaluateCleanup(
  status: PublicationStatus | null,
  expectedManifestHash: string,
  policy: CleanupPolicy,
  now: number,
): CleanupDecision {
  const reasons: string[] = [];
  if (policy.mode === "never") reasons.push("cleanup-disabled");
  if (!status) {
    reasons.push("server-unreachable");
    return { allowed: false, reasons };
  }
  if (!status.committed) reasons.push("not-committed");
  if (status.manifestHash !== expectedManifestHash) reasons.push("manifest-mismatch");
  if (!status.serverCopy.complete) reasons.push("server-copy-incomplete");
  else if (now - status.serverCopy.verifiedAt > policy.maxVerificationAgeSeconds)
    reasons.push("server-copy-verification-stale");
  if (status.verifiedReplicas < policy.minVerifiedReplicas) reasons.push("insufficient-replicas");
  return { allowed: reasons.length === 0, reasons };
}

/** Refuses any deletion target that is, or contains, the original source file. */
export function assertNotSource(target: string, sourcePath: string): void {
  const t = resolve(target);
  const s = resolve(sourcePath);
  const norm = (p: string): string => (process.platform === "win32" ? p.toLowerCase() : p);
  if (norm(s) === norm(t) || norm(s).startsWith(norm(t.endsWith(sep) ? t : t + sep)))
    throw new Error("refusing to delete a path that contains the original source");
}
