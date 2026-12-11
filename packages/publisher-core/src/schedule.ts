import type { PublicationRecord } from "./catalog.js";

/** Whether a publication is visible/released at `now` (the CMS controls website visibility). */
export function isReleased(rec: PublicationRecord, now: number): boolean {
  if (rec.status !== "active") return false;
  if (rec.releasedAt !== null && rec.releasedAt <= now) return true;
  switch (rec.release) {
    case "immediate":
      return true;
    case "scheduled":
      return rec.publishAt !== null && now >= rec.publishAt;
    case "ready":
      return false;
  }
}

export interface ReadinessInput {
  serverCopyComplete: boolean;
  verifiedReplicas: number;
  minReplicas: number;
  now: number;
  /** Warn this many seconds before a scheduled release that is not ready yet. */
  warnLeadSeconds?: number;
}

export interface Readiness {
  ready: boolean;
  released: boolean;
  warnings: string[];
}

/** Readiness = durable server copy plus the preservation minimum of verified swarm replicas. */
export function assessReadiness(rec: PublicationRecord, r: ReadinessInput): Readiness {
  const warnings: string[] = [];
  const replicasOk = r.verifiedReplicas >= r.minReplicas;
  const ready = r.serverCopyComplete && replicasOk;
  const released = isReleased(rec, r.now);
  if (rec.status === "active") {
    if (!r.serverCopyComplete) warnings.push("server-copy-missing");
    if (!replicasOk) warnings.push("insufficient-replicas");
    if (
      !ready &&
      rec.release === "scheduled" &&
      !released &&
      rec.publishAt !== null &&
      rec.publishAt - r.now <= (r.warnLeadSeconds ?? 86_400)
    )
      warnings.push("scheduled-release-not-ready");
    if (!ready && released) warnings.push("released-before-ready");
  }
  return { ready, released, warnings };
}

/** Public, pre-release-safe metadata: no keys, access lists or internal state. */
export function publicView(rec: PublicationRecord, now: number) {
  return {
    publication: rec.publication,
    title: rec.title,
    kind: rec.kind,
    private: rec.private,
    release: rec.release,
    publishAt: rec.publishAt,
    released: isReleased(rec, now),
    size: rec.size,
    createdAt: rec.createdAt,
    manifestHash: rec.manifestHash,
  };
}
