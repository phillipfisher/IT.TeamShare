export interface Capabilities {
  minVersion: number;
  maxVersion: number;
  features: string[];
}

export type Negotiation =
  | { ok: true; version: number; features: string[] }
  | { ok: false; reason: "no-common-version" | "below-secure-minimum" };

/**
 * Picks the highest mutually supported version and the feature intersection.
 * `secureMinimum` is a hard floor: peers that cannot reach it are refused rather than downgraded.
 */
export function negotiate(
  local: Capabilities,
  remote: Capabilities,
  secureMinimum: number,
): Negotiation {
  const version = Math.min(local.maxVersion, remote.maxVersion);
  if (version < Math.max(local.minVersion, remote.minVersion)) {
    return { ok: false, reason: "no-common-version" };
  }
  if (version < secureMinimum) return { ok: false, reason: "below-secure-minimum" };
  const remoteSet = new Set(remote.features);
  return { ok: true, version, features: local.features.filter((f) => remoteSet.has(f)).sort() };
}
