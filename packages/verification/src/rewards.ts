import { equalBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  fail,
  isBytes,
  isInt,
  isStr,
  signEnvelope,
  systemClock,
  systemRng,
  verifyEnvelope,
  type Clock,
  type Envelope,
  type Rng,
} from "./common.js";

export const REWARDS_BINDING_TYPE = "cms-rewards-binding";

/**
 * Optional association of an Agent identity with a CMS user for badges/rewards. The CMS issues a
 * single-use nonce to the logged-in user; the Agent signs a binding containing it. The CMS user
 * signs nothing. Disabled unless explicitly enabled by the creator's CMS.
 */
export interface RewardsBinding {
  agent: Uint8Array;
  cmsIssuer: string;
  cmsUserId: string;
  cmsNonce: string;
  issuedAt: number;
  expiresAt: number;
}

export type SignedRewardsBinding = Envelope<RewardsBinding>;

export interface RewardsAssociationConfig {
  enabled: boolean;
  cmsIssuer: string;
  nonceTtlMs: number;
  maxBindingLifetimeMs: number;
}

export const DEFAULT_REWARDS_CONFIG: RewardsAssociationConfig = {
  enabled: false,
  cmsIssuer: "",
  nonceTtlMs: 10 * 60_000,
  maxBindingLifetimeMs: 365 * 24 * 3600_000,
};

export function signRewardsBinding(body: RewardsBinding, agentKey: KeyPair): SignedRewardsBinding {
  return signEnvelope(REWARDS_BINDING_TYPE, body, agentKey);
}

export type BindingResult =
  { ok: true; agent: string; cmsUserId: string } | { ok: false; reason: string };

/** CMS-side helper: issues nonces to users and verifies/consumes the agent-signed binding. */
export class RewardsBindingVerifier {
  private readonly cfg: RewardsAssociationConfig;
  private readonly clock: Clock;
  private readonly rng: Rng;
  private readonly nonces = new Map<string, { userId: string; expiresAt: number }>();

  constructor(
    cfg: Partial<RewardsAssociationConfig> = {},
    clock: Clock = systemClock,
    rng: Rng = systemRng,
  ) {
    this.cfg = { ...DEFAULT_REWARDS_CONFIG, ...cfg };
    this.clock = clock;
    this.rng = rng;
  }

  issueNonce(cmsUserId: string): string {
    if (!this.cfg.enabled) throw new Error("rewards association disabled");
    const now = this.clock();
    for (const [k, v] of this.nonces) if (v.expiresAt <= now) this.nonces.delete(k);
    const nonce = toHex(this.rng.bytes(16));
    this.nonces.set(nonce, { userId: cmsUserId, expiresAt: now + this.cfg.nonceTtlMs });
    return nonce;
  }

  verify(binding: SignedRewardsBinding): BindingResult {
    if (!this.cfg.enabled) return fail("rewards association disabled");
    const now = this.clock();
    const b = binding.body as Partial<RewardsBinding> | null;
    if (
      typeof b !== "object" ||
      b === null ||
      !isBytes(b.agent, 32) ||
      !isStr(b.cmsIssuer, 256) ||
      !isStr(b.cmsUserId, 128) ||
      !isStr(b.cmsNonce, 64) ||
      !isInt(b.issuedAt) ||
      !isInt(b.expiresAt)
    )
      return fail("malformed");
    if (!isBytes(binding.signer) || !equalBytes(binding.signer, b.agent))
      return fail("signer is not the agent");
    if (!verifyEnvelope(binding, REWARDS_BINDING_TYPE)) return fail("bad signature");
    if (b.cmsIssuer !== this.cfg.cmsIssuer) return fail("wrong issuer");
    if (b.expiresAt <= now || b.expiresAt - b.issuedAt > this.cfg.maxBindingLifetimeMs)
      return fail("expired or lifetime too long");
    const n = this.nonces.get(b.cmsNonce);
    if (!n || n.expiresAt <= now) return fail("unknown, used or expired nonce");
    if (n.userId !== b.cmsUserId) return fail("nonce issued to a different user");
    this.nonces.delete(b.cmsNonce);
    return { ok: true, agent: toHex(b.agent), cmsUserId: b.cmsUserId };
  }
}
