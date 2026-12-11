import { fromHex, sign, toHex, verify, type KeyPair } from "@teamshare/crypto";
import { encode, type CborValue } from "@teamshare/protocol";

export const INVITATION_DOMAIN = "teamshare/v1/invitation";

/**
 * A creator website invitation (spec section 2: HTTPS invitations and QR links, no directory).
 * The creator root key is the identity that gets pinned. `sig`, when present, is the root key's
 * signature over the other fields and is verified; the HTTPS origin the volunteer chose to trust
 * remains the trust decision for an unsigned invitation.
 */
export interface Invitation {
  v: 1;
  /** Creator root public key, hex. */
  creator: string;
  /** Display name shown to the volunteer before consent. */
  name: string;
  /** Website origin that issued the invitation (https). Pinned to the creator root key. */
  origin?: string;
  /** HyperDHT public key (hex) of the creator's Publisher service, for assignments and manifests. */
  publisherKey?: string;
  /** Optional WSS signaling endpoints through which browsers can reach this Agent. */
  signalingUrls?: string[];
  /** Root-signed delegations and revocations (hex of canonical signed objects). */
  delegations?: string[];
  revocations?: string[];
  sig?: string;
}

export class InvitationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvitationError";
  }
}

const HEX32 = /^[0-9a-f]{64}$/;
const isHex = (s: unknown): s is string => typeof s === "string" && /^([0-9a-f]{2})+$/.test(s);

function signable(inv: Invitation): CborValue {
  const o: { [k: string]: CborValue } = { v: inv.v, creator: inv.creator, name: inv.name };
  if (inv.origin !== undefined) o.origin = inv.origin;
  if (inv.publisherKey !== undefined) o.publisherKey = inv.publisherKey;
  if (inv.signalingUrls !== undefined) o.signalingUrls = inv.signalingUrls;
  if (inv.delegations !== undefined) o.delegations = inv.delegations;
  if (inv.revocations !== undefined) o.revocations = inv.revocations;
  return o;
}

export function signInvitation(inv: Omit<Invitation, "sig">, root: KeyPair): Invitation {
  const out = { ...inv } as Invitation;
  out.sig = toHex(sign(INVITATION_DOMAIN, encode(signable(out)), root.secretKey));
  return out;
}

/** Normalises an https origin (or http on loopback for local development). */
export function normaliseOrigin(s: string): string {
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new InvitationError("origin is not a URL");
  }
  const loopback =
    u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback))
    throw new InvitationError("origin must be https");
  return u.origin;
}

/** Validates an untrusted invitation object. Returns it with `signed` telling whether a root signature verified. */
export function parseInvitation(raw: unknown): { invitation: Invitation; signed: boolean } {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw))
    throw new InvitationError("invitation must be an object");
  const r = raw as Record<string, unknown>;
  if (r.v !== 1) throw new InvitationError("unsupported invitation version");
  if (typeof r.creator !== "string" || !HEX32.test(r.creator))
    throw new InvitationError("creator must be a 32-byte hex root key");
  if (typeof r.name !== "string" || r.name.length === 0 || r.name.length > 128)
    throw new InvitationError("name must be 1-128 characters");
  const inv: Invitation = { v: 1, creator: r.creator, name: r.name };
  if (r.origin !== undefined) {
    if (typeof r.origin !== "string") throw new InvitationError("bad origin");
    inv.origin = normaliseOrigin(r.origin);
  }
  if (r.publisherKey !== undefined) {
    if (typeof r.publisherKey !== "string" || !HEX32.test(r.publisherKey))
      throw new InvitationError("publisherKey must be 32-byte hex");
    inv.publisherKey = r.publisherKey;
  }
  if (r.signalingUrls !== undefined) {
    if (
      !Array.isArray(r.signalingUrls) ||
      r.signalingUrls.length > 8 ||
      r.signalingUrls.some((u) => typeof u !== "string" || !/^wss?:\/\/\S{1,500}$/.test(u))
    )
      throw new InvitationError("signalingUrls must be ws(s):// URLs");
    inv.signalingUrls = r.signalingUrls as string[];
  }
  for (const k of ["delegations", "revocations"] as const) {
    const v = r[k];
    if (v === undefined) continue;
    if (!Array.isArray(v) || v.length > 64 || !v.every(isHex))
      throw new InvitationError(`${k} must be a list of hex objects`);
    inv[k] = v;
  }
  let signed = false;
  if (r.sig !== undefined) {
    if (!isHex(r.sig)) throw new InvitationError("bad sig");
    if (!verify(INVITATION_DOMAIN, encode(signable(inv)), fromHex(r.sig), fromHex(inv.creator)))
      throw new InvitationError(
        "invitation signature does not verify against the creator root key",
      );
    inv.sig = r.sig;
    signed = true;
  }
  return { invitation: inv, signed };
}
