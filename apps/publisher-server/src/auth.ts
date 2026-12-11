import type { IncomingMessage } from "node:http";
import { errors, importJWK, jwtVerify, type JWK, type JWTPayload } from "jose";
import { ADMIN_ROLES, PUBLISH_ROLES } from "@teamshare/publisher-core";

/** The authenticated CMS user (claims verified per docs/phase0/CMS-FINDINGS.md). */
export interface Principal {
  /** CMS `Id` claim (falls back to `sub`). Used as the job owner. */
  id: string;
  sub: string;
  display: string;
  roles: string[];
  subscriptionLevel: number;
  via: "cookie" | "bearer";
  issuedAt: number | null;
  expiresAt: number;
  canPublish: boolean;
  isAdmin: boolean;
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthError";
  }
}

/** Pluggable authentication. Returns null when the request carries no credential at all. */
export interface Authenticator {
  authenticate(req: IncomingMessage): Promise<Principal | null>;
}

export function parseCookies(header: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i <= 0) continue;
    const k = part.slice(0, i).trim();
    if (out.has(k)) continue;
    try {
      out.set(k, decodeURIComponent(part.slice(i + 1).trim()));
    } catch {
      /* ignore malformed cookie */
    }
  }
  return out;
}

/** Bearer header first (desktop/API clients), then the CMS `token` cookie (browser). */
export function extractToken(
  req: IncomingMessage,
  cookieName = "token",
): { token: string; via: "cookie" | "bearer" } | null {
  const h = req.headers.authorization;
  if (typeof h === "string") {
    const m = /^Bearer\s+([A-Za-z0-9._~+/=-]+)$/i.exec(h.trim());
    if (!m) throw new AuthError("malformed authorization header");
    return { token: m[1] as string, via: "bearer" };
  }
  const c = parseCookies(req.headers.cookie).get(cookieName);
  return c ? { token: c, via: "cookie" } : null;
}

export interface CmsJwtOptions {
  /** The CMS public signing key (ES256, P-256) as a JWK. */
  jwk: JWK;
  /** The CMS issues no `aud` today; when configured, `aud` must match. */
  expectedAudience?: string;
  /** Interim D-3 mitigation: reject tokens older than this (`iat`-based, `iat` required). */
  maxTokenAgeSeconds?: number;
  clockToleranceSeconds?: number;
  cookieName?: string;
  /**
   * Optional interim revocation hook (D-3): e.g. ask the CMS whether the user is still active.
   * Return false to reject. Real revocation needs the CMS (ADR-005).
   */
  revalidate?: (p: Principal) => Promise<boolean>;
}

function claimString(v: unknown): string | null {
  if (typeof v === "string" && v.length > 0 && v.length <= 256) return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return String(v);
  return null;
}

function claimRoles(v: unknown): string[] {
  const list = Array.isArray(v) ? v : v === undefined ? [] : [v];
  return list.filter((r): r is string => typeof r === "string" && r.length <= 64);
}

/** Maps verified CMS claims (`Id`, `sub`, `Display`, `role`, `SubscriptionLevel`). */
export function principalFromClaims(p: JWTPayload, via: Principal["via"]): Principal {
  const sub = claimString(p.sub);
  const id = claimString(p["Id"]) ?? sub;
  if (!id || !sub) throw new AuthError("token lacks subject");
  if (typeof p.exp !== "number") throw new AuthError("token lacks exp");
  const roles = claimRoles(p["role"]);
  const lvlRaw = p["SubscriptionLevel"];
  const lvl = typeof lvlRaw === "number" ? lvlRaw : Number.parseInt(String(lvlRaw ?? "0"), 10);
  return {
    id,
    sub,
    display: claimString(p["Display"]) ?? sub,
    roles,
    subscriptionLevel: Number.isSafeInteger(lvl) && lvl >= 0 ? lvl : 0,
    via,
    issuedAt: typeof p.iat === "number" ? p.iat : null,
    expiresAt: p.exp,
    canPublish: roles.some((r) => (PUBLISH_ROLES as readonly string[]).includes(r)),
    isAdmin: roles.some((r) => (ADMIN_ROLES as readonly string[]).includes(r)),
  };
}

/** Verifies CMS-issued ES256 JWTs against the configured public JWK. Only ES256 is accepted. */
export class CmsJwtAuthenticator implements Authenticator {
  private constructor(
    private readonly key: CryptoKey | Uint8Array,
    private readonly o: CmsJwtOptions,
  ) {}

  static async create(o: CmsJwtOptions): Promise<CmsJwtAuthenticator> {
    if (o.jwk.kty !== "EC" || o.jwk.crv !== "P-256") throw new Error("CMS JWK must be EC P-256");
    if (o.jwk.d !== undefined) throw new Error("configure the CMS *public* JWK, not a private key");
    if (typeof o.jwk.x !== "string" || typeof o.jwk.y !== "string") throw new Error("bad CMS JWK");
    const key = await importJWK({ kty: "EC", crv: "P-256", x: o.jwk.x, y: o.jwk.y }, "ES256");
    return new CmsJwtAuthenticator(key, o);
  }

  async authenticate(req: IncomingMessage): Promise<Principal | null> {
    const t = extractToken(req, this.o.cookieName);
    if (!t) return null;
    if (t.token.length > 8192) throw new AuthError("token too large");
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(t.token, this.key, {
        algorithms: ["ES256"],
        requiredClaims: ["exp", "sub"],
        clockTolerance: this.o.clockToleranceSeconds ?? 30,
        ...(this.o.expectedAudience ? { audience: this.o.expectedAudience } : {}),
        ...(this.o.maxTokenAgeSeconds ? { maxTokenAge: this.o.maxTokenAgeSeconds } : {}),
      }));
    } catch (e) {
      if (e instanceof errors.JWTExpired) throw new AuthError("token expired");
      if (e instanceof errors.JOSEError) throw new AuthError(`invalid token: ${e.code}`);
      throw new AuthError("invalid token");
    }
    const p = principalFromClaims(payload, t.via);
    if (this.o.revalidate) {
      // Fails closed: an unreachable revalidation service rejects the request.
      const ok = await this.o.revalidate(p).catch(() => false);
      if (!ok) throw new AuthError("session revoked or not revalidated");
    }
    return p;
  }
}
