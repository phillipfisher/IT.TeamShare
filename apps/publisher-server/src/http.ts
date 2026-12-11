import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { parseCookies } from "./auth.js";

export class HttpStatusError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpStatusError";
  }
}

export const CSRF_COOKIE = "ts_csrf";
export const CSRF_HEADER = "x-csrf-token";

/**
 * Signed double-submit CSRF token bound to the user: `nonce.HMAC(secret, nonce|userId)`. The
 * server sets it as a cookie and returns it from /api/session; the dashboard echoes it in the
 * `x-csrf-token` header. Both must match and the HMAC must verify for the current user.
 */
export class Csrf {
  constructor(private readonly secret: Uint8Array) {
    if (secret.length < 32) throw new Error("CSRF secret must be at least 32 bytes");
  }

  issue(userId: string): string {
    const nonce = randomBytes(16).toString("base64url");
    return `${nonce}.${this.mac(nonce, userId)}`;
  }

  private mac(nonce: string, userId: string): string {
    return createHmac("sha256", this.secret).update(`${nonce}|${userId}`).digest("base64url");
  }

  check(req: IncomingMessage, userId: string): void {
    const header = req.headers[CSRF_HEADER];
    const cookie = parseCookies(req.headers.cookie).get(CSRF_COOKIE);
    if (typeof header !== "string" || !cookie) throw new HttpStatusError(403, "csrf token missing");
    const a = Buffer.from(header);
    const b = Buffer.from(cookie);
    if (a.length !== b.length || !timingSafeEqual(a, b))
      throw new HttpStatusError(403, "csrf token mismatch");
    const [nonce, mac, extra] = header.split(".");
    if (!nonce || !mac || extra !== undefined) throw new HttpStatusError(403, "csrf token invalid");
    const want = Buffer.from(this.mac(nonce, userId));
    const got = Buffer.from(mac);
    if (want.length !== got.length || !timingSafeEqual(want, got))
      throw new HttpStatusError(403, "csrf token invalid");
  }
}

/** The request's browser origin: `Origin`, else the origin of `Referer`; null if neither. */
export function requestOrigin(req: IncomingMessage): string | null {
  const o = req.headers.origin;
  if (typeof o === "string") return o;
  const r = req.headers.referer;
  if (typeof r === "string") {
    try {
      return new URL(r).origin;
    } catch {
      return "invalid";
    }
  }
  return null;
}

export function securityHeaders(res: ServerResponse, hsts: boolean): void {
  res.setHeader(
    "content-security-policy",
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
      "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("x-frame-options", "DENY");
  res.setHeader("referrer-policy", "no-referrer");
  res.setHeader("cross-origin-opener-policy", "same-origin");
  res.setHeader("cross-origin-resource-policy", "same-origin");
  res.setHeader("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if (hsts) res.setHeader("strict-transport-security", "max-age=63072000; includeSubDomains");
}

export function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(data),
  });
  res.end(data);
}

export function sendBytes(
  res: ServerResponse,
  status: number,
  body: Uint8Array,
  contentType: string,
  cache = "no-store",
): void {
  res.writeHead(status, {
    "content-type": contentType,
    "cache-control": cache,
    "content-length": body.length,
  });
  res.end(body);
}

export async function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  const declared = Number(req.headers["content-length"] ?? "0");
  if (declared > limit) throw new HttpStatusError(413, "body too large");
  const parts: Buffer[] = [];
  let n = 0;
  for await (const c of req) {
    const b = c as Buffer;
    n += b.length;
    if (n > limit) throw new HttpStatusError(413, "body too large");
    parts.push(b);
  }
  return Buffer.concat(parts);
}

export async function readJson<T>(req: IncomingMessage, limit = 1 << 20): Promise<T> {
  const ct = req.headers["content-type"] ?? "";
  if (!/^application\/json\b/i.test(ct))
    throw new HttpStatusError(415, "expected application/json");
  const b = await readBody(req, limit);
  try {
    const v = JSON.parse(b.toString("utf8")) as unknown;
    if (typeof v !== "object" || v === null || Array.isArray(v))
      throw new Error("expected an object");
    return v as T;
  } catch {
    throw new HttpStatusError(400, "invalid JSON body");
  }
}

/** Fixed-window per-key limiter (in-memory; per process). */
export class RateLimiter {
  private windows = new Map<string, { start: number; n: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
  ) {}

  take(key: string): boolean {
    const now = Date.now();
    const w = this.windows.get(key);
    if (!w || now - w.start >= this.windowMs) {
      if (this.windows.size > 50_000) this.windows.clear();
      this.windows.set(key, { start: now, n: 1 });
      return true;
    }
    w.n++;
    return w.n <= this.limit;
  }
}
