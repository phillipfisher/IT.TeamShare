import { createHash, timingSafeEqual } from "node:crypto";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { fromHex, randomBytes, toHex } from "@teamshare/crypto";
import {
  RateLimiter,
  STATS_REPORT_TYPE,
  TurnCredentialIssuer,
  decodeEnvelope,
  isInt,
  type ChallengeToken,
  type PlaybackEvent,
  type PublicStatsReport,
  type SignedAnnouncement,
} from "@teamshare/verification";
import { envelopeToBase64 } from "./announcer.js";
import { MAX_ENVELOPE_BYTES, fromB64, toB64, type ContributionService } from "./contribution.js";
import {
  ANALYTICS_READ_TYPE,
  ANALYTICS_SETTINGS_TYPE,
  STATS_OPT_OUT_TYPE,
  type AnalyticsReadBody,
  type AnalyticsSettingsBody,
  type CreatorAnalyticsHub,
  type PublicStatsCollector,
  type StatsOptOut,
} from "./stats.js";

export interface TurnCredentialEndpoint {
  issuer: TurnCredentialIssuer;
  urls: string[];
  ttlSeconds: number;
  /** If set, callers must present it as a bearer token (e.g. handed out by a CMS-backed site). */
  accessToken?: string;
  perIpPerMinute: number;
}

export interface HttpApiDeps {
  announcements?: () => SignedAnnouncement[];
  turn?: TurnCredentialEndpoint;
  contribution?: ContributionService;
  stats?: PublicStatsCollector;
  analytics?: CreatorAnalyticsHub;
  health?: () => Record<string, unknown>;
}

export interface HttpApiOptions {
  host: string;
  port: number;
  tls?: { key: string; cert: string };
  /** Bearer token for administrative endpoints (challenge tokens/issuance). Unset = disabled. */
  adminToken?: string;
  requestsPerIpPerMinute?: number;
  maxBodyBytes?: number;
  clock?: () => number;
}

export interface HttpApi {
  url: string;
  port: number;
  close(): Promise<void>;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const digest = (s: string): Buffer => createHash("sha256").update(s).digest();
function tokenMatches(header: string | undefined, expected: string | undefined): boolean {
  if (!expected) return false;
  const m = /^Bearer (.+)$/.exec(header ?? "");
  return !!m && timingSafeEqual(digest(m[1] as string), digest(expected));
}

async function readJson(req: IncomingMessage, max: number): Promise<Record<string, unknown>> {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > max) throw new HttpError(413, "body too large");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > max) throw new HttpError(413, "body too large");
    chunks.push(c as Buffer);
  }
  try {
    const v: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error();
    return v as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
}

const str = (v: unknown, name: string, max = 64 * 1024): string => {
  if (typeof v !== "string" || v.length === 0 || v.length > max)
    throw new HttpError(400, `${name} must be a string`);
  return v;
};
const hex32 = (v: unknown, name: string): string => {
  const s = str(v, name, 64);
  if (!/^[0-9a-f]{64}$/.test(s)) throw new HttpError(400, `${name} must be 32-byte hex`);
  return s;
};
const b64Bytes = (v: unknown, name: string, max = MAX_ENVELOPE_BYTES): Uint8Array => {
  const s = str(v, name, Math.ceil((max * 4) / 3) + 4);
  return new Uint8Array(Buffer.from(s, "base64"));
};
function envelope<T>(v: unknown, name: string, type: string) {
  try {
    return decodeEnvelope<T>(b64Bytes(v, name), type, MAX_ENVELOPE_BYTES);
  } catch (e) {
    if (e instanceof HttpError) throw e;
    throw new HttpError(400, `${name}: ${(e as Error).message}`);
  }
}

/**
 * Relay HTTP(S) API: announcements mirror, TURN REST credentials, contribution verification,
 * public stats and creator analytics. Every route is per-IP rate limited with bounded bodies.
 */
export async function startHttpApi(deps: HttpApiDeps, o: HttpApiOptions): Promise<HttpApi> {
  const clock = o.clock ?? Date.now;
  const limiter = new RateLimiter(o.requestsPerIpPerMinute ?? 120, 60_000, clock);
  const credLimiter = new RateLimiter(deps.turn?.perIpPerMinute ?? 10, 60_000, clock);
  const maxBody = o.maxBodyBytes ?? 64 * 1024;

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<unknown> => {
    const ip = req.socket.remoteAddress ?? "unknown";
    if (!limiter.allow(ip)) throw new HttpError(429, "rate limited");
    const url = new URL(req.url ?? "/", "http://relay");
    const route = `${req.method ?? "GET"} ${url.pathname}`;
    const admin = (): void => {
      if (!tokenMatches(req.headers.authorization, o.adminToken))
        throw new HttpError(401, "admin token required");
    };
    const need = <T>(x: T | undefined, what: string): T => {
      if (x === undefined) throw new HttpError(404, `${what} not enabled`);
      return x;
    };

    switch (route) {
      case "GET /v1/health":
        return { ok: true, ...deps.health?.() };
      case "GET /v1/announcements":
        return { announcements: (deps.announcements?.() ?? []).map(envelopeToBase64) };

      case "POST /v1/turn/credentials": {
        const t = need(deps.turn, "TURN");
        if (t.accessToken !== undefined && !tokenMatches(req.headers.authorization, t.accessToken))
          throw new HttpError(401, "access token required");
        if (!credLimiter.allow(ip)) throw new HttpError(429, "credential rate limited");
        // Fresh random scope per credential: quotas apply per credential, never per guessable id.
        const c = t.issuer.issue(toHex(randomBytes(12)), t.ttlSeconds);
        res.setHeader("cache-control", "no-store");
        return {
          urls: t.urls,
          username: c.username,
          credential: c.credential,
          ttl: c.ttlSeconds,
          expiresAt: c.expiresAt,
        };
      }

      case "POST /v1/challenges/tokens": {
        admin();
        const c = need(deps.contribution, "contribution verification");
        const body = await readJson(req, 1024 * 1024);
        const chunkSize = body.chunkSize;
        if (!isInt(chunkSize, 1)) throw new HttpError(400, "chunkSize required");
        let tokens: ChallengeToken[];
        try {
          const v = fromB64(str(body.tokens, "tokens", 1024 * 1024), 768 * 1024);
          if (!Array.isArray(v)) throw new Error();
          tokens = v as ChallengeToken[];
          return { added: c.addTokens(tokens, chunkSize) };
        } catch (e) {
          throw new HttpError(400, `bad tokens: ${(e as Error).message}`);
        }
      }
      case "POST /v1/challenges": {
        admin();
        const c = need(deps.contribution, "contribution verification");
        const body = await readJson(req, maxBody);
        try {
          const ch = c.issue(hex32(body.agent, "agent"), hex32(body.chunkId, "chunkId"));
          return { challenge: toB64(ch) };
        } catch (e) {
          if (e instanceof HttpError) throw e;
          throw new HttpError(409, (e as Error).message);
        }
      }
      case "POST /v1/challenges/response": {
        const c = need(deps.contribution, "contribution verification");
        const body = await readJson(req, maxBody);
        try {
          return c.respond(b64Bytes(body.response, "response"));
        } catch (e) {
          if (e instanceof HttpError) throw e;
          throw new HttpError(400, (e as Error).message);
        }
      }
      case "POST /v1/receipts": {
        const c = need(deps.contribution, "contribution verification");
        const body = await readJson(req, maxBody);
        const cs =
          body.countersignature === undefined
            ? undefined
            : fromHex(str(body.countersignature, "countersignature", 128));
        const r = c.submitReceipt(b64Bytes(body.receipt, "receipt"), cs);
        if (!r.ok) throw new HttpError(409, r.reason);
        return r;
      }

      case "POST /v1/stats/reports": {
        const s = need(deps.stats, "public stats");
        const body = await readJson(req, maxBody);
        const r = s.submit(envelope<PublicStatsReport>(body.report, "report", STATS_REPORT_TYPE));
        if (!r.ok) throw new HttpError(409, r.reason);
        return r;
      }
      case "POST /v1/stats/opt-out": {
        const s = need(deps.stats, "public stats");
        const body = await readJson(req, maxBody);
        const r = s.optOut(envelope<StatsOptOut>(body.optOut, "optOut", STATS_OPT_OUT_TYPE));
        if (!r.ok) throw new HttpError(400, r.reason);
        return r;
      }
      case "GET /v1/stats":
        return need(deps.stats, "public stats").aggregate();

      case "POST /v1/analytics/settings": {
        const a = need(deps.analytics, "analytics");
        const body = await readJson(req, maxBody);
        const r = a.configure(
          envelope<AnalyticsSettingsBody>(body.settings, "settings", ANALYTICS_SETTINGS_TYPE),
        );
        if (!r.ok) throw new HttpError(400, r.reason);
        return r;
      }
      case "POST /v1/analytics/events": {
        const a = need(deps.analytics, "analytics");
        const body = await readJson(req, maxBody);
        const creator = hex32(body.creator, "creator");
        const ev = body.event as PlaybackEvent | undefined;
        if (typeof ev !== "object" || ev === null) throw new HttpError(400, "event required");
        return { recorded: a.record(creator, ev) };
      }
      case "POST /v1/analytics/summary": {
        const a = need(deps.analytics, "analytics");
        const body = await readJson(req, maxBody);
        const r = a.summary(
          envelope<AnalyticsReadBody>(body.request, "request", ANALYTICS_READ_TYPE),
        );
        if ("error" in r) throw new HttpError(403, r.error);
        return r;
      }
    }
    const m = /^\/v1\/contribution\/([0-9a-f]{64})$/.exec(url.pathname);
    if (req.method === "GET" && m) {
      const c = need(deps.contribution, "contribution verification");
      return c.confidence(m[1] as string);
    }
    throw new HttpError(404, "not found");
  };

  const listener = (req: IncomingMessage, res: ServerResponse): void => {
    res.setHeader("content-type", "application/json");
    res.setHeader("x-content-type-options", "nosniff");
    handle(req, res).then(
      (body) => {
        res.statusCode = 200;
        res.end(JSON.stringify(body));
      },
      (e: unknown) => {
        res.statusCode = e instanceof HttpError ? e.status : 500;
        res.end(JSON.stringify({ error: e instanceof HttpError ? e.message : "internal error" }));
        if (!res.writableEnded) req.resume();
      },
    );
  };
  const server: Server = o.tls ? createHttpsServer(o.tls, listener) : createHttpServer(listener);
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.maxHeadersCount = 50;

  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(o.port, o.host, () => {
      server.off("error", rej);
      res();
    });
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : o.port;
  const hostPart = o.host.includes(":") ? `[${o.host}]` : o.host;
  return {
    url: `${o.tls ? "https" : "http"}://${hostPart}:${port}`,
    port,
    close: () =>
      new Promise<void>((res) => {
        server.closeAllConnections();
        server.close(() => res());
      }),
  };
}
