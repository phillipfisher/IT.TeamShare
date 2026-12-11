// Test fixtures (TEST ONLY): a locally generated ES256 key pair stands in for the CMS signing
// key. Nothing is read from the CMS repositories.
import { randomBytes } from "node:crypto";
import { request } from "node:http";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SignJWT, exportJWK, generateKeyPair, type JWK, type JWTPayload } from "jose";
import { CmsJwtAuthenticator, PublisherServer, type PublisherServerOptions } from "../src/index.js";
import {
  makeCreator,
  tools,
  type Creator,
} from "../../../packages/publisher-core/test/fixtures.js";

export const testDir = dirname(fileURLToPath(import.meta.url));

export interface CmsFixture {
  publicJwk: JWK;
  token(claims?: JWTPayload, opts?: { expiresIn?: string | number; iat?: number }): Promise<string>;
}

export async function cmsFixture(): Promise<CmsFixture> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  return {
    publicJwk,
    token: async (claims = {}, opts = {}) => {
      const j = new SignJWT({ Id: "u1", Display: "User One", role: ["con_publisher"], ...claims })
        .setProtectedHeader({ alg: "ES256" })
        .setSubject(String(claims["sub"] ?? "user1@example.test"))
        .setIssuedAt(opts.iat)
        .setExpirationTime(opts.expiresIn ?? "1h");
      return j.sign(privateKey);
    },
  };
}

export const publisherClaims = { Id: "pub1", role: ["con_publisher"] };
export const adminClaims = { Id: "admin1", role: ["admin"] };
export const viewerClaims = { Id: "viewer1", role: [], SubscriptionLevel: 2 };

export interface TestServer {
  server: PublisherServer;
  creator: Creator;
  cms: CmsFixture;
  origin: string;
  setNow(t: number): void;
  now(): number;
}

export async function startServer(
  dataDir: string,
  over: Partial<PublisherServerOptions> = {},
  shared?: { creator: Creator; cms: CmsFixture; now?: { t: number } },
): Promise<TestServer> {
  const creator = shared?.creator ?? makeCreator();
  const cms = shared?.cms ?? (await cmsFixture());
  const clock = shared?.now ?? { t: Math.floor(Date.now() / 1000) };
  const origin = "https://publisher.example.test";
  const server = await PublisherServer.start({
    dataDir,
    creator: creator.root.publicKey,
    signer: creator.server,
    delegations: creator.delegations,
    authenticator: await CmsJwtAuthenticator.create({ jwk: cms.publicJwk }),
    publicOrigin: origin,
    keyReleaseOrigins: ["https://site.example.test"],
    csrfSecret: randomBytes(32),
    tools,
    chunkSize: 64 * 1024,
    quotaBytes: 1 << 30,
    maxUploadBytes: 50 << 20,
    retryDelaySeconds: 0,
    clock: () => clock.t,
    tickMs: 200,
    requestsPerMinute: 100_000,
    keyReleasesPerMinute: 100_000,
    log: () => undefined,
    ...over,
  });
  return {
    server,
    creator,
    cms,
    origin,
    setNow: (t) => {
      clock.t = t;
    },
    now: () => clock.t,
  };
}

/** A cookie-authenticated browser-like session: CMS `token` cookie + CSRF double submit. */
export async function cookieSession(
  base: string,
  token: string,
  origin: string,
): Promise<(path: string, init?: RequestInit) => Promise<Response>> {
  const r = await fetch(`${base}/api/session`, { headers: { cookie: `token=${token}` } });
  if (r.status !== 200) throw new Error(`session ${r.status}`);
  const csrf = ((await r.json()) as { csrf: string }).csrf;
  return (path, init = {}) =>
    fetch(`${base}${path}`, {
      ...init,
      headers: {
        cookie: `token=${token}; ts_csrf=${csrf}`,
        origin,
        "x-csrf-token": csrf,
        "content-type": "application/json",
        ...(init.headers as Record<string, string> | undefined),
      },
    });
}

/** Sends the first `send` bytes of a PUT body, then drops the connection (client crash). */
export function abortedPut(
  url: string,
  headers: Record<string, string>,
  body: Buffer,
  send: number,
): Promise<void> {
  return new Promise((resolve) => {
    const req = request(url, {
      method: "PUT",
      headers: { ...headers, "content-length": String(body.length) },
    });
    req.on("error", () => resolve());
    req.write(body.subarray(0, send), () => {
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 200);
    });
  });
}
