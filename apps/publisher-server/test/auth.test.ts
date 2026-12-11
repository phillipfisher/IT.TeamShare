import { createHmac } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { CmsJwtAuthenticator } from "../src/index.js";
import { removeDir, scratch } from "../../../packages/publisher-core/test/fixtures.js";
import {
  adminClaims,
  cookieSession,
  publisherClaims,
  startServer,
  testDir,
  viewerClaims,
  type TestServer,
} from "./helpers.js";

let dir: string;
let t: TestServer;
let base: string;

beforeAll(async () => {
  dir = await scratch(testDir, "auth");
  const importRoot = join(dir, "import");
  await mkdir(importRoot, { recursive: true });
  await writeFile(join(importRoot, "ok.mp4"), "not really a video");
  await writeFile(join(dir, "secret.txt"), "secret");
  t = await startServer(join(dir, "server"), { importRoot });
  base = t.server.url;
});
afterAll(async () => {
  await t.server.close();
  await removeDir(dir);
});

const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const bearer = (tok: string, extra: Record<string, string> = {}) => ({
  authorization: `Bearer ${tok}`,
  ...extra,
});
const status = async (path: string, headers: Record<string, string>) =>
  (await fetch(`${base}${path}`, { headers })).status;

describe("CMS JWT authentication (real HTTP, test ES256 key)", () => {
  it("accepts a valid publisher token via Bearer and via the CMS `token` cookie", async () => {
    const tok = await t.cms.token(publisherClaims);
    expect(await status("/api/jobs", bearer(tok))).toBe(200);
    expect(await status("/api/jobs", { cookie: `token=${tok}` })).toBe(200);
    const s = (await (await fetch(`${base}/api/session`, { headers: bearer(tok) })).json()) as {
      user: { id: string };
      canPublish: boolean;
      isAdmin: boolean;
    };
    expect(s).toMatchObject({ user: { id: "pub1" }, canPublish: true, isAdmin: false });
  });

  it("rejects missing, expired, forged, alg=none and HS256-confused tokens with 401", async () => {
    const r = await fetch(`${base}/api/jobs`);
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toMatch(/Bearer/);
    const expired = await t.cms.token(publisherClaims, {
      iat: Math.floor(Date.now() / 1000) - 7200,
      expiresIn: Math.floor(Date.now() / 1000) - 3600,
    });
    expect(await status("/api/jobs", bearer(expired))).toBe(401);

    const other = await generateKeyPair("ES256");
    const forged = await new SignJWT({ ...publisherClaims })
      .setProtectedHeader({ alg: "ES256" })
      .setSubject("x")
      .setExpirationTime("1h")
      .sign(other.privateKey);
    expect(await status("/api/jobs", bearer(forged))).toBe(401);

    const payload = { sub: "x", ...adminClaims, exp: Math.floor(Date.now() / 1000) + 3600 };
    const none = `${b64u({ alg: "none", typ: "JWT" })}.${b64u(payload)}.`;
    expect(await status("/api/jobs", bearer(none))).toBe(401);
    expect(await status("/api/jobs", { cookie: `token=${none}` })).toBe(401);

    // Algorithm confusion: HMAC "signed" with the public key material as the secret.
    const head = `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u(payload)}`;
    for (const secret of [JSON.stringify(t.cms.publicJwk), String(t.cms.publicJwk.x)]) {
      const sig = createHmac("sha256", secret).update(head).digest("base64url");
      expect(await status("/api/jobs", bearer(`${head}.${sig}`))).toBe(401);
    }
    // Tampered payload with the original signature.
    const good = await t.cms.token(publisherClaims);
    const [h, , s] = good.split(".");
    expect(await status("/api/jobs", bearer(`${h}.${b64u(payload)}.${s}`))).toBe(401);
    expect(await status("/api/jobs", { authorization: "Basic abc" })).toBe(401);
  });

  it("enforces roles: viewers cannot publish, publishers cannot administer", async () => {
    const viewer = await t.cms.token(viewerClaims);
    expect(await status("/api/jobs", bearer(viewer))).toBe(403);
    expect(await status("/api/dashboard", bearer(viewer))).toBe(403);
    const pub = await t.cms.token(publisherClaims);
    const r = await fetch(`${base}/api/policy`, {
      method: "PUT",
      headers: bearer(pub, { "content-type": "application/json" }),
      body: JSON.stringify({ replication: { minReplicas: 1 } }),
    });
    expect(r.status).toBe(403);
    const admin = await t.cms.token(adminClaims);
    expect(await status("/api/dashboard", bearer(admin))).toBe(200);
  });

  it("checks aud when configured, token age (D-3 interim) and the revalidation hook", async () => {
    const mkReq = (tok: string) =>
      ({
        headers: { authorization: `Bearer ${tok}` },
      }) as unknown as import("node:http").IncomingMessage;
    const aud = await CmsJwtAuthenticator.create({
      jwk: t.cms.publicJwk,
      expectedAudience: "teamshare",
    });
    await expect(aud.authenticate(mkReq(await t.cms.token({ aud: "other" })))).rejects.toThrow(
      /invalid/,
    );
    await expect(aud.authenticate(mkReq(await t.cms.token()))).rejects.toThrow(/invalid/);
    expect(await aud.authenticate(mkReq(await t.cms.token({ aud: "teamshare" })))).toBeTruthy();

    const age = await CmsJwtAuthenticator.create({ jwk: t.cms.publicJwk, maxTokenAgeSeconds: 600 });
    const old = await t.cms.token({}, { iat: Math.floor(Date.now() / 1000) - 3600 });
    await expect(age.authenticate(mkReq(old))).rejects.toThrow();
    expect(await age.authenticate(mkReq(await t.cms.token()))).toBeTruthy();

    const revoked = await CmsJwtAuthenticator.create({
      jwk: t.cms.publicJwk,
      revalidate: async (p) => p.id !== "u1",
    });
    await expect(revoked.authenticate(mkReq(await t.cms.token()))).rejects.toThrow(/revoked/);
    const failing = await CmsJwtAuthenticator.create({
      jwk: t.cms.publicJwk,
      revalidate: () => Promise.reject(new Error("CMS down")),
    });
    await expect(failing.authenticate(mkReq(await t.cms.token({ Id: "x" })))).rejects.toThrow();

    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    await expect(CmsJwtAuthenticator.create({ jwk: await exportJWK(privateKey) })).rejects.toThrow(
      /public/,
    );
  });
});

describe("CSRF and Origin checks on cookie-authenticated mutations", () => {
  it("requires the double-submit token and an allowed Origin", async () => {
    const tok = await t.cms.token(publisherClaims);
    const body = JSON.stringify({ name: "a.mp4", size: 10 });
    const post = (headers: Record<string, string>) =>
      fetch(`${base}/api/uploads`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body,
      });
    const sess = await cookieSession(base, tok, t.origin);
    const ok = await sess("/api/uploads", { method: "POST", body });
    expect(ok.status).toBe(201);
    const csrf = (
      (await (
        await fetch(`${base}/api/session`, { headers: { cookie: `token=${tok}` } })
      ).json()) as {
        csrf: string;
      }
    ).csrf;

    expect((await post({ cookie: `token=${tok}`, origin: t.origin })).status).toBe(403); // no token
    expect(
      (
        await post({
          cookie: `token=${tok}; ts_csrf=${csrf}`,
          origin: t.origin,
          "x-csrf-token": "x",
        })
      ).status,
    ).toBe(403); // mismatch
    expect(
      (await post({ cookie: `token=${tok}; ts_csrf=${csrf}`, "x-csrf-token": csrf })).status,
    ).toBe(403); // no Origin
    expect(
      (
        await post({
          cookie: `token=${tok}; ts_csrf=${csrf}`,
          origin: "https://evil.example",
          "x-csrf-token": csrf,
        })
      ).status,
    ).toBe(403); // wrong Origin
    // A token issued for another user does not validate.
    const other = await t.cms.token({ ...publisherClaims, Id: "pub2" });
    expect(
      (
        await post({
          cookie: `token=${other}; ts_csrf=${csrf}`,
          origin: t.origin,
          "x-csrf-token": csrf,
        })
      ).status,
    ).toBe(403);
    // Bearer clients skip CSRF but a browser Origin that is not allowed is still refused.
    expect((await post(bearer(tok))).status).toBe(201);
    expect((await post(bearer(tok, { origin: "https://evil.example" }))).status).toBe(403);
  });
});

describe("path traversal on import paths and upload names", () => {
  it("rejects every escape attempt with 400 and imports a valid file", async () => {
    const tok = await t.cms.token(publisherClaims);
    const job = (importPath: string) =>
      fetch(`${base}/api/jobs`, {
        method: "POST",
        headers: bearer(tok, { "content-type": "application/json" }),
        body: JSON.stringify({ source: { importPath }, kind: "file" }),
      });
    for (const p of [
      "../secret.txt",
      "..\\secret.txt",
      "%2e%2e/secret.txt",
      "..%2fsecret.txt",
      join(dir, "secret.txt"),
      "/etc/passwd",
      "\\\\localhost\\c$\\secret.txt",
      "C:/Windows/win.ini",
      "ok.mp4/../../secret.txt",
    ])
      expect((await job(p)).status, p).toBe(400);
    expect((await job("ok.mp4")).status).toBe(201);

    for (const name of [
      "../x.mp4",
      "a/b.mp4",
      "..\\x.mp4",
      "C:\\x.mp4",
      "%2e%2e%2fx",
      "\\\\h\\s\\x",
    ]) {
      const r = await fetch(`${base}/api/uploads`, {
        method: "POST",
        headers: bearer(tok, { "content-type": "application/json" }),
        body: JSON.stringify({ name, size: 10 }),
      });
      expect(r.status, name).toBe(400);
    }
    expect(await status("/api/uploads/..%2f..%2fx", bearer(tok))).toBe(404);
  });
});

describe("dashboard and security headers", () => {
  it("serves the static dashboard with strict headers", async () => {
    const r = await fetch(`${base}/dashboard/`);
    expect(r.status).toBe(200);
    expect(await r.text()).toMatch(/<html/i);
    expect(r.headers.get("content-security-policy")).toMatch(
      /default-src 'self'|default-src 'none'/,
    );
    expect(r.headers.get("x-content-type-options")).toBe("nosniff");
    expect(r.headers.get("x-frame-options")).toBe("DENY");
    expect(r.headers.get("strict-transport-security")).toBeTruthy();
    expect((await fetch(`${base}/dashboard/dashboard.js`)).status).toBe(200);
    expect((await fetch(`${base}/dashboard/../src/server.ts`)).status).toBe(404);
    const api = await fetch(`${base}/api/publications`);
    expect(api.headers.get("cache-control")).toMatch(/no-store/);
  });
});
