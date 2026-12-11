import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import { chmod, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { atomicWriteFile } from "./util.js";

/**
 * Desktop system-browser login: OAuth 2.0 authorization code + PKCE (RFC 7636) with a loopback
 * redirect (RFC 8252). PENDING CMS SUPPORT: the CMS has no authorization endpoint today
 * (CMS-FINDINGS #5, ADR-005(b)); this client is tested against a local fixture server only.
 */
export interface PkceConfig {
  authorizeUrl: string;
  tokenUrl: string;
  clientId: string;
  scope?: string;
}

export interface TokenSet {
  accessToken: string;
  tokenType: string;
  /** Unix seconds. */
  expiresAt: number | null;
  refreshToken: string | null;
}

const b64url = (b: Buffer): string => b.toString("base64url");
const isLoopback = (u: URL): boolean => ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);

export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = b64url(randomBytes(48));
  return { verifier, challenge: b64url(createHash("sha256").update(verifier).digest()) };
}

function requireSecure(url: string): URL {
  const u = new URL(url);
  if (u.protocol !== "https:" && !isLoopback(u))
    throw new Error(`${url} must use https (loopback excepted for local fixtures)`);
  return u;
}

/**
 * Opens the system browser via `openBrowser` (never an embedded browser; never copies cookies
 * or passwords), waits for the loopback redirect, validates `state`, then exchanges the code.
 */
export async function pkceLogin(
  cfg: PkceConfig,
  openBrowser: (url: string) => void | Promise<void>,
  opts: { timeoutMs?: number } = {},
): Promise<TokenSet> {
  const authorize = requireSecure(cfg.authorizeUrl);
  const tokenUrl = requireSecure(cfg.tokenUrl);
  const { verifier, challenge } = pkcePair();
  const state = b64url(randomBytes(32));
  let server: Server | undefined;
  try {
    const code = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("login timed out")),
        opts.timeoutMs ?? 300_000,
      );
      server = createServer((req, res) => {
        const u = new URL(req.url ?? "/", "http://127.0.0.1");
        if (u.pathname !== "/callback") {
          res.writeHead(404).end();
          return;
        }
        const got = Buffer.from(u.searchParams.get("state") ?? "");
        const want = Buffer.from(state);
        const stateOk = got.length === want.length && timingSafeEqual(got, want);
        res.writeHead(200, {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "no-store",
        });
        if (!stateOk) {
          res.end("Login failed: state mismatch. You can close this window.");
          clearTimeout(timer);
          reject(new Error("state mismatch"));
          return;
        }
        const err = u.searchParams.get("error");
        const c = u.searchParams.get("code");
        res.end(
          err || !c
            ? "Login failed. You can close this window."
            : "Signed in. You can close this window.",
        );
        clearTimeout(timer);
        if (err || !c) reject(new Error(`authorization failed: ${err ?? "no code"}`));
        else resolve(c);
      });
      server.listen(0, "127.0.0.1", () => {
        const port = (server?.address() as { port: number }).port;
        const url = new URL(authorize);
        url.searchParams.set("response_type", "code");
        url.searchParams.set("client_id", cfg.clientId);
        url.searchParams.set("redirect_uri", `http://127.0.0.1:${port}/callback`);
        url.searchParams.set("code_challenge", challenge);
        url.searchParams.set("code_challenge_method", "S256");
        url.searchParams.set("state", state);
        if (cfg.scope) url.searchParams.set("scope", cfg.scope);
        Promise.resolve(openBrowser(url.toString())).catch(reject);
      });
    });
    const port = (server?.address() as { port: number }).port;
    const res = await fetch(tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: `http://127.0.0.1:${port}/callback`,
        client_id: cfg.clientId,
        code_verifier: verifier,
      }).toString(),
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`token exchange failed: ${res.status}`);
    const t = (await res.json()) as {
      access_token?: unknown;
      token_type?: unknown;
      expires_in?: unknown;
      refresh_token?: unknown;
    };
    if (typeof t.access_token !== "string" || t.access_token.length === 0)
      throw new Error("token response has no access_token");
    return {
      accessToken: t.access_token,
      tokenType: typeof t.token_type === "string" ? t.token_type : "Bearer",
      expiresAt:
        typeof t.expires_in === "number" ? Math.floor(Date.now() / 1000) + t.expires_in : null,
      refreshToken: typeof t.refresh_token === "string" ? t.refresh_token : null,
    };
  } finally {
    await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
  }
}

/** Where a desktop profile keeps its credential. OS keychain integration is pending. */
export interface CredentialStore {
  load(): Promise<TokenSet | null>;
  save(t: TokenSet): Promise<void>;
  clear(): Promise<void>;
}

/**
 * Fallback credential store: a 0600 file inside the (isolated) profile directory. On Windows the
 * mode bits are advisory; the profile directory should live under the user's profile ACL.
 */
export class FileCredentialStore implements CredentialStore {
  private readonly path: string;

  constructor(profileDir: string) {
    this.path = join(profileDir, "credentials.json");
  }

  async load(): Promise<TokenSet | null> {
    try {
      return JSON.parse(await readFile(this.path, "utf8")) as TokenSet;
    } catch {
      return null;
    }
  }

  async save(t: TokenSet): Promise<void> {
    await atomicWriteFile(this.path, JSON.stringify(t), 0o600);
    await chmod(this.path, 0o600).catch(() => undefined);
  }

  async clear(): Promise<void> {
    await rm(this.path, { force: true });
  }
}
