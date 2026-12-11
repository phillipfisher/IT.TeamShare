import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";
import { isLoopbackHost } from "./config.js";
import { dashboardHtml } from "./dashboard.js";
import { tokenMatches } from "./identity.js";
import type { Logger } from "./log.js";
import { HttpError, type ControlRoute, type HttpMethod } from "./module.js";

export const MAX_BODY_BYTES = 8 * 1024 * 1024;

export interface MountedRoute extends ControlRoute {
  /** Absolute path including /v1 prefix. */
  path: string;
}

export interface ControlServerOptions {
  host: string;
  port: number;
  token: string;
  routes: MountedRoute[];
  log: Logger;
}

export interface ControlServer {
  url: string;
  port: number;
  close(): Promise<void>;
}

function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split("/");
  const b = path.split("/");
  if (a.length !== b.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    const p = a[i] as string;
    const s = b[i] as string;
    if (p.startsWith(":")) {
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(s)) return null;
      params[p.slice(1)] = s;
    } else if (p !== s) return null;
  }
  return params;
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(text);
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of req as AsyncIterable<Buffer>) {
    n += c.length;
    if (n > MAX_BODY_BYTES) throw new HttpError(413, "body-too-large");
    chunks.push(c);
  }
  if (n === 0) return null;
  const ct = req.headers["content-type"] ?? "";
  if (!/^application\/json\b/.test(ct)) throw new HttpError(415, "json-required");
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "bad-json");
  }
}

/**
 * Local control API. Listens on a loopback address only (enforced again here, not just in config),
 * requires `Authorization: Bearer <token>` for every /v1 route, checks the Host header against the
 * bound address to resist DNS rebinding, and rejects cross-origin browser requests.
 */
export async function startControlServer(opts: ControlServerOptions): Promise<ControlServer> {
  if (!isLoopbackHost(opts.host))
    throw new Error(`control API may only bind to loopback, refusing ${opts.host}`);
  let port = 0;
  const allowedHosts = (): Set<string> =>
    new Set([`${opts.host}:${port}`, `localhost:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`]);

  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://x");
      const host = req.headers.host ?? "";
      if (!allowedHosts().has(host)) return send(res, 403, { error: "bad-host" });
      const origin = req.headers.origin;
      if (origin !== undefined && !allowedHosts().has(origin.replace(/^http:\/\//, "")))
        return send(res, 403, { error: "cross-origin" });
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/dashboard")) {
        const nonce = randomBytes(16).toString("base64");
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
          "x-frame-options": "DENY",
          "referrer-policy": "no-referrer",
          "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
        });
        res.end(dashboardHtml(nonce));
        return;
      }
      if (!url.pathname.startsWith("/v1/")) return send(res, 404, { error: "not-found" });
      const auth = req.headers.authorization ?? "";
      const m = /^Bearer ([0-9a-f]{64})$/.exec(auth);
      if (!m || !tokenMatches(m[1] as string, opts.token)) {
        res.setHeader("www-authenticate", "Bearer");
        return send(res, 401, { error: "unauthorized" });
      }
      const method = (req.method ?? "GET") as HttpMethod;
      let found = false;
      for (const r of opts.routes) {
        const params = match(r.path, url.pathname);
        if (!params) continue;
        found = true;
        if (r.method !== method) continue;
        try {
          const body = method === "POST" || method === "PUT" ? await readBody(req) : null;
          const out = await r.handler({ method, path: url.pathname, params, body });
          return send(res, 200, out ?? { ok: true });
        } catch (e) {
          if (e instanceof HttpError)
            return send(res, e.status, { error: e.code, message: e.message });
          opts.log.error("control handler failed", {
            path: url.pathname,
            err: (e as Error).message,
          });
          return send(res, 500, { error: "internal" });
        }
      }
      return send(res, found ? 405 : 404, { error: found ? "method-not-allowed" : "not-found" });
    })().catch(() => {
      if (!res.headersSent) send(res, 500, { error: "internal" });
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.host, () => resolve());
  });
  port = (server.address() as AddressInfo).port;
  const hostPart = opts.host.includes(":") ? `[${opts.host}]` : opts.host;
  return {
    url: `http://${hostPart}:${port}`,
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
