import { request } from "node:http";
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes, toHex } from "@teamshare/crypto";
import { encode } from "@teamshare/protocol";
import {
  WireError,
  decodeMessage,
  encodeMessage,
  type WireMessage,
} from "@teamshare/native-network";
import {
  AgentDaemon,
  ConfigError,
  createLogger,
  isLoopbackHost,
  loadConfig,
  loadOrCreateIdentity,
  loadOrCreateToken,
  parseBytes,
  parseInvitation,
  signInvitation,
  silentLogger,
  startControlServer,
  tokenMatches,
  TOKEN_FILE,
} from "../src/index.js";
import { parseArgs } from "../src/main.js";
import { dataDirs, testConfig } from "./helpers.js";

let dirs: Awaited<ReturnType<typeof dataDirs>>;
beforeAll(async () => {
  dirs = await dataDirs();
});
afterAll(async () => {
  await dirs.cleanup();
});

describe("config", () => {
  it("applies file, env and overrides in order and parses byte sizes", () => {
    const c = loadConfig({
      env: {
        TEAMSHARE_STORAGE_BYTES: "2 GiB",
        TEAMSHARE_BOOTSTRAP: "10.0.0.1:49737",
        TEAMSHARE_REGION: "eu",
      },
      overrides: { dataDir: dirs.make("cfg") },
    });
    expect(c.modules.teamshare.storageBytes).toBe(2 * 1024 ** 3);
    expect(c.network.bootstrap).toEqual(["10.0.0.1:49737"]);
    expect(c.region).toBe("eu");
    expect(parseBytes("1.5 kb")).toBe(1500);
    expect(() => parseBytes("-1")).toThrow();
  });

  it("refuses a non-loopback control binding", () => {
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("::1")).toBe(true);
    for (const host of ["0.0.0.0", "192.168.1.2", "::", "example.com", "localhost.evil.com"]) {
      expect(isLoopbackHost(host)).toBe(false);
      expect(() => loadConfig({ overrides: { control: { host } } })).toThrow(ConfigError);
      expect(() => loadConfig({ env: { TEAMSHARE_CONTROL_HOST: host } })).toThrow(ConfigError);
    }
  });

  it("rejects unknown scheduler parameters", () => {
    expect(() =>
      loadConfig({ overrides: { modules: { teamshare: { scheduler: { bogus: 1 } } } } }),
    ).toThrow(/unknown scheduler param/);
  });
});

describe("identity and token", () => {
  it("persists the Ed25519 identity and a 256-bit control token", async () => {
    const dir = dirs.make("id");
    const a = await loadOrCreateIdentity(dir);
    const b = await loadOrCreateIdentity(dir);
    expect(toHex(a.publicKey)).toBe(toHex(b.publicKey));
    const t = await loadOrCreateToken(dir);
    expect(t).toMatch(/^[0-9a-f]{64}$/);
    expect(await loadOrCreateToken(dir)).toBe(t);
    expect(tokenMatches(t, t)).toBe(true);
    expect(tokenMatches(`${t.slice(0, 63)}0`, t)).toBe(t.endsWith("0"));
    expect(tokenMatches("short", t)).toBe(false);
    if (process.platform !== "win32") {
      expect((await stat(join(dir, TOKEN_FILE))).mode & 0o077).toBe(0);
    }
  });
});

describe("wire codec", () => {
  it("round-trips messages and rejects malformed frames", () => {
    const msgs: WireMessage[] = [
      { t: "get", rid: 7, id: randomBytes(32) },
      { t: "data", rid: 7, data: null },
      { t: "want", hash: randomBytes(32) },
      {
        t: "report",
        creator: randomBytes(32),
        report: {
          region: "eu",
          reportedAt: 1,
          allocationBytes: 10,
          freeBytes: 5,
          freeLiveBytes: 0,
          accepting: true,
          holdings: [{ publication: "p", chunks: [0, 2] }],
          releasing: [],
        },
      },
    ];
    for (const m of msgs) expect(decodeMessage(encodeMessage(m))).toEqual(m);
    expect(() => decodeMessage(encode({ t: "get", rid: -1, id: randomBytes(32) }))).toThrow(
      WireError,
    );
    expect(() => decodeMessage(encode({ t: "nope" }))).toThrow(WireError);
    expect(() => decodeMessage(new Uint8Array([0xff, 0x00]))).toThrow(WireError);
  });
});

describe("invitations", () => {
  it("verifies root signatures and rejects tampering or plain-http origins", () => {
    const root = generateKeyPair();
    const inv = signInvitation(
      { v: 1, creator: toHex(root.publicKey), name: "Creator", origin: "https://creator.example" },
      root,
    );
    expect(parseInvitation(inv).signed).toBe(true);
    expect(() => parseInvitation({ ...inv, name: "Mallory" })).toThrow(/signature/);
    expect(parseInvitation({ v: 1, creator: inv.creator, name: "x" }).signed).toBe(false);
    expect(() =>
      parseInvitation({ v: 1, creator: inv.creator, name: "x", origin: "http://a.example" }),
    ).toThrow(/https/);
  });
});

describe("cli", () => {
  it("parses subcommands and flags", () => {
    const a = parseArgs(["enroll", "--invite", "inv.json", "--storage", "5GB", "--yes"]);
    expect(a.cmd).toBe("enroll");
    expect(a.opts.get("storage")).toBe("5GB");
    expect(a.opts.get("yes")).toBe(true);
  });
});

/** Raw HTTP so the Host and Origin headers can be forged (fetch does not allow that). */
function call(
  port: number,
  path: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<{ status: number; body: string; headers: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: "127.0.0.1", port, path, method: opts.method ?? "GET", headers: opts.headers ?? {} },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (d: string) => (body += d));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body, headers: res.headers }));
      },
    );
    req.on("error", reject);
    req.end(opts.body);
  });
}

describe("control API", () => {
  let daemon: AgentDaemon;
  let port: number;
  let auth: Record<string, string>;

  beforeAll(async () => {
    const cfg = testConfig(dirs.make("ctl"), [], {}, true);
    daemon = new AgentDaemon(cfg, [], { log: silentLogger });
    await daemon.start();
    port = Number(new URL(daemon.controlUrl as string).port);
    auth = { authorization: `Bearer ${daemon.token}` };
  });
  afterAll(async () => {
    await daemon.stop();
  });

  it("binds to loopback and refuses other hosts", async () => {
    expect(new URL(daemon.controlUrl as string).hostname).toBe("127.0.0.1");
    await expect(
      startControlServer({
        host: "0.0.0.0",
        port: 0,
        token: daemon.token,
        routes: [],
        log: silentLogger,
      }),
    ).rejects.toThrow(/loopback/);
  });

  it("rejects missing and wrong tokens", async () => {
    expect((await call(port, "/v1/status")).status).toBe(401);
    expect(
      (await call(port, "/v1/status", { headers: { authorization: "Bearer nope" } })).status,
    ).toBe(401);
    const wrong = `Bearer ${"0".repeat(64)}`;
    expect((await call(port, "/v1/status", { headers: { authorization: wrong } })).status).toBe(
      401,
    );
    const ok = await call(port, "/v1/status", { headers: auth });
    expect(ok.status).toBe(200);
    expect(JSON.parse(ok.body).agent.id).toBe(daemon.agentId);
    expect(ok.headers["cache-control"]).toBe("no-store");
  });

  it("blocks DNS-rebinding hosts and cross-origin requests", async () => {
    const rebind = await call(port, "/v1/status", {
      headers: { ...auth, host: `evil.example:${port}` },
    });
    expect(rebind.status).toBe(403);
    const cross = await call(port, "/v1/status", {
      headers: { ...auth, origin: "https://evil.example" },
    });
    expect(cross.status).toBe(403);
    const same = await call(port, "/v1/status", {
      headers: { ...auth, origin: `http://127.0.0.1:${port}` },
    });
    expect(same.status).toBe(200);
  });

  it("serves the dashboard with a CSP and requires JSON bodies", async () => {
    const page = await call(port, "/");
    expect(page.status).toBe(200);
    expect(String(page.headers["content-security-policy"])).toContain("default-src 'none'");
    expect(page.body).not.toContain(daemon.token);
    const notJson = await call(port, "/v1/status", {
      method: "POST",
      headers: { ...auth, "content-type": "text/plain" },
      body: "x",
    });
    expect([405, 415]).toContain(notJson.status);
    expect((await call(port, "/v1/nothing", { headers: auth })).status).toBe(404);
  });

  it("does not log the token", async () => {
    const lines: string[] = [];
    const log = createLogger("debug", (l) => lines.push(l));
    log.info("x", { token: "secret-value", authorization: "Bearer y" });
    expect(lines.join("\n")).not.toMatch(/secret-value|Bearer y/);
  });
});
