import { createHmac } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { TurnCredentialIssuer } from "@teamshare/verification";
import { COTURN_DENIED_PEER_RANGES, coturnConfig } from "../src/coturn.js";
import { loadConfig } from "../src/config.js";
import { coturnConfigFor, startRelayServices } from "../src/services.js";

const SECRET = "coturn-shared-secret-0123456789";

describe("coturn production configuration", () => {
  it("uses the same REST credential scheme as coturn's use-auth-secret", () => {
    const c = new TurnCredentialIssuer({ secret: SECRET }).issue("scope-1", 300);
    // coturn: password = base64(HMAC-SHA1(static-auth-secret, username)), username "<expiry>:<id>".
    const expected = createHmac("sha1", SECRET).update(c.username).digest("base64");
    expect(c.credential).toBe(expected);
    expect(c.username).toMatch(/^\d+:scope-1$/);
  });

  it("generates a locked-down turnserver.conf", () => {
    const conf = coturnConfig({
      realm: "teamshare.example.net",
      secret: SECRET,
      relayIp: "203.0.113.10",
      externalIp: "198.51.100.20/10.0.0.5",
      cert: "/etc/ssl/turn.pem",
      pkey: "/etc/ssl/turn.key",
      userQuota: 2,
      maxBps: 1_000_000,
    });
    const lines = conf.trim().split("\n");
    for (const l of [
      "use-auth-secret",
      `static-auth-secret=${SECRET}`,
      "realm=teamshare.example.net",
      "fingerprint",
      "no-cli",
      "no-multicast-peers",
      "no-tcp-relay",
      "user-quota=2",
      "max-bps=1000000",
      "tls-listening-port=5349",
      "no-tlsv1",
      "denied-peer-ip=203.0.113.10-203.0.113.10",
      "external-ip=198.51.100.20/10.0.0.5",
    ])
      expect(lines).toContain(l);
    for (const r of COTURN_DENIED_PEER_RANGES) expect(lines).toContain(`denied-peer-ip=${r}`);
    expect(lines.some((l) => l.startsWith("allowed-peer-ip"))).toBe(false);
    expect(coturnConfig({ realm: "r", secret: SECRET })).toContain("\nno-tls\nno-dtls\n");

    expect(() => coturnConfig({ realm: "r", secret: "short" })).toThrow();
    expect(() => coturnConfig({ realm: "r\nno-auth", secret: SECRET })).toThrow(/newlines/);
    expect(() => coturnConfig({ realm: "r", secret: SECRET, relayIp: "1.2.3.4\nx=y" })).toThrow();
    expect(() =>
      coturnConfig({ realm: "r", secret: SECRET, allowedPeerRanges: ["10.0.0.0/8"] }),
    ).toThrow();
  });

  it("external mode issues coturn-compatible credentials without running a TURN server", async () => {
    const cfg = {
      publicHost: "127.0.0.1",
      region: "eu",
      turn: {
        enabled: true,
        mode: "external" as const,
        secret: SECRET,
        realm: "teamshare.example.net",
        urls: [
          "turn:turn.example.net:3478?transport=udp",
          "turns:turn.example.net:5349?transport=tcp",
        ],
      },
      http: { host: "127.0.0.1", port: 0 },
      announcements: { enabled: true },
    };
    expect(coturnConfigFor(cfg)).toContain("realm=teamshare.example.net");
    const relay = await startRelayServices(cfg);
    try {
      expect(relay.turn).toBeNull();
      const res = await fetch(`${relay.http.url}/v1/turn/credentials`, { method: "POST" });
      const body = (await res.json()) as { urls: string[]; username: string; credential: string };
      expect(body.urls).toEqual(cfg.turn.urls);
      expect(body.credential).toBe(
        createHmac("sha1", SECRET).update(body.username).digest("base64"),
      );
      // Production announcements carry the public coturn URIs.
      expect(relay.announcer!.current().map((a) => a.body.kind)).toEqual(["turn"]);
    } finally {
      await relay.close();
    }
  });
});

describe("configuration loading", () => {
  const dir = join(fileURLToPath(new URL(".", import.meta.url)), `.scratch-${process.pid}`);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("reads secrets from env or *_FILE and never requires them in the JSON file", () => {
    mkdirSync(dir, { recursive: true });
    const cfgPath = join(dir, "relay.json");
    const secretPath = join(dir, "turn-secret");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        publicHost: "relay.example.net",
        region: "eu",
        http: { host: "0.0.0.0", port: 8080 },
        turn: { enabled: true, mode: "external", urls: ["turn:relay.example.net:3478"] },
      }),
    );
    writeFileSync(secretPath, `${SECRET}\n`);
    const cfg = loadConfig(cfgPath, {
      TEAMSHARE_RELAY_TURN_SECRET_FILE: secretPath,
      TEAMSHARE_RELAY_ADMIN_TOKEN: "admin-token",
      TEAMSHARE_RELAY_HTTP_PORT: "9090",
      TEAMSHARE_RELAY_REGION: "na-east",
    });
    expect(cfg.turn?.secret).toBe(SECRET);
    expect(cfg.http).toEqual({ host: "0.0.0.0", port: 9090, adminToken: "admin-token" });
    expect(cfg.region).toBe("na-east");
    expect(cfg.publicHost).toBe("relay.example.net");
  });

  it("refuses weak TURN secrets and malformed operator seeds", async () => {
    const base = { publicHost: "127.0.0.1", region: "eu", http: { host: "127.0.0.1", port: 0 } };
    await expect(
      startRelayServices({
        ...base,
        turn: { enabled: true, mode: "external", secret: "short", urls: ["turn:a.example.net"] },
      }),
    ).rejects.toThrow(/at least 16/);
    await expect(startRelayServices({ ...base, operatorSeed: "abc" })).rejects.toThrow(/seed/);
  });
});
