import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { generateKeyPair, hash, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import {
  createStatsReport,
  encodeEnvelope,
  precomputeChallengeTokens,
  respondToChallenge,
  signEnvelope,
  signReceipt,
  type StorageChallenge,
} from "@teamshare/verification";
import type { RelayConfig } from "../src/config.js";
import { fromB64, toB64 } from "../src/contribution.js";
import { StateFiles } from "../src/persistence.js";
import { startRelayServices, type RelayServices } from "../src/services.js";
import { ANALYTICS_SETTINGS_TYPE, signStatsOptOut } from "../src/stats.js";
import { TurnClient } from "../src/stun.js";
import { scopeOfUsername } from "../src/turn.js";
import { freeUdpPort, udpEcho, waitFor } from "./helpers.js";

const ADMIN = "admin-token-for-tests-0123456789";
const TURN_SECRET = "persist-turn-secret-0123456789abcdef";
const ROOT = fileURLToPath(new URL("./.data/", import.meta.url));
const MAIN = fileURLToPath(new URL("../dist/main.js", import.meta.url));
const b64 = (u: Uint8Array): string => Buffer.from(u).toString("base64");

afterAll(() => rmSync(ROOT, { recursive: true, force: true }));

function freshDir(): string {
  const d = join(ROOT, `relay-${toHex(randomBytes(6))}`);
  mkdirSync(d, { recursive: true });
  return d;
}

type Res = { status: number; json: Record<string, unknown> };
async function call(base: string, method: string, path: string, body?: unknown, token?: string) {
  const res = await fetch(base + path, {
    method,
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> } as Res;
}

function receiptBody(server: KeyPair, client: KeyPair, counter = 1): { receipt: string } {
  const now = Date.now();
  const r = signReceipt(
    {
      receiptId: randomBytes(16),
      server: server.publicKey,
      client: client.publicKey,
      sessionId: "s1",
      counter,
      bytes: 1000,
      chunkCount: 1,
      chunkIds: [randomBytes(32)],
      windowStart: now - 1000,
      windowEnd: now,
    },
    client,
  );
  return { receipt: b64(encodeEnvelope(r)) };
}

const settingsBody = (creator: KeyPair, mode: string, at: number): { settings: string } => ({
  settings: b64(
    encodeEnvelope(
      signEnvelope(ANALYTICS_SETTINGS_TYPE, { creator: creator.publicKey, mode, at }, creator),
    ),
  ),
});

const statsData = {
  region: "eu" as const,
  capacityBytes: 1e10,
  usedBytes: 1e9,
  relayBandwidthBps: 0,
};

function baseConfig(dataDir: string): RelayConfig {
  return {
    publicHost: "127.0.0.1",
    region: "eu",
    development: true,
    dataDir,
    http: { host: "127.0.0.1", port: 0, adminToken: ADMIN, requestsPerIpPerMinute: 10_000 },
    contribution: { enabled: true },
    publicStats: { collect: true, k: 2 },
    analytics: { enabled: true },
  };
}

describe("relay state persistence (real HTTP/UDP sockets, restarted instances)", () => {
  it("keeps replay protection, tokens, outcomes, opt-outs, analytics and TURN usage across a restart", async () => {
    const dir = freshDir();
    const cfg = async (): Promise<RelayConfig> => ({
      ...baseConfig(dir),
      turn: {
        enabled: true,
        mode: "embedded",
        secret: TURN_SECRET,
        host: "127.0.0.1",
        port: await freeUdpPort(),
        relayIp: "127.0.0.1",
        credentialTtlSeconds: 300,
        credentialsPerIpPerMinute: 100,
        peerPolicy: { allowPeers: ["127.0.0.1"] },
        quotas: { maxBytesPerUser: 3000 },
      },
    });
    const echo = await udpEcho();
    let relay: RelayServices | null = await startRelayServices(await cfg());
    try {
      const url = relay.http.url;
      const operatorId = relay.operatorId;

      // TURN: relay 1000 bytes each way (2000 charged to the credential scope).
      const cred = await call(url, "POST", "/v1/turn/credentials");
      const username = cred.json.username as string;
      const scope = scopeOfUsername(username) as string;
      const turnClient = (r: RelayServices): TurnClient =>
        new TurnClient({
          server: { address: "127.0.0.1", port: r.turn!.port },
          username,
          password: cred.json.credential as string,
        });
      const tc = turnClient(relay);
      try {
        await tc.allocate();
        await tc.createPermission(["127.0.0.1"]);
        const got: Buffer[] = [];
        tc.onData((_f, d) => got.push(d));
        await tc.send({ address: "127.0.0.1", port: echo.port }, Buffer.alloc(1000, 1));
        await waitFor(() => got.length === 1);
      } finally {
        tc.close();
      }
      expect(relay.turn!.usage(scope)).toBe(2000);

      // Receipts.
      const agent = generateKeyPair();
      const client = generateKeyPair();
      const receipt = receiptBody(agent, client, 1);
      expect((await call(url, "POST", "/v1/receipts", receipt)).status).toBe(200);

      // Challenge tokens: three uploaded, one consumed by a passed challenge.
      const chunk = randomBytes(16 * 1024);
      const chunkId = hash(chunk);
      const tokens = precomputeChallengeTokens(chunkId, chunk, 3, { rangeLength: 512 });
      const up = { chunkSize: chunk.length, tokens: toB64(tokens) };
      expect((await call(url, "POST", "/v1/challenges/tokens", up, ADMIN)).json.added).toBe(3);
      const issued = await call(
        url,
        "POST",
        "/v1/challenges",
        { agent: toHex(agent.publicKey), chunkId: toHex(chunkId) },
        ADMIN,
      );
      const ch = fromB64(issued.json.challenge as string) as StorageChallenge;
      const response = b64(encodeEnvelope(respondToChallenge(ch, chunk, agent, Date.now())));
      expect((await call(url, "POST", "/v1/challenges/response", { response })).json.ok).toBe(true);

      // Public stats: node A reports; node B reports then opts out.
      const nodeA = generateKeyPair();
      const nodeB = generateKeyPair();
      const reportA = createStatsReport({ optIn: true }, statsData, nodeA, Date.now())!;
      const reportB = createStatsReport({ optIn: true }, statsData, nodeB, Date.now())!;
      for (const r of [reportA, reportB])
        expect(
          (await call(url, "POST", "/v1/stats/reports", { report: b64(encodeEnvelope(r)) })).status,
        ).toBe(200);
      const optOut = { optOut: b64(encodeEnvelope(signStatsOptOut(nodeB, Date.now()))) };
      expect((await call(url, "POST", "/v1/stats/opt-out", optOut)).status).toBe(200);

      // Analytics: creator C keeps one event; creator D enables, records, then disables.
      const creatorC = generateKeyPair();
      const creatorD = generateKeyPair();
      const t0 = Date.now();
      const ev = (publication: string): Record<string, unknown> => ({
        publication,
        kind: "view",
        bytes: 10,
        at: Date.now(),
        viewerIp: "203.0.113.9", // must never be stored
      });
      const enableD = settingsBody(creatorD, "anonymous", t0);
      for (const [c, s] of [
        [creatorC, settingsBody(creatorC, "anonymous", t0)],
        [creatorD, enableD],
      ] as const) {
        expect((await call(url, "POST", "/v1/analytics/settings", s)).status).toBe(200);
        const creator = toHex(c.publicKey);
        const event = ev(c === creatorC ? "pub-kept" : "pub-deleted-on-disable");
        expect(
          (await call(url, "POST", "/v1/analytics/events", { creator, event })).json.recorded,
        ).toBe(true);
      }
      const disableD = settingsBody(creatorD, "disabled", t0 + 1);
      expect((await call(url, "POST", "/v1/analytics/settings", disableD)).status).toBe(200);

      await relay.close();
      relay = null;

      // Nothing the creator deleted, and no stray viewer identifier, remains on disk.
      const onDisk = readdirSync(dir)
        .map((f) => readFileSync(join(dir, f), "utf8"))
        .join("\n");
      expect(onDisk).toContain("pub-kept");
      expect(onDisk).not.toContain("pub-deleted-on-disable");
      expect(onDisk).not.toContain("203.0.113.9");

      // ---- restart ----
      relay = await startRelayServices(await cfg());
      const url2 = relay.http.url;
      expect(relay.operatorId).toBe(operatorId); // generated seed persisted in the data dir

      const dup = await call(url2, "POST", "/v1/receipts", receipt);
      expect(dup.status).toBe(409);
      expect(dup.json.error).toBe("duplicate receipt id");
      const rollback = await call(url2, "POST", "/v1/receipts", receiptBody(agent, client, 1));
      expect(rollback.json.error).toBe("counter replay/rollback");
      expect((await call(url2, "POST", "/v1/receipts", receiptBody(agent, client, 2))).status).toBe(
        200,
      );

      expect(relay.contribution!.tokensAvailable(toHex(chunkId))).toBe(2);
      const replayedResponse = await call(url2, "POST", "/v1/challenges/response", { response });
      expect(replayedResponse.json.ok).toBe(false);
      const conf = await call(url2, "GET", `/v1/contribution/${toHex(agent.publicKey)}`);
      expect(conf.json.challengesPassed).toBe(1);

      expect(relay.stats!.hasReport(nodeA.publicKey)).toBe(true);
      expect(relay.stats!.hasReport(nodeB.publicKey)).toBe(false);
      const replayB = await call(url2, "POST", "/v1/stats/reports", {
        report: b64(encodeEnvelope(reportB)),
      });
      expect(replayB.status).toBe(409);
      expect(replayB.json.error).toBe("reporter opted out");
      const replayA = await call(url2, "POST", "/v1/stats/reports", {
        report: b64(encodeEnvelope(reportA)),
      });
      expect(replayA.json.error).toBe("stale or replayed report");

      expect(relay.analytics!.storedEvents(toHex(creatorC.publicKey))).toBe(1);
      expect(relay.analytics!.mode(toHex(creatorD.publicKey))).toBe("disabled");
      expect(relay.analytics!.storedEvents(toHex(creatorD.publicKey))).toBe(0);
      expect((await call(url2, "POST", "/v1/analytics/settings", enableD)).status).toBe(400);

      // TURN: the scope already used 2000 of 3000 bytes before the restart, so the next 2000 bytes
      // exceed the quota (they would not if usage had been forgotten).
      expect(relay.turn!.usage(scope)).toBe(2000);
      expect(relay.turn!.stats.bytesClientToPeer).toBe(1000);
      const tc2 = turnClient(relay);
      try {
        await tc2.allocate();
        await tc2.createPermission(["127.0.0.1"]);
        await tc2.send({ address: "127.0.0.1", port: echo.port }, Buffer.alloc(1000, 2));
        await waitFor(() => relay!.turn!.stats.quotaTerminations === 1);
      } finally {
        tc2.close();
      }
      expect(relay.turn!.usage(scope)).toBe(3000);
    } finally {
      await relay?.close();
      await echo.close();
    }
  });

  it("recovers the valid part of corrupted or truncated state files and logs a warning", async () => {
    const dir = freshDir();
    const agent = generateKeyPair();
    const kept = receiptBody(agent, generateKeyPair());
    const damaged = receiptBody(agent, generateKeyPair());
    let relay = await startRelayServices(baseConfig(dir));
    for (const r of [kept, damaged])
      expect((await call(relay.http.url, "POST", "/v1/receipts", r)).status).toBe(200);
    await relay.close();

    // Flip a byte inside the second receipt's snapshot line, add garbage and a torn final line.
    const snapPath = join(dir, "state.snap");
    const lines = readFileSync(snapPath, "utf8").split("\n");
    const i = lines.findIndex((l) => l.includes(damaged.receipt.slice(-60)));
    expect(i).toBeGreaterThan(0);
    const l = lines[i] as string;
    lines[i] = l.slice(0, 40) + (l[40] === "A" ? "B" : "A") + l.slice(41);
    lines.splice(1, 0, "not a framed line at all");
    writeFileSync(snapPath, lines.join("\n"));
    writeFileSync(
      join(dir, "state.log"),
      readFileSync(join(dir, "state.log"), "utf8") + '0123\t{"t":"rec',
    );

    const logs: string[] = [];
    relay = await startRelayServices(baseConfig(dir), { log: (m) => logs.push(m) });
    try {
      expect(logs.some((m) => /WARNING state .*state\.snap: skipped 2 corrupted/.test(m))).toBe(
        true,
      );
      expect(logs.some((m) => /WARNING state .*state\.log: skipped 1 corrupted/.test(m))).toBe(
        true,
      );
      expect((await call(relay.http.url, "POST", "/v1/receipts", kept)).json.error).toBe(
        "duplicate receipt id",
      );
      // The damaged record could not be recovered, so that receipt is new to this relay.
      expect((await call(relay.http.url, "POST", "/v1/receipts", damaged)).status).toBe(200);
    } finally {
      await relay.close();
    }

    // Complete garbage in both files: start empty, warn, and persist normally again.
    writeFileSync(snapPath, randomBytes(4096));
    writeFileSync(join(dir, "state.log"), randomBytes(1000));
    logs.length = 0;
    relay = await startRelayServices(baseConfig(dir), { log: (m) => logs.push(m) });
    try {
      expect(logs.some((m) => m.includes("WARNING state"))).toBe(true);
      expect((await call(relay.http.url, "POST", "/v1/receipts", kept)).status).toBe(200);
    } finally {
      await relay.close();
    }
    relay = await startRelayServices(baseConfig(dir));
    try {
      expect((await call(relay.http.url, "POST", "/v1/receipts", kept)).status).toBe(409);
    } finally {
      await relay.close();
    }
  });

  it("never applies a log made obsolete by a compaction that crashed before replacing it", () => {
    const dir = freshDir();
    const a = StateFiles.open(dir);
    expect(a.records).toEqual([]);
    a.files.compact([]);
    a.files.append({ t: "x", n: 1 }, true);
    const oldLog = readFileSync(join(dir, "state.log"));
    // Crash simulation: the new snapshot (containing record 1) was renamed into place, but the
    // process died before the fresh log replaced the old one.
    a.files.compact([{ t: "x", n: 1 }]);
    a.files.close();
    writeFileSync(join(dir, "state.log"), oldLog);
    const b = StateFiles.open(dir);
    expect(b.records).toEqual([{ t: "x", n: 1 }]);
    expect(b.warnings).toEqual([]);
    b.files.close();
  });
});

// A real relay process killed with SIGKILL (no graceful shutdown) right after acknowledging.
const requireDist = process.env.CI !== undefined;
describe.skipIf(!existsSync(MAIN) && !requireDist)("relay process crash (SIGKILL)", () => {
  const children: ChildProcess[] = [];
  afterAll(() => {
    for (const c of children) if (c.exitCode === null) c.kill("SIGKILL");
  });

  async function startProcess(dir: string): Promise<{ url: string; proc: ChildProcess }> {
    if (!existsSync(MAIN)) throw new Error(`${MAIN} missing: run the typecheck/build first`);
    const proc = spawn(process.execPath, [MAIN], {
      env: {
        ...process.env,
        TEAMSHARE_RELAY_CONFIG: join(dir, "relay.json"),
        TEAMSHARE_RELAY_DATA_DIR: join(dir, "data"),
        TEAMSHARE_RELAY_ADMIN_TOKEN: ADMIN,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(proc);
    let out = "";
    const url = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`relay did not start: ${out}`)), 30_000);
      const onData = (d: Buffer): void => {
        out += d.toString();
        const m = /HTTP API at (http:\/\/\S+)/.exec(out);
        if (m) {
          clearTimeout(timer);
          resolve(m[1] as string);
        }
      };
      proc.stdout?.on("data", onData);
      proc.stderr?.on("data", onData);
      proc.once("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`relay exited (${code}): ${out}`));
      });
    });
    return { url, proc };
  }

  const kill = async (proc: ChildProcess): Promise<void> => {
    const exited = new Promise((r) => proc.once("exit", r));
    proc.kill("SIGKILL");
    await exited;
  };

  it("rejects a pre-crash receipt as a replay and keeps the opt-out", async () => {
    const dir = freshDir();
    // The data dir comes from TEAMSHARE_RELAY_DATA_DIR, not the config file.
    const fileCfg: Partial<RelayConfig> = baseConfig(dir);
    delete fileCfg.dataDir;
    writeFileSync(join(dir, "relay.json"), JSON.stringify(fileCfg));

    const first = await startProcess(dir);
    const health = await call(first.url, "GET", "/v1/health");
    const receipt = receiptBody(generateKeyPair(), generateKeyPair());
    expect((await call(first.url, "POST", "/v1/receipts", receipt)).status).toBe(200);
    const node = generateKeyPair();
    const report = {
      report: b64(encodeEnvelope(createStatsReport({ optIn: true }, statsData, node, Date.now())!)),
    };
    expect((await call(first.url, "POST", "/v1/stats/reports", report)).status).toBe(200);
    const optOut = { optOut: b64(encodeEnvelope(signStatsOptOut(node, Date.now()))) };
    expect((await call(first.url, "POST", "/v1/stats/opt-out", optOut)).status).toBe(200);
    await kill(first.proc);

    const second = await startProcess(dir);
    try {
      expect((await call(second.url, "GET", "/v1/health")).json.operator).toBe(
        health.json.operator,
      );
      const replay = await call(second.url, "POST", "/v1/receipts", receipt);
      expect(replay.status).toBe(409);
      expect(replay.json.error).toBe("duplicate receipt id");
      const again = await call(second.url, "POST", "/v1/stats/reports", report);
      expect(again.json.error).toBe("reporter opted out");
    } finally {
      await kill(second.proc);
    }
  });
});
