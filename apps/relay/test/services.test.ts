import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes, toHex, hash } from "@teamshare/crypto";
import {
  STATS_REPORT_TYPE,
  createStatsReport,
  encodeEnvelope,
  precomputeChallengeTokens,
  respondToChallenge,
  signEnvelope,
  signReceipt,
  type StorageChallenge,
} from "@teamshare/verification";
import { startRelayServices, type RelayServices } from "../src/services.js";
import { InfrastructureDirectory } from "../src/directory.js";
import { TurnClient } from "../src/stun.js";
import { fromB64, toB64 } from "../src/contribution.js";
import { ANALYTICS_READ_TYPE, ANALYTICS_SETTINGS_TYPE, signStatsOptOut } from "../src/stats.js";
import { freeUdpPort, udpEcho, waitFor } from "./helpers.js";

const ADMIN = "admin-token-for-tests-0123456789";
const b64 = (u: Uint8Array): string => Buffer.from(u).toString("base64");

describe("startRelayServices end to end (real UDP/TCP/HTTP, development mode)", () => {
  let relay: RelayServices;
  const call = async (
    method: string,
    path: string,
    body?: unknown,
    token?: string,
  ): Promise<{ status: number; json: Record<string, unknown> }> => {
    const res = await fetch(relay.http.url + path, {
      method,
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };

  beforeAll(async () => {
    relay = await startRelayServices({
      publicHost: "127.0.0.1",
      region: "eu",
      development: true,
      operatorSeed: toHex(hash(new TextEncoder().encode("relay-e2e-operator"))),
      dht: { enabled: true, mode: "isolated", host: "127.0.0.1", port: await freeUdpPort() },
      signaling: {
        enabled: true,
        host: "127.0.0.1",
        port: 0,
        publicUrl: "wss://127.0.0.1:8443/",
      },
      turn: {
        enabled: true,
        mode: "embedded",
        secret: "e2e-turn-secret-0123456789abcdef",
        host: "127.0.0.1",
        port: await freeUdpPort(),
        relayIp: "127.0.0.1",
        credentialTtlSeconds: 120,
        credentialsPerIpPerMinute: 3,
        // Development mode permits private peers but never the relay's own address; the loopback
        // echo peer shares the relay IP here, so it is allow-listed explicitly.
        peerPolicy: { allowPeers: ["127.0.0.1"] },
      },
      http: { host: "127.0.0.1", port: 0, adminToken: ADMIN, requestsPerIpPerMinute: 1000 },
      announcements: { enabled: true },
      contribution: { enabled: true },
      publicStats: { collect: true, optIn: true, k: 2 },
      analytics: { enabled: true },
    });
  });
  afterAll(async () => {
    await relay?.close();
  });

  it("serves health and signed announcements that a client pool verifies", async () => {
    const h = await call("GET", "/v1/health");
    expect(h.json.operator).toBe(relay.operatorId);
    const dev = new InfrastructureDirectory({ allowPrivateAddresses: true });
    const r = await dev.refreshFromHttp(`${relay.http.url}/v1/announcements`);
    expect(r).toEqual({ accepted: 3, rejected: [] });
    expect(dev.selectHealthy("turn")[0]?.announcement.body.endpoints).toEqual(relay.turnUrls);
    // The pool probes the embedded TURN server with a real STUN binding.
    const probes = await dev.probeAll("turn");
    expect([...probes.values()][0]?.ok).toBe(true);
    // A production client refuses every private endpoint.
    const strict = new InfrastructureDirectory();
    const r2 = await strict.refreshFromHttp(`${relay.http.url}/v1/announcements`);
    expect(r2.accepted).toBe(0);
  });

  it("issues TURN REST credentials that work against the TURN server, rate limited per IP", async () => {
    const echo = await udpEcho();
    const c = await call("POST", "/v1/turn/credentials");
    expect(c.status).toBe(200);
    expect(c.json.username).toMatch(/^\d+:[0-9a-f]{24}$/);
    const client = new TurnClient({
      server: { address: "127.0.0.1", port: relay.turn!.port },
      username: c.json.username as string,
      password: c.json.credential as string,
    });
    try {
      await client.allocate();
      await client.createPermission(["127.0.0.1"]);
      const got: Buffer[] = [];
      client.onData((_f, d) => got.push(d));
      await client.send({ address: "127.0.0.1", port: echo.port }, Buffer.from("e2e relayed"));
      await waitFor(() => got.length === 1);
      expect(got[0]?.toString()).toBe("e2e relayed");
    } finally {
      client.close();
      await echo.close();
    }
    await call("POST", "/v1/turn/credentials");
    await call("POST", "/v1/turn/credentials");
    expect((await call("POST", "/v1/turn/credentials")).status).toBe(429);
  });

  it("runs storage challenges with single-use ids and rejects replayed receipts", async () => {
    const chunk = randomBytes(64 * 1024);
    const chunkId = hash(chunk);
    const agent = generateKeyPair();
    const tokens = precomputeChallengeTokens(chunkId, chunk, 2, { rangeLength: 1024 });
    const tokenBody = { chunkSize: chunk.length, tokens: toB64(tokens) };
    expect((await call("POST", "/v1/challenges/tokens", tokenBody)).status).toBe(401);
    expect((await call("POST", "/v1/challenges/tokens", tokenBody, ADMIN)).json).toEqual({
      added: 2,
    });

    const issued = await call(
      "POST",
      "/v1/challenges",
      { agent: toHex(agent.publicKey), chunkId: toHex(chunkId) },
      ADMIN,
    );
    const challenge = fromB64(issued.json.challenge as string) as StorageChallenge;
    const response = b64(encodeEnvelope(respondToChallenge(challenge, chunk, agent, Date.now())));
    const ok = await call("POST", "/v1/challenges/response", { response });
    expect(ok.json.ok).toBe(true);
    const replay = await call("POST", "/v1/challenges/response", { response });
    expect(replay.json.ok).toBe(false);
    expect(replay.json.reason).toMatch(/unknown or already used challenge/);

    // An agent without the data cannot answer the second challenge.
    const issued2 = await call(
      "POST",
      "/v1/challenges",
      { agent: toHex(agent.publicKey), chunkId: toHex(chunkId) },
      ADMIN,
    );
    const ch2 = fromB64(issued2.json.challenge as string) as StorageChallenge;
    const wrong = b64(
      encodeEnvelope(respondToChallenge(ch2, randomBytes(chunk.length), agent, Date.now())),
    );
    expect((await call("POST", "/v1/challenges/response", { response: wrong })).json.ok).toBe(
      false,
    );
    expect(
      (
        await call(
          "POST",
          "/v1/challenges",
          { agent: toHex(agent.publicKey), chunkId: toHex(chunkId) },
          ADMIN,
        )
      ).status,
    ).toBe(409);

    const client = generateKeyPair();
    const now = Date.now();
    const receipt = signReceipt(
      {
        receiptId: randomBytes(16),
        server: agent.publicKey,
        client: client.publicKey,
        sessionId: "s1",
        counter: 1,
        bytes: chunk.length,
        chunkCount: 1,
        chunkIds: [chunkId],
        windowStart: now - 1000,
        windowEnd: now,
      },
      client,
    );
    const body = { receipt: b64(encodeEnvelope(receipt)) };
    expect((await call("POST", "/v1/receipts", body)).status).toBe(200);
    const again = await call("POST", "/v1/receipts", body);
    expect(again.status).toBe(409);
    expect(again.json.error).toBe("duplicate receipt id");

    const conf = await call("GET", `/v1/contribution/${toHex(agent.publicKey)}`);
    expect(conf.json.challengesPassed).toBe(1);
    expect(conf.json.challengesFailed).toBe(1);
  });

  it("aggregates only opted-in stats and honours opt-out (including replayed old reports)", async () => {
    expect(relay.stats!.hasReport(relay.operator.publicKey)).toBe(true);
    expect((await call("GET", "/v1/stats")).json.suppressed).toBe(true); // 1 reporter < k=2

    const node = generateKeyPair();
    const data = {
      region: "eu" as const,
      capacityBytes: 10e9,
      usedBytes: 1e9,
      relayBandwidthBps: 0,
    };
    expect(createStatsReport({ optIn: false }, data, node, Date.now())).toBeNull();
    const report = createStatsReport({ optIn: true }, data, node, Date.now())!;
    const sub = await call("POST", "/v1/stats/reports", { report: b64(encodeEnvelope(report)) });
    expect(sub.status).toBe(200);
    const agg = await call("GET", "/v1/stats");
    expect(agg.json.suppressed).toBe(false);
    expect(agg.json.activeNodes).toBeTypeOf("number"); // bucketed for privacy, not exact
    expect(agg.json.totalCapacityBytes).toBeGreaterThan(0);

    // A forged opt-out (signed by someone else) is refused.
    const forged = {
      ...signStatsOptOut(generateKeyPair(), Date.now()),
      body: { reporter: node.publicKey, at: Date.now() },
    };
    expect(
      (await call("POST", "/v1/stats/opt-out", { optOut: b64(encodeEnvelope(forged)) })).status,
    ).toBe(400);

    const out = await call("POST", "/v1/stats/opt-out", {
      optOut: b64(encodeEnvelope(signStatsOptOut(node, Date.now()))),
    });
    expect(out.status).toBe(200);
    expect(relay.stats!.hasReport(node.publicKey)).toBe(false);
    const replayed = await call("POST", "/v1/stats/reports", {
      report: b64(encodeEnvelope(report)),
    });
    expect(replayed.status).toBe(409);
    expect(replayed.json.error).toBe("reporter opted out");
    expect((await call("GET", "/v1/stats")).json.suppressed).toBe(true);
    // Wrong envelope type is refused at decode.
    const wrongType = signEnvelope("not-" + STATS_REPORT_TYPE, report.body, node);
    expect(
      (await call("POST", "/v1/stats/reports", { report: b64(encodeEnvelope(wrongType)) })).status,
    ).toBe(400);
  });

  it("records creator analytics only after creator opt-in and deletes on disable", async () => {
    const creator = generateKeyPair();
    const id = toHex(creator.publicKey);
    const event = {
      publication: "pub-1",
      kind: "view",
      bytes: 1000,
      completed: true,
      at: Date.now(),
    };
    expect((await call("POST", "/v1/analytics/events", { creator: id, event })).json.recorded).toBe(
      false,
    );
    expect(relay.analytics!.storedEvents(id)).toBe(0);

    const settings = (mode: string, at: number): { settings: string } => ({
      settings: b64(
        encodeEnvelope(
          signEnvelope(ANALYTICS_SETTINGS_TYPE, { creator: creator.publicKey, mode, at }, creator),
        ),
      ),
    });
    const read = (): { request: string } => ({
      request: b64(
        encodeEnvelope(
          signEnvelope(
            ANALYTICS_READ_TYPE,
            { creator: creator.publicKey, at: Date.now() },
            creator,
          ),
        ),
      ),
    });
    const t0 = Date.now();
    const enable = settings("anonymous", t0);
    expect((await call("POST", "/v1/analytics/settings", enable)).status).toBe(200);
    expect((await call("POST", "/v1/analytics/events", { creator: id, event })).json.recorded).toBe(
      true,
    );
    expect(relay.analytics!.storedEvents(id)).toBe(1);
    expect((await call("POST", "/v1/analytics/summary", read())).status).toBe(200);
    // Someone else cannot read this creator's analytics.
    const other = generateKeyPair();
    const foreign = {
      request: b64(
        encodeEnvelope(
          signEnvelope(ANALYTICS_READ_TYPE, { creator: creator.publicKey, at: Date.now() }, other),
        ),
      ),
    };
    expect((await call("POST", "/v1/analytics/summary", foreign)).status).toBe(403);

    expect(
      (await call("POST", "/v1/analytics/settings", settings("disabled", t0 + 1))).status,
    ).toBe(200);
    expect(relay.analytics!.storedEvents(id)).toBe(0);
    expect((await call("POST", "/v1/analytics/events", { creator: id, event })).json.recorded).toBe(
      false,
    );
    expect((await call("POST", "/v1/analytics/summary", read())).status).toBe(403);
    // Replaying the earlier "enable" cannot re-enable collection.
    const replay = await call("POST", "/v1/analytics/settings", enable);
    expect(replay.status).toBe(400);
    expect(relay.analytics!.mode(id)).toBe("disabled");
  });
});
