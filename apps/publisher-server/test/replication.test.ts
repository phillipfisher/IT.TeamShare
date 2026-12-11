import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hash, randomBytes, toHex } from "@teamshare/crypto";
import {
  HyperDHT,
  PeerLink,
  createDht,
  openSocket,
  type WireMessage,
  type WireReport,
} from "@teamshare/native-network";
import { decodeSigned, objectId, type Manifest } from "@teamshare/protocol";
import { signAgentClaim } from "@teamshare/publisher-core";
import {
  createTestnet,
  removeDir,
  scratch,
  waitFor,
  type Testnet,
} from "../../../packages/publisher-core/test/fixtures.js";
import { startAgent, testConfig, type TestAgent } from "../../agent/test/helpers.js";
import { adminClaims, publisherClaims, startServer, testDir, type TestServer } from "./helpers.js";

/**
 * The real Publisher Server seeding real Agent daemons over a local HyperDHT testnet: Agents
 * learn the assignment, manifests and chunks from the server over the Agent peer protocol, report
 * their holdings, and the server counts only replicas it verified itself by fetching chunks.
 */
let dir: string;
let testnet: Testnet;
let t: TestServer;
const logs: string[] = [];
const dhts: HyperDHT[] = [];
const agents: TestAgent[] = [];
const serverKeyPair = HyperDHT.keyPair();

const dht = (kp?: { publicKey: Uint8Array; secretKey: Uint8Array }): HyperDHT => {
  const d = createDht({ name: "teamshare-test", bootstrap: testnet.bootstrap }, kp);
  dhts.push(d);
  return d;
};

const api = async (path: string, init: RequestInit = {}, claims = publisherClaims) =>
  fetch(`${t.server.url}${path}`, {
    ...init,
    headers: {
      authorization: `Bearer ${await t.cms.token(claims)}`,
      "content-type": "application/json",
      ...(init.headers as Record<string, string> | undefined),
    },
  });

async function publishFile(name: string, size: number): Promise<{ pub: string; m: Manifest }> {
  const data = randomBytes(size);
  const up = (await (
    await api("/api/uploads", { method: "POST", body: JSON.stringify({ name, size }) })
  ).json()) as { id: string };
  const put = await api(`/api/uploads/${up.id}?offset=0`, {
    method: "PUT",
    body: new Uint8Array(data),
    headers: { "content-type": "application/octet-stream" },
  });
  expect(put.status).toBe(200);
  const created = await api("/api/jobs", {
    method: "POST",
    body: JSON.stringify({ source: { uploadId: up.id }, kind: "file", title: name }),
  });
  expect(created.status).toBe(201);
  const job = (await created.json()) as { id: string };
  let pub = "";
  await waitFor(
    async () => {
      const j = (await (await api(`/api/jobs/${job.id}`)).json()) as {
        status: string;
        error: string | null;
        state: { publication: string | null };
      };
      if (j.status === "failed") throw new Error(j.error ?? "job failed");
      pub = j.state.publication ?? "";
      return j.status === "done";
    },
    30_000,
    `job ${name} done`,
  );
  const bytes = new Uint8Array(
    await (await fetch(`${t.server.url}/api/manifests/${pub}`)).arrayBuffer(),
  );
  return { pub, m: decodeSigned<Manifest>(bytes, "manifest").body };
}

const verifiedReplicas = async (pub: string): Promise<number> =>
  ((await (await api(`/api/publications/${pub}/status`)).json()) as { verifiedReplicas: number })
    .verifiedReplicas;

/** A hand-driven peer speaking the Agent wire protocol to the server (for negative tests). */
async function rawPeer(
  serve: (id: Uint8Array) => Uint8Array | null,
): Promise<{ key: string; link: PeerLink; got: WireMessage[]; close(): void }> {
  const kp = HyperDHT.keyPair();
  const socket = await openSocket(dht(kp), serverKeyPair.publicKey, kp, 15_000);
  const got: WireMessage[] = [];
  const link = new PeerLink(socket, {
    role: "agent",
    region: "test",
    requestTimeoutMs: 5_000,
    onMessage: (l, m) => {
      got.push(m);
      if (m.t === "get") l.send({ t: "data", rid: m.rid, data: serve(m.id) });
    },
  });
  expect(await link.ready).toBe(true);
  expect(link.remoteRole).toBe("publisher");
  return { key: toHex(kp.publicKey), link, got, close: () => link.close() };
}

const report = (pub: string, reportedAt: number): WireReport => ({
  region: "test",
  reportedAt,
  allocationBytes: 1 << 20,
  freeBytes: 1 << 19,
  freeLiveBytes: 0,
  accepting: true,
  holdings: [{ publication: pub, chunks: "all" }],
  releasing: [],
});

beforeAll(async () => {
  dir = await scratch(testDir, "replication");
  testnet = await createTestnet(4);
  t = await startServer(join(dir, "server"), {
    dht: dht(serverKeyPair),
    dhtKeyPair: serverKeyPair,
    replicaRetryMs: 300,
    log: (m) => logs.push(m),
  });
  await waitFor(() => t.server.seeder !== null, 20_000, "server seeding started");
  const r = await api(
    "/api/policy",
    {
      method: "PUT",
      body: JSON.stringify({
        replication: { ...t.server.assignments.settings, minReplicas: 2, maxExtraReplicas: 0 },
      }),
    },
    adminClaims,
  );
  expect(r.status).toBe(200);
});

afterAll(async () => {
  for (const a of agents) await a.stop().catch(() => undefined);
  await t?.server.close();
  for (const d of dhts) await d.destroy().catch(() => undefined);
  await testnet?.destroy();
  await removeDir(dir);
});

describe("Publisher Server ↔ Agents over the peer protocol (HyperDHT testnet)", () => {
  let pub = "";
  let m: Manifest;
  const creatorHex = () => toHex(t.creator.root.publicKey);
  const holdsAll = (a: TestAgent) =>
    a.ts.holdings.chunks(creatorHex(), pub).size === m.chunks.length &&
    m.chunks.every((c) => a.ts.store.has(creatorHex(), pub, toHex(c)));

  it("real Agents replicate from the real server, which verifies ≥ 2 replicas itself", async () => {
    ({ pub, m } = await publishFile("data.bin", 200 * 1024));
    expect(m.chunks.length).toBeGreaterThan(2);
    for (const n of ["a", "b", "c"]) {
      const a = await startAgent(testConfig(join(dir, `agent-${n}`), testnet.bootstrap));
      agents.push(a);
      await a.ts.enroll({
        invitation: {
          v: 1,
          creator: creatorHex(),
          name: "Test Creator",
          publisherKey: toHex(serverKeyPair.publicKey),
          delegations: t.creator.delegations.map(toHex),
        },
        storageBytes: "2 MiB",
        consent: true,
      });
    }
    await waitFor(() => agents.filter(holdsAll).length >= 2, 60_000, "two Agents hold all chunks");
    await waitFor(async () => (await verifiedReplicas(pub)) >= 2, 60_000, "verifiedReplicas ≥ 2");

    const dash = (await (await api("/api/dashboard")).json()) as {
      seeding: { bytesServed: number; reports: number; links: number };
      publications: { publication: string; verifiedReplicas: number; ready: boolean }[];
    };
    expect(dash.seeding.bytesServed).toBeGreaterThan(0);
    expect(dash.seeding.reports).toBeGreaterThan(0);
    expect(dash.seeding.links).toBeGreaterThanOrEqual(2);
    expect(dash.publications.find((p) => p.publication === pub)?.ready).toBe(true);
    // Only Agents that really hold the bytes are counted; the server itself never is.
    const counted = agents.filter((a) => t.server.replicas.publicationsOf(a.id).includes(pub));
    expect(counted.length).toBeGreaterThanOrEqual(2);
    for (const a of counted) expect(holdsAll(a)).toBe(true);
    expect(t.server.replicas.publicationsOf(toHex(serverKeyPair.publicKey))).toEqual([]);
  });

  it("a forged report (wrong bytes) and a stale report never count", async () => {
    const before = await verifiedReplicas(pub);
    const liar = await rawPeer(() => randomBytes(1024));
    liar.link.send({
      t: "report",
      creator: t.creator.root.publicKey,
      report: report(pub, t.now()),
    });
    await waitFor(
      () => logs.some((l) => l.includes(`not verified: ${pub} @ ${liar.key}`)),
      20_000,
      "forged report checked",
    );
    expect(t.server.replicas.publicationsOf(liar.key)).toEqual([]);
    expect(await verifiedReplicas(pub)).toBe(before);
    liar.close();

    // An honest peer holding the real bytes, but its report is an hour old: ignored outright.
    const real = new Map<string, Uint8Array>();
    for (const c of m.chunks) {
      const b = await t.server.store.get(creatorHex(), pub, toHex(c));
      real.set(toHex(c), b as Uint8Array);
    }
    const honest = await rawPeer((id) => real.get(toHex(id)) ?? null);
    honest.link.send({
      t: "report",
      creator: t.creator.root.publicKey,
      report: report(pub, t.now() - 3600),
    });
    await new Promise((r) => setTimeout(r, 1500));
    expect(logs.some((l) => l.includes(honest.key))).toBe(false);
    expect(await verifiedReplicas(pub)).toBe(before);
    // The same peer with a fresh report is verified: staleness was the only reason.
    honest.link.send({
      t: "report",
      creator: t.creator.root.publicKey,
      report: report(pub, t.now()),
    });
    await waitFor(
      () => t.server.replicas.publicationsOf(honest.key).includes(pub),
      20_000,
      "fresh report verified",
    );

    // The HTTP claim path feeds the same verifier: claims are checked, then verified over the wire.
    const kp = HyperDHT.keyPair();
    const post = (body: unknown) =>
      fetch(`${t.server.url}/api/agents/inventory`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    const claim = signAgentClaim(
      { agentKey: toHex(kp.publicKey), creator: creatorHex(), publications: [pub], ts: t.now() },
      kp.secretKey,
    );
    expect((await post({ ...claim, ts: t.now() + 1 })).status).toBe(400); // forged signature
    expect((await post(claim)).status).toBe(202); // unreachable agent: queued, never counted
    expect((await post(claim)).status).toBe(400); // replayed claim
    await t.server.flushVerifications();
    expect(t.server.replicas.publicationsOf(claim.agentKey)).toEqual([]);
    honest.close();
  });

  it("a blocked member is ignored and disconnected", async () => {
    const holder = agents.find((a) => t.server.replicas.publicationsOf(a.id).includes(pub));
    expect(holder).toBeDefined();
    const blocked = (holder as TestAgent).id;
    const r = await api(
      "/api/policy",
      {
        method: "PUT",
        body: JSON.stringify({ membership: { mode: "open", allow: [], block: [blocked] } }),
      },
      adminClaims,
    );
    expect(r.status).toBe(200);
    expect(t.server.replicas.publicationsOf(blocked)).toEqual([]);
    // Several report rounds later it is still not counted (reports and reconnects are refused).
    await new Promise((res) => setTimeout(res, 3000));
    expect(t.server.replicas.publicationsOf(blocked)).toEqual([]);
    expect(holdsAll(holder as TestAgent)).toBe(true);
    await api(
      "/api/policy",
      {
        method: "PUT",
        body: JSON.stringify({ membership: { mode: "open", allow: [], block: [] } }),
      },
      adminClaims,
    );
  });

  it("does not serve chunks or manifests of a tombstoned publication", async () => {
    const second = await publishFile("gone.bin", 100 * 1024);
    const peer = await rawPeer(() => null);
    const id = second.m.chunks[0] as Uint8Array;
    const before = await peer.link.request(id);
    expect(before && toHex(hash(before))).toBe(toHex(id));
    const manifestBytes = new Uint8Array(
      await (await fetch(`${t.server.url}/api/manifests/${second.pub}`)).arrayBuffer(),
    );
    const mh = objectId(decodeSigned(manifestBytes, "manifest"));

    const r = await api(
      `/api/publications/${second.pub}/tombstone`,
      { method: "POST" },
      adminClaims,
    );
    expect(r.status).toBe(200);
    expect(await peer.link.request(id)).toBeNull();
    peer.got.length = 0;
    peer.link.send({ t: "want", hash: mh });
    await new Promise((res) => setTimeout(res, 1000));
    expect(peer.got.filter((x) => x.t === "manifest")).toEqual([]);
    // A chunk of a still-active publication is served on the same link.
    expect(await peer.link.request(m.chunks[0] as Uint8Array)).not.toBeNull();
    peer.close();
  });
});
