import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import { HyperDHT, createDht } from "@teamshare/native-network";
import {
  encodeSigned,
  preparePackage,
  signObject,
  type Delegation,
  type Revocation,
} from "@teamshare/protocol";
import { toB64 } from "@teamshare/publisher-core";
import {
  createTestnet,
  removeDir,
  scratch,
  waitFor,
  type Testnet,
} from "../../../packages/publisher-core/test/fixtures.js";
import { startAgent, testConfig, type TestAgent } from "../../agent/test/helpers.js";
import { readTrustFiles } from "../src/config.js";
import {
  adminClaims,
  cookieSession,
  publisherClaims,
  startServer,
  testDir,
  type TestServer,
} from "./helpers.js";

/**
 * Live trust updates on the real Publisher Server: delegations and revocations added through the
 * admin API apply to publishing at once, persist across restarts and reach a real Agent over the
 * peer protocol on a HyperDHT testnet.
 */
let dir: string;
let testnet: Testnet;
let t: TestServer;
let agent: TestAgent;
const dhts: HyperDHT[] = [];
const serverKeyPair = HyperDHT.keyPair();
const opts = () => ({ dht: serverDht, dhtKeyPair: serverKeyPair });
let serverDht: HyperDHT;

const now = () => Math.floor(Date.now() / 1000);
const creatorHex = () => toHex(t.creator.root.publicKey);

const delegation = (
  signer: KeyPair,
  delegate: KeyPair,
  creator = t.creator.root.publicKey,
  ttl = 86_400,
) =>
  encodeSigned(
    signObject<Delegation>(
      "delegation",
      {
        creator,
        delegate: delegate.publicKey,
        role: "desktop",
        scopes: ["publish"],
        epoch: 1,
        notBefore: now() - 3600,
        expires: now() + ttl,
      },
      signer,
    ),
  );

const revocation = (signer: KeyPair, delegate: KeyPair) =>
  encodeSigned(
    signObject<Revocation>(
      "revocation",
      { creator: t.creator.root.publicKey, delegate: delegate.publicKey, at: now() },
      signer,
    ),
  );

const api = async (path: string, init: RequestInit = {}, claims = publisherClaims) =>
  fetch(`${t.server.url}${path}`, {
    ...init,
    headers: {
      authorization: `Bearer ${await t.cms.token(claims)}`,
      "content-type": "application/json",
      ...(init.headers as Record<string, string> | undefined),
    },
  });

const postTrust = (body: unknown, claims = adminClaims, headers: Record<string, string> = {}) =>
  api("/api/trust", { method: "POST", body: JSON.stringify(body), headers }, claims);

const trustLists = async () =>
  (await (await fetch(`${t.server.url}/api/trust`)).json()) as {
    delegations: string[];
    revocations: string[];
  };

/** A desktop-prepared package signed by `signer`: begin, upload every chunk, commit. */
function desktopPackage(signer: KeyPair) {
  const pub = `pkg-${toHex(randomBytes(6))}`;
  const p = preparePackage(
    [{ path: "a.bin", contentType: "application/octet-stream", bytes: randomBytes(5000) }],
    {
      creator: t.creator.root.publicKey,
      publication: pub,
      kind: "file",
      metadata: {},
      chunkSize: 2048,
      now: now(),
    },
  );
  const manifest = toB64(encodeSigned(signObject("manifest", p.manifestBody, signer)));
  const meta = { title: pub, release: "immediate", publishAt: null, access: {} };
  return {
    pub,
    begin: () => api("/api/packages", { method: "POST", body: JSON.stringify({ manifest, meta }) }),
    upload: async () => {
      for (const [i, bytes] of p.chunkData.entries()) {
        const r = await api(`/api/packages/${pub}/chunks/${i}`, {
          method: "PUT",
          body: new Uint8Array(bytes),
          headers: { "content-type": "application/octet-stream" },
        });
        expect(r.status).toBe(200);
      }
    },
    commit: () => api(`/api/packages/${pub}/commit`, { method: "POST", body: "{}" }),
  };
}

const agentAuthorizes = (k: KeyPair): boolean =>
  agent.ts["trusts"].get(creatorHex())?.authorizes(k.publicKey, "desktop", "publish") ?? false;

beforeAll(async () => {
  dir = await scratch(testDir, "trust");
  testnet = await createTestnet(4);
  serverDht = createDht({ name: "teamshare-test", bootstrap: testnet.bootstrap }, serverKeyPair);
  dhts.push(serverDht);
  t = await startServer(join(dir, "server"), opts());
  await waitFor(() => t.server.seeder !== null, 20_000, "server seeding started");
  agent = await startAgent(testConfig(join(dir, "agent"), testnet.bootstrap));
  await agent.ts.enroll({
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
  await waitFor(() => (t.server.seeder?.linkCount ?? 0) >= 1, 60_000, "Agent connected");
});

afterAll(async () => {
  await agent?.stop().catch(() => undefined);
  await t?.server.close();
  for (const d of dhts) await d.destroy().catch(() => undefined);
  await testnet?.destroy();
  await removeDir(dir);
});

describe("live trust updates (real HTTP, real Agent, HyperDHT testnet)", () => {
  const delegate = generateKeyPair();
  const later = generateKeyPair();

  it("enforces admin auth and CSRF on trust mutations", async () => {
    const body = { delegations: [toB64(delegation(t.creator.root, delegate))] };
    const none = await fetch(`${t.server.url}/api/trust`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    expect(none.status).toBe(401);
    expect((await postTrust(body, publisherClaims)).status).toBe(403);
    expect(
      (await postTrust(body, adminClaims, { origin: "https://evil.example.test" })).status,
    ).toBe(403);
    // Cookie session without the CSRF double submit, then with a foreign Origin.
    const token = await t.cms.token(adminClaims);
    const noCsrf = await fetch(`${t.server.url}/api/trust`, {
      method: "POST",
      headers: { cookie: `token=${token}`, origin: t.origin, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    expect(noCsrf.status).toBe(403);
    const evil = await cookieSession(t.server.url, token, "https://evil.example.test");
    expect((await evil("/api/trust", { method: "POST", body: JSON.stringify(body) })).status).toBe(
      403,
    );
    const reload = await api("/api/trust/reload", { method: "POST", body: "{}" }, adminClaims);
    expect(reload.status).toBe(409); // no trust files configured
    expect((await trustLists()).delegations).toHaveLength(2);
  });

  it("rejects forged, unsigned, foreign and tampered trust objects", async () => {
    const other = generateKeyPair();
    const good = delegation(t.creator.root, delegate);
    const tampered = new Uint8Array(good);
    tampered[tampered.length - 1] = (tampered.at(-1) as number) ^ 1;
    for (const bad of [
      { delegations: [toB64(delegation(delegate, delegate))] }, // self-signed
      { delegations: [toB64(delegation(other, delegate, other.publicKey))] }, // another creator
      { delegations: [toB64(delegation(other, delegate))] }, // right creator, wrong signer
      { delegations: [toB64(tampered)] },
      { delegations: [toB64(randomBytes(64))] },
      { delegations: ["not base64!"] },
      { revocations: [toB64(revocation(delegate, t.creator.desktop))] },
      { revocations: [toB64(good)] }, // a delegation is not a revocation
      // All or nothing: one bad object rejects the whole batch.
      { delegations: [toB64(good), toB64(tampered)] },
      {},
    ]) {
      const r = await postTrust(bad);
      expect(r.status, JSON.stringify(bad).slice(0, 80)).toBe(400);
    }
    const lists = await trustLists();
    expect(lists.delegations).toHaveLength(2);
    expect(lists.revocations).toHaveLength(0);
    expect((await desktopPackage(delegate).begin()).status).toBe(400);
  });

  it("a live delegation lets the new delegate publish and reaches the Agent", async () => {
    expect(agentAuthorizes(delegate)).toBe(false);
    const session = await cookieSession(t.server.url, await t.cms.token(adminClaims), t.origin);
    const body = JSON.stringify({ delegations: [toB64(delegation(t.creator.root, delegate))] });
    const r = await session("/api/trust", { method: "POST", body });
    expect(r.status).toBe(200);
    expect(((await r.json()) as { added: unknown }).added).toEqual({
      delegations: 1,
      revocations: 0,
    });
    // Idempotent: the same object again changes nothing.
    const again = await session("/api/trust", { method: "POST", body });
    expect(((await again.json()) as { added: unknown }).added).toEqual({
      delegations: 0,
      revocations: 0,
    });
    expect((await trustLists()).delegations).toHaveLength(3);

    const pkg = desktopPackage(delegate);
    expect((await pkg.begin()).status).toBe(200);
    await pkg.upload();
    expect((await pkg.commit()).status).toBe(200);
    expect(t.server.catalog.record(pkg.pub)?.status).toBe("active");
    await waitFor(() => agentAuthorizes(delegate), 30_000, "Agent received the delegation");
  });

  it("a live revocation rejects the delegate at once and reaches the connected Agent", async () => {
    const inFlight = desktopPackage(delegate);
    expect((await inFlight.begin()).status).toBe(200);
    await inFlight.upload();

    const r = await postTrust({ revocations: [toB64(revocation(t.creator.root, delegate))] });
    expect(r.status).toBe(200);
    expect(((await r.json()) as { added: unknown }).added).toEqual({
      delegations: 0,
      revocations: 1,
    });
    // Effective immediately: the prepared package cannot commit, new ones cannot begin.
    expect((await inFlight.commit()).status).toBe(400);
    expect(t.server.catalog.record(inFlight.pub)).toBeUndefined();
    expect((await desktopPackage(delegate).begin()).status).toBe(400);
    // Permanent: a fresh delegation for the revoked key is refused.
    const fresh = delegation(t.creator.root, delegate, t.creator.root.publicKey, 2 * 86_400);
    const readd = await postTrust({ delegations: [toB64(fresh)] });
    expect(readd.status).toBe(400);
    // Other delegates are unaffected.
    expect((await desktopPackage(t.creator.desktop).begin()).status).toBe(200);

    await waitFor(() => !agentAuthorizes(delegate), 30_000, "Agent received the revocation");
    expect(agentAuthorizes(t.creator.desktop)).toBe(true);
  });

  it("persists live trust across a restart and reloads trust files on request", async () => {
    expect(
      (await postTrust({ delegations: [toB64(delegation(t.creator.root, later))] })).status,
    ).toBe(200);
    await t.server.close();
    const file = join(dir, "delegations.txt");
    const fileDelegate = generateKeyPair();
    t = await startServer(
      join(dir, "server"),
      {
        ...opts(),
        reloadTrust: () => Promise.resolve(readTrustFiles({ delegations: file })),
      },
      { creator: t.creator, cms: t.cms },
    );
    const lists = await trustLists();
    expect(lists.delegations).toHaveLength(4);
    expect(lists.revocations).toHaveLength(1);
    expect((await desktopPackage(delegate).begin()).status).toBe(400);
    const pkg = desktopPackage(later);
    expect((await pkg.begin()).status).toBe(200);
    await pkg.upload();
    expect((await pkg.commit()).status).toBe(200);

    expect((await desktopPackage(fileDelegate).begin()).status).toBe(400);
    await writeFile(file, `${toB64(delegation(t.creator.root, fileDelegate))}\n`);
    const reload = await api("/api/trust/reload", { method: "POST", body: "{}" }, adminClaims);
    expect(reload.status).toBe(200);
    expect(((await reload.json()) as { added: unknown }).added).toEqual({
      delegations: 1,
      revocations: 0,
    });
    expect((await desktopPackage(fileDelegate).begin()).status).toBe(200);
    // The reconnected Agent still treats the revoked key as revoked and learns the new delegates.
    await waitFor(
      () => agentAuthorizes(later) && agentAuthorizes(fileDelegate),
      60_000,
      "Agent received the new delegations",
    );
    expect(agentAuthorizes(delegate)).toBe(false);
  });
});
