import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shutdownWebRtc, startSignaling, type SignalingServer } from "@teamshare/webrtc-gateway";
import { startSeed, type Seed } from "../src/index.js";
import {
  chunkSource,
  createTestnet,
  creatorWorld,
  dataDirs,
  holdsAll,
  invitation,
  publication,
  startAgent,
  testConfig,
  waitFor,
  type Bootstrap,
  type Publication,
  type TestAgent,
  type World,
} from "./helpers.js";

/** Drives a real Agent only through its loopback control API, as the dashboard and CLI do. */
describe("control API end to end", () => {
  let net: { bootstrap: Bootstrap; destroy(): Promise<void> };
  let dirs: Awaited<ReturnType<typeof dataDirs>>;
  let sig: SignalingServer;
  let w: World;
  let pub: Publication;
  let seed: Seed;
  let a: TestAgent;
  let api: (
    method: string,
    path: string,
    body?: unknown,
  ) => Promise<{ status: number; json: unknown }>;

  beforeAll(async () => {
    net = await createTestnet();
    dirs = await dataDirs();
    sig = await startSignaling();
    w = creatorWorld();
    pub = publication(w, "api-pub", 32 * 1024, 16 * 1024, { minReplicas: 1 });
    seed = await startSeed({
      network: { name: "testnet", bootstrap: net.bootstrap },
      creator: w.root.publicKey,
      assignment: w.assignment([pub.policy]),
      manifests: [pub.manifest],
      chunks: chunkSource(pub),
    });
    a = await startAgent(
      testConfig(
        dirs.make("api"),
        net.bootstrap,
        { webrtc: { signalingUrls: [sig.url], iceServers: [], maxPeers: 4 } },
        true,
      ),
    );
    const base = a.daemon.controlUrl as string;
    api = async (method, path, body) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${a.daemon.token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      return { status: res.status, json: await res.json() };
    };
  });

  afterAll(async () => {
    await a.stop();
    await seed.close();
    await sig.close();
    shutdownWebRtc();
    await net.destroy();
    await dirs.cleanup();
  });

  it("enrolls with consent, replicates, and registers with browser signaling", async () => {
    const noConsent = await api("POST", "/v1/teamshare/enroll", {
      invitation: invitation(w, seed.publicKey),
      storageBytes: "1 MiB",
    });
    expect(noConsent.status).toBe(400);
    const ok = await api("POST", "/v1/teamshare/enroll", {
      invitation: invitation(w, seed.publicKey),
      storageBytes: "1 MiB",
      consent: true,
    });
    expect(ok.status).toBe(200);
    await waitFor(() => holdsAll(a, w.hex, pub), 30_000, "replicated via API enrollment");
    await waitFor(() => sig.agents().includes(a.id), 15_000, "registered with signaling");
    const st = await api("GET", "/v1/teamshare/status");
    expect(st.status).toBe(200);
    expect((st.json as { webrtc: { registered: boolean }[] }).webrtc[0]?.registered).toBe(true);
  });

  it("changes allocations, schedules, pauses and enforces the origin pin and blocklist", async () => {
    expect(
      (await api("PUT", `/v1/teamshare/creators/${w.hex}/allocation`, { storageBytes: "2 MiB" }))
        .status,
    ).toBe(200);
    const creators = (await api("GET", "/v1/teamshare/creators")).json as {
      allocation: { storageBytes: number };
    }[];
    expect(creators[0]?.allocation.storageBytes).toBe(2 * 1024 * 1024);

    expect(
      (
        await api("PUT", "/v1/teamshare/schedule", {
          windows: [{ days: [0, 1], startMinute: 0, endMinute: 60 }],
        })
      ).status,
    ).toBe(200);
    expect((await api("PUT", "/v1/teamshare/schedule", { windows: [{ days: "x" }] })).status).toBe(
      400,
    );
    expect((await api("PUT", "/v1/teamshare/schedule", { windows: [] })).status).toBe(200);

    expect((await api("POST", "/v1/teamshare/pause", {})).status).toBe(200);
    expect(((await api("GET", "/v1/teamshare/status")).json as { paused: boolean }).paused).toBe(
      true,
    );
    expect((await api("POST", "/v1/teamshare/resume", {})).status).toBe(200);

    const pinned = creatorWorld();
    const site = "https://creator.example";
    expect(
      (
        await api("POST", "/v1/teamshare/enroll", {
          invitation: { ...invitation(pinned), origin: site },
          storageBytes: 1000,
          consent: true,
        })
      ).status,
    ).toBe(200);
    const impostor = creatorWorld();
    expect(
      (
        await api("POST", "/v1/teamshare/enroll", {
          invitation: { ...invitation(impostor), origin: site },
          storageBytes: 1000,
          consent: true,
        })
      ).status,
    ).toBe(409);

    expect((await api("POST", `/v1/teamshare/creators/${w.hex}/block`, {})).status).toBe(200);
    expect(a.ts.holdings.publications(w.hex).size).toBe(0);
    const again = await api("POST", "/v1/teamshare/enroll", {
      invitation: invitation(w, seed.publicKey),
      storageBytes: "1 MiB",
      consent: true,
    });
    expect(again.status).toBe(403);
    expect((await api("DELETE", `/v1/teamshare/blocked/${w.hex}`)).status).toBe(200);
  });
});
