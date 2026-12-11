import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hash, toHex } from "@teamshare/crypto";
import { startSeed, type Seed } from "../src/index.js";
import {
  chunkSource,
  createTestnet,
  creatorWorld,
  dataDirs,
  heldChunks,
  holdsAll,
  invitation,
  packagePublication,
  publication,
  startAgent,
  testConfig,
  waitFor,
  type Bootstrap,
  type Publication,
  type TestAgent,
  type World,
} from "./helpers.js";

/**
 * Three Agents plus a Publisher-like seed on a local HyperDHT testnet. All transfers use real
 * HyperDHT/Noise connections; nothing is mocked.
 */
describe("replication over real connections", () => {
  let net: { bootstrap: Bootstrap; destroy(): Promise<void> };
  let dirs: Awaited<ReturnType<typeof dataDirs>>;
  let w: World;
  let pub: Publication;
  let seed: Seed;
  const agents = new Map<string, TestAgent>();

  const start = async (name: string): Promise<TestAgent> => {
    const a = await startAgent(testConfig(dirs.make(name), net.bootstrap));
    agents.set(name, a);
    return a;
  };
  const running = (): TestAgent[] => [...agents.values()].filter((a) => a.daemon.isRunning);
  const holders = (): TestAgent[] => running().filter((a) => holdsAll(a, w.hex, pub));

  beforeAll(async () => {
    net = await createTestnet();
    dirs = await dataDirs();
    w = creatorWorld();
    pub = publication(w, "pub-1");
    seed = await startSeed({
      network: { name: "testnet", bootstrap: net.bootstrap },
      creator: w.root.publicKey,
      delegations: w.delegations,
      assignment: w.assignment([pub.policy]),
      manifests: [pub.manifest],
      chunks: chunkSource(pub),
    });
  });

  afterAll(async () => {
    for (const a of agents.values()) await a.stop().catch(() => undefined);
    await seed.close();
    await net.destroy();
    await dirs.cleanup();
  });

  it("replicates a publication to minReplicas = 2 and serves verified bytes", async () => {
    for (const n of ["a", "b", "c"]) {
      const a = await start(n);
      await a.ts.enroll({
        invitation: invitation(w, seed.publicKey),
        storageBytes: "1 MiB",
        consent: true,
      });
    }
    await waitFor(() => holders().length >= 2, 40_000, "two full replicas");
    expect(seed.stats.bytesServed).toBeGreaterThan(0);
    for (const h of holders()) {
      for (const c of pub.chunks) {
        const id = toHex(hash(c));
        const got = await h.ts.store.get(w.hex, pub.name, id);
        expect(got && toHex(got)).toBe(toHex(c));
      }
      const st = h.ts.status() as { creators: { assignment: { seq: number } | null }[] };
      expect(st.creators[0]?.assignment?.seq).toBe(1);
    }
    // With hysteresis 0 an over-replicated third copy is released after it is announced.
    await waitFor(() => holders().length === 2, 30_000, "exactly two replicas");
  });

  it("repairs from another Agent after a holder and the Publisher go offline", async () => {
    const [gone, keep] = holders() as [TestAgent, TestAgent];
    await seed.close();
    await gone.stop();
    const spare = running().find((a) => a !== keep) as TestAgent;
    expect(spare).toBeDefined();
    await waitFor(() => holdsAll(spare, w.hex, pub), 40_000, "spare repairs from remaining holder");
    expect(holdsAll(keep, w.hex, pub)).toBe(true);
  });

  it("restarts from disk with the same identity and holdings", async () => {
    const stopped = [...agents.entries()].find(([, a]) => !a.daemon.isRunning);
    expect(stopped).toBeDefined();
    const [name, old] = stopped as [string, TestAgent];
    const again = await startAgent(old.config);
    agents.set(name, again);
    expect(again.id).toBe(old.id);
    expect(heldChunks(again, w.hex, pub)).toBe(pub.chunks.length);
    const st = again.ts.status() as { creators: { assignment: { seq: number } | null }[] };
    expect(st.creators[0]?.assignment?.seq).toBe(1);
  });

  it("relays the signed assignment and manifest to a new Agent while the Publisher is offline", async () => {
    const d = await start("d");
    await d.ts.enroll({ invitation: invitation(w), storageBytes: "1 MiB", consent: true });
    await waitFor(
      () => {
        const st = d.ts.status() as { creators: { assignment: unknown; manifests: number }[] };
        return st.creators[0]?.assignment !== null && st.creators[0]?.manifests === 1;
      },
      30_000,
      "assignment and manifest relayed by peers",
    );
  });
});

describe("multi-file packages", () => {
  it("replicates an HLS-style package whose chunk count exceeds ceil(size / chunkSize)", async () => {
    const net = await createTestnet();
    const dirs = await dataDirs();
    const w = creatorWorld();
    const pkg = packagePublication(w, "pkg-1");
    expect(pkg.chunks.length).toBeGreaterThan(Math.ceil(pkg.policy.size / pkg.policy.chunkSize));
    const seed = await startSeed({
      network: { name: "testnet", bootstrap: net.bootstrap },
      creator: w.root.publicKey,
      delegations: w.delegations,
      assignment: w.assignment([pkg.policy]),
      manifests: [pkg.manifest],
      chunks: chunkSource(pkg),
    });
    const agents: TestAgent[] = [];
    try {
      for (const n of ["a", "b"]) {
        const a = await startAgent(testConfig(dirs.make(n), net.bootstrap));
        agents.push(a);
        await a.ts.enroll({
          invitation: invitation(w, seed.publicKey),
          storageBytes: "1 MiB",
          consent: true,
        });
      }
      await waitFor(
        () => agents.every((a) => holdsAll(a, w.hex, pkg)),
        40_000,
        "both Agents hold the package",
      );
    } finally {
      for (const a of agents) await a.stop().catch(() => undefined);
      await seed.close();
      await net.destroy();
      await dirs.cleanup();
    }
  });
});
