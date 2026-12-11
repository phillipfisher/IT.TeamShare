import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hash, randomBytes, toHex } from "@teamshare/crypto";
import { startSeed, type Seed } from "../src/index.js";
import {
  chunkSource,
  createTestnet,
  creatorWorld,
  dataDirs,
  heldChunks,
  holdsAll,
  invitation,
  publication,
  sleep,
  startAgent,
  testConfig,
  waitFor,
  type Bootstrap,
  type TestAgent,
} from "./helpers.js";

interface CreatorStatus {
  creator: string;
  used: { storage: number };
  health: { insufficientCapacity: boolean } | null;
}
const creatorsOf = (a: TestAgent): CreatorStatus[] =>
  (a.ts.status() as { creators: CreatorStatus[] }).creators;

describe("scheduler safety over real connections", () => {
  let net: { bootstrap: Bootstrap; destroy(): Promise<void> };
  let dirs: Awaited<ReturnType<typeof dataDirs>>;
  const cleanups: (() => Promise<void>)[] = [];
  const network = (): { name: string; bootstrap: Bootstrap } => ({
    name: "testnet",
    bootstrap: net.bootstrap,
  });
  const agent = async (name: string): Promise<TestAgent> => {
    const a = await startAgent(testConfig(dirs.make(name), net.bootstrap));
    cleanups.push(() => a.stop());
    return a;
  };
  const track = (s: Seed): Seed => {
    cleanups.push(() => s.close());
    return s;
  };

  beforeAll(async () => {
    net = await createTestnet();
    dirs = await dataDirs();
  });
  afterAll(async () => {
    for (const c of cleanups.reverse()) await c().catch(() => undefined);
    await net.destroy();
    await dirs.cleanup();
  });

  it("never borrows another creator's allocation when one creator is full", async () => {
    const big = creatorWorld();
    const small = creatorWorld();
    const pubBig = publication(big, "big", 48 * 1024, 16 * 1024, { minReplicas: 1 });
    const pubSmall = publication(small, "small", 96 * 1024, 16 * 1024, { minReplicas: 1 });
    const seeds = await Promise.all(
      [
        [big, pubBig],
        [small, pubSmall],
      ].map(([w, p]) =>
        startSeed({
          network: network(),
          creator: (w as typeof big).root.publicKey,
          assignment: (w as typeof big).assignment([(p as typeof pubBig).policy]),
          manifests: [(p as typeof pubBig).manifest],
          chunks: chunkSource(p as typeof pubBig),
        }).then(track),
      ),
    );
    const a = await agent("borrow");
    await a.ts.enroll({
      invitation: invitation(big, seeds[0]?.publicKey),
      storageBytes: 1024 * 1024,
      consent: true,
    });
    // 32 KiB cannot hold the 96 KiB publication, while the other creator has 1 MiB free.
    await a.ts.enroll({
      invitation: invitation(small, seeds[1]?.publicKey),
      storageBytes: 32 * 1024,
      consent: true,
    });
    await waitFor(() => holdsAll(a, big.hex, pubBig), 30_000, "big creator replicated");
    await waitFor(
      () =>
        creatorsOf(a).find((c) => c.creator === small.hex)?.health?.insufficientCapacity === true,
      20_000,
      "insufficient capacity flagged",
    );
    await sleep(1500);
    const s = creatorsOf(a).find((c) => c.creator === small.hex);
    expect(s?.used.storage).toBeLessThanOrEqual(32 * 1024);
    expect(a.ts.holdings.used(small.hex, "storage")).toBeLessThanOrEqual(32 * 1024);
    expect(heldChunks(a, small.hex, pubSmall)).toBeLessThan(pubSmall.chunks.length);
    expect(a.ts.store.usedBytes).toBeLessThanOrEqual(1024 * 1024 + 32 * 1024);
  });

  it("rejects chunks from a corrupted peer, strikes it and fetches verified bytes elsewhere", async () => {
    const w = creatorWorld();
    const pub = publication(w, "p", 64 * 1024, 16 * 1024, { minReplicas: 1 });
    const assignment = w.assignment([pub.policy]);
    // An Agent-role peer that claims to hold everything but serves garbage.
    const evil = track(
      await startSeed({
        network: network(),
        role: "agent",
        creator: w.root.publicKey,
        assignment,
        manifests: [pub.manifest],
        chunks: { get: () => randomBytes(16 * 1024) },
        announce: true,
        claims: {
          region: "evil",
          allocationBytes: 1 << 20,
          freeBytes: 0,
          freeLiveBytes: 0,
          accepting: true,
          holdings: [{ publication: "p", chunks: "all" }],
          releasing: [],
        },
        claimIntervalMs: 200,
      }),
    );
    const honest = track(
      await startSeed({
        network: network(),
        creator: w.root.publicKey,
        assignment,
        manifests: [pub.manifest],
        chunks: chunkSource(pub),
      }),
    );
    const a = await agent("victim");
    await a.ts.enroll({
      invitation: invitation(w, honest.publicKey),
      storageBytes: "1 MiB",
      consent: true,
    });
    await waitFor(
      () =>
        (a.ts.status() as { peers: { key: string }[] }).peers.some(
          (p) => p.key === toHex(evil.publicKey),
        ),
      20_000,
      "evil peer discovered",
    );
    await waitFor(() => holdsAll(a, w.hex, pub), 30_000, "verified replica");
    await waitFor(() => a.ts.stats.rejectedChunks > 0, 20_000, "corrupted chunk rejected");
    for (const c of pub.chunks) {
      const got = await a.ts.store.get(w.hex, "p", toHex(hash(c)));
      expect(got && toHex(got)).toBe(toHex(c));
    }
    const peer = (a.ts.status() as { peers: { key: string; strikes: number }[] }).peers.find(
      (p) => p.key === toHex(evil.publicKey),
    );
    expect(peer?.strikes).toBeGreaterThan(0);
  });

  it("pause stops fetching and resume restarts it", async () => {
    const w = creatorWorld();
    const pub = publication(w, "paused", 32 * 1024, 16 * 1024, { minReplicas: 1 });
    const seed = track(
      await startSeed({
        network: network(),
        creator: w.root.publicKey,
        assignment: w.assignment([pub.policy]),
        manifests: [pub.manifest],
        chunks: chunkSource(pub),
      }),
    );
    const a = await agent("pauser");
    await a.ts.pause();
    await a.ts.enroll({
      invitation: invitation(w, seed.publicKey),
      storageBytes: "1 MiB",
      consent: true,
    });
    await waitFor(
      () =>
        seed.links().length > 0 &&
        (a.ts.status() as { creators: { assignment: unknown }[] }).creators[0]?.assignment !== null,
      20_000,
      "connected and assignment received while paused",
    );
    await sleep(2500);
    expect(seed.stats.requests).toBe(0);
    expect(heldChunks(a, w.hex, pub)).toBe(0);
    expect((a.ts.status() as { participating: boolean }).participating).toBe(false);
    await a.ts.resume();
    await waitFor(() => holdsAll(a, w.hex, pub), 20_000, "replicated after resume");
    expect(seed.stats.requests).toBeGreaterThan(0);
  });

  it("graceful leave never drops below target on stale claims", async () => {
    const w = creatorWorld();
    const pub = publication(w, "keep", 32 * 1024, 16 * 1024, { minReplicas: 2 });
    const seed = await startSeed({
      network: network(),
      creator: w.root.publicKey,
      assignment: w.assignment([pub.policy]),
      manifests: [pub.manifest],
      chunks: chunkSource(pub),
    });
    const inv = invitation(w, seed.publicKey);
    const x = await agent("leaver");
    const y = await agent("other");
    for (const a of [x, y])
      await a.ts.enroll({ invitation: inv, storageBytes: "1 MiB", consent: true });
    await waitFor(() => holdsAll(x, w.hex, pub) && holdsAll(y, w.hex, pub), 30_000, "two replicas");
    await seed.close();

    await x.ts.leave(w.hex, "graceful");
    // Y is the only other copy: X must keep its replica.
    await sleep(2000);
    expect(holdsAll(x, w.hex, pub)).toBe(true);

    // Y goes offline: its last report becomes stale (reportFreshSeconds = 5) but must not count.
    const yConfig = y.config;
    await y.stop();
    const z = await agent("replacement");
    await z.ts.enroll({ invitation: invitation(w), storageBytes: "1 MiB", consent: true });
    await waitFor(() => holdsAll(z, w.hex, pub), 30_000, "replacement copy on Z");
    await sleep(6500);
    expect(holdsAll(x, w.hex, pub)).toBe(true);

    // Y returns with its copy: two fresh, verified replacements now exist, so X may release.
    const y2 = await startAgent(yConfig);
    cleanups.push(() => y2.stop());
    await waitFor(() => heldChunks(x, w.hex, pub) === 0, 40_000, "graceful release by X");
    expect(holdsAll(y2, w.hex, pub) && holdsAll(z, w.hex, pub)).toBe(true);
    await waitFor(
      () => !creatorsOf(x).some((c) => c.creator === w.hex),
      20_000,
      "creator removal finished",
    );
  });

  it("does not count a connected peer's stale claim towards a graceful release", async () => {
    const w = creatorWorld();
    const pub = publication(w, "stale", 32 * 1024, 16 * 1024, { minReplicas: 2 });
    const assignment = w.assignment([pub.policy]);
    const seed = await startSeed({
      network: network(),
      creator: w.root.publicKey,
      assignment,
      manifests: [pub.manifest],
      chunks: chunkSource(pub),
    });
    const x = await agent("stale-x");
    const z = await agent("stale-z");
    for (const a of [x, z])
      await a.ts.enroll({
        invitation: invitation(w, seed.publicKey),
        storageBytes: "1 MiB",
        consent: true,
      });
    await waitFor(() => holdsAll(x, w.hex, pub) && holdsAll(z, w.hex, pub), 30_000, "two replicas");
    await seed.close();
    // An honest Agent-role peer that reports its holdings once and then goes silent but stays connected.
    const claimer = track(
      await startSeed({
        network: network(),
        role: "agent",
        creator: w.root.publicKey,
        chunks: chunkSource(pub),
        announce: true,
        claims: {
          region: "quiet",
          allocationBytes: 1 << 20,
          freeBytes: 1 << 20,
          freeLiveBytes: 0,
          accepting: true,
          holdings: [{ publication: "stale", chunks: "all" }],
          releasing: [],
        },
        claimIntervalMs: 1_000_000_000,
      }),
    );
    await waitFor(() => claimer.links().length >= 2, 20_000, "claimer connected to both Agents");
    const claimerSeen = (): boolean =>
      (
        x.ts.status() as { peers: { key: string; connected: boolean; creators: string[] }[] }
      ).peers.some(
        (p) => p.key === toHex(claimer.publicKey) && p.connected && p.creators.includes(w.hex),
      );
    await waitFor(claimerSeen, 10_000, "X received the claimer's report");
    await sleep(6000); // > reportFreshSeconds (5)
    await x.ts.leave(w.hex, "graceful");
    await sleep(3000);
    expect(claimerSeen()).toBe(true);
    expect(holdsAll(x, w.hex, pub)).toBe(true);
  });
});
