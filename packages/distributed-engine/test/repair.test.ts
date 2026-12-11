import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import createTestnet from "hyperdht/testnet.js";
import HyperDHT from "hyperdht";
import { generateKeyPair, hash, randomBytes, toHex } from "@teamshare/crypto";
import { preparePublication } from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  connectChunkClient,
  createDht,
  serveChunks,
  type NetworkConfig,
} from "@teamshare/native-network";
import { repair, targetFromManifest, type ObjectSource } from "../src/index.js";

type Testnet = Awaited<ReturnType<typeof createTestnet>>;
let testnet: Testnet;
let net: NetworkConfig;
const cleanup: (() => Promise<void>)[] = [];
const creator = generateKeyPair().publicKey;
const creatorHex = toHex(creator);
const pub = preparePublication(randomBytes(40 * 16 * 1024 + 99), {
  creator,
  publication: "repair-test",
  kind: "file",
  chunkSize: 16 * 1024,
  now: 1_700_000_000_000,
});
const target = targetFromManifest(creatorHex, pub.manifestBody);
const TOTAL = pub.chunkData.reduce((n, c) => n + c.length, 0);

beforeAll(async () => {
  testnet = await createTestnet(4);
  net = { name: "t", bootstrap: testnet.bootstrap };
});
afterAll(async () => {
  for (const c of cleanup.reverse()) await c().catch(() => undefined);
  await testnet.destroy();
});

async function tempStore(quota = 64 * 1024 * 1024): Promise<{ store: ChunkStore; dir: string }> {
  const dir = await mkdtemp(join(tmpdir(), "ts-repair-"));
  const store = await ChunkStore.open(dir, quota);
  cleanup.push(async () => {
    store.close();
    await rm(dir, { recursive: true, force: true });
  });
  return { store, dir };
}

/** Starts a real HyperDHT chunk server and returns an ObjectSource connected to it from a separate node. */
async function peer(
  name: string,
  get: (id: string) => Promise<Uint8Array | null>,
): Promise<ObjectSource & { stop(): Promise<void> }> {
  const serverDht = createDht(net);
  const kp = HyperDHT.keyPair();
  const served = await serveChunks(serverDht, kp, { get });
  const clientDht = createDht(net);
  const client = await connectChunkClient(clientDht, kp.publicKey);
  const stop = async (): Promise<void> => {
    client.close();
    await served.close();
    await serverDht.destroy();
    await clientDht.destroy();
  };
  cleanup.push(stop);
  return { name, fetch: (id) => client.fetch(id), stop };
}

const byId = new Map(pub.chunkData.map((c) => [toHex(hash(c)), c]));

async function corruptOneFile(dir: string): Promise<void> {
  const walk = async (d: string): Promise<string[]> => {
    const out: string[] = [];
    for (const e of await readdir(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) out.push(...(await walk(p)));
      else out.push(p);
    }
    return out;
  };
  const file = (await walk(join(dir, "data")))[0] as string;
  const b = await readFile(file);
  b[0] = (b[0] as number) ^ 0xff;
  await writeFile(file, b);
}

describe("autonomous repair over real HyperDHT", () => {
  it("repairs a partial, partly corrupted replica from the Publisher despite a malicious peer", async () => {
    const { store, dir } = await tempStore();
    for (const c of pub.chunkData.slice(0, 20)) await store.put(creatorHex, "repair-test", c);
    await corruptOneFile(dir);
    const scan = await store.scan();
    expect(scan.corrupted.length).toBe(1);

    const evil = await peer("evil", async (id) => (byId.has(id) ? randomBytes(16 * 1024) : null));
    const publisher = await peer("publisher", async (id) => byId.get(id) ?? null);
    const report = await repair(store, target, [evil, publisher]);

    expect(report.alreadyPresent).toBe(19);
    expect(report.repaired).toBe(pub.chunkData.length - 19);
    expect(report.unavailable).toEqual([]);
    // The transport client rejects wrong bytes itself; repair records the failure and moves on.
    expect((report.failedFrom.evil ?? 0) + (report.rejectedFrom.evil ?? 0)).toBeGreaterThan(0);
    expect(store.missing(creatorHex, "repair-test", target.objects.map(toHex))).toEqual([]);
    expect((await store.scan()).corrupted).toEqual([]);
  });

  it("repairs from another Agent while the Publisher is offline", async () => {
    const { store: a1 } = await tempStore();
    for (const c of pub.chunkData) await a1.put(creatorHex, "repair-test", c);
    const agent1 = await peer("agent1", (id) => a1.get(creatorHex, "repair-test", id));

    const { store: a2 } = await tempStore();
    const report = await repair(a2, target, [agent1]);
    expect(report.repaired).toBe(pub.chunkData.length);
    expect(report.unavailable).toEqual([]);
  });

  it("stops at the quota without evicting anything", async () => {
    const { store } = await tempStore(Math.floor(TOTAL / 2));
    await store.put(creatorHex, "other", randomBytes(1000));
    const publisher = await peer("publisher", async (id) => byId.get(id) ?? null);
    const report = await repair(store, target, [publisher], { concurrency: 2 });
    expect(report.quotaExceeded).toBe(true);
    expect(report.repaired).toBeLessThan(pub.chunkData.length);
    expect(store.list(creatorHex, "other").length).toBe(1);
    expect(store.usedBytes).toBeLessThanOrEqual(Math.floor(TOTAL / 2));
  });

  it("reports unavailable chunks when every source is gone", async () => {
    const { store } = await tempStore();
    const gone = await peer("gone", async (id) => byId.get(id) ?? null);
    await gone.stop();
    const report = await repair(store, target, [gone], { concurrency: 1 });
    expect(report.repaired).toBe(0);
    expect(report.unavailable.length).toBe(pub.chunkData.length);
  });
});

describe("repair source exclusion (unit)", () => {
  it("bans a source after it returns bytes that do not match the id", async () => {
    const { store } = await tempStore();
    let evilCalls = 0;
    const evil: ObjectSource = {
      name: "evil",
      fetch: async () => {
        evilCalls++;
        return randomBytes(10);
      },
    };
    const good: ObjectSource = { name: "good", fetch: async (id) => byId.get(toHex(id)) ?? null };
    const report = await repair(store, target, [evil, good], { concurrency: 1 });
    expect(report.rejectedFrom.evil).toBe(1);
    expect(evilCalls).toBe(1);
    expect(report.repaired).toBe(pub.chunkData.length);
  });
});
