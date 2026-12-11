import { afterAll, beforeAll, describe, expect, it } from "vitest";
import createTestnet from "hyperdht/testnet.js";
import HyperDHT from "hyperdht";
import { generateKeyPair, hash, randomBytes, toHex } from "@teamshare/crypto";
import {
  announce,
  connectChunkClient,
  createDht,
  discover,
  serveChunks,
  topicFor,
  type NetworkConfig,
} from "../src/index.js";

type Testnet = Awaited<ReturnType<typeof createTestnet>>;
let netA: Testnet;
let netB: Testnet;
const A = (): NetworkConfig => ({ name: "A", bootstrap: netA.bootstrap });
const B = (): NetworkConfig => ({ name: "B", bootstrap: netB.bootstrap });
const open: { destroy(): Promise<void> }[] = [];

beforeAll(async () => {
  netA = await createTestnet(4);
  netB = await createTestnet(4);
});
afterAll(async () => {
  for (const o of open) await o.destroy().catch(() => undefined);
  await netA.destroy();
  await netB.destroy();
});

function track<T extends { destroy(): Promise<void> }>(x: T): T {
  open.push(x);
  return x;
}

const store = (chunks: Uint8Array[]) => {
  const m = new Map(chunks.map((c) => [toHex(hash(c)), c]));
  return { get: async (id: string) => m.get(id) ?? null };
};

describe("real HyperDHT over localhost sockets", () => {
  const root = generateKeyPair().publicKey;
  const chunk = randomBytes(200_000);
  const id = hash(chunk);

  it("discovers a peer by creator topic and exchanges authenticated, hash-verified data", async () => {
    const serverDht = track(createDht(A()));
    const kp = HyperDHT.keyPair();
    const served = await serveChunks(serverDht, kp, store([chunk]));
    await announce(serverDht, root, kp);

    const clientDht = track(createDht(A()));
    const peers = await discover(clientDht, root);
    expect(peers.map(toHex)).toContain(toHex(kp.publicKey));

    const client = await connectChunkClient(clientDht, kp.publicKey);
    expect(toHex(client.remotePublicKey)).toBe(toHex(kp.publicKey));
    const got = await client.fetch(id);
    expect(got && toHex(got)).toBe(toHex(chunk));
    expect(await client.fetch(hash(new Uint8Array([9])))).toBeNull();
    expect(served.stats.bytesServed).toBe(chunk.length);
    client.close();
    await served.close();
  });

  it("rejects a malicious peer serving wrong bytes for a requested id", async () => {
    const evilDht = track(createDht(A()));
    const kp = HyperDHT.keyPair();
    const evil = await serveChunks(evilDht, kp, { get: async () => randomBytes(1000) });
    const clientDht = track(createDht(A()));
    const client = await connectChunkClient(clientDht, kp.publicKey);
    await expect(client.fetch(id)).rejects.toThrow(/hash verification/);
    client.close();
    await evil.close();
  });

  it("enforces a pinned server key: connecting to a key nobody serves fails", async () => {
    const clientDht = track(createDht(A()));
    await expect(
      connectChunkClient(clientDht, HyperDHT.keyPair().publicKey, 4000),
    ).rejects.toThrow();
  });

  it("firewall rejects unlisted clients", async () => {
    const serverDht = track(createDht(A()));
    const kp = HyperDHT.keyPair();
    const allowed = HyperDHT.keyPair();
    const s = await serveChunks(
      serverDht,
      kp,
      store([chunk]),
      (pk) => toHex(pk) === toHex(allowed.publicKey),
    );
    const stranger = track(createDht(A()));
    await expect(connectChunkClient(stranger, kp.publicKey, 4000)).rejects.toThrow();
    const friend = track(createDht(A(), allowed));
    const c = await connectChunkClient(friend, kp.publicKey);
    expect(await c.fetch(id)).not.toBeNull();
    c.close();
    await s.close();
  });

  it("isolates independent networks: B cannot discover or reach a server announced only on A", async () => {
    const serverDht = track(createDht(A()));
    const kp = HyperDHT.keyPair();
    const s = await serveChunks(serverDht, kp, store([chunk]));
    const isoRoot = generateKeyPair().publicKey;
    await announce(serverDht, isoRoot, kp);

    const inA = track(createDht(A()));
    expect((await discover(inA, isoRoot)).length).toBe(1);

    const inB = track(createDht(B()));
    expect(await discover(inB, isoRoot)).toEqual([]);
    await expect(connectChunkClient(inB, kp.publicKey, 4000)).rejects.toThrow();
    await s.close();
  });

  it("migrates: a dual-homed server serves both networks, then only B, with identity and content ids unchanged", async () => {
    const kp = HyperDHT.keyPair();
    const migRoot = generateKeyPair().publicKey;
    const dhtA = track(createDht(A()));
    const dhtB = track(createDht(B()));
    const sa = await serveChunks(dhtA, kp, store([chunk]));
    const sb = await serveChunks(dhtB, kp, store([chunk]));
    await announce(dhtA, migRoot, kp);
    await announce(dhtB, migRoot, kp);

    const cA = track(createDht(A()));
    const cB = track(createDht(B()));
    for (const c of [cA, cB]) {
      const peers = await discover(c, migRoot);
      expect(peers.map(toHex)).toEqual([toHex(kp.publicKey)]);
      const cl = await connectChunkClient(c, kp.publicKey);
      expect(toHex((await cl.fetch(id)) as Uint8Array)).toBe(toHex(chunk));
      cl.close();
    }

    // old network withdrawn
    await sa.close();
    await dhtA.destroy();
    const lateA = track(createDht(A()));
    await expect(connectChunkClient(lateA, kp.publicKey, 4000)).rejects.toThrow();
    const stillB = await connectChunkClient(cB, kp.publicKey);
    expect(toHex((await stillB.fetch(id)) as Uint8Array)).toBe(toHex(chunk));
    stillB.close();
    await sb.close();
  });

  it("derives distinct, deterministic topics per creator", () => {
    const r1 = generateKeyPair().publicKey;
    const r2 = generateKeyPair().publicKey;
    expect(toHex(topicFor(r1))).toBe(toHex(topicFor(r1)));
    expect(toHex(topicFor(r1))).not.toBe(toHex(topicFor(r2)));
  });
});
