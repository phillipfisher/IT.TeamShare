import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, rm, writeFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, toHex, hash } from "@teamshare/crypto";
import { ChunkStore, QuotaError } from "../src/index.js";

const creatorA = "a".repeat(64);
const creatorB = "b".repeat(64);
let dir: string;
let store: ChunkStore | undefined;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "ts-store-"));
});
afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

const fileOf = (id: string) => ({ id });

describe("ChunkStore", () => {
  it("deletes single chunks and lists creators and publications", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const a = await store.put(creatorA, "p1", randomBytes(100));
    const b = await store.put(creatorA, "p1", randomBytes(200));
    await store.put(creatorA, "p2", randomBytes(50));
    await store.put(creatorB, "p1", randomBytes(10));
    expect(store.creators()).toEqual([creatorA, creatorB]);
    expect(store.publications(creatorA)).toEqual([
      { publication: "p1", chunks: 2, bytes: 300 },
      { publication: "p2", chunks: 1, bytes: 50 },
    ]);
    expect(await store.deleteChunk(creatorA, "p1", a)).toBe(true);
    expect(await store.deleteChunk(creatorA, "p1", a)).toBe(false);
    expect(store.list(creatorA, "p1")).toEqual([b]);
    expect(store.usedBytes).toBe(260);
    expect(await store.diskFileCount()).toBe(3);
  });

  it("stores, reads back verified bytes, and is idempotent", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const data = randomBytes(1000);
    const id = await store.put(creatorA, "pub1", data);
    expect(id).toBe(toHex(hash(data)));
    expect(await store.get(creatorA, "pub1", id)).toEqual(data);
    await store.put(creatorA, "pub1", data);
    expect(store.usedBytes).toBe(1000);
    expect(store.list(creatorA, "pub1")).toEqual([id]);
  });

  it("keeps namespaces separate: same bytes under two creators are stored twice (no dedup)", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const data = randomBytes(500);
    await store.put(creatorA, "p", data);
    await store.put(creatorB, "p", data);
    expect(store.usedBytes).toBe(1000);
    expect(await store.diskFileCount()).toBe(2);
  });

  it("enforces the quota and does not overshoot under concurrent writes", async () => {
    store = await ChunkStore.open(dir, 5000);
    const results = await Promise.allSettled(
      Array.from({ length: 20 }, () => store!.put(creatorA, "p", randomBytes(1000))),
    );
    const ok = results.filter((r) => r.status === "fulfilled").length;
    const failed = results.filter((r) => r.status === "rejected");
    expect(ok).toBe(5);
    expect(failed.length).toBe(15);
    expect(failed.every((f) => (f as PromiseRejectedResult).reason instanceof QuotaError)).toBe(
      true,
    );
    expect(store.usedBytes).toBe(5000);
    expect(await store.diskFileCount()).toBe(5);
  });

  it("evicts a corrupted chunk on read and reports it as missing for repair", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const data = randomBytes(2000);
    const id = await store.put(creatorA, "p", data);
    await corruptAllFiles(dir);
    expect(await store.get(creatorA, "p", id)).toBeNull();
    expect(store.missing(creatorA, "p", [id])).toEqual([id]);
    expect(store.usedBytes).toBe(0);
  });

  it("scan finds corrupted and missing files", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const a = await store.put(creatorA, "p", randomBytes(100));
    await store.put(creatorA, "p", randomBytes(100));
    await corruptAllFiles(dir, 1);
    const report = await store.scan();
    expect(report.checked).toBe(2);
    expect(report.corrupted.length + report.missing.length).toBe(1);
    expect(store.list(creatorA, "p").length).toBe(1);
    void a;
  });

  it("recovers after a crash: temp files and orphans are removed, index survives restart", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    const data = randomBytes(300);
    const id = await store.put(creatorA, "p", data);
    store.close();
    await writeFile(join(dir, "tmp", "partial.write"), randomBytes(50));
    const orphanDir = join(dir, "data", creatorA.slice(0, 32), "deadbeef");
    await (await import("node:fs/promises")).mkdir(orphanDir, { recursive: true });
    await writeFile(join(orphanDir, "f".repeat(64)), randomBytes(10));
    store = await ChunkStore.open(dir, 1_000_000);
    expect(await readdir(join(dir, "tmp"))).toEqual([]);
    expect(await store.diskFileCount()).toBe(1);
    expect(await store.get(creatorA, "p", id)).toEqual(data);
  });

  it("rejects path-traversal style identifiers", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    await expect(store.get("../..", "p", "x")).resolves.toBeNull();
    expect(() => store!.has("../..", "../../etc", "..")).not.toThrow();
    await expect(store.put("../evil", "p", randomBytes(10))).rejects.toThrow(/bad identifier/);
  });

  it("deletes a publication and purges a creator", async () => {
    store = await ChunkStore.open(dir, 1_000_000);
    await store.put(creatorA, "p1", randomBytes(100));
    await store.put(creatorA, "p2", randomBytes(100));
    await store.put(creatorB, "p1", randomBytes(100));
    await store.deletePublication(creatorA, "p1");
    expect(store.usedBytes).toBe(200);
    await store.purgeCreator(creatorA);
    expect(store.usedBytes).toBe(100);
    expect(await store.diskFileCount()).toBe(1);
    void fileOf;
  });
});

async function corruptAllFiles(root: string, limit = Infinity): Promise<void> {
  const { readdir: rd, stat, writeFile: wf } = await import("node:fs/promises");
  let n = 0;
  const walk = async (d: string): Promise<void> => {
    for (const e of await rd(d)) {
      const p = join(d, e);
      if ((await stat(p)).isDirectory()) await walk(p);
      else if (e.length === 64 && n < limit) {
        await wf(p, Buffer.from("corrupted!"));
        n++;
      }
    }
  };
  await walk(join(root, "data"));
}
