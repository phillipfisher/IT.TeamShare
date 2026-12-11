import { access, copyFile, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toHex } from "@teamshare/crypto";
import { decodeSigned, decryptChunk, type Manifest } from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  CatalogWriter,
  JobQueue,
  JobRunner,
  KeyStore,
  RetryableError,
  createPipeline,
  discardJobOutput,
  localCommitter,
  readJobManifest,
  type Committer,
  type JobSpec,
} from "../src/index.js";
import {
  haveTools,
  makeCreator,
  makeVideo,
  removeDir,
  scratch,
  tools,
  waitFor,
} from "./fixtures.js";

const testDir = dirname(fileURLToPath(import.meta.url));
let dir: string;
let video: string;
beforeAll(async () => {
  dir = await scratch(testDir, "pipeline");
  if (haveTools) {
    video = join(dir, "source.mp4");
    await makeVideo(video, 3);
  }
});
afterAll(() => removeDir(dir));

const spec = (over: Partial<JobSpec> = {}): JobSpec => ({
  kind: "vod",
  source: video,
  sourceName: "source.mp4",
  title: "Test",
  private: false,
  release: "immediate",
  publishAt: null,
  access: {},
  targetBytes: 400_000,
  maxRenditions: 1,
  segmentSeconds: 1,
  ...over,
});

async function setup(name: string) {
  const c = makeCreator();
  const base = join(dir, name);
  const creatorHex = toHex(c.root.publicKey);
  const open = async (committer?: (inner: Committer) => Committer, onEncodeStart?: () => void) => {
    const catalog = await CatalogWriter.open(join(base, "catalog"), c.trust(), c.server);
    const store = await ChunkStore.open(join(base, "chunks"), 1 << 30);
    const keys = await KeyStore.open(join(base, "keys"));
    const queue = await JobQueue.open(join(base, "jobs"));
    const workDir = join(base, "work");
    const inner = localCommitter({ catalog, store, keys });
    const deps = { creator: c.root.publicKey, signer: c.server, store, keys, workDir };
    const runner = new JobRunner(
      queue,
      createPipeline({
        ...deps,
        committer: committer ? committer(inner) : inner,
        tools,
        chunkSize: 64 * 1024,
        ...(onEncodeStart ? { onEncodeStart } : {}),
      }),
      { retryDelaySeconds: 0, pollMs: 50, onCancelled: (j) => discardJobOutput(j, deps) },
    );
    const close = async () => {
      await runner.stop();
      queue.close();
      keys.close();
      store.close();
      await catalog.close();
    };
    return { catalog, store, keys, queue, runner, workDir, close };
  };
  return { c, creatorHex, open };
}

describe.runIf(haveTools)("publish pipeline (real FFmpeg)", () => {
  it("encodes, packages, stores, signs and commits a VOD with target-size planning", async () => {
    const s = await setup("vod");
    const n = await s.open();
    const job = n.queue.create(spec(), "u1");
    n.runner.start();
    await waitFor(() => n.queue.get(job.id)?.status === "done", 50_000, "job done");
    const j = n.queue.get(job.id);
    expect(j?.state.estimatedBytes).toBeLessThanOrEqual(400_000);
    const pub = j?.state.publication as string;
    const rec = n.catalog.record(pub);
    expect(rec?.committedSeq).toBe(1);
    const m = decodeSigned<Manifest>(n.catalog.manifestBytes(pub) as Uint8Array, "manifest");
    expect((m.body.files ?? []).some((f) => f.path.endsWith(".m3u8"))).toBe(true);
    for (const h of m.body.chunks) expect(n.store.has(s.creatorHex, pub, toHex(h))).toBe(true);
    // The encoded HLS working copy is removed; the source is never touched.
    await expect(access(join(n.workDir, job.id, "hls"))).rejects.toThrow();
    await access(video);
    await n.close();
  });

  it("resumes an interrupted encode after a restart, and a retryable commit without re-encoding", async () => {
    const s = await setup("resume");
    let encodes = 0;
    let stopping: Promise<void> | undefined;
    // Crash-like stop the moment FFmpeg starts (deterministic, independent of encode speed).
    const a = await s.open(undefined, () => {
      encodes++;
      stopping = a.runner.stop();
    });
    const job = a.queue.create(spec(), "u1");
    a.runner.start();
    await waitFor(() => stopping !== undefined, 20_000, "encode start");
    await a.close();

    let failOnce = true;
    const b = await s.open(
      (inner) => ({
        ...inner,
        commit: async (jb, bytes, ctx) => {
          if (failOnce) {
            failOnce = false;
            throw new RetryableError("server unreachable");
          }
          return inner.commit(jb, bytes, ctx);
        },
      }),
      () => encodes++,
    );
    try {
      expect(b.queue.get(job.id)?.status).toBe("queued");
      b.runner.start();
      await waitFor(() => b.queue.get(job.id)?.status === "done", 50_000, "done");
      expect(failOnce).toBe(false);
      expect(b.queue.get(job.id)?.attempts).toBeGreaterThanOrEqual(2);
      // The interrupted attempt plus exactly one complete encode: the retry reused it.
      expect(encodes).toBe(2);
      expect(b.catalog.head.seq).toBe(1);
    } finally {
      await b.close();
    }
  });

  it("cancelling discards partial output but never the source", async () => {
    const s = await setup("cancel");
    const src = join(dir, "cancel-src.mp4");
    await copyFile(video, src);
    let jobId = "";
    const n = await s.open(undefined, () => {
      n.runner.cancel(jobId);
    });
    const job = n.queue.create(spec({ source: src }), "u1");
    jobId = job.id;
    n.runner.start();
    await waitFor(() => n.queue.get(job.id)?.status === "cancelled", 20_000, "cancelled");
    await waitFor(
      async () => !(await readdir(n.workDir)).includes(job.id),
      10_000,
      "work dir removed",
    );
    await access(src);
    expect(n.catalog.head.seq).toBe(0);
    await n.close();
  });

  it("packages a private file with a per-publication AEAD key held only in the KeyStore", async () => {
    const s = await setup("private");
    const n = await s.open();
    const job = n.queue.create(spec({ kind: "file", private: true }), "u1");
    n.runner.start();
    await waitFor(() => n.queue.get(job.id)?.status === "done", 30_000, "done");
    const pub = n.queue.get(job.id)?.state.publication as string;
    const bytes = await readJobManifest(n.workDir, job.id);
    const m = decodeSigned<Manifest>(bytes, "manifest").body;
    expect(m.encryption).toBeTruthy();
    expect(m.metadata["title"]).toBeUndefined(); // no plaintext title in a private manifest
    const key = n.keys.get(pub);
    expect(key).toBeDefined();
    const c0 = (await n.store.get(
      s.creatorHex,
      pub,
      toHex(m.chunks[0] as Uint8Array),
    )) as Uint8Array;
    const plain = decryptChunk(m, 0, c0, (key as { key: Uint8Array }).key);
    const head = new Uint8Array(await (await import("node:fs/promises")).readFile(video)).slice(
      0,
      plain.length,
    );
    expect(toHex(plain)).toBe(toHex(head));
    await n.close();
  });
});
