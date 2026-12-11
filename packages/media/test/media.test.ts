import { createRequire } from "node:module";
import { mkdtemp, readFile, rm, writeFile, mkdir, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, keyPairFromSeed, randomBytes, toHex } from "@teamshare/crypto";
import {
  assemble,
  assembleFile,
  checkManifestShape,
  decodeSigned,
  encodeSigned,
  objectId,
  preparePackage,
  signObject,
  verifySignature,
  type Manifest,
} from "@teamshare/protocol";
import {
  encodeHls,
  listFilesRecursive,
  packageHls,
  packageHlsStreaming,
  packageLargeFile,
  planLadder,
  playlistReferences,
  probe,
  run,
  toolsAvailable,
  validateHlsDirectory,
  type ProbeResult,
  type Tools,
} from "../src/index.js";

const require = createRequire(import.meta.url);
const tools: Tools = {
  ffmpeg: require("ffmpeg-static") as string,
  ffprobe: (require("ffprobe-static") as { path: string }).path,
};

const probeOf = (w: number, h: number, durationSec = 60, audio = true): ProbeResult => ({
  durationSec,
  video: w ? { width: w, height: h, fps: 30, codec: "h264" } : null,
  audio: audio ? { codec: "aac", channels: 2 } : null,
});

describe("ladder planning", () => {
  it("never upscales and keeps the native resolution as the top rung", () => {
    const p = planLadder(probeOf(640, 360));
    expect(p.renditions.map((r) => r.height)).toEqual([360, 240]);
    const odd = planLadder(probeOf(1000, 562));
    expect(odd.renditions[0]?.height).toBe(562);
    expect(odd.renditions.every((r) => r.height <= 562 && r.width % 2 === 0)).toBe(true);
    const tiny = planLadder(probeOf(160, 120));
    expect(tiny.renditions.map((r) => r.height)).toEqual([120]);
  });

  it("scales bitrates to meet a total size target", () => {
    const full = planLadder(probeOf(1920, 1080));
    const target = Math.floor(full.estimatedBytes / 2);
    const p = planLadder(probeOf(1920, 1080), { targetBytes: target });
    expect(p.targetMet).toBe(true);
    expect(p.estimatedBytes).toBeLessThanOrEqual(target);
    expect(p.estimatedBytes).toBeGreaterThan(target * 0.9);
  });

  it("drops renditions, then warns clearly when the target cannot be met", () => {
    const p = planLadder(probeOf(1920, 1080, 600), { targetBytes: 5_000_000 });
    expect(p.targetMet).toBe(false);
    expect(p.renditions).toHaveLength(1);
    expect(p.warnings.join(" ")).toMatch(/cannot be met/);
    const mid = planLadder(probeOf(1920, 1080, 60), { targetBytes: 8_000_000 });
    expect(mid.targetMet).toBe(true);
    expect(mid.renditions.length).toBeLessThan(5);
    expect(mid.warnings.join(" ")).toMatch(/dropped/);
  });

  it("plans audio-only sources", () => {
    const p = planLadder(probeOf(0, 0, 60, true));
    expect(p.renditions).toEqual([
      { name: "audio", width: 0, height: 0, videoKbps: 0, audioKbps: 128 },
    ]);
  });
});

describe("pre-encoded HLS validation", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "ts-hls-"));
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  const write = async (files: Record<string, string>): Promise<string> => {
    const d = await mkdtemp(join(dir, "c-"));
    for (const [p, t] of Object.entries(files)) {
      await mkdir(join(d, ...p.split("/").slice(0, -1)), { recursive: true });
      await writeFile(join(d, ...p.split("/")), t);
    }
    return d;
  };
  const media = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:4,\ns0.m4s\n#EXT-X-ENDLIST\n';

  it("accepts a self-contained package and ignores unreferenced files", async () => {
    const d = await write({
      "master.m3u8": "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nv0/index.m3u8\n",
      "v0/index.m3u8": media,
      "v0/init.mp4": "i",
      "v0/s0.m4s": "s",
      "secret.txt": "not referenced",
    });
    const inv = await validateHlsDirectory(d);
    expect(inv.files).toEqual(["master.m3u8", "v0/index.m3u8", "v0/init.mp4", "v0/s0.m4s"]);
  });

  it.each([
    ["absolute URL", "https://evil.example/x.m4s"],
    ["traversal", "../outside.m4s"],
    ["root path", "/etc/passwd"],
    ["missing file", "nope.m4s"],
    ["query string", "s0.m4s?x=1"],
  ])("rejects %s", async (_n, ref) => {
    const d = await write({ "master.m3u8": `#EXTM3U\n#EXTINF:4,\n${ref}\n`, "s0.m4s": "s" });
    await expect(validateHlsDirectory(d)).rejects.toThrow();
  });

  it("rejects HLS-native encryption", () => {
    expect(() => playlistReferences('#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="k"\n')).toThrow();
  });
});

const haveTools = await toolsAvailable(tools);
if (!haveTools && process.env["TEAMSHARE_REQUIRE_FFMPEG"] === "1") {
  throw new Error("FFmpeg is required (TEAMSHARE_REQUIRE_FFMPEG=1) but unavailable");
}

describe.runIf(haveTools)("FFmpeg encoding (real FFmpeg)", () => {
  let dir: string;
  let src: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "ts-enc-"));
    src = join(dir, "src.mp4");
    const r = await run(tools.ffmpeg, [
      "-hide_banner",
      "-loglevel",
      "error",
      "-y",
      "-f",
      "lavfi",
      "-i",
      "testsrc2=size=1280x720:rate=30",
      "-f",
      "lavfi",
      "-i",
      "sine=frequency=440:sample_rate=48000",
      "-t",
      "10",
      "-c:v",
      "libx264",
      "-pix_fmt",
      "yuv420p",
      "-c:a",
      "aac",
      "-shortest",
      src,
    ]);
    expect(r.code, r.stderr).toBe(0);
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  it("encodes an aligned fMP4 ladder near the size target and packages it", async () => {
    const p = await probe(src, tools);
    expect(p.video?.height).toBe(720);
    const target = 2_500_000;
    const plan = planLadder(p, { targetBytes: target });
    expect(plan.targetMet).toBe(true);
    const out = join(dir, "hls");
    let progressed = 0;
    await encodeHls(src, out, p, plan, { tools, onProgress: (s) => (progressed = s) });
    expect(progressed).toBeGreaterThan(5);

    const inv = await validateHlsDirectory(out);
    expect(inv.files[0]).toBe("master.m3u8");
    const all = await listFilesRecursive(out);
    expect(new Set(inv.files)).toEqual(new Set(all));
    let total = 0;
    for (const f of all) total += (await readFile(join(out, ...f.split("/")))).length;
    // Encoders do not hit bitrates exactly; require the result to be in the target's neighbourhood.
    expect(total).toBeLessThan(target * 1.35);
    expect(total).toBeGreaterThan(target * 0.4);

    // Aligned keyframes: every rendition has the same number of segments.
    const counts = await Promise.all(
      plan.renditions.map(
        async (r) => (await readdir(join(out, r.name))).filter((f) => f.endsWith(".m4s")).length,
      ),
    );
    expect(new Set(counts).size).toBe(1);
    expect(counts[0]).toBe(3);

    const creator = generateKeyPair();
    const key = randomBytes(32);
    const prepared = await packageHls(out, {
      creator: creator.publicKey,
      publication: "vod-1",
      kind: "vod",
      now: 1,
      chunkSize: 256 * 1024,
      key,
    });
    checkManifestShape(prepared.manifestBody);
    const signed = signObject<Manifest>("manifest", prepared.manifestBody, creator);
    const m = decodeSigned<Manifest>(encodeSigned(signed), "manifest");
    expect(verifySignature(m)).toBe(true);
    expect(m.body.metadata["master"]).toBe("master.m3u8");
    for (const f of m.body.files ?? []) {
      const chunks = prepared.chunkData.slice(f.firstChunk, f.firstChunk + f.chunkCount);
      const bytes = assembleFile(m.body, f.path, chunks, key);
      expect(bytes).toEqual(new Uint8Array(await readFile(join(out, ...f.path.split("/")))));
    }
  });

  it("refuses playlist and concat inputs that could pull in other local files", async () => {
    const list = join(dir, "list.txt");
    await writeFile(list, `ffconcat version 1.0\nfile '${src.replace(/\\/g, "/")}'\n`);
    await expect(probe(list, tools)).rejects.toThrow(/ffprobe failed|unsupported input/);
    const m3u8 = join(dir, "evil.m3u8");
    await writeFile(m3u8, `#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\n${src}\n#EXT-X-ENDLIST\n`);
    await expect(probe(m3u8, tools)).rejects.toThrow(/unsupported input container: hls/);
    expect((await probe(src, tools)).formats).toContain("mp4");
  });
});

describe("large file packaging", () => {
  it("streams a file through the sink one chunk at a time", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ts-big-"));
    try {
      const path = join(dir, "big.bin");
      const data = randomBytes(5 * 1024 * 1024 + 123);
      await writeFile(path, data);
      const creator = generateKeyPair();
      const stored: Uint8Array[] = [];
      let maxChunk = 0;
      const m = await packageLargeFile(
        path,
        {
          creator: creator.publicKey,
          publication: "f",
          kind: "file",
          now: 1,
          chunkSize: 1 << 20,
          fileName: "big.bin",
        },
        async (i, bytes) => {
          expect(i).toBe(stored.length);
          maxChunk = Math.max(maxChunk, bytes.length);
          stored.push(bytes);
        },
      );
      checkManifestShape(m);
      expect(m.chunks).toHaveLength(6);
      expect(maxChunk).toBe(1 << 20);
      expect(Buffer.from(assemble(m, stored)).equals(data)).toBe(true);
      expect(Buffer.from(assembleFile(m, "big.bin", stored)).equals(data)).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("handles empty and exact-multiple files", async () => {
    const dir = await mkdtemp(join(tmpdir(), "ts-edge-"));
    try {
      const creator = generateKeyPair();
      for (const size of [0, 2048]) {
        const path = join(dir, `f${size}`);
        await writeFile(path, randomBytes(size));
        const out: Uint8Array[] = [];
        const m = await packageLargeFile(
          path,
          {
            creator: creator.publicKey,
            publication: "f",
            kind: "file",
            now: 1,
            chunkSize: 1024,
            key: randomBytes(32),
          },
          async (_i, b) => void out.push(b),
        );
        checkManifestShape(m);
        expect(m.chunks.length).toBe(Math.max(1, size / 1024));
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("streaming HLS packaging is byte-identical to preparePackage", () => {
  let dir: string;
  const pattern = (n: number, seed: number): Uint8Array =>
    Uint8Array.from({ length: n }, (_, i) => (i * 31 + seed * 7) & 0xff);
  // Sizes cover an empty file, a file ending on a chunk boundary and multi-chunk files.
  const files: Record<string, Uint8Array> = {
    "master.m3u8": new TextEncoder().encode(
      "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nv0/index.m3u8\n",
    ),
    "v0/index.m3u8": new TextEncoder().encode(
      '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:4,\ns0.m4s\n#EXTINF:4,\ns1.m4s\n#EXTINF:4,\ns2.m4s\n#EXT-X-ENDLIST\n',
    ),
    "v0/init.mp4": pattern(0, 1),
    "v0/s0.m4s": pattern(3 * 1024, 2),
    "v0/s1.m4s": pattern(2500, 3),
    "v0/s2.m4s": pattern(1, 4),
  };
  const signer = keyPairFromSeed(new Uint8Array(32).fill(9));
  const base = {
    creator: signer.publicKey,
    publication: "eq-1",
    kind: "vod" as const,
    metadata: { title: "t" },
    chunkSize: 1024,
    now: 1_700_000_000,
  };
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "ts-eq-"));
    for (const [p, b] of Object.entries(files)) {
      await mkdir(join(dir, ...p.split("/").slice(0, -1)), { recursive: true });
      await writeFile(join(dir, ...p.split("/")), b);
    }
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  const reference = (opts: typeof base & { key?: Uint8Array }) =>
    preparePackage(
      Object.keys(files)
        .sort((a, b) => (a === "master.m3u8" ? -1 : b === "master.m3u8" ? 1 : a < b ? -1 : 1))
        .map((path) => ({
          path,
          contentType: path.endsWith(".m3u8")
            ? "application/vnd.apple.mpegurl"
            : path.endsWith(".mp4")
              ? "video/mp4"
              : "video/iso.segment",
          bytes: files[path] as Uint8Array,
        })),
      { ...opts, metadata: { ...opts.metadata, master: "master.m3u8" } },
    );

  it("produces the same signed manifest and chunk bytes for public content", async () => {
    const ref = reference(base);
    const streamed: Uint8Array[] = [];
    const m = await packageHlsStreaming(dir, base, async (i, stored, h) => {
      expect(i).toBe(streamed.length);
      expect(h).toEqual(ref.manifestBody.chunks[i]);
      streamed.push(stored);
    });
    const signedNew = encodeSigned(signObject<Manifest>("manifest", m, signer));
    const signedRef = encodeSigned(signObject<Manifest>("manifest", ref.manifestBody, signer));
    expect(Buffer.from(signedNew).equals(Buffer.from(signedRef))).toBe(true);
    expect(streamed).toEqual(ref.chunkData);
    expect((await packageHls(dir, base)).chunkData).toEqual(ref.chunkData);
    // Pinned so a future change to chunking or manifest encoding is caught as a protocol break.
    expect(toHex(objectId(signObject<Manifest>("manifest", m, signer)))).toBe(PINNED_MANIFEST_ID);
  });

  it("matches the reference layout for private content and decrypts to the source", async () => {
    const key = new Uint8Array(32).fill(5);
    const ref = reference({ ...base, key });
    const stored: Uint8Array[] = [];
    const m = await packageHlsStreaming(dir, { ...base, key }, async (_i, s) => {
      stored.push(s);
    });
    // AEAD nonces are random, so only the nonce-independent fields can match byte for byte.
    const shape = (x: Manifest) => ({ ...x, chunks: x.chunks.length, chunksRoot: null });
    expect(shape(m)).toEqual(shape(ref.manifestBody));
    expect(stored.map((s) => s.length)).toEqual(ref.chunkData.map((s) => s.length));
    checkManifestShape(m);
    for (const f of m.files ?? []) {
      const bytes = assembleFile(
        m,
        f.path,
        stored.slice(f.firstChunk, f.firstChunk + f.chunkCount),
        key,
      );
      expect(bytes).toEqual(files[f.path]);
    }
  });
});

const PINNED_MANIFEST_ID = "a5e42b55571f733852a8be29d328687be668faff5448c6e38634031d0df0331b";
