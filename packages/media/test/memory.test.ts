import { mkdir, mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes } from "@teamshare/crypto";
import { checkManifestShape } from "@teamshare/protocol";
import { packageHlsStreaming } from "../src/index.js";

// Runs in its own forked worker (vitest pool "forks"), so RSS reflects this test only.
const MB = 1024 * 1024;
const TOTAL_MB = Number(process.env["TEAMSHARE_MEMTEST_MB"] ?? 256);
const SEGMENT_MB = 8;
const SEGMENTS = Math.max(1, Math.ceil(TOTAL_MB / SEGMENT_MB));
// Generous allowance for GC lag on per-chunk allocations; the in-memory packager needed > 2x input.
const MAX_GROWTH_MB = Number(process.env["TEAMSHARE_MEMTEST_MAX_GROWTH_MB"] ?? 128);

describe("HLS packaging memory", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "ts-mem-"));
    await mkdir(join(dir, "v0"));
    await writeFile(
      join(dir, "master.m3u8"),
      "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nv0/index.m3u8\n",
    );
    let media = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n';
    for (let i = 0; i < SEGMENTS; i++) media += `#EXTINF:4,\ns${i}.m4s\n`;
    await writeFile(join(dir, "v0", "index.m3u8"), media + "#EXT-X-ENDLIST\n");
    await writeFile(join(dir, "v0", "init.mp4"), randomBytes(1024));
    const block = randomBytes(MB);
    for (let i = 0; i < SEGMENTS; i++) {
      const fh = await open(join(dir, "v0", `s${i}.m4s`), "w");
      try {
        for (let j = 0; j < SEGMENT_MB; j++) {
          block[0] = i;
          block[1] = j;
          await fh.write(block);
        }
      } finally {
        await fh.close();
      }
    }
  }, 600_000);
  afterAll(() => rm(dir, { recursive: true, force: true }));

  it(`packages ${TOTAL_MB} MB of private HLS with bounded memory`, async () => {
    (globalThis as { gc?: () => void }).gc?.();
    const base = process.memoryUsage();
    let peakRss = base.rss;
    let peakBuffers = base.arrayBuffers;
    const sample = (): void => {
      const m = process.memoryUsage();
      peakRss = Math.max(peakRss, m.rss);
      peakBuffers = Math.max(peakBuffers, m.arrayBuffers);
    };
    const timer = setInterval(sample, 5);
    const creator = generateKeyPair();
    let bytes = 0;
    const started = performance.now();
    try {
      const m = await packageHlsStreaming(
        dir,
        {
          creator: creator.publicKey,
          publication: "mem",
          kind: "vod",
          now: 1,
          key: randomBytes(32),
        },
        async (_i, stored) => {
          bytes += stored.length;
          sample();
        },
      );
      checkManifestShape(m);
      expect(m.size).toBeGreaterThan(SEGMENTS * SEGMENT_MB * MB + 1024);
    } finally {
      clearInterval(timer);
    }
    const seconds = (performance.now() - started) / 1000;
    const rssGrowth = (peakRss - base.rss) / MB;
    const bufGrowth = (peakBuffers - base.arrayBuffers) / MB;
    console.log(
      `[memtest] input=${SEGMENTS * SEGMENT_MB} MB stored=${(bytes / MB).toFixed(1)} MB ` +
        `time=${seconds.toFixed(1)} s peakRssGrowth=${rssGrowth.toFixed(1)} MB ` +
        `peakArrayBufferGrowth=${bufGrowth.toFixed(1)} MB`,
    );
    expect(bytes).toBeGreaterThan(SEGMENTS * SEGMENT_MB * MB);
    expect(rssGrowth).toBeLessThan(MAX_GROWTH_MB);
    expect(bufGrowth).toBeLessThan(MAX_GROWTH_MB);
  }, 600_000);
});
