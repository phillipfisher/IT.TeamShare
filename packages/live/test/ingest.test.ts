import { readdir } from "node:fs/promises";
import { afterAll, describe, expect, it } from "vitest";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { toHex } from "@teamshare/crypto";
import { liveSlotId, type LiveEntry } from "@teamshare/protocol";
import {
  buildLiveArchive,
  followUpstream,
  LiveLogState,
  LiveRelay,
  LiveSession,
  verifyLiveEntry,
} from "../src/index.js";
import { run } from "@teamshare/media";
import {
  dataDir,
  haveFfmpeg,
  haveSrt,
  makeCreator,
  srtFfmpeg,
  startPush,
  streamKey,
  testLadder,
  tools,
  waitFor,
} from "./fixtures.js";

const ok = await haveFfmpeg();
const dirs: string[] = [];
const dir = (name: string): string => {
  const d = dataDir(name);
  dirs.push(d);
  return d;
};
afterAll(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

const segmentsOf = (entries: LiveEntry[], rendition = "v0"): LiveEntry[] =>
  entries.filter((e) => e.op === "segment" && e.rendition === rendition);

describe.skipIf(!ok)("live ingest over real RTMP", () => {
  it("authenticates the stream key, logs signed segments and evicts oldest-first under quota", async () => {
    const stream = "ingest-test";
    const c = makeCreator(stream);
    const key = streamKey();
    const session = await LiveSession.start({
      dir: dir("ingest"),
      tools,
      signer: c.live,
      creator: c.root.publicKey,
      stream,
      streamKey: key,
      ladder: testLadder,
      quota: 700_000,
      reconnectTimeoutMs: 3_000,
    });
    const relay = new LiveRelay({
      trust: c.trust(),
      creator: c.root.publicKey,
      stream,
      dir: dir("relay"),
      quota: 50_000_000,
    });
    followUpstream(relay, session);
    const appended: string[] = [];
    session.subscribe((_b, e) =>
      appended.push(`${e.seq}:${e.op}:${e.rendition ?? ""}:${e.index ?? e.firstIndex ?? ""}`),
    );

    // A wrong key is refused before anything reaches FFmpeg.
    const bad = startPush(`${session.ingestUrl}/${streamKey()}`, 3);
    expect(await bad.done).not.toBe(0);
    expect(session.status().segmentsLogged).toBe(0);

    const t0 = Date.now();
    const push = startPush(`${session.ingestUrl}/${key}`, 12);
    await waitFor(() => session.status().segmentsLogged > 0, 20_000, "first segment").catch(
      (e: unknown) => {
        console.log(JSON.stringify(session.status()), push.stderr());
        throw e;
      },
    );
    const firstAvailableMs = Date.now() - t0;
    expect(session.state).toBe("live");
    const pushCode = await push.done;
    expect(pushCode, push.stderr()).toBe(0);
    await waitFor(() => session.state !== "live", 10_000, "encoder disconnect");
    const mid = session.status();
    await session.stop();
    await relay.idle();

    const st = session.status();
    expect(st.state).toBe("ended");
    expect(st.endReason).toBe("stopped");
    expect(mid.ingestKbps).toBeGreaterThan(0);

    // Every retained entry verifies against the creator trust (role "live").
    const trust = c.trust();
    const state = new LiveLogState(trust, stream);
    const entries = session.entries();
    for (const e of entries) state.accept(e.bytes);
    const all = entries.map((e) => verifyLiveEntry(e.bytes, trust, stream));
    expect(all[0]?.op).toBe("start");
    expect(all[all.length - 1]?.op).toBe("end");
    const seqs = all.map((e) => e.seq);
    expect([...seqs].sort((a, b) => a - b)).toEqual(seqs);

    // ~12 s of media in 2 s segments was produced; the small quota forced oldest-first eviction.
    expect(st.lastIndex).toBeGreaterThanOrEqual(4);
    expect(st.evictedSegments).toBeGreaterThan(0);
    expect(st.dvrBytes).toBeLessThanOrEqual(700_000);
    const windows = all.filter((e) => e.op === "window").map((e) => e.firstIndex as number);
    expect(windows.length).toBeGreaterThan(0);
    expect([...windows].sort((a, b) => a - b)).toEqual(windows);
    expect(st.firstIndex).toBe(windows[windows.length - 1]);
    for (const s of segmentsOf(all)) {
      expect(s.index as number).toBeGreaterThanOrEqual(st.firstIndex as number);
      expect(s.deadline).toBe((s.pdt as number) + (s.durationMs as number) + 30_000);
      expect(await session.dvr.get(toHex(s.hash as Uint8Array))).not.toBeNull();
    }
    // Segments are aligned across renditions.
    const idx0 = segmentsOf(all, "v0").map((e) => e.index);
    const idx1 = segmentsOf(all, "v1").map((e) => e.index);
    expect(idx1).toEqual(idx0);

    // The relay verified everything, mirrored the window and serves slot lookups.
    // Every (rendition, index) is logged exactly once, even when one rendition's playlist lags.
    const logged = appended
      .filter((a) => a.includes(":segment:"))
      .map((a) => a.split(":").slice(2).join(":"));
    expect(new Set(logged).size).toBe(logged.length);
    expect(relay.stats.lastRejection).toBeNull();
    expect(relay.stats.rejected).toBe(0);
    expect(relay.state.end?.reason).toBe("stopped");
    expect(relay.state.firstIndex).toBe(st.firstIndex);
    const head = await relay.get(toHex(liveSlotId(c.root.publicKey, stream, 0)));
    expect(head && verifyLiveEntry(head, trust, stream).op).toBe("end");

    console.log(
      `[live] first segment available ${firstAvailableMs} ms after push start; ` +
        `ingest->available latency avg ${st.latency.avgMs} ms, max ${st.latency.maxMs} ms ` +
        `(${st.latency.samples} samples); ingest ${mid.ingestKbps} kbps; ` +
        `evicted ${st.evictedSegments} segments; DVR ${st.dvrSpanMs} ms in ${st.dvrBytes} bytes`,
    );
    await session.destroy();
    await relay.destroy();
  });

  it("marks a discontinuity on reconnect, ends after the timeout and archives with the gap disclosed", async () => {
    const stream = "reconnect-test";
    const c = makeCreator(stream);
    const key = streamKey();
    const session = await LiveSession.start({
      dir: dir("reconnect"),
      tools,
      signer: c.live,
      creator: c.root.publicKey,
      stream,
      streamKey: key,
      ladder: testLadder,
      quota: 50_000_000,
      reconnectTimeoutMs: 6_000,
    });
    expect(await startPush(`${session.ingestUrl}/${key}`, 5).done).toBe(0);
    await waitFor(() => session.state === "reconnecting", 10_000, "reconnecting");
    expect(session.status().segmentsLogged).toBeGreaterThan(0);
    const beforeGap = Math.max(
      ...segmentsOf(session.entries().map((e) => e.entry)).map((e) => e.index as number),
    );

    expect(await startPush(`${session.ingestUrl}/${key}`, 5).done).toBe(0);
    await waitFor(() => session.state === "reconnecting", 10_000, "second disconnect");
    const t = Date.now();
    await session.whenEnded();
    const waited = Date.now() - t;
    expect(waited).toBeGreaterThan(4_000);

    const entries = session.entries().map((e) => e.entry);
    const end = entries[entries.length - 1] as LiveEntry;
    expect(end.op).toBe("end");
    expect(end.reason).toBe("timeout");
    const st = session.status();
    expect(st.reconnects).toBe(1);
    expect(st.discontinuities).toBe(1);
    const disc = segmentsOf(entries).filter((e) => e.discontinuity);
    expect(disc.map((e) => e.index)).toEqual([beforeGap + 1]);
    expect(end.lastIndex).toBe(st.lastIndex);

    const workDir = dir("archive");
    const archive = await buildLiveArchive({
      trust: c.trust(),
      creator: c.root.publicKey,
      stream,
      entries: session.entries().map((e) => e.bytes),
      fetch: (h) => session.dvr.get(h),
      workDir,
      keepWorkDir: true,
      publication: { publication: "archive-1", now: Date.now() },
    });
    expect(archive.gaps).toHaveLength(1);
    expect(archive.gaps[0]).toMatchObject({
      afterIndex: beforeGap,
      beforeIndex: beforeGap + 1,
      kind: "disconnect",
    });
    expect(archive.gaps[0]?.gapMs).toBeGreaterThanOrEqual(0);
    const meta = archive.prepared.manifestBody.metadata;
    expect(meta["master"]).toBe("master.m3u8");
    expect(meta["complete"]).toBe(false);
    expect(meta["archiveOf"]).toBe(stream);
    const playlist = await import("node:fs/promises").then((fs) =>
      fs.readFile(join(workDir, "v0", "index.m3u8"), "utf8"),
    );
    expect(playlist).toContain("#EXT-X-DISCONTINUITY");
    expect(playlist).toContain("#EXT-X-ENDLIST");
    const decoded = await run(tools.ffmpeg, [
      "-hide_banner",
      "-v",
      "error",
      "-i",
      join(workDir, "master.m3u8"),
      "-map",
      "0:v:0",
      "-f",
      "null",
      "-",
    ]);
    expect(decoded.code, decoded.stderr).toBe(0);
    expect(archive.unavailable).toBe(0);
    expect((await readdir(join(workDir, "v0"))).filter((f) => f.endsWith(".m4s")).length).toBe(
      segmentsOf(entries).length,
    );
    // Streaming form: chunks go to the sink, nothing is collected, same chunk hashes.
    const sunk: Uint8Array[] = [];
    const streamed = await buildLiveArchive({
      trust: c.trust(),
      creator: c.root.publicKey,
      stream,
      entries: session.entries().map((e) => e.bytes),
      fetch: (h) => session.dvr.get(h),
      workDir: dir("archive-sink"),
      publication: { publication: "archive-1", now: Date.now() },
      sink: async (_i, _stored, h) => void sunk.push(h),
    });
    expect(streamed.prepared.chunkData).toHaveLength(0);
    expect(sunk).toEqual(streamed.prepared.manifestBody.chunks);
    expect(sunk.length).toBe(archive.prepared.chunkData.length);
    await session.destroy();
  });
});

describe.skipIf(!ok)("live ingest over SRT", () => {
  it("accepts a push with the passphrase", async (ctx) => {
    if (!(await haveSrt())) ctx.skip();
    const stream = "srt-test";
    const c = makeCreator(stream);
    const key = streamKey();
    const session = await LiveSession.start({
      dir: dir("srt"),
      tools: { ...tools, ffmpeg: srtFfmpeg as string },
      signer: c.live,
      creator: c.root.publicKey,
      stream,
      streamKey: key,
      ingest: "srt",
      ladder: testLadder.slice(0, 1),
      quota: 50_000_000,
      reconnectTimeoutMs: 2_000,
    });
    const q = new URLSearchParams({ mode: "caller", passphrase: key, pbkeylen: "32" });
    const push = startPush(`${session.ingestUrl}?${q.toString()}`, 6, srtFfmpeg as string);
    try {
      await waitFor(() => session.status().segmentsLogged > 0, 20_000, "first SRT segment");
    } catch (err) {
      const diag = { warnings: session.status().warnings, pusher: push.stderr().slice(-600) };
      throw new Error(`${(err as Error).message}: ${JSON.stringify(diag)}`);
    }
    await push.done;
    await session.whenEnded();
    expect(session.status().segmentsLogged).toBeGreaterThan(1);
    await session.destroy();
  });
});
