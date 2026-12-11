import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { aeadDecrypt, toHex } from "@teamshare/crypto";
import { packageHlsStreaming, type ChunkSink } from "@teamshare/media";
import {
  liveAad,
  type LiveEntry,
  type PrepareOptions,
  type PreparedPublication,
  type TrustStore,
} from "@teamshare/protocol";
import { LiveLogState } from "./log.js";

export interface ArchiveGap {
  /** Last media sequence before the gap and the first after it. */
  afterIndex: number;
  beforeIndex: number;
  /** "disconnect": encoder outage (discontinuity); "missing": sequences absent from the log. */
  kind: "disconnect" | "missing";
  /** Wall-clock length of the gap from program date times (0 if unknown). */
  gapMs: number;
}

export interface LiveArchiveOptions {
  trust: TrustStore;
  creator: Uint8Array;
  stream: string;
  /** Signed log entries (any order); they are verified again here. */
  entries: Uint8Array[];
  fetch: (hashHex: string) => Promise<Uint8Array | null>;
  /** Live stream key, required to archive a private stream. */
  liveKey?: Uint8Array;
  /** Scratch directory for the HLS tree (deleted afterwards). */
  workDir: string;
  /** VOD publication options (publication id, archive key for private VOD, timestamp...). */
  publication: Omit<PrepareOptions, "creator" | "kind" | "metadata">;
  /** Keep the HLS tree in workDir (for inspection or tests). */
  keepWorkDir?: boolean;
  /**
   * Receives each stored chunk as it is produced (for example a chunk store), keeping memory
   * bounded for long archives. When set, `prepared.chunkData` is empty.
   */
  sink?: ChunkSink;
}

export interface LiveArchive {
  prepared: PreparedPublication;
  gaps: ArchiveGap[];
  firstIndex: number;
  lastIndex: number;
  /** Segments that were logged but whose bytes could not be fetched (disclosed as gaps). */
  unavailable: number;
}

const fmtSec = (ms: number): string => (ms / 1000).toFixed(3);

/**
 * Turns the retained DVR of a live stream into an ordinary VOD package (preparePackage-compatible
 * HLS: master + per-rendition VOD playlists, fMP4 init and segments). Encoder outages are marked
 * with EXT-X-DISCONTINUITY and, like evicted or missing sequences, disclosed in metadata.gaps;
 * metadata.complete is true only if nothing before the window was evicted and there are no gaps.
 */
export async function buildLiveArchive(o: LiveArchiveOptions): Promise<LiveArchive> {
  const state = new LiveLogState(o.trust, o.stream);
  // Window records prune the segments they evicted, whatever the arrival order.
  for (const b of o.entries) {
    try {
      state.accept(b);
    } catch {
      // Unverifiable, forked or evicted entries are not archived.
    }
  }
  const start = state.start;
  if (!start) throw new Error("archive needs the stream's start record");
  const encrypted = start.encryption !== null && start.encryption !== undefined;
  if (encrypted && !o.liveKey) throw new Error("private stream archive needs the live key");
  const keyEpoch = start.encryption?.keyEpoch ?? 0;
  const open = (sealed: Uint8Array, kind: "init" | "segment", r: string, index: number) =>
    encrypted
      ? aeadDecrypt(
          o.liveKey as Uint8Array,
          sealed,
          liveAad(o.creator, o.stream, kind, r, index, keyEpoch),
        )
      : sealed;

  await rm(o.workDir, { recursive: true, force: true });
  await mkdir(o.workDir, { recursive: true });
  const renditions = start.renditions ?? [];
  const entries = state.list().map((h) => h.entry);
  const segs = entries.filter((e) => e.op === "segment" && (e.index as number) >= state.firstIndex);
  const all = segs.map((e) => e.index as number);
  const firstIndex = all.length ? Math.min(...all) : 0;
  const lastIndex = all.length ? Math.max(...all) : 0;
  const gaps = new Map<number, ArchiveGap>();
  let unavailable = 0;
  const masterLines = ["#EXTM3U", "#EXT-X-VERSION:7", "#EXT-X-INDEPENDENT-SEGMENTS"];

  for (const r of renditions) {
    const list = segs
      .filter((e) => e.rendition === r.name)
      .sort((a, b) => (a.index as number) - (b.index as number));
    if (list.length === 0) continue;
    await mkdir(join(o.workDir, r.name), { recursive: true });
    const inits = new Map<string, string>();
    const lines: string[] = [];
    let prev: LiveEntry | null = null;
    let currentInit = "";
    let maxDur = 0;
    let firstWritten: number | null = null;
    for (const e of list) {
      const index = e.index as number;
      const initHex = toHex(e.init as Uint8Array);
      let initName = inits.get(initHex);
      if (!initName) {
        const sealed = await o.fetch(initHex);
        if (!sealed) {
          unavailable++;
          continue;
        }
        initName = `init-${inits.size}.mp4`;
        await writeFile(join(o.workDir, r.name, initName), open(sealed, "init", r.name, 0));
        inits.set(initHex, initName);
      }
      const sealed = await o.fetch(toHex(e.hash as Uint8Array));
      if (!sealed) {
        unavailable++;
        continue;
      }
      const name = `seg-${index}.m4s`;
      await writeFile(join(o.workDir, r.name, name), open(sealed, "segment", r.name, index));
      const missing = prev !== null && index !== (prev.index as number) + 1;
      if (prev && (missing || e.discontinuity)) {
        const gapMs = Math.max(
          0,
          (e.pdt as number) - ((prev.pdt as number) + (prev.durationMs as number)),
        );
        if (!gaps.has(prev.index as number)) {
          gaps.set(prev.index as number, {
            afterIndex: prev.index as number,
            beforeIndex: index,
            kind: missing ? "missing" : "disconnect",
            gapMs,
          });
        }
      }
      if (prev && (missing || e.discontinuity || initName !== currentInit)) {
        lines.push("#EXT-X-DISCONTINUITY");
      }
      if (initName !== currentInit) {
        lines.push(`#EXT-X-MAP:URI="${initName}"`);
        currentInit = initName;
      }
      lines.push(`#EXT-X-PROGRAM-DATE-TIME:${new Date(e.pdt as number).toISOString()}`);
      lines.push(`#EXTINF:${fmtSec(e.durationMs as number)},`, name);
      maxDur = Math.max(maxDur, e.durationMs as number);
      firstWritten ??= index;
      prev = e;
    }
    if (!prev) continue;
    const head = [
      "#EXTM3U",
      "#EXT-X-VERSION:7",
      `#EXT-X-TARGETDURATION:${Math.ceil(maxDur / 1000)}`,
      `#EXT-X-MEDIA-SEQUENCE:${firstWritten ?? 0}`,
      "#EXT-X-PLAYLIST-TYPE:VOD",
      "#EXT-X-INDEPENDENT-SEGMENTS",
    ];
    await writeFile(
      join(o.workDir, r.name, "index.m3u8"),
      [...head, ...lines, "#EXT-X-ENDLIST", ""].join("\n"),
    );
    masterLines.push(
      `#EXT-X-STREAM-INF:BANDWIDTH=${r.bandwidth},RESOLUTION=${r.width}x${r.height}`,
      `${r.name}/index.m3u8`,
    );
  }
  if (masterLines.length === 3) throw new Error("no retained segments to archive");
  await writeFile(join(o.workDir, "master.m3u8"), [...masterLines, ""].join("\n"));

  const gapList = [...gaps.values()].sort((a, b) => a.afterIndex - b.afterIndex);
  const complete =
    state.firstIndex === 0 && firstIndex === 0 && gapList.length === 0 && unavailable === 0;
  const chunkData: Uint8Array[] = [];
  const sink: ChunkSink = o.sink ?? (async (_i, stored) => void chunkData.push(stored));
  const manifestBody = await packageHlsStreaming(
    o.workDir,
    {
      ...o.publication,
      creator: o.creator,
      kind: "vod",
      metadata: {
        archiveOf: o.stream,
        liveFirstIndex: firstIndex,
        liveLastIndex: lastIndex,
        expiredBeforeIndex: firstIndex,
        gaps: gapList.map((g) => ({ ...g })),
        unavailableSegments: unavailable,
        ended: state.end !== null,
        complete,
      },
    },
    sink,
  );
  const prepared: PreparedPublication = { manifestBody, chunkData };
  if (!o.keepWorkDir) await rm(o.workDir, { recursive: true, force: true });
  return { prepared, gaps: gapList, firstIndex, lastIndex, unavailable };
}
