import { spawn, type ChildProcess } from "node:child_process";
import { DEFAULT_LADDER, type Tools } from "@teamshare/media";
import type { LiveRendition } from "@teamshare/protocol";

export interface LiveRenditionSpec {
  name: string;
  height: number;
  videoKbps: number;
  audioKbps: number;
}

export interface LiveLadderOptions {
  /** Highest rendition height the creator allows (the source is never upscaled beyond it). */
  maxHeight?: number;
  maxRenditions?: number;
  audioKbps?: number;
  /** Optional per-rendition bitrate override (e.g. for tests or constrained uplinks). */
  videoKbps?: (height: number, defaultKbps: number) => number;
}

/** Adaptive live ladder from the shared VOD defaults: top rungs first, named v0, v1, ... */
export function planLiveLadder(opts: LiveLadderOptions = {}): LiveRenditionSpec[] {
  const maxHeight = opts.maxHeight ?? 720;
  const steps = DEFAULT_LADDER.filter((s) => s.height <= maxHeight);
  if (steps.length === 0) steps.push({ height: maxHeight, kbps: 300 });
  return steps.slice(0, opts.maxRenditions ?? 3).map((s, i) => ({
    name: `v${i}`,
    height: s.height,
    videoKbps: opts.videoKbps ? opts.videoKbps(s.height, s.kbps) : s.kbps,
    audioKbps: opts.audioKbps ?? 96,
  }));
}

const even = (n: number): number => Math.max(2, Math.round(n / 2) * 2);

/** Signed-log rendition descriptors; widths assume the configured aspect ratio. */
export function liveRenditions(specs: LiveRenditionSpec[], aspect = 16 / 9): LiveRendition[] {
  return specs.map((s) => ({
    name: s.name,
    width: even(s.height * aspect),
    height: s.height,
    bandwidth: Math.round((s.videoKbps * 1.1 + s.audioKbps) * 1000),
  }));
}

export interface LiveEncodeOptions {
  segmentSeconds?: number;
  fps?: number;
  /** Whether the contribution feed carries audio (OBS always does). */
  audio?: boolean;
  videoEncoder?: string;
  /** Segments FFmpeg keeps before deleting; the watcher copies each one long before that. */
  listSize?: number;
}

/**
 * FFmpeg arguments for one ingest session: listen on `inputUrl`, transcode to an aligned fMP4
 * HLS ladder (keyframe at every segment boundary in every rendition) in the working directory.
 * `inputArgs` are placed before `-i` (e.g. ["-listen", "1"] for RTMP).
 */
export function liveFfmpegArgs(
  inputArgs: string[],
  inputUrl: string,
  specs: LiveRenditionSpec[],
  opts: LiveEncodeOptions = {},
): string[] {
  const seg = opts.segmentSeconds ?? 2;
  const fps = opts.fps ?? 30;
  const enc = opts.videoEncoder ?? "libx264";
  const audio = opts.audio ?? true;
  const n = specs.length;
  const args = ["-hide_banner", "-nostdin", "-loglevel", "warning", "-y", ...inputArgs];
  args.push("-i", inputUrl);
  const split = `[0:v]split=${n}${specs.map((_, i) => `[s${i}]`).join("")}`;
  // min(ih, H): a smaller source is passed through rather than upscaled.
  const scales = specs.map(
    (s, i) => `[s${i}]scale=-2:'min(ih,${s.height})',setsar=1,format=yuv420p[o${i}]`,
  );
  args.push("-filter_complex", [split, ...scales].join(";"));
  specs.forEach((s, i) => {
    args.push(
      "-map",
      `[o${i}]`,
      `-c:v:${i}`,
      enc,
      `-b:v:${i}`,
      `${s.videoKbps}k`,
      `-maxrate:v:${i}`,
      `${Math.round(s.videoKbps * 1.1)}k`,
      `-bufsize:v:${i}`,
      `${s.videoKbps * 2}k`,
    );
    if (audio) args.push("-map", "0:a:0");
  });
  args.push(
    "-r",
    String(fps),
    "-profile:v",
    "main",
    "-g",
    String(fps * seg),
    "-keyint_min",
    String(fps * seg),
    "-sc_threshold",
    "0",
    "-force_key_frames",
    `expr:gte(t,n_forced*${seg})`,
  );
  if (enc === "libx264") args.push("-preset", "veryfast", "-tune", "zerolatency");
  if (audio) args.push("-c:a", "aac", "-b:a", `${specs[0]?.audioKbps ?? 96}k`, "-ac", "2");
  const streamMap = specs
    .map((s, i) => (audio ? `v:${i},a:${i},name:${s.name}` : `v:${i},name:${s.name}`))
    .join(" ");
  args.push(
    "-f",
    "hls",
    "-hls_time",
    String(seg),
    "-hls_list_size",
    String(opts.listSize ?? 10),
    "-hls_segment_type",
    "fmp4",
    "-hls_flags",
    "independent_segments+temp_file+program_date_time+delete_segments",
    "-hls_fmp4_init_filename",
    "init.mp4",
    "-hls_segment_filename",
    "%v/seg%05d.m4s",
    "-start_number",
    "0",
    "-var_stream_map",
    streamMap,
    "%v/index.m3u8",
  );
  return args;
}

export interface PlaylistSegment {
  uri: string;
  /** Number parsed from the segment file name (FFmpeg's per-session sequence). */
  number: number;
  durationMs: number;
  pdt: number | null;
  map: string | null;
}

/** Minimal parser for FFmpeg-written live media playlists. */
export function parseMediaPlaylist(text: string): { segments: PlaylistSegment[]; ended: boolean } {
  const segments: PlaylistSegment[] = [];
  let map: string | null = null;
  let duration: number | null = null;
  let pdt: number | null = null;
  let ended = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#EXT-X-MAP:")) {
      map = /URI="([^"]+)"/.exec(line)?.[1] ?? null;
    } else if (line.startsWith("#EXTINF:")) {
      duration = Math.round(parseFloat(line.slice(8)) * 1000);
    } else if (line.startsWith("#EXT-X-PROGRAM-DATE-TIME:")) {
      const t = Date.parse(line.slice(25).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
      pdt = Number.isFinite(t) ? t : null;
    } else if (line === "#EXT-X-ENDLIST") {
      ended = true;
    } else if (!line.startsWith("#")) {
      const m = /(\d+)\.m4s$/.exec(line);
      if (m && duration !== null && /^[A-Za-z0-9._-]+$/.test(line)) {
        segments.push({ uri: line, number: Number(m[1]), durationMs: duration, pdt, map });
      }
      duration = null;
      pdt = null;
    }
  }
  return { segments, ended };
}

export interface IngestProcess {
  child: ChildProcess;
  exited: Promise<{ code: number | null; stderr: string }>;
  kill(): void;
}

/** Starts FFmpeg without a shell; only the stderr tail is kept and nothing is logged. */
export function spawnIngest(tools: Tools, args: string[], cwd: string): IngestProcess {
  const child = spawn(tools.ffmpeg, args, {
    cwd,
    stdio: ["ignore", "ignore", "pipe"],
    windowsHide: true,
  });
  let tail = "";
  child.stderr?.on("data", (b: Buffer) => {
    tail = (tail + b.toString()).slice(-4096);
  });
  const exited = new Promise<{ code: number | null; stderr: string }>((resolve) => {
    child.on("error", () => resolve({ code: -1, stderr: tail }));
    child.on("close", (code) => resolve({ code, stderr: tail }));
  });
  return {
    child,
    exited,
    kill: () => {
      if (child.exitCode === null && !child.killed) child.kill("SIGKILL");
    },
  };
}
