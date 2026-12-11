import { mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  defaultTools,
  INPUT_PROTOCOL_WHITELIST,
  run,
  type ProbeResult,
  type Tools,
} from "./ffmpeg.js";
import type { LadderPlan } from "./ladder.js";

export interface EncodeOptions {
  tools?: Tools;
  segmentSeconds?: number;
  /** Hardware encoder, e.g. "h264_nvenc" or "h264_qsv"; libx264 otherwise. */
  videoEncoder?: string;
  signal?: AbortSignal;
  onProgress?: (seconds: number) => void;
}

export const MASTER_PLAYLIST = "master.m3u8";

/** Builds the FFmpeg argument list (exported for inspection and tests). */
export function hlsArgs(
  input: string,
  src: ProbeResult,
  plan: LadderPlan,
  opts: EncodeOptions = {},
): string[] {
  const seg = opts.segmentSeconds ?? 4;
  const enc = opts.videoEncoder ?? "libx264";
  const args = [
    "-hide_banner",
    "-nostdin",
    "-y",
    "-protocol_whitelist",
    INPUT_PROTOCOL_WHITELIST,
    "-i",
    input,
  ];
  const n = plan.renditions.length;
  const hasVideo = src.video !== null;
  if (hasVideo) {
    const split = `[0:v]split=${n}${plan.renditions.map((_, i) => `[s${i}]`).join("")}`;
    const scales = plan.renditions.map(
      (r, i) => `[s${i}]scale=${r.width}:${r.height}:flags=bicubic,setsar=1,format=yuv420p[o${i}]`,
    );
    args.push("-filter_complex", [split, ...scales].join(";"));
  }
  const fps = Math.round(src.video?.fps ?? 30);
  plan.renditions.forEach((r, i) => {
    if (hasVideo) {
      args.push(
        "-map",
        `[o${i}]`,
        `-c:v:${i}`,
        enc,
        `-b:v:${i}`,
        `${r.videoKbps}k`,
        `-maxrate:v:${i}`,
        `${Math.round(r.videoKbps * 1.1)}k`,
        `-bufsize:v:${i}`,
        `${r.videoKbps * 2}k`,
      );
    }
    if (src.audio) args.push("-map", "0:a:0");
  });
  if (hasVideo) {
    // Aligned keyframes at every segment boundary across all renditions.
    args.push(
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
    if (enc === "libx264") args.push("-preset", "veryfast");
  }
  if (src.audio)
    args.push("-c:a", "aac", "-b:a", `${plan.renditions[0]?.audioKbps ?? 128}k`, "-ac", "2");
  const streamMap = plan.renditions
    .map((r, i) =>
      hasVideo
        ? src.audio
          ? `v:${i},a:${i},name:${r.name}`
          : `v:${i},name:${r.name}`
        : `a:${i},name:${r.name}`,
    )
    .join(" ");
  args.push(
    "-f",
    "hls",
    "-hls_time",
    String(seg),
    "-hls_playlist_type",
    "vod",
    "-hls_segment_type",
    "fmp4",
    "-hls_flags",
    "independent_segments",
    "-hls_fmp4_init_filename",
    "init.mp4",
    "-hls_segment_filename",
    "%v/seg%05d.m4s",
    "-master_pl_name",
    MASTER_PLAYLIST,
    "-var_stream_map",
    streamMap,
    "%v/index.m3u8",
  );
  if (opts.onProgress) args.push("-progress", "pipe:2", "-stats_period", "1");
  return args;
}

export async function encodeHls(
  input: string,
  outDir: string,
  src: ProbeResult,
  plan: LadderPlan,
  opts: EncodeOptions = {},
): Promise<void> {
  const tools = opts.tools ?? defaultTools();
  await Promise.all(plan.renditions.map((r) => mkdir(join(outDir, r.name), { recursive: true })));
  const r = await run(tools.ffmpeg, hlsArgs(resolve(input), src, plan, opts), {
    cwd: outDir,
    ...(opts.signal ? { signal: opts.signal } : {}),
    onStderr: (line) => {
      const m = /^out_time_us=(\d+)/.exec(line);
      if (m && opts.onProgress) opts.onProgress(Number(m[1]) / 1e6);
    },
  });
  if (r.code !== 0) throw new Error(`ffmpeg failed (${r.code}): ${r.stderr.trim().slice(-800)}`);
}
