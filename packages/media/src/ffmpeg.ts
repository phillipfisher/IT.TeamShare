import { spawn } from "node:child_process";
import { resolve as resolvePath } from "node:path";

export interface Tools {
  ffmpeg: string;
  ffprobe: string;
}

export const defaultTools = (): Tools => ({
  ffmpeg: process.env["TEAMSHARE_FFMPEG"] ?? "ffmpeg",
  ffprobe: process.env["TEAMSHARE_FFPROBE"] ?? "ffprobe",
});

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Runs a tool without a shell (arguments are never interpolated into a command line). */
export function run(
  cmd: string,
  args: string[],
  opts: { signal?: AbortSignal; cwd?: string; onStderr?: (line: string) => void } = {},
): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      ...(opts.cwd ? { cwd: opts.cwd } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let errLen = 0;
    child.stdout.on("data", (b: Buffer) => out.push(b));
    child.stderr.on("data", (b: Buffer) => {
      if (opts.onStderr) for (const line of b.toString().split(/\r?\n|\r/)) opts.onStderr(line);
      // Keep only the tail of stderr; FFmpeg can be very chatty.
      err.push(b);
      errLen += b.length;
      while (errLen > 64 * 1024 && err.length > 1) errLen -= (err.shift() as Buffer).length;
    });
    child.on("error", reject);
    child.on("close", (code) =>
      resolve({
        code: code ?? -1,
        stdout: Buffer.concat(out).toString(),
        stderr: Buffer.concat(err).toString(),
      }),
    );
  });
}

export async function toolsAvailable(tools: Tools = defaultTools()): Promise<boolean> {
  try {
    const [a, b] = await Promise.all([
      run(tools.ffmpeg, ["-hide_banner", "-version"]),
      run(tools.ffprobe, ["-hide_banner", "-version"]),
    ]);
    return a.code === 0 && b.code === 0;
  } catch {
    return false;
  }
}

/** Inputs may only be read through the local file protocol: no network, pipes or devices. */
export const INPUT_PROTOCOL_WHITELIST = "file";

/**
 * Demuxers that follow references to other files or URLs (playlists, concat lists, SDP, ...).
 * They could pull arbitrary local files into a publication, so such inputs are refused.
 */
const REFERENCE_DEMUXERS =
  /^(hls|applehttp|concat|ffconcat|sdp|rtp|rtsp|tee|dash|smil|image2|mpl2|mpjpeg|avisynth|vapoursynth)$/;

export interface ProbeResult {
  /** FFmpeg demuxer names reported by ffprobe (comma-separated aliases split). */
  formats?: string[];
  durationSec: number;
  video: { width: number; height: number; fps: number; codec: string } | null;
  audio: { codec: string; channels: number } | null;
}

function parseRate(r: string | undefined): number {
  if (!r) return 0;
  const [n, d] = r.split("/").map(Number);
  if (!n || !d) return Number(r) || 0;
  return n / d;
}

export async function probe(input: string, tools: Tools = defaultTools()): Promise<ProbeResult> {
  const r = await run(tools.ffprobe, [
    "-v",
    "error",
    "-print_format",
    "json",
    "-show_format",
    "-show_streams",
    "-protocol_whitelist",
    INPUT_PROTOCOL_WHITELIST,
    resolvePath(input),
  ]);
  if (r.code !== 0) throw new Error(`ffprobe failed: ${r.stderr.trim().slice(-500)}`);
  const j = JSON.parse(r.stdout) as {
    format?: { duration?: string; format_name?: string };
    streams?: {
      codec_type?: string;
      codec_name?: string;
      width?: number;
      height?: number;
      avg_frame_rate?: string;
      r_frame_rate?: string;
      channels?: number;
      disposition?: { attached_pic?: number };
    }[];
  };
  const formats = (j.format?.format_name ?? "").split(",").filter(Boolean);
  const unsafe = formats.find((f) => REFERENCE_DEMUXERS.test(f));
  if (unsafe) throw new Error(`unsupported input container: ${unsafe}`);
  const streams = j.streams ?? [];
  const v = streams.find((s) => s.codec_type === "video" && !s.disposition?.attached_pic);
  const a = streams.find((s) => s.codec_type === "audio");
  const durationSec = Number(j.format?.duration ?? 0);
  if (!Number.isFinite(durationSec) || durationSec <= 0) throw new Error("input has no duration");
  return {
    formats,
    durationSec,
    video:
      v && v.width && v.height
        ? {
            width: v.width,
            height: v.height,
            fps: parseRate(v.avg_frame_rate) || parseRate(v.r_frame_rate) || 30,
            codec: v.codec_name ?? "unknown",
          }
        : null,
    audio: a ? { codec: a.codec_name ?? "unknown", channels: a.channels ?? 2 } : null,
  };
}
