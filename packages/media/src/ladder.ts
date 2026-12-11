import type { ProbeResult } from "./ffmpeg.js";

export interface Rendition {
  name: string;
  width: number;
  height: number;
  videoKbps: number;
  audioKbps: number;
}

export interface LadderPlan {
  renditions: Rendition[];
  /** Expected total bytes across all renditions, including a container overhead allowance. */
  estimatedBytes: number;
  quality: "high" | "medium" | "low" | "very-low";
  warnings: string[];
  targetMet: boolean | null;
}

export interface LadderOptions {
  /** Target total encoded size across all renditions. */
  targetBytes?: number;
  maxRenditions?: number;
}

/** Default H.264 ladder (height, video kbps at ~30 fps). */
export const DEFAULT_LADDER: readonly { height: number; kbps: number }[] = [
  { height: 1080, kbps: 5000 },
  { height: 720, kbps: 2800 },
  { height: 480, kbps: 1400 },
  { height: 360, kbps: 800 },
  { height: 240, kbps: 400 },
];

export const AUDIO_KBPS = 128;
export const MIN_VIDEO_KBPS = 150;
export const CONTAINER_OVERHEAD = 1.04;

const even = (n: number): number => Math.max(2, Math.round(n / 2) * 2);

export function estimateBytes(durationSec: number, renditions: Rendition[]): number {
  const kbps = renditions.reduce((s, r) => s + r.videoKbps + r.audioKbps, 0);
  return Math.ceil((kbps * 1000 * durationSec * CONTAINER_OVERHEAD) / 8);
}

/** Bits per pixel per frame of the top rendition: a crude but stable quality indicator. */
function qualityOf(r: Rendition | undefined, fps: number): LadderPlan["quality"] {
  if (!r || r.width === 0) return "high";
  const bpp = (r.videoKbps * 1000) / (r.width * r.height * fps);
  if (bpp >= 0.08) return "high";
  if (bpp >= 0.05) return "medium";
  if (bpp >= 0.025) return "low";
  return "very-low";
}

/**
 * Chooses renditions from the source (never upscaling) and, when a total size target is given,
 * scales bitrates to fit it, dropping top renditions before going below the per-rendition floor.
 */
export function planLadder(p: ProbeResult, opts: LadderOptions = {}): LadderPlan {
  const warnings: string[] = [];
  const audioKbps = p.audio ? AUDIO_KBPS : 0;
  const fps = p.video?.fps ?? 30;
  const fpsFactor = Math.min(2, Math.max(0.5, fps / 30));
  let renditions: Rendition[];
  if (!p.video) {
    renditions = [{ name: "audio", width: 0, height: 0, videoKbps: 0, audioKbps }];
  } else {
    const src = p.video;
    const aspect = src.width / src.height;
    const steps = DEFAULT_LADDER.filter((s) => s.height <= src.height);
    if (steps.length === 0 || (steps[0] as { height: number }).height < src.height * 0.9) {
      // Keep the native resolution as the top rung when it is not close to a standard step.
      const base = DEFAULT_LADDER.find((s) => s.height >= src.height) ?? DEFAULT_LADDER[0]!;
      steps.unshift({
        height: src.height,
        kbps: Math.round((base.kbps * src.height) / base.height),
      });
    }
    renditions = steps.slice(0, opts.maxRenditions ?? steps.length).map((s, i) => ({
      name: `v${i}`,
      width: even(s.height * aspect),
      height: even(s.height),
      videoKbps: Math.max(MIN_VIDEO_KBPS, Math.round(s.kbps * fpsFactor)),
      audioKbps,
    }));
  }

  let targetMet: boolean | null = null;
  if (opts.targetBytes !== undefined) {
    if (!(opts.targetBytes > 0)) throw new Error("targetBytes must be positive");
    const budgetKbps = (opts.targetBytes * 8) / (p.durationSec * CONTAINER_OVERHEAD * 1000);
    for (;;) {
      const audio = renditions.reduce((s, r) => s + r.audioKbps, 0);
      const video = renditions.reduce((s, r) => s + r.videoKbps, 0);
      const factor = video > 0 ? (budgetKbps - audio) / video : budgetKbps >= audio ? 1 : 0;
      const scaled = renditions.map((r) => ({
        ...r,
        videoKbps: r.videoKbps === 0 ? 0 : Math.floor(r.videoKbps * Math.min(1, factor)),
      }));
      if (scaled.every((r) => r.videoKbps === 0 || r.videoKbps >= MIN_VIDEO_KBPS)) {
        renditions = scaled;
        targetMet = true;
        break;
      }
      if (renditions.length > 1) {
        renditions = renditions.slice(1).map((r, i) => ({ ...r, name: `v${i}` }));
        warnings.push("dropped highest rendition to fit the size target");
        continue;
      }
      renditions = renditions.map((r) => ({
        ...r,
        videoKbps: r.videoKbps === 0 ? 0 : MIN_VIDEO_KBPS,
      }));
      targetMet = estimateBytes(p.durationSec, renditions) <= opts.targetBytes;
      if (!targetMet) {
        warnings.push(
          `size target cannot be met: minimum is about ${estimateBytes(p.durationSec, renditions)} bytes`,
        );
      }
      break;
    }
  }
  const quality = qualityOf(renditions[0], fps);
  if (quality === "low" || quality === "very-low") {
    warnings.push(`estimated quality is ${quality} at this size`);
  }
  return {
    renditions,
    estimatedBytes: estimateBytes(p.durationSec, renditions),
    quality,
    warnings,
    targetMet,
  };
}
