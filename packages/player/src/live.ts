import type {
  Loader,
  LoaderCallbacks,
  LoaderConfiguration,
  LoaderContext,
  LoaderStats,
} from "hls.js";
import type { LiveFollower } from "@teamshare/browser-core";
import { VIRTUAL_ORIGIN } from "./loader.js";

export function liveBase(stream: string): string {
  return `${VIRTUAL_ORIGIN}live/${encodeURIComponent(stream)}/`;
}

export const liveMasterUrl = (stream: string): string => `${liveBase(stream)}master.m3u8`;

const newStats = (): LoaderStats => ({
  aborted: false,
  loaded: 0,
  retry: 0,
  total: 0,
  chunkCount: 0,
  bwEstimate: 0,
  loading: { start: 0, first: 0, end: 0 },
  parsing: { start: 0, end: 0 },
  buffering: { start: 0, first: 0, end: 0 },
});

const NAME = "[A-Za-z0-9_-]{1,32}";
const MEDIA_RE = new RegExp(`^media-(${NAME})\\.m3u8$`);
const INIT_RE = new RegExp(`^init/(${NAME})/([0-9a-f]{64})\\.mp4$`);
const SEG_RE = new RegExp(`^seg/(${NAME})/(\\d{1,15})\\.m4s$`);

/**
 * Resolves a virtual live URL. Playlists are synthesised from the verified log (refreshed on each
 * playlist reload); init and media segments are fetched by their signed hashes and decrypted.
 */
export async function resolveLive(
  follower: LiveFollower,
  url: string,
  signal?: AbortSignal,
): Promise<string | Uint8Array> {
  const base = liveBase(follower.log.stream);
  if (!url.startsWith(base)) throw new Error(`refusing to load URL outside the stream: ${url}`);
  const path = url.slice(base.length);
  if (path === "master.m3u8") return follower.log.masterPlaylist();
  let m = MEDIA_RE.exec(path);
  if (m) {
    const r = m[1] as string;
    if (!follower.log.renditions.some((x) => x.name === r)) throw new Error("unknown rendition");
    await follower.refresh();
    return follower.log.mediaPlaylist(r);
  }
  m = INIT_RE.exec(path);
  if (m) return follower.init(m[1] as string, m[2] as string, signal);
  m = SEG_RE.exec(path);
  if (m) return follower.segment(m[1] as string, Number(m[2]), signal);
  throw new Error(`unexpected live path ${path}`);
}

export interface LiveSource {
  follower: LiveFollower;
  onLoaded?: (path: string, bytes: number, ms: number) => void;
}

/** HLS.js loader for live streams; HLS.js only ever sees verified bytes and signed-log playlists. */
export function createLiveLoaderClass(
  src: LiveSource,
): new (config: unknown) => Loader<LoaderContext> {
  return class TeamShareLiveLoader implements Loader<LoaderContext> {
    context: LoaderContext | null = null;
    stats: LoaderStats = newStats();
    private controller: AbortController | null = null;
    private timer: ReturnType<typeof setTimeout> | undefined;
    private callbacks: LoaderCallbacks<LoaderContext> | null = null;

    load(
      context: LoaderContext,
      config: LoaderConfiguration,
      callbacks: LoaderCallbacks<LoaderContext>,
    ): void {
      this.context = context;
      this.callbacks = callbacks;
      this.stats = newStats();
      const stats = this.stats;
      stats.loading.start = performance.now();
      const controller = new AbortController();
      this.controller = controller;
      const maxMs = config.loadPolicy?.maxLoadTimeMs || config.timeout || 20_000;
      this.timer = setTimeout(() => {
        controller.abort();
        if (this.callbacks) this.callbacks.onTimeout(stats, context, null);
        this.callbacks = null;
      }, maxMs);
      const isText = context.responseType !== "arraybuffer";
      resolveLive(src.follower, context.url, controller.signal).then(
        (out) => {
          if (!this.callbacks || controller.signal.aborted) return;
          clearTimeout(this.timer);
          let body = typeof out === "string" ? new TextEncoder().encode(out) : out;
          if (context.rangeEnd) body = body.subarray(context.rangeStart ?? 0, context.rangeEnd);
          stats.loading.first = stats.loading.end = performance.now();
          stats.loaded = stats.total = body.length;
          src.onLoaded?.(
            context.url.slice(liveBase(src.follower.log.stream).length),
            body.length,
            stats.loading.end - stats.loading.start,
          );
          const data = isText
            ? new TextDecoder().decode(body)
            : (body.buffer.slice(
                body.byteOffset,
                body.byteOffset + body.byteLength,
              ) as ArrayBuffer);
          const cb = this.callbacks;
          this.callbacks = null;
          cb.onSuccess({ url: context.url, data }, stats, context, null);
        },
        (e: Error) => {
          if (controller.signal.aborted) return;
          clearTimeout(this.timer);
          const cb = this.callbacks;
          this.callbacks = null;
          if (cb) cb.onError({ code: 502, text: e.message }, context, null, stats);
        },
      );
    }

    abort(): void {
      clearTimeout(this.timer);
      this.stats.aborted = true;
      this.controller?.abort();
      const cb = this.callbacks;
      this.callbacks = null;
      if (cb?.onAbort && this.context) cb.onAbort(this.stats, this.context, null);
    }

    destroy(): void {
      this.callbacks = null;
      this.controller?.abort();
      clearTimeout(this.timer);
      this.context = null;
    }
  };
}
