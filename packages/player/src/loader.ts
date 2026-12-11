import type {
  Loader,
  LoaderCallbacks,
  LoaderConfiguration,
  LoaderContext,
  LoaderStats,
} from "hls.js";
import { fetchFile, type Manifest, type PeerPool } from "@teamshare/browser-core";

/** Never fetched: HLS.js resolves relative playlist URIs against it and the loader maps them back. */
export const VIRTUAL_ORIGIN = "https://teamshare.invalid/";

export interface PublicationSource {
  manifest: Manifest;
  pool: PeerPool;
  key?: Uint8Array;
  parallel?: number;
  /** Observed per-file timings (for diagnostics and tests). */
  onLoaded?: (path: string, bytes: number, ms: number) => void;
}

export function publicationBase(m: Manifest): string {
  return `${VIRTUAL_ORIGIN}${encodeURIComponent(m.publication)}/`;
}

export function masterUrl(m: Manifest): string {
  const master = typeof m.metadata["master"] === "string" ? m.metadata["master"] : "master.m3u8";
  return publicationBase(m) + master;
}

/** Maps a virtual URL to a package path; anything outside the publication is refused. */
export function pathFromUrl(m: Manifest, url: string): string {
  const base = publicationBase(m);
  if (!url.startsWith(base)) throw new Error(`refusing to load URL outside publication: ${url}`);
  const rest = url.slice(base.length);
  if (/[?#]/.test(rest)) throw new Error("unexpected query in package URL");
  return rest
    .split("/")
    .map((s) => decodeURIComponent(s))
    .join("/");
}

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

/**
 * HLS.js loader that obtains every playlist, init segment and media segment from Agents through
 * browser-core, so all bytes are hash-verified (and decrypted for private content) before HLS.js
 * sees them.
 */
export function createLoaderClass(
  src: PublicationSource,
): new (config: unknown) => Loader<LoaderContext> {
  return class TeamShareLoader implements Loader<LoaderContext> {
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
      const maxMs = config.loadPolicy?.maxLoadTimeMs || config.timeout || 30_000;
      this.timer = setTimeout(() => {
        controller.abort();
        if (this.callbacks) this.callbacks.onTimeout(stats, context, null);
        this.callbacks = null;
      }, maxMs);

      let path: string;
      try {
        path = pathFromUrl(src.manifest, context.url);
      } catch (e) {
        this.fail(400, (e as Error).message);
        return;
      }
      const isText = context.responseType !== "arraybuffer";
      void fetchFile(src.manifest, path, src.pool, {
        ...(src.key ? { key: src.key } : {}),
        parallel: src.parallel ?? 4,
        signal: controller.signal,
        timeoutMs: Math.min(maxMs, 15_000),
        onProgress: (done, total) => {
          if (!stats.loading.first) stats.loading.first = performance.now();
          stats.loaded = done;
          stats.total = total;
          stats.chunkCount++;
        },
      }).then(
        (bytes) => {
          if (!this.callbacks || controller.signal.aborted || !bytes) return;
          clearTimeout(this.timer);
          let body = bytes;
          // Same rule as HLS.js's XHR loader: a falsy rangeEnd means "whole file".
          if (context.rangeEnd) {
            body = bytes.subarray(context.rangeStart ?? 0, context.rangeEnd);
          }
          stats.loading.first ||= performance.now();
          stats.loading.end = performance.now();
          stats.loaded = stats.total = body.length;
          src.onLoaded?.(path, body.length, stats.loading.end - stats.loading.start);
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
          this.fail(502, e.message);
        },
      );
    }

    private fail(code: number, text: string): void {
      clearTimeout(this.timer);
      const cb = this.callbacks;
      this.callbacks = null;
      if (cb && this.context) cb.onError({ code, text }, this.context, null, this.stats);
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
