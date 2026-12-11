import { fetchFile, findFile, type Manifest, type PeerPool } from "@teamshare/browser-core";

/** Random-access destination for verified plaintext. */
export interface DownloadSink {
  write(offset: number, bytes: Uint8Array): Promise<void>;
  close(): Promise<void>;
  abort?(): Promise<void>;
}

/** Streams to disk via the File System Access API when available (Chromium). */
export async function fileSystemSink(
  handle: FileSystemFileHandle,
  keepExisting = false,
): Promise<DownloadSink> {
  const w = await handle.createWritable({ keepExistingData: keepExisting });
  return {
    write: (offset, bytes) =>
      w.write({ type: "write", position: offset, data: bytes as Uint8Array<ArrayBuffer> }),
    close: () => w.close(),
    abort: () => w.abort(),
  };
}

/**
 * Fallback sink: verified chunks become Blob parts, which browsers may page to disk, but large
 * files can still exhaust memory. Prefer fileSystemSink where supported.
 */
export function blobSink(contentType: string): DownloadSink & { blob(): Blob } {
  const parts = new Map<number, Blob>();
  let result: Blob | null = null;
  return {
    write: async (offset, bytes) =>
      void parts.set(offset, new Blob([bytes as Uint8Array<ArrayBuffer>])),
    close: async () => {
      result = new Blob(
        [...parts.entries()].sort((a, b) => a[0] - b[0]).map(([, b]) => b),
        { type: contentType },
      );
      parts.clear();
    },
    blob: () => {
      if (!result) throw new Error("download not finished");
      return result;
    },
  };
}

export interface DownloadProgress {
  bytes: number;
  total: number;
  bytesPerSecond: number;
  /** Completed chunk indexes; persist this to resume later. */
  completed: number[];
}

export interface DownloadOptions {
  manifest: Manifest;
  pool: PeerPool;
  path: string;
  sink: DownloadSink;
  key?: Uint8Array;
  signal?: AbortSignal;
  parallel?: number;
  /** Chunk indexes already written to the sink by an earlier, interrupted attempt. */
  resume?: number[];
  onProgress?: (p: DownloadProgress) => void;
}

export interface DownloadResult {
  bytes: number;
  completed: number[];
  verified: true;
}

/** Downloads one file, verifying every chunk; memory is bounded by the parallelism window. */
export async function downloadFile(opts: DownloadOptions): Promise<DownloadResult> {
  const m = opts.manifest;
  const f = findFile(m, opts.path);
  const done = new Set(opts.resume ?? []);
  const start = performance.now();
  let bytes = 0;
  for (const j of done) bytes += Math.max(0, Math.min(m.chunkSize, f.size - j * m.chunkSize));
  const initial = bytes;
  try {
    await fetchFile(m, opts.path, opts.pool, {
      ...(opts.key ? { key: opts.key } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      parallel: opts.parallel ?? 4,
      skip: (j) => done.has(j),
      onChunk: async (plain, j) => {
        await opts.sink.write(j * m.chunkSize, plain);
        done.add(j);
        bytes += plain.length;
        const secs = Math.max(0.001, (performance.now() - start) / 1000);
        opts.onProgress?.({
          bytes,
          total: f.size,
          bytesPerSecond: (bytes - initial) / secs,
          completed: [...done].sort((a, b) => a - b),
        });
      },
    });
  } catch (e) {
    // Keep partial data for resume when the sink supports it; the caller holds `completed`.
    (e as Error & { completed?: number[] }).completed = [...done].sort((a, b) => a - b);
    throw e;
  }
  await opts.sink.close();
  return { bytes, completed: [...done].sort((a, b) => a - b), verified: true };
}

/** Minimal accessible download UI using the `ts-download` CSS contract. */
export function renderDownloadUi(
  container: HTMLElement,
  label: string,
): {
  update(p: DownloadProgress): void;
  setStatus(text: string): void;
  cancelSignal: AbortSignal;
} {
  const root = document.createElement("div");
  root.className = "ts-download";
  const progress = document.createElement("progress");
  progress.className = "ts-download__progress";
  progress.setAttribute("aria-label", `Download progress: ${label}`);
  const speed = document.createElement("span");
  speed.className = "ts-download__speed";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "ts-download__cancel";
  cancel.textContent = "Cancel";
  const status = document.createElement("div");
  status.className = "ts-download__status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  const ctl = new AbortController();
  cancel.addEventListener("click", () => {
    ctl.abort();
    status.textContent = "Cancelled";
  });
  root.append(progress, speed, cancel, status);
  container.append(root);
  return {
    update(p) {
      progress.max = p.total || 1;
      progress.value = p.bytes;
      speed.textContent = `${(p.bytesPerSecond / 1024 / 1024).toFixed(1)} MB/s`;
    },
    setStatus(text) {
      status.textContent = text;
    },
    cancelSignal: ctl.signal,
  };
}
