import type { SecretStream } from "hyperdht";

export const MAX_FRAME = 8 * 1024 * 1024;

export function frame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + payload.length);
  new DataView(out.buffer).setUint32(0, payload.length);
  out.set(payload, 4);
  return out;
}

/** Reads length-prefixed frames from a stream; rejects frames above MAX_FRAME. */
export class FrameReader {
  private buf = new Uint8Array(0);
  private waiters: ((f: Uint8Array | null) => void)[] = [];
  private frames: Uint8Array[] = [];
  private ended = false;
  failed: Error | null = null;

  constructor(stream: SecretStream) {
    stream.on("data", (chunk: Uint8Array) => this.push(chunk));
    stream.on("end", () => this.finish());
    stream.on("close", () => this.finish());
    stream.on("error", () => this.finish());
  }

  private finish(): void {
    this.ended = true;
    for (const w of this.waiters.splice(0)) w(null);
  }

  private push(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    for (;;) {
      if (this.buf.length < 4) return;
      const len = new DataView(this.buf.buffer, this.buf.byteOffset).getUint32(0);
      if (len > MAX_FRAME) {
        this.failed = new Error("frame too large");
        this.finish();
        return;
      }
      if (this.buf.length < 4 + len) return;
      const f = this.buf.slice(4, 4 + len);
      this.buf = this.buf.slice(4 + len);
      const w = this.waiters.shift();
      if (w) w(f);
      else this.frames.push(f);
    }
  }

  next(): Promise<Uint8Array | null> {
    const f = this.frames.shift();
    if (f) return Promise.resolve(f);
    if (this.ended) return Promise.resolve(null);
    return new Promise((res) => this.waiters.push(res));
  }
}
