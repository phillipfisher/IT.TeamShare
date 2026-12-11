import { createWriteStream } from "node:fs";
import { mkdir, open, readFile, rm, stat, truncate } from "node:fs/promises";
import { join } from "node:path";
import type { IncomingMessage } from "node:http";
import {
  InputError,
  atomicWriteFile,
  checkId,
  checkUploadName,
  newId,
} from "@teamshare/publisher-core";
import { HttpStatusError } from "./http.js";

export interface UploadInfo {
  id: string;
  owner: string;
  name: string;
  size: number;
  createdAt: number;
}

export interface UploadStatus extends UploadInfo {
  offset: number;
  complete: boolean;
}

/**
 * Resumable source uploads (offset-based, tus-like). The received offset is the length of the
 * part file, so it survives crashes; a PUT must start exactly at the current offset.
 */
export class UploadStore {
  private busy = new Set<string>();

  constructor(
    readonly dir: string,
    private readonly maxBytes: number,
  ) {}

  async init(): Promise<void> {
    await mkdir(this.dir, { recursive: true });
  }

  partPath(id: string): string {
    return join(this.dir, `${checkId(id, "upload id")}.part`);
  }

  private infoPath(id: string): string {
    return join(this.dir, `${checkId(id, "upload id")}.json`);
  }

  async create(owner: string, name: unknown, size: unknown): Promise<UploadStatus> {
    const n = checkUploadName(name);
    if (!Number.isSafeInteger(size) || (size as number) <= 0)
      throw new InputError("size must be a positive integer");
    if ((size as number) > this.maxBytes) throw new HttpStatusError(413, "upload too large");
    const info: UploadInfo = {
      id: newId(),
      owner,
      name: n,
      size: size as number,
      createdAt: Math.floor(Date.now() / 1000),
    };
    await (await open(this.partPath(info.id), "wx", 0o600)).close();
    await atomicWriteFile(this.infoPath(info.id), JSON.stringify(info));
    return { ...info, offset: 0, complete: false };
  }

  async info(id: string): Promise<UploadInfo | undefined> {
    try {
      return JSON.parse(await readFile(this.infoPath(id), "utf8")) as UploadInfo;
    } catch {
      return undefined;
    }
  }

  async status(id: string): Promise<UploadStatus | undefined> {
    const info = await this.info(id);
    if (!info) return undefined;
    const offset = (await stat(this.partPath(id)).catch(() => ({ size: 0 }))).size;
    return { ...info, offset, complete: offset === info.size };
  }

  /** Appends the request body at `offset` (must equal the current length). */
  async append(id: string, offset: number, req: IncomingMessage): Promise<UploadStatus> {
    const st = await this.status(id);
    if (!st) throw new HttpStatusError(404, "unknown upload");
    if (this.busy.has(id)) throw new HttpStatusError(409, "upload in progress");
    if (!Number.isSafeInteger(offset) || offset !== st.offset)
      throw new HttpStatusError(409, `offset mismatch: server has ${st.offset}`);
    const remaining = st.size - st.offset;
    this.busy.add(id);
    const path = this.partPath(id);
    try {
      let written = 0;
      const out = createWriteStream(path, { flags: "a" });
      try {
        await new Promise<void>((resolve, reject) => {
          req.on("data", (c: Buffer) => {
            written += c.length;
            if (written > remaining) {
              req.pause();
              reject(new HttpStatusError(413, "more bytes than declared size"));
              return;
            }
            if (!out.write(c)) {
              req.pause();
              out.once("drain", () => req.resume());
            }
          });
          req.on("end", () => resolve());
          req.on("close", () => {
            if (!req.complete) reject(new Error("client aborted"));
          });
          req.on("error", reject);
          out.on("error", reject);
        });
      } finally {
        await new Promise<void>((r) => out.end(() => r()));
      }
      const fh = await open(path, "r+");
      await fh.sync();
      await fh.close();
    } catch (e) {
      if (e instanceof HttpStatusError && e.status === 413) await truncate(path, st.offset);
      throw e;
    } finally {
      this.busy.delete(id);
    }
    return (await this.status(id)) as UploadStatus;
  }

  async remove(id: string): Promise<void> {
    await rm(this.partPath(id), { force: true });
    await rm(this.infoPath(id), { force: true });
  }
}
