import { mkdir, open, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { randomBytes, toHex } from "@teamshare/crypto";

export const nowSec = (): number => Math.floor(Date.now() / 1000);

export type Clock = () => number;

/** Publication and job identifiers: short, URL-safe and never used directly as paths. */
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function isValidId(id: unknown): id is string {
  return typeof id === "string" && ID_RE.test(id);
}

export function checkId(id: unknown, what = "id"): string {
  if (!isValidId(id)) throw new InputError(`invalid ${what}`);
  return id;
}

export const newId = (): string => toHex(randomBytes(16));

/** Caller error: maps to HTTP 400 in the server. */
export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InputError";
  }
}

/** Conflict with existing state: maps to HTTP 409. */
export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

/** Transient failure (e.g. the server is unreachable); the job keeps its stage and retries later. */
export class RetryableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RetryableError";
  }
}

export class CancelledError extends Error {
  constructor() {
    super("cancelled");
    this.name = "CancelledError";
  }
}

/** Atomic file replacement: temp file, fsync, rename. */
export async function atomicWriteFile(
  path: string,
  data: Uint8Array | string,
  mode = 0o600,
): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.${toHex(randomBytes(6))}.tmp`;
  try {
    const fh = await open(tmp, "w", mode);
    try {
      await fh.writeFile(data);
      await fh.sync();
    } finally {
      await fh.close();
    }
    await rename(tmp, path);
  } catch (e) {
    await rm(tmp, { force: true });
    throw e;
  }
}

export const toB64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");

export function fromB64(s: unknown): Uint8Array {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s))
    throw new InputError("bad base64");
  return new Uint8Array(Buffer.from(s, "base64"));
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new CancelledError();
}
