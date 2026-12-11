import { open, realpath, stat } from "node:fs/promises";
import { isAbsolute, join, posix, sep, win32 } from "node:path";
import { InputError } from "./util.js";

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;

/**
 * Validates a caller-supplied relative path *before* touching the filesystem. Rejects absolute
 * paths (POSIX, drive-letter and UNC), parent segments, backslashes, percent-encoding, control
 * characters, NUL, alternate data streams and Windows device names.
 */
export function checkRelativePath(input: unknown): string[] {
  if (typeof input !== "string" || input.length === 0 || input.length > 1024)
    throw new InputError("invalid path");
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(input)) throw new InputError("invalid path: control character");
  if (input.includes("%")) throw new InputError("invalid path: encoded characters not allowed");
  if (input.includes("\\")) throw new InputError("invalid path: use forward slashes");
  if (input.includes(":")) throw new InputError("invalid path: ':' not allowed");
  if (isAbsolute(input) || posix.isAbsolute(input) || win32.isAbsolute(input))
    throw new InputError("invalid path: absolute paths not allowed");
  const segments = input.split("/");
  for (const s of segments) {
    if (s === "" || s === "." || s === "..") throw new InputError("invalid path segment");
    if (s.endsWith(".") || s.endsWith(" ")) throw new InputError("invalid path segment");
    if (WINDOWS_RESERVED.test(s)) throw new InputError("invalid path: reserved name");
  }
  return segments;
}

/**
 * Resolves `relative` inside `root` and proves (after following symlinks) that the real path is
 * still inside the real root and is a regular file.
 */
export async function resolveImportPath(root: string, relative: unknown): Promise<string> {
  const segments = checkRelativePath(relative);
  const realRoot = await realpath(root);
  let real: string;
  try {
    real = await realpath(join(realRoot, ...segments));
  } catch {
    throw new InputError("import file not found");
  }
  const prefix = realRoot.endsWith(sep) ? realRoot : realRoot + sep;
  const cmp = (s: string): string => (process.platform === "win32" ? s.toLowerCase() : s);
  if (!cmp(real).startsWith(cmp(prefix))) throw new InputError("path escapes the import root");
  const st = await stat(real);
  if (!st.isFile()) throw new InputError("import path is not a regular file");
  return real;
}

/** Display names for uploads: never used as a filesystem path, but still kept boring. */
export function checkUploadName(name: unknown): string {
  if (typeof name !== "string" || name.length === 0 || name.length > 128)
    throw new InputError("invalid upload name");
  if (!/^[A-Za-z0-9][A-Za-z0-9._ -]*$/.test(name)) throw new InputError("invalid upload name");
  if (name.includes("..") || WINDOWS_RESERVED.test(name))
    throw new InputError("invalid upload name");
  return name;
}

/**
 * FFmpeg selects demuxers by content, so a "video" that is really an HLS or concat playlist could
 * make it read other files or URLs. Text playlists are rejected before FFmpeg sees the input.
 */
export async function rejectPlaylistInput(path: string): Promise<void> {
  const fh = await open(path, "r");
  try {
    const buf = Buffer.alloc(64);
    const { bytesRead } = await fh.read(buf, 0, 64, 0);
    const head = buf
      .subarray(0, bytesRead)
      .toString("latin1")
      .replace(/^\uFEFF|^\u00EF\u00BB\u00BF/, "")
      .trimStart()
      .toLowerCase();
    if (
      head.startsWith("#extm3u") ||
      head.startsWith("ffconcat") ||
      head.startsWith("file ") ||
      head.startsWith("<?xml") ||
      head.startsWith("[playlist]") ||
      /^v=0\s/.test(head)
    ) {
      throw new InputError("playlist-like inputs are not accepted as media sources");
    }
  } finally {
    await fh.close();
  }
}
