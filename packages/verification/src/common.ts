import { isIP } from "node:net";
import { hash, randomBytes, sign, toHex, verify, type KeyPair } from "@teamshare/crypto";
import { decode, encode, type CborValue } from "@teamshare/protocol";

export const VERIFICATION_VERSION = 1;

/** Milliseconds since the Unix epoch. Injected everywhere so tests are deterministic. */
export type Clock = () => number;
export const systemClock: Clock = () => Date.now();

export interface Rng {
  /** Uniform float in [0, 1). */
  nextFloat(): number;
  bytes(n: number): Uint8Array;
}

export const systemRng: Rng = {
  nextFloat() {
    const b = randomBytes(7);
    let x = 0;
    for (const v of b) x = x * 256 + v;
    return Math.floor(x / 8) / 2 ** 53;
  },
  bytes: (n) => randomBytes(n),
};

/**
 * Deterministic BLAKE2b counter-mode generator for tests and reproducible simulations.
 * Not for secrets: use systemRng for nonces in production.
 */
export function seededRng(seed: string | Uint8Array): Rng {
  const key = hash(typeof seed === "string" ? new TextEncoder().encode(seed) : seed);
  let counter = 0;
  let buf: Uint8Array = new Uint8Array(0);
  let pos = 0;
  const take = (n: number): Uint8Array => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      if (pos >= buf.length) {
        const c = new Uint8Array(8);
        new DataView(c.buffer).setBigUint64(0, BigInt(counter++));
        buf = hash(c, key);
        pos = 0;
      }
      out[i] = buf[pos++] as number;
    }
    return out;
  };
  return {
    nextFloat() {
      let x = 0;
      for (const v of take(7)) x = x * 256 + v;
      return Math.floor(x / 8) / 2 ** 53;
    },
    bytes: take,
  };
}

export type Result = { ok: true } | { ok: false; reason: string };
export const ok: Result = { ok: true };
export const fail = (reason: string): { ok: false; reason: string } => ({ ok: false, reason });

/** Generic signed envelope for verification-layer objects (distinct domains from catalog objects). */
export interface Envelope<T> {
  v: number;
  type: string;
  body: T;
  signer: Uint8Array;
  sig: Uint8Array;
}

export const envelopeDomain = (type: string): string =>
  `teamshare/v${VERIFICATION_VERSION}/verification/${type}`;

function payload(type: string, body: unknown, signer: Uint8Array): Uint8Array {
  return encode({ v: VERIFICATION_VERSION, type, body: body as CborValue, signer });
}

export function signEnvelope<T>(type: string, body: T, key: KeyPair): Envelope<T> {
  const sig = sign(envelopeDomain(type), payload(type, body, key.publicKey), key.secretKey);
  return { v: VERIFICATION_VERSION, type, body, signer: key.publicKey, sig };
}

export function verifyEnvelope<T>(env: Envelope<T>, expectedType: string): boolean {
  if (env.v !== VERIFICATION_VERSION || env.type !== expectedType) return false;
  if (!(env.signer instanceof Uint8Array) || !(env.sig instanceof Uint8Array)) return false;
  try {
    return verify(
      envelopeDomain(env.type),
      payload(env.type, env.body, env.signer),
      env.sig,
      env.signer,
    );
  } catch {
    return false;
  }
}

export function encodeEnvelope<T>(env: Envelope<T>): Uint8Array {
  return encode({
    v: env.v,
    type: env.type,
    body: env.body as CborValue,
    signer: env.signer,
    sig: env.sig,
  });
}

/** Bounded decode; body shape is validated by the type-specific validator afterwards. */
export function decodeEnvelope<T>(
  bytes: Uint8Array,
  expectedType: string,
  maxBytes: number,
): Envelope<T> {
  if (bytes.length > maxBytes) throw new Error("envelope too large");
  const v = decode(bytes);
  if (typeof v !== "object" || v === null || Array.isArray(v) || v instanceof Uint8Array)
    throw new Error("envelope must be a map");
  const m = v as { [k: string]: CborValue };
  if (m.v !== VERIFICATION_VERSION) throw new Error("unsupported version");
  if (m.type !== expectedType) throw new Error(`expected ${expectedType}`);
  if (!(m.signer instanceof Uint8Array) || !(m.sig instanceof Uint8Array))
    throw new Error("bad signer/sig");
  if (typeof m.body !== "object" || m.body === null || Array.isArray(m.body))
    throw new Error("bad body");
  return {
    v: VERIFICATION_VERSION,
    type: expectedType,
    body: m.body as T,
    signer: m.signer,
    sig: m.sig,
  };
}

export const envelopeSize = <T>(env: Envelope<T>): number => encodeEnvelope(env).length;

export const keyId = (publicKey: Uint8Array): string => toHex(publicKey);

// --- defensive shape checks for decoded (untrusted) bodies ---
export const isInt = (x: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): x is number =>
  typeof x === "number" && Number.isSafeInteger(x) && x >= min && x <= max;
export const isStr = (x: unknown, maxLen: number, pattern?: RegExp): x is string =>
  typeof x === "string" && x.length > 0 && x.length <= maxLen && (!pattern || pattern.test(x));
export const isBytes = (x: unknown, len?: number): x is Uint8Array =>
  x instanceof Uint8Array && (len === undefined || x.length === len);

// --- address classification (SSRF / private-endpoint protection) ---
function ipv4Parts(ip: string): number[] {
  return ip.split(".").map((p) => Number(p));
}

function isNonPublicV4(ip: string): boolean {
  const [a = 0, b = 0, c = 0] = ipv4Parts(ip);
  return (
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

function expandV6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  const lastColon = s.lastIndexOf(":");
  const last = s.slice(lastColon + 1);
  if (last.includes(".")) {
    if (isIP(last) !== 4) return null;
    const [a = 0, b = 0, c = 0, d = 0] = ipv4Parts(last);
    s = `${s.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (h: string): number[] => (h === "" ? [] : h.split(":").map((x) => parseInt(x, 16)));
  const head = parse(halves[0] ?? "");
  const rest = halves.length === 2 ? parse(halves[1] ?? "") : [];
  const fill = 8 - head.length - rest.length;
  if (halves.length === 1 && fill !== 0) return null;
  if (fill < 0) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...rest];
}

/** True for loopback, private, link-local, CGNAT, multicast, unspecified and documentation ranges. */
export function isNonPublicAddress(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) return isNonPublicV4(ip);
  if (fam !== 6) return false;
  const w = expandV6(ip);
  if (!w || w.length !== 8) return true;
  const [w0 = 0, w1 = 0, , , , w5 = 0, w6 = 0, w7 = 0] = w;
  if (w.every((x) => x === 0)) return true;
  if (w.slice(0, 7).every((x) => x === 0) && w7 === 1) return true;
  if (w.slice(0, 5).every((x) => x === 0) && w5 === 0xffff) {
    return isNonPublicV4(`${w6 >> 8}.${w6 & 0xff}.${w7 >> 8}.${w7 & 0xff}`);
  }
  if ((w0 & 0xfe00) === 0xfc00) return true;
  if ((w0 & 0xffc0) === 0xfe80) return true;
  if ((w0 & 0xff00) === 0xff00) return true;
  if (w0 === 0x2001 && w1 === 0x0db8) return true;
  return false;
}

const HOSTNAME =
  /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/** Hostname or IP literal check. Names are syntax-checked only; resolution happens at connect time. */
export function checkHost(host: string, allowPrivate: boolean): Result {
  const h = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (isIP(h)) {
    if (!allowPrivate && isNonPublicAddress(h)) return fail("non-public address");
    return ok;
  }
  if (!HOSTNAME.test(h)) return fail("bad hostname");
  const lower = h.toLowerCase();
  if (
    !allowPrivate &&
    (lower === "localhost" ||
      lower.endsWith(".localhost") ||
      lower.endsWith(".local") ||
      lower.endsWith(".internal") ||
      lower.endsWith(".lan") ||
      !lower.includes("."))
  )
    return fail("non-public hostname");
  return ok;
}
