/**
 * Deterministic CBOR (RFC 8949 §4.2) subset used for all signed protocol objects.
 * Supported: null, boolean, safe integers, UTF-8 strings, byte strings, arrays, maps with string keys.
 * The decoder is strict: it rejects non-shortest encodings, unsorted/duplicate keys, indefinite
 * lengths, floats, tags, trailing bytes and excessive nesting, so every value has exactly one encoding.
 */
export type CborValue =
  null | boolean | number | string | Uint8Array | CborValue[] | { [key: string]: CborValue };

const MAX_DEPTH = 32;
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

function head(major: number, n: number, out: number[]): void {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error("cbor: bad length/integer");
  const m = major << 5;
  if (n < 24) out.push(m | n);
  else if (n < 0x100) out.push(m | 24, n);
  else if (n < 0x10000) out.push(m | 25, n >> 8, n & 0xff);
  else if (n < 0x100000000)
    out.push(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  else {
    out.push(m | 27);
    const hi = Math.floor(n / 0x100000000);
    const lo = n >>> 0;
    for (const w of [hi, lo])
      out.push((w >>> 24) & 0xff, (w >>> 16) & 0xff, (w >>> 8) & 0xff, w & 0xff);
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function encodeInto(v: CborValue, out: number[], depth: number): void {
  if (depth > MAX_DEPTH) throw new Error("cbor: too deep");
  if (v === null) out.push(0xf6);
  else if (v === true) out.push(0xf5);
  else if (v === false) out.push(0xf4);
  else if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("cbor: only safe integers are allowed");
    if (v >= 0) head(0, v, out);
    else head(1, -1 - v, out);
  } else if (typeof v === "string") {
    const b = te.encode(v);
    head(3, b.length, out);
    for (const x of b) out.push(x);
  } else if (v instanceof Uint8Array) {
    head(2, v.length, out);
    for (const x of v) out.push(x);
  } else if (Array.isArray(v)) {
    head(4, v.length, out);
    for (const x of v) encodeInto(x, out, depth + 1);
  } else if (typeof v === "object") {
    const entries = Object.entries(v).filter(([, x]) => x !== undefined);
    const keyed = entries.map(([k, x]) => {
      const kb: number[] = [];
      encodeInto(k, kb, depth + 1);
      return { kb: Uint8Array.from(kb), x };
    });
    keyed.sort((a, b) => compareBytes(a.kb, b.kb));
    head(5, keyed.length, out);
    for (const { kb, x } of keyed) {
      for (const b of kb) out.push(b);
      encodeInto(x as CborValue, out, depth + 1);
    }
  } else throw new Error("cbor: unsupported value");
}

export function encode(v: CborValue): Uint8Array {
  const out: number[] = [];
  encodeInto(v, out, 0);
  return Uint8Array.from(out);
}

class Reader {
  pos = 0;
  constructor(readonly buf: Uint8Array) {}
  byte(): number {
    if (this.pos >= this.buf.length) throw new Error("cbor: truncated");
    return this.buf[this.pos++] as number;
  }
  take(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new Error("cbor: truncated");
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
}

function readArg(r: Reader, info: number): number {
  if (info < 24) return info;
  let n = 0;
  let size = 0;
  if (info === 24) size = 1;
  else if (info === 25) size = 2;
  else if (info === 26) size = 4;
  else if (info === 27) size = 8;
  else throw new Error("cbor: indefinite or reserved length");
  for (let i = 0; i < size; i++) n = n * 256 + r.byte();
  if (!Number.isSafeInteger(n)) throw new Error("cbor: integer too large");
  const min = info === 24 ? 24 : info === 25 ? 0x100 : info === 26 ? 0x10000 : 0x100000000;
  if (n < min) throw new Error("cbor: non-shortest encoding");
  return n;
}

function decodeValue(r: Reader, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new Error("cbor: too deep");
  const ib = r.byte();
  const major = ib >> 5;
  const info = ib & 31;
  if (major === 7) {
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22) return null;
    throw new Error("cbor: unsupported simple value or float");
  }
  const n = readArg(r, info);
  switch (major) {
    case 0:
      return n;
    case 1:
      return -1 - n;
    case 2:
      return r.take(n).slice();
    case 3:
      return td.decode(r.take(n));
    case 4: {
      if (n > r.buf.length - r.pos) throw new Error("cbor: array length exceeds input");
      const a: CborValue[] = [];
      for (let i = 0; i < n; i++) a.push(decodeValue(r, depth + 1));
      return a;
    }
    case 5: {
      if (n > r.buf.length - r.pos) throw new Error("cbor: map length exceeds input");
      const o: { [k: string]: CborValue } = Object.create(null) as { [k: string]: CborValue };
      let prev: Uint8Array | null = null;
      for (let i = 0; i < n; i++) {
        const start = r.pos;
        const k = decodeValue(r, depth + 1);
        if (typeof k !== "string") throw new Error("cbor: map keys must be strings");
        const kb = r.buf.subarray(start, r.pos);
        if (prev && compareBytes(prev, kb) >= 0)
          throw new Error("cbor: map keys unsorted or duplicate");
        prev = kb;
        o[k] = decodeValue(r, depth + 1);
      }
      return o;
    }
    default:
      throw new Error("cbor: tags are not supported");
  }
}

export function decode(bytes: Uint8Array, maxBytes = 16 * 1024 * 1024): CborValue {
  if (bytes.length > maxBytes) throw new Error("cbor: input too large");
  const r = new Reader(bytes);
  const v = decodeValue(r, 0);
  if (r.pos !== bytes.length) throw new Error("cbor: trailing bytes");
  return v;
}
