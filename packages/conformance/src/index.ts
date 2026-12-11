import { fromHex, toHex } from "@teamshare/crypto";
import {
  CatalogReplica,
  TrustError,
  TrustStore,
  decode,
  decodeSigned,
  encode,
  verifySignature,
  type CatalogEntry,
  type CborValue,
  type Manifest,
  type ObjectType,
} from "@teamshare/protocol";

/** JSON encoding of CBOR values: byte strings are {"$b": "<hex>"}. */
export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export function jsonToCbor(j: Json): CborValue {
  if (Array.isArray(j)) return j.map(jsonToCbor);
  if (j && typeof j === "object") {
    const o = j as { [k: string]: Json };
    if (typeof o["$b"] === "string" && Object.keys(o).length === 1) return fromHex(o["$b"]);
    return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, jsonToCbor(v)]));
  }
  return j;
}

export function cborToJson(v: CborValue): Json {
  if (v instanceof Uint8Array) return { $b: toHex(v) };
  if (Array.isArray(v)) return v.map(cborToJson);
  if (v && typeof v === "object") {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cborToJson(x)]));
  }
  return v;
}

export interface ReplayStep {
  entry: string;
  manifest?: string;
  expect: string;
}

/** The interface any implementation (in any language, via an adapter) must provide to be conformant. */
export interface Implementation {
  encodeCbor(value: Json): string;
  decodeCbor(hex: string): Json | "error";
  verifySigned(type: ObjectType, hex: string): boolean;
  replay(rootHex: string, now: number, delegationsHex: string[], steps: ReplayStep[]): string[];
}

export const referenceImplementation: Implementation = {
  encodeCbor: (v) => toHex(encode(jsonToCbor(v))),
  decodeCbor(hex) {
    try {
      return cborToJson(decode(fromHex(hex)));
    } catch {
      return "error";
    }
  },
  verifySigned(type, hex) {
    try {
      return verifySignature(decodeSigned(fromHex(hex), type));
    } catch {
      return false;
    }
  },
  replay(rootHex, now, delegationsHex, steps) {
    const trust = new TrustStore(fromHex(rootHex), () => now);
    for (const d of delegationsHex) trust.addDelegation(decodeSigned(fromHex(d), "delegation"));
    const replica = new CatalogReplica(trust);
    return steps.map((s) => {
      try {
        const entry = decodeSigned<CatalogEntry>(fromHex(s.entry), "catalog-entry");
        const manifest = s.manifest
          ? decodeSigned<Manifest>(fromHex(s.manifest), "manifest")
          : undefined;
        replica.append(entry, manifest);
        return "ok";
      } catch (e) {
        return e instanceof TrustError ? e.code : "error";
      }
    });
  },
};

export interface Fixtures {
  version: number;
  cbor: { name: string; value: Json; hex: string }[];
  cborInvalid: { name: string; hex: string }[];
  signed: { name: string; type: ObjectType; hex: string; valid: boolean }[];
  replays: {
    name: string;
    root: string;
    now: number;
    delegations: string[];
    steps: ReplayStep[];
  }[];
}

export interface ConformanceResult {
  name: string;
  pass: boolean;
  detail?: string;
}

export function runConformance(fx: Fixtures, impl: Implementation): ConformanceResult[] {
  const out: ConformanceResult[] = [];
  const rec = (name: string, pass: boolean, detail?: string) =>
    out.push(detail === undefined ? { name, pass } : { name, pass, detail });
  for (const c of fx.cbor) {
    rec(`cbor encode ${c.name}`, impl.encodeCbor(c.value) === c.hex);
    rec(
      `cbor decode ${c.name}`,
      JSON.stringify(impl.decodeCbor(c.hex)) === JSON.stringify(c.value),
    );
  }
  for (const c of fx.cborInvalid) rec(`cbor reject ${c.name}`, impl.decodeCbor(c.hex) === "error");
  for (const s of fx.signed) rec(`signed ${s.name}`, impl.verifySigned(s.type, s.hex) === s.valid);
  for (const r of fx.replays) {
    const got = impl.replay(r.root, r.now, r.delegations, r.steps);
    const want = r.steps.map((s) => s.expect);
    rec(
      `replay ${r.name}`,
      JSON.stringify(got) === JSON.stringify(want),
      JSON.stringify({ got, want }),
    );
  }
  return out;
}
