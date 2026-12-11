import { describe, expect, it } from "vitest";
import { toHex, fromHex } from "@teamshare/crypto";
import { decode, encode } from "../src/index.js";

describe("canonical CBOR", () => {
  it("matches RFC 8949 Appendix A vectors", () => {
    const cases: [unknown, string][] = [
      [0, "00"],
      [23, "17"],
      [24, "1818"],
      [1000, "1903e8"],
      [1000000, "1a000f4240"],
      [-1, "20"],
      [-1000, "3903e7"],
      ["a", "6161"],
      [new Uint8Array([1, 2, 3, 4]), "4401020304"],
      [[1, [2, 3]], "8201820203"],
      [{ a: 1, b: [2, 3] }, "a26161016162820203"],
      [true, "f5"],
      [null, "f6"],
    ];
    for (const [v, hex] of cases) {
      expect(toHex(encode(v as never))).toBe(hex);
      expect(decode(fromHex(hex))).toEqual(v);
    }
  });

  it("sorts map keys deterministically regardless of insertion order", () => {
    expect(toHex(encode({ b: 1, a: 2, aa: 3 }))).toBe(toHex(encode({ aa: 3, a: 2, b: 1 })));
  });

  it("rejects non-canonical or malformed input", () => {
    const bad = [
      "1800", // non-shortest integer
      "5f4101ff", // indefinite length bytes
      "a2616201616101", // unsorted keys
      "a2616101616102", // duplicate keys
      "f93c00", // float
      "c074323031332d30332d32315432303a30343a30305a", // tag
      "0000", // trailing bytes
      "82", // truncated
      "a10102", // non-string key
    ];
    for (const hex of bad) expect(() => decode(fromHex(hex)), hex).toThrow();
  });

  it("rejects floats and unsafe integers on encode, and deep nesting on decode", () => {
    expect(() => encode(1.5)).toThrow();
    expect(() => encode(Number.MAX_SAFE_INTEGER + 2)).toThrow();
    const deep = new Uint8Array(100).fill(0x81);
    expect(() => decode(deep)).toThrow();
  });

  it("enforces a size limit", () => {
    expect(() => decode(new Uint8Array(10), 5)).toThrow();
  });

  it("does not let __proto__ keys pollute prototypes", () => {
    const v = decode(encode({ ["__proto__"]: 1 })) as Record<string, unknown>;
    expect(Object.getPrototypeOf(v)).toBeNull();
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });
});
