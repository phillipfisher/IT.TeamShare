import { describe, expect, it } from "vitest";
import {
  aeadDecrypt,
  aeadEncrypt,
  generateKeyPair,
  hash,
  keyPairFromSeed,
  randomBytes,
  sign,
  toHex,
  verify,
} from "../src/index.js";

const te = new TextEncoder();

describe("crypto", () => {
  it("blake2b-256 matches the RFC 7693 test vector for 'abc'", () => {
    // BLAKE2b-256("abc") — independently published vector
    expect(toHex(hash(te.encode("abc")))).toBe(
      "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    );
  });

  it("signs and verifies with domain separation", () => {
    const kp = generateKeyPair();
    const msg = te.encode("hello");
    const sig = sign("ts/test/v1", msg, kp.secretKey);
    expect(verify("ts/test/v1", msg, sig, kp.publicKey)).toBe(true);
    expect(verify("ts/other/v1", msg, sig, kp.publicKey)).toBe(false);
    expect(verify("ts/test/v1", te.encode("hellp"), sig, kp.publicKey)).toBe(false);
    expect(verify("ts/test/v1", msg, sig, generateKeyPair().publicKey)).toBe(false);
  });

  it("derives deterministic keys from a seed", () => {
    const seed = new Uint8Array(32).fill(7);
    expect(toHex(keyPairFromSeed(seed).publicKey)).toBe(toHex(keyPairFromSeed(seed).publicKey));
  });

  it("AEAD round-trips and rejects tampering, wrong key and wrong associated data", () => {
    const key = randomBytes(32);
    const ad = te.encode("pub1|0");
    const sealed = aeadEncrypt(key, te.encode("secret"), ad);
    expect(new TextDecoder().decode(aeadDecrypt(key, sealed, ad))).toBe("secret");
    const bad = sealed.slice();
    bad[bad.length - 1] = (bad[bad.length - 1] as number) ^ 1;
    expect(() => aeadDecrypt(key, bad, ad)).toThrow();
    expect(() => aeadDecrypt(randomBytes(32), sealed, ad)).toThrow();
    expect(() => aeadDecrypt(key, sealed, te.encode("pub1|1"))).toThrow();
  });

  it("never reuses a nonce across many encryptions", () => {
    const key = randomBytes(32);
    const seen = new Set<string>();
    for (let i = 0; i < 2000; i++) {
      seen.add(toHex(aeadEncrypt(key, new Uint8Array(1), new Uint8Array(0)).subarray(0, 24)));
    }
    expect(seen.size).toBe(2000);
  });
});
