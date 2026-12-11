import sodium from "sodium-native";

export const PUBLIC_KEY_BYTES = sodium.crypto_sign_PUBLICKEYBYTES;
export const SECRET_KEY_BYTES = sodium.crypto_sign_SECRETKEYBYTES;
export const SIGNATURE_BYTES = sodium.crypto_sign_BYTES;
export const HASH_BYTES = sodium.crypto_generichash_BYTES;
export const AEAD_KEY_BYTES = sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
export const AEAD_NONCE_BYTES = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
const AEAD_TAG_BYTES = sodium.crypto_aead_xchacha20poly1305_ietf_ABYTES;

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

const enc = new TextEncoder();

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  sodium.randombytes_buf(b);
  return b;
}

/** Deterministic key pair from a 32-byte seed (used for fixtures and tests only). */
export function keyPairFromSeed(seed: Uint8Array): KeyPair {
  if (seed.length !== sodium.crypto_sign_SEEDBYTES) throw new Error("bad seed length");
  const publicKey = new Uint8Array(PUBLIC_KEY_BYTES);
  const secretKey = new Uint8Array(SECRET_KEY_BYTES);
  sodium.crypto_sign_seed_keypair(publicKey, secretKey, seed);
  return { publicKey, secretKey };
}

export function generateKeyPair(): KeyPair {
  const publicKey = new Uint8Array(PUBLIC_KEY_BYTES);
  const secretKey = new Uint8Array(SECRET_KEY_BYTES);
  sodium.crypto_sign_keypair(publicKey, secretKey);
  return { publicKey, secretKey };
}

/** BLAKE2b-256. Optional key gives a keyed hash (used for domain-separated topics). */
export function hash(data: Uint8Array, key?: Uint8Array): Uint8Array {
  const out = new Uint8Array(HASH_BYTES);
  sodium.crypto_generichash(out, data, key ?? null);
  return out;
}

function domainMessage(domain: string, message: Uint8Array): Uint8Array {
  const d = enc.encode(domain);
  if (d.length > 255) throw new Error("domain too long");
  const out = new Uint8Array(1 + d.length + message.length);
  out[0] = d.length;
  out.set(d, 1);
  out.set(message, 1 + d.length);
  return out;
}

/** Ed25519 detached signature over a length-prefixed domain string and the message. */
export function sign(domain: string, message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  const sig = new Uint8Array(SIGNATURE_BYTES);
  sodium.crypto_sign_detached(sig, domainMessage(domain, message), secretKey);
  return sig;
}

export function verify(
  domain: string,
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (signature.length !== SIGNATURE_BYTES || publicKey.length !== PUBLIC_KEY_BYTES) return false;
  return sodium.crypto_sign_verify_detached(signature, domainMessage(domain, message), publicKey);
}

/** XChaCha20-Poly1305 with a fresh random 192-bit nonce. Returns nonce || ciphertext. */
export function aeadEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  associatedData: Uint8Array,
): Uint8Array {
  if (key.length !== AEAD_KEY_BYTES) throw new Error("bad key length");
  const nonce = randomBytes(AEAD_NONCE_BYTES);
  const c = new Uint8Array(plaintext.length + AEAD_TAG_BYTES);
  sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(c, plaintext, associatedData, null, nonce, key);
  const out = new Uint8Array(nonce.length + c.length);
  out.set(nonce, 0);
  out.set(c, nonce.length);
  return out;
}

/** Throws if authentication fails (wrong key, tampered bytes, or wrong associated data). */
export function aeadDecrypt(
  key: Uint8Array,
  sealed: Uint8Array,
  associatedData: Uint8Array,
): Uint8Array {
  if (key.length !== AEAD_KEY_BYTES) throw new Error("bad key length");
  if (sealed.length < AEAD_NONCE_BYTES + AEAD_TAG_BYTES) throw new Error("ciphertext too short");
  const nonce = sealed.subarray(0, AEAD_NONCE_BYTES);
  const c = sealed.subarray(AEAD_NONCE_BYTES);
  const m = new Uint8Array(c.length - AEAD_TAG_BYTES);
  try {
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(m, null, c, associatedData, nonce, key);
  } catch {
    throw new Error("decryption failed");
  }
  return m;
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function fromHex(s: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/i.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
}
