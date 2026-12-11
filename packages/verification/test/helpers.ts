import { hash, keyPairFromSeed, toHex, type KeyPair } from "@teamshare/crypto";
import type { Clock } from "../src/index.js";

export const key = (name: string): KeyPair => keyPairFromSeed(hash(new TextEncoder().encode(name)));

export const T0 = Date.UTC(2026, 0, 1);

export type ManualClock = Clock & { advance(ms: number): void };

export function manualClock(start = T0): ManualClock {
  let now = start;
  const c = (() => now) as ManualClock;
  c.advance = (ms) => {
    now += ms;
  };
  return c;
}

export const hex = (k: KeyPair): string => toHex(k.publicKey);
