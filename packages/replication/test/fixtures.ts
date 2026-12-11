import { generateKeyPair, keyPairFromSeed, toHex, type KeyPair } from "@teamshare/crypto";
import { TrustStore, signObject, type Delegation } from "@teamshare/protocol";
import {
  signAssignment,
  type Assignment,
  type PublicationPolicy,
  type SignedAssignment,
} from "../src/index.js";

export const NOW = 1_800_000_000;

export interface CreatorWorld {
  root: KeyPair;
  server: KeyPair;
  desktop: KeyPair;
  hex: string;
  trust: (clock: () => number) => TrustStore;
  assign: (
    body: Partial<Assignment> & { policies: PublicationPolicy[] },
    key?: KeyPair,
  ) => SignedAssignment;
}

const seedKey = (seed: number): KeyPair => {
  const s = new Uint8Array(32);
  new DataView(s.buffer).setUint32(0, seed);
  return keyPairFromSeed(s);
};

/** A creator whose server delegate holds the "assign" scope. Seeded keys keep runs reproducible. */
export function creatorWorld(
  seed?: number,
  serverScopes = ["catalog", "publish", "assign"],
): CreatorWorld {
  const root = seed === undefined ? generateKeyPair() : seedKey(seed * 3 + 1);
  const server = seed === undefined ? generateKeyPair() : seedKey(seed * 3 + 2);
  const desktop = seed === undefined ? generateKeyPair() : seedKey(seed * 3 + 3);
  const del = (k: KeyPair, role: Delegation["role"], scopes: string[]) =>
    signObject<Delegation>(
      "delegation",
      {
        creator: root.publicKey,
        delegate: k.publicKey,
        role,
        scopes,
        epoch: 1,
        notBefore: 0,
        expires: NOW + 10_000_000,
      },
      root,
    );
  return {
    root,
    server,
    desktop,
    hex: toHex(root.publicKey),
    trust: (clock) => {
      const t = new TrustStore(root.publicKey, clock);
      t.addDelegation(del(server, "server", serverScopes));
      t.addDelegation(del(desktop, "desktop", ["publish"]));
      return t;
    },
    assign: (body, key = server) =>
      signAssignment(
        {
          creator: root.publicKey,
          seq: 1,
          issuedAt: NOW - 10,
          expires: NOW + 86_400,
          tombstones: [],
          ...body,
        },
        key,
      ),
  };
}

export function policy(
  publication: string,
  over: Partial<PublicationPolicy> = {},
): PublicationPolicy {
  return {
    publication,
    kind: "vod",
    manifestHash: new Uint8Array(32).fill(7),
    size: 400,
    chunkSize: 100,
    minReplicas: 2,
    maxExtraReplicas: 0,
    recentUntil: 0,
    priority: 0,
    ...over,
  };
}
