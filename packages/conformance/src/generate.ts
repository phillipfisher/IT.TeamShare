import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { keyPairFromSeed, toHex, hash } from "@teamshare/crypto";
import {
  CatalogReplica,
  TrustStore,
  encodeSigned,
  objectId,
  preparePublication,
  signObject,
  type CatalogCheckpoint,
  type Signed,
  type CatalogEntry,
  type Delegation,
  type Manifest,
} from "@teamshare/protocol";
import type { Fixtures, Json, ReplayStep } from "./index.js";

const NOW = 1_800_000_000;
const seed = (n: number) => new Uint8Array(32).fill(n);

export function buildFixtures(): Fixtures {
  const root = keyPairFromSeed(seed(1));
  const server = keyPairFromSeed(seed(2));
  const desktop = keyPairFromSeed(seed(3));
  const rogue = keyPairFromSeed(seed(4));
  const del = (k: typeof server, role: Delegation["role"], scopes: string[]) =>
    signObject<Delegation>(
      "delegation",
      {
        creator: root.publicKey,
        delegate: k.publicKey,
        role,
        scopes,
        epoch: 1,
        notBefore: NOW - 10,
        expires: NOW + 100_000,
      },
      root,
    );
  const dServer = del(server, "server", ["catalog", "publish"]);
  const dDesktop = del(desktop, "desktop", ["publish"]);

  const data = new Uint8Array(3000).map((_, i) => i % 251);
  const prep = (id: string) =>
    preparePublication(data, {
      creator: root.publicKey,
      publication: id,
      kind: "file",
      chunkSize: 1024,
      now: NOW,
    });
  const trust = new TrustStore(root.publicKey, () => NOW);
  trust.addDelegation(dServer);
  trust.addDelegation(dDesktop);
  const scratch = new CatalogReplica(trust);

  const mk = (
    id: string,
    op: CatalogEntry["op"],
    seq: number,
    prev: Uint8Array,
    signer = server,
    mSigner = server,
  ) => {
    const m =
      op === "publish"
        ? signObject<Manifest>("manifest", prep(id).manifestBody, mSigner)
        : undefined;
    const e = signObject<CatalogEntry>(
      "catalog-entry",
      {
        creator: root.publicKey,
        seq,
        prev,
        op,
        publication: id,
        manifestHash: m ? objectId(m) : null,
        at: NOW,
      },
      signer,
    );
    return { m, e };
  };
  const step = (x: ReturnType<typeof mk>, expect: string): ReplayStep => ({
    entry: toHex(encodeSigned(x.e)),
    ...(x.m ? { manifest: toHex(encodeSigned(x.m)) } : {}),
    expect,
  });

  const z = new Uint8Array(32);
  const s1 = mk("pub-1", "publish", 1, z);
  scratch.append(s1.e, s1.m);
  const h1 = scratch.head.hash;
  const s2 = mk("pub-2", "publish", 2, h1, server, desktop);
  scratch.append(s2.e, s2.m);
  const h2 = scratch.head.hash;
  const s3 = mk("pub-1", "tombstone", 3, h2);
  scratch.append(s3.e);
  const h3 = scratch.head.hash;

  const dels = [toHex(encodeSigned(dServer)), toHex(encodeSigned(dDesktop))];
  const base = { root: toHex(root.publicKey), now: NOW, delegations: dels };

  const mTamper = encodeSigned(
    signObject<Manifest>("manifest", prep("pub-x").manifestBody, server),
  );
  const flipped = mTamper.slice();
  flipped[flipped.length - 1] = (flipped[flipped.length - 1] as number) ^ 1;

  const checkpoint = signObject<CatalogCheckpoint>(
    "catalog-checkpoint",
    {
      creator: root.publicKey,
      seq: 3,
      head: h3,
      at: NOW,
      publications: [{ publication: "pub-2", manifestHash: objectId(s2.m as Signed<Manifest>) }],
      tombstones: ["pub-1"],
    },
    server,
  );

  const cbor: Fixtures["cbor"] = [
    { name: "zero", value: 0, hex: "00" },
    { name: "uint-1000", value: 1000, hex: "1903e8" },
    { name: "neg-1000", value: -1000, hex: "3903e7" },
    { name: "text", value: "a", hex: "6161" },
    { name: "bytes", value: { $b: "01020304" }, hex: "4401020304" },
    { name: "map-sorted", value: { a: 1, b: [2, 3] } as Json, hex: "a26161016162820203" },
  ];

  return {
    version: 1,
    cbor,
    cborInvalid: [
      { name: "non-shortest-int", hex: "1800" },
      { name: "indefinite-bytes", hex: "5f4101ff" },
      { name: "unsorted-keys", hex: "a2616201616101" },
      { name: "duplicate-keys", hex: "a2616101616102" },
      { name: "float", hex: "f93c00" },
      { name: "trailing-bytes", hex: "0000" },
    ],
    signed: [
      {
        name: "delegation valid",
        type: "delegation",
        hex: toHex(encodeSigned(dServer)),
        valid: true,
      },
      { name: "manifest valid", type: "manifest", hex: toHex(mTamper), valid: true },
      { name: "manifest tampered", type: "manifest", hex: toHex(flipped), valid: false },
      { name: "wrong type tag", type: "catalog-entry", hex: toHex(mTamper), valid: false },
      {
        name: "catalog checkpoint valid",
        type: "catalog-checkpoint",
        hex: toHex(encodeSigned(checkpoint)),
        valid: true,
      },
    ],
    replays: [
      {
        ...base,
        name: "valid chain with desktop-signed manifest and tombstone",
        steps: [step(s1, "ok"), step(s2, "ok"), step(s3, "ok")],
      },
      {
        ...base,
        name: "replay of an applied entry",
        steps: [step(s1, "ok"), step(s1, "replay")],
      },
      {
        ...base,
        name: "gap in sequence",
        steps: [step(s1, "ok"), step(s3, "gap")],
      },
      {
        ...base,
        name: "fork: wrong prev hash",
        steps: [step(s1, "ok"), step(mk("pub-2", "publish", 2, hash(z)), "fork")],
      },
      {
        ...base,
        name: "reintroduction after tombstone",
        steps: [
          step(s1, "ok"),
          step(s2, "ok"),
          step(s3, "ok"),
          step(mk("pub-1", "publish", 4, h3), "tombstoned"),
        ],
      },
      {
        ...base,
        name: "second publish of a committed id",
        steps: [step(s1, "ok"), step(mk("pub-1", "publish", 2, h1), "duplicate")],
      },
      {
        ...base,
        name: "entry signed by unauthorized key",
        steps: [step(mk("pub-1", "publish", 1, z, rogue), "unauthorized")],
      },
      {
        ...base,
        name: "entry signed by desktop key (only server writes the catalog)",
        steps: [step(mk("pub-1", "publish", 1, z, desktop), "unauthorized")],
      },
    ],
  };
}

const here = dirname(fileURLToPath(import.meta.url));
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const out = join(here, "..", "fixtures");
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "v1.json"), JSON.stringify(buildFixtures(), null, 2) + "\n");
  console.log("wrote fixtures/v1.json");
}
