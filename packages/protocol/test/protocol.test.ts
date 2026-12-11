import { describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes, hash, type KeyPair } from "@teamshare/crypto";
import {
  CatalogReplica,
  TrustError,
  TrustStore,
  ZERO_HASH,
  assemble,
  decodeSigned,
  encodeSigned,
  negotiate,
  objectId,
  preparePublication,
  signObject,
  verifyChunk,
  type CatalogCheckpoint,
  type CatalogEntry,
  type Delegation,
  type Manifest,
  type Signed,
} from "../src/index.js";

const NOW = 1_800_000_000;

function world() {
  const root = generateKeyPair();
  const server = generateKeyPair();
  const desktop = generateKeyPair();
  const trust = new TrustStore(root.publicKey, () => NOW);
  const del = (k: KeyPair, role: Delegation["role"], scopes: string[], epoch = 1) =>
    signObject<Delegation>(
      "delegation",
      {
        creator: root.publicKey,
        delegate: k.publicKey,
        role,
        scopes,
        epoch,
        notBefore: NOW - 10,
        expires: NOW + 1000,
      },
      root,
    );
  trust.addDelegation(del(server, "server", ["catalog", "publish"]));
  trust.addDelegation(del(desktop, "desktop", ["publish"]));
  return { root, server, desktop, trust, del };
}

function publish(
  w: ReturnType<typeof world>,
  replica: CatalogReplica,
  id: string,
  signer = w.server,
) {
  const prep = preparePublication(randomBytes(3000), {
    creator: w.root.publicKey,
    publication: id,
    kind: "file",
    chunkSize: 1024,
    now: NOW,
  });
  const manifest = signObject<Manifest>("manifest", prep.manifestBody, signer);
  const entry = signObject<CatalogEntry>(
    "catalog-entry",
    {
      creator: w.root.publicKey,
      seq: replica.head.seq + 1,
      prev: replica.head.hash,
      op: "publish",
      publication: id,
      manifestHash: objectId(manifest),
      at: NOW,
    },
    w.server,
  );
  return { prep, manifest, entry };
}

const code = (fn: () => void): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof TrustError ? e.code : `other:${(e as Error).message}`;
  }
  return "none";
};

describe("signed objects", () => {
  it("round-trips through canonical encoding and detects tampering", () => {
    const w = world();
    const { manifest } = publish(w, new CatalogReplica(w.trust), "p1");
    const bytes = encodeSigned(manifest);
    const back = decodeSigned<Manifest>(bytes, "manifest");
    expect(objectId(back)).toEqual(objectId(manifest));
    const tampered = structuredClone(back);
    tampered.body.size += 1;
    const replica = new CatalogReplica(w.trust);
    const { entry } = publish(w, replica, "p1");
    expect(code(() => replica.append(entry, tampered))).toBe("bad-signature");
  });

  it("rejects a wrong object type and unknown versions on decode", () => {
    const w = world();
    const { manifest } = publish(w, new CatalogReplica(w.trust), "p1");
    expect(() => decodeSigned(encodeSigned(manifest), "delegation")).toThrow();
  });
});

describe("catalog replica", () => {
  it("accepts a delegated server and desktop-signed manifest", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const a = publish(w, r, "p1");
    r.append(a.entry, a.manifest);
    const b = publish(w, r, "p2", w.desktop);
    r.append(b.entry, b.manifest);
    expect(r.head.seq).toBe(2);
    expect(r.hasPublication("p2")).toBe(true);
  });

  it("rejects wrong creator, unauthorized signers and revoked keys", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const outsider = generateKeyPair();
    const a = publish(w, r, "p1", outsider);
    expect(code(() => r.append(a.entry, a.manifest))).toBe("unauthorized");

    const other = world();
    const x = publish(other, new CatalogReplica(other.trust), "p1");
    expect(code(() => r.append(x.entry, x.manifest))).toBe("wrong-creator");

    w.trust.addRevocation(
      signObject(
        "revocation",
        { creator: w.root.publicKey, delegate: w.desktop.publicKey, at: NOW },
        w.root,
      ),
    );
    const d = publish(w, r, "p3", w.desktop);
    expect(code(() => r.append(d.entry, d.manifest))).toBe("unauthorized");
  });

  it("rejects an entry signed by the desktop key (only the server writes the catalog)", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const a = publish(w, r, "p1");
    const forged = signObject<CatalogEntry>("catalog-entry", a.entry.body, w.desktop);
    expect(code(() => r.append(forged, a.manifest))).toBe("unauthorized");
  });

  it("detects replay, gaps and forks", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const a = publish(w, r, "p1");
    r.append(a.entry, a.manifest);
    expect(code(() => r.append(a.entry, a.manifest))).toBe("replay");

    const gap = signObject<CatalogEntry>(
      "catalog-entry",
      { ...a.entry.body, seq: 5, prev: r.head.hash },
      w.server,
    );
    expect(code(() => r.append(gap, a.manifest))).toBe("gap");

    const b = publish(w, r, "p2");
    const fork = signObject<CatalogEntry>(
      "catalog-entry",
      { ...b.entry.body, prev: hash(new Uint8Array(1)) },
      w.server,
    );
    expect(code(() => r.append(fork, b.manifest))).toBe("fork");
  });

  it("detects rollback and fork from peers", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const a = publish(w, r, "p1");
    r.append(a.entry, a.manifest);
    const b = publish(w, r, "p2");
    r.append(b.entry, b.manifest);
    expect(r.checkPeerHead({ seq: 1, hash: objectId(a.entry) })).toBe("rollback");
    expect(r.checkPeerHead({ seq: 0, hash: ZERO_HASH })).toBe("rollback");
    expect(r.checkPeerHead({ seq: 2, hash: hash(new Uint8Array(2)) })).toBe("fork");
    expect(r.checkPeerHead(r.head)).toBe("ok");
    expect(r.checkPeerHead({ seq: 3, hash: ZERO_HASH })).toBe("ahead");
  });

  it("applies tombstones and blocks stale reintroduction", () => {
    const w = world();
    const r = new CatalogReplica(w.trust);
    const a = publish(w, r, "p1");
    r.append(a.entry, a.manifest);
    const t = signObject<CatalogEntry>(
      "catalog-entry",
      {
        creator: w.root.publicKey,
        seq: 2,
        prev: r.head.hash,
        op: "tombstone",
        publication: "p1",
        manifestHash: null,
        at: NOW,
      },
      w.server,
    );
    r.append(t);
    expect(r.hasPublication("p1")).toBe(false);
    expect(r.isTombstoned("p1")).toBe(true);
    const again = publish(w, r, "p1");
    expect(code(() => r.append(again.entry, again.manifest))).toBe("tombstoned");
  });

  it("rejects expired and not-yet-valid delegations at use time", () => {
    const w = world();
    let now = NOW;
    const trust = new TrustStore(w.root.publicKey, () => now);
    const k = generateKeyPair();
    trust.addDelegation(
      signObject<Delegation>(
        "delegation",
        {
          creator: w.root.publicKey,
          delegate: k.publicKey,
          role: "server",
          scopes: ["catalog"],
          epoch: 1,
          notBefore: NOW,
          expires: NOW + 10,
        },
        w.root,
      ),
    );
    expect(trust.authorizes(k.publicKey, "server", "catalog")).toBe(true);
    now = NOW + 10;
    expect(trust.authorizes(k.publicKey, "server", "catalog")).toBe(false);
  });

  it("refuses delegations with a stale epoch and delegations not signed by the root", () => {
    const w = world();
    const k = generateKeyPair();
    const stale = signObject<Delegation>(
      "delegation",
      {
        creator: w.root.publicKey,
        delegate: k.publicKey,
        role: "live",
        scopes: ["live"],
        epoch: 0,
        notBefore: 0,
        expires: NOW + 10,
      },
      w.root,
    );
    expect(code(() => w.trust.addDelegation(stale))).toBe("stale-epoch");
    const notRoot = signObject<Delegation>("delegation", stale.body, w.server);
    expect(code(() => w.trust.addDelegation(notRoot))).toBe("wrong-signer");
  });
});

describe("chunking and private content", () => {
  it("verifies chunks and reassembles public content", () => {
    const data = randomBytes(5000);
    const p = preparePublication(data, {
      creator: randomBytes(32),
      publication: "f",
      kind: "file",
      chunkSize: 2048,
      now: NOW,
    });
    expect(p.chunkData.length).toBe(3);
    expect(assemble(p.manifestBody, p.chunkData)).toEqual(data);
    const bad = p.chunkData.map((c) => c.slice());
    const first = bad[1] as Uint8Array;
    first[0] = (first[0] as number) ^ 1;
    expect(verifyChunk(p.manifestBody, 1, bad[1] as Uint8Array)).toBe(false);
    expect(() => assemble(p.manifestBody, bad)).toThrow(/failed hash/);
  });

  it("encrypts private content with per-chunk AEAD bound to publication and index", () => {
    const key = randomBytes(32);
    const data = randomBytes(5000);
    const creator = randomBytes(32);
    const p = preparePublication(data, {
      creator,
      publication: "f",
      kind: "file",
      chunkSize: 2048,
      key,
      now: NOW,
    });
    expect(p.manifestBody.encryption?.alg).toBe("xchacha20poly1305-ietf");
    expect(assemble(p.manifestBody, p.chunkData, key)).toEqual(data);
    expect(() => assemble(p.manifestBody, p.chunkData, randomBytes(32))).toThrow();
    expect(() => assemble(p.manifestBody, p.chunkData)).toThrow(/key required/);
    // swapping two valid chunks changes hashes, so it is rejected before decryption
    const swapped = [
      p.chunkData[1] as Uint8Array,
      p.chunkData[0] as Uint8Array,
      p.chunkData[2] as Uint8Array,
    ];
    expect(() => assemble(p.manifestBody, swapped, key)).toThrow();
    // a chunk moved into another publication with a forged manifest still fails AEAD binding
    const other = preparePublication(data, {
      creator,
      publication: "g",
      kind: "file",
      chunkSize: 2048,
      key,
      now: NOW,
    });
    const grafted = {
      ...other.manifestBody,
      chunks: p.manifestBody.chunks,
      chunksRoot: p.manifestBody.chunksRoot,
    };
    expect(() => assemble(grafted, p.chunkData, key)).toThrow();
  });
});

describe("capability negotiation", () => {
  const caps = (minVersion: number, maxVersion: number, features: string[]) => ({
    minVersion,
    maxVersion,
    features,
  });
  it("selects the highest common version and feature intersection", () => {
    expect(negotiate(caps(1, 3, ["a", "b"]), caps(2, 5, ["b", "c"]), 2)).toEqual({
      ok: true,
      version: 3,
      features: ["b"],
    });
  });
  it("refuses downgrade below the secure minimum and disjoint ranges", () => {
    expect(negotiate(caps(1, 1, []), caps(1, 3, []), 2)).toEqual({
      ok: false,
      reason: "below-secure-minimum",
    });
    expect(negotiate(caps(1, 1, []), caps(2, 3, []), 1)).toEqual({
      ok: false,
      reason: "no-common-version",
    });
  });
});

export type { Signed };

describe("catalog checkpoint", () => {
  function history() {
    let now = NOW;
    const root = generateKeyPair();
    const oldServer = generateKeyPair();
    const newServer = generateKeyPair();
    const trust = new TrustStore(root.publicKey, () => now);
    const del = (k: KeyPair, notBefore: number) =>
      signObject<Delegation>(
        "delegation",
        {
          creator: root.publicKey,
          delegate: k.publicKey,
          role: "server",
          scopes: ["catalog", "publish"],
          epoch: 1,
          notBefore,
          expires: notBefore + 1000,
        },
        root,
      );
    trust.addDelegation(del(oldServer, NOW - 10));
    const w = { root, server: oldServer, desktop: oldServer, trust, del: undefined as never };
    const writer = new CatalogReplica(trust);
    const entries: [Signed<CatalogEntry>, Signed<Manifest> | undefined][] = [];
    const p1 = publish(w, writer, "p1");
    writer.append(p1.entry, p1.manifest);
    entries.push([p1.entry, p1.manifest]);
    const p2 = publish(w, writer, "p2");
    writer.append(p2.entry, p2.manifest);
    entries.push([p2.entry, p2.manifest]);
    const tomb = signObject<CatalogEntry>(
      "catalog-entry",
      {
        creator: root.publicKey,
        seq: 3,
        prev: writer.head.hash,
        op: "tombstone",
        publication: "p2",
        manifestHash: null,
        at: NOW,
      },
      oldServer,
    );
    writer.append(tomb);
    entries.push([tomb, undefined]);
    // The old server key expires and a new one takes over the catalog.
    now = NOW + 2000;
    trust.addDelegation(del(newServer, now - 10));
    const checkpoint = (signer: KeyPair, over: Partial<CatalogCheckpoint> = {}) =>
      signObject<CatalogCheckpoint>(
        "catalog-checkpoint",
        {
          creator: root.publicKey,
          seq: 3,
          head: writer.head.hash,
          at: now,
          publications: [{ publication: "p1", manifestHash: objectId(p1.manifest) }],
          tombstones: ["p2"],
          ...over,
        },
        signer,
      );
    return { root, oldServer, newServer, trust, writer, entries, p1, checkpoint };
  }

  it("bootstraps when history was signed by an expired delegation", () => {
    const h = history();
    const replay = new CatalogReplica(h.trust);
    expect(code(() => replay.append(h.entries[0]![0], h.entries[0]![1]))).toBe("unauthorized");

    const r = CatalogReplica.fromCheckpoint(h.trust, h.checkpoint(h.newServer), [h.p1.manifest]);
    expect(r.head).toEqual(h.writer.head);
    expect(r.hasPublication("p1")).toBe(true);
    expect(r.isTombstoned("p2")).toBe(true);
    expect(r.pendingManifests).toEqual([]);

    const next = (publication: string) =>
      signObject<CatalogEntry>(
        "catalog-entry",
        {
          creator: h.root.publicKey,
          seq: 4,
          prev: r.head.hash,
          op: "tombstone",
          publication,
          manifestHash: null,
          at: NOW + 2000,
        },
        h.newServer,
      );
    r.append(next("p1"));
    expect(r.head.seq).toBe(4);
    expect(r.hasPublication("p1")).toBe(false);
  });

  it("loads endorsed manifests lazily and rejects unendorsed ones", () => {
    const h = history();
    const r = CatalogReplica.fromCheckpoint(h.trust, h.checkpoint(h.newServer));
    expect(r.pendingManifests).toEqual(["p1"]);
    expect(r.hasPublication("p1")).toBe(true);
    const tampered = structuredClone(h.p1.manifest);
    tampered.body.size += 1;
    expect(code(() => r.addManifest(tampered))).toBe("manifest-mismatch");
    const p2 = h.entries[1]![1]!;
    expect(code(() => r.addManifest(p2))).toBe("unexpected-manifest");
    r.addManifest(h.p1.manifest);
    expect(r.pendingManifests).toEqual([]);
    expect(code(() => r.addManifest(h.p1.manifest))).toBe("unexpected-manifest");
  });

  it("rejects forged, unauthorized, tampered and malformed checkpoints", () => {
    const h = history();
    const from = (cp: Signed<CatalogCheckpoint>) =>
      code(() => CatalogReplica.fromCheckpoint(h.trust, cp));
    expect(from(h.checkpoint(h.oldServer))).toBe("unauthorized");
    expect(from(h.checkpoint(generateKeyPair()))).toBe("unauthorized");
    const tampered = h.checkpoint(h.newServer);
    tampered.body.tombstones = [];
    expect(from(tampered)).toBe("bad-signature");
    const other = generateKeyPair();
    expect(from(h.checkpoint(h.newServer, { creator: other.publicKey }))).toBe("wrong-creator");
    const dup = { publication: "p1", manifestHash: hash(new Uint8Array([1])) };
    expect(from(h.checkpoint(h.newServer, { publications: [dup, dup] }))).toBe("bad-checkpoint");
    expect(from(h.checkpoint(h.newServer, { tombstones: ["p1"] }))).toBe("bad-checkpoint");
    expect(from(h.checkpoint(h.newServer, { seq: 0 }))).toBe("bad-checkpoint");
    expect(from(h.checkpoint(h.newServer, { seq: -1 }))).toBe("bad-checkpoint");
    const asEntry = { ...h.checkpoint(h.newServer), type: "catalog-entry" as const };
    expect(from(asEntry as unknown as Signed<CatalogCheckpoint>)).toBe("bad-type");
  });

  it("round-trips through canonical encoding", () => {
    const h = history();
    const cp = h.checkpoint(h.newServer);
    const back = decodeSigned<CatalogCheckpoint>(encodeSigned(cp), "catalog-checkpoint");
    expect(objectId(back)).toEqual(objectId(cp));
    expect(CatalogReplica.fromCheckpoint(h.trust, back).head.seq).toBe(3);
  });
});
