import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomBytes, toHex } from "@teamshare/crypto";
import {
  CatalogReplica,
  ZERO_HASH,
  decodeSigned,
  encodeSigned,
  objectId,
  preparePackage,
  signObject,
  type CatalogEntry,
  type Manifest,
} from "@teamshare/protocol";
import { AssignmentBook } from "@teamshare/replication";
import { ChunkStore } from "@teamshare/storage";
import {
  AssignmentIssuer,
  CatalogWriter,
  ConflictError,
  DEFAULT_CLEANUP_POLICY,
  FileCredentialStore,
  InputError,
  JobQueue,
  KeyStore,
  assertNotSource,
  assessReadiness,
  checkRelativePath,
  checkUploadName,
  decideKeyRelease,
  evaluateCleanup,
  isReleased,
  parseKek,
  pkceLogin,
  publicView,
  rejectPlaylistInput,
  resolveImportPath,
  signHandoff,
  verifyHandoff,
  verifyServerCopy,
  type PublicationMeta,
  type PublicationStatus,
} from "../src/index.js";
import { makeCreator, removeDir, scratch } from "./fixtures.js";

const testDir = dirname(fileURLToPath(import.meta.url));
let dir: string;
beforeAll(async () => {
  dir = await scratch(testDir, "core");
});
afterAll(() => removeDir(dir));

const meta = (over: Partial<PublicationMeta> = {}): PublicationMeta => ({
  title: "t",
  release: "immediate",
  publishAt: null,
  access: {},
  origin: "server",
  ...over,
});

function manifestBytes(c: ReturnType<typeof makeCreator>, pub: string, key?: Uint8Array) {
  const data = randomBytes(5000);
  const p = preparePackage(
    [{ path: "a.bin", contentType: "application/octet-stream", bytes: data }],
    {
      creator: c.root.publicKey,
      publication: pub,
      kind: "file",
      metadata: {},
      chunkSize: 2048,
      now: 1,
      ...(key ? { key, keyEpoch: 0 } : {}),
    },
  );
  return { bytes: encodeSigned(signObject("manifest", p.manifestBody, c.server)), p };
}

describe("path traversal guards", () => {
  it("rejects parent, absolute, UNC, encoded, backslash and device paths", () => {
    for (const bad of [
      "..",
      "../x.mp4",
      "a/../../x.mp4",
      "/etc/passwd",
      "C:/Windows/win.ini",
      "C:\\Windows\\win.ini",
      "\\\\server\\share\\x.mp4",
      "//server/share/x.mp4",
      "%2e%2e/x.mp4",
      "..%2fx.mp4",
      "a\\..\\x",
      "a/./b",
      "a//b",
      "x.mp4:stream",
      "con.mp4",
      "a\u0000b",
      "",
    ])
      expect(() => checkRelativePath(bad), bad).toThrow(InputError);
    expect(checkRelativePath("show/ep1.mp4")).toEqual(["show", "ep1.mp4"]);
    for (const bad of ["../evil.mp4", "a/b.mp4", "C:\\x.mp4", "%2e%2e", ".hidden", "nul"])
      expect(() => checkUploadName(bad), bad).toThrow(InputError);
    expect(checkUploadName("My video 1.mp4")).toBe("My video 1.mp4");
  });

  it("resolves only regular files inside the import root", async () => {
    const root = join(dir, "import");
    await mkdir(join(root, "sub"), { recursive: true });
    await writeFile(join(root, "sub", "ok.mp4"), "x");
    await writeFile(join(dir, "secret.txt"), "s");
    expect(await resolveImportPath(root, "sub/ok.mp4")).toMatch(/ok\.mp4$/);
    await expect(resolveImportPath(root, "../secret.txt")).rejects.toThrow(InputError);
    await expect(resolveImportPath(root, "sub")).rejects.toThrow(InputError);
    await expect(resolveImportPath(root, "missing.mp4")).rejects.toThrow(InputError);
  });

  it("refuses playlist-like media inputs (FFmpeg LFI/SSRF)", async () => {
    const p = join(dir, "evil.mp4");
    for (const body of ["#EXTM3U\n#EXTINF:1,\nfile:///etc/passwd\n", "ffconcat version 1.0\n"]) {
      await writeFile(p, body);
      await expect(rejectPlaylistInput(p)).rejects.toThrow(InputError);
    }
    await writeFile(p, Buffer.from([0, 0, 0, 0x20, 0x66, 0x74, 0x79, 0x70]));
    await expect(rejectPlaylistInput(p)).resolves.toBeUndefined();
  });
});

describe("authoritative single-writer catalog", () => {
  it("publishes with a monotonic signed chain, tombstones, and refuses a second writer", async () => {
    const c = makeCreator();
    const cdir = join(dir, "catalog1");
    const w = await CatalogWriter.open(cdir, c.trust(), c.server);
    await expect(CatalogWriter.open(cdir, c.trust(), c.server)).rejects.toThrow(ConflictError);
    const a = manifestBytes(c, "pubA");
    const b = manifestBytes(c, "pubB");
    const ra = w.publish(a.bytes, meta());
    const rb = w.publish(b.bytes, meta({ release: "scheduled", publishAt: 2_000_000_000 }));
    expect([ra.committedSeq, rb.committedSeq]).toEqual([1, 2]);
    expect(() => w.publish(a.bytes, meta())).toThrow(ConflictError);
    const ts = w.tombstone("pubA");
    expect(ts.body.op).toBe("tombstone");
    expect(ts.body.seq).toBe(3);
    expect(w.manifestBytes("pubA")).toBeUndefined();
    expect(w.record("pubA")?.status).toBe("tombstoned");
    expect(() => w.publish(a.bytes, meta())).toThrow(ConflictError);

    // A replica (viewer/agent side) accepts the chain the writer produced.
    const replica = new CatalogReplica(c.trust());
    const entries = w.entries(0).map((e) => decodeSigned<CatalogEntry>(e.bytes, "catalog-entry"));
    expect(entries[0]?.body.prev).toEqual(ZERO_HASH);
    const mans = [a.bytes, b.bytes].map((x) => decodeSigned<Manifest>(x, "manifest"));
    entries.forEach((e, i) => replica.append(e, mans[i]));
    expect(replica.isTombstoned("pubA")).toBe(true);
    expect(replica.hasPublication("pubB")).toBe(true);
    expect(toHex(objectId(entries[2] as (typeof entries)[0]))).toBe(toHex(w.head.hash));

    // A replica can also bootstrap from a signed checkpoint without replaying history.
    const cp = w.checkpoint();
    const fromCp = CatalogReplica.fromCheckpoint(c.trust(), cp);
    expect(fromCp.head).toEqual(w.head);
    expect(fromCp.isTombstoned("pubA")).toBe(true);
    expect(fromCp.pendingManifests).toEqual(["pubB"]);
    fromCp.addManifest(decodeSigned<Manifest>(b.bytes, "manifest"));
    expect(fromCp.pendingManifests).toEqual([]);
    await w.close();

    // Reopen verifies the chain and continues the sequence.
    const w2 = await CatalogWriter.open(cdir, c.trust(), c.server);
    expect(w2.head.seq).toBe(3);
    expect(w2.publish(manifestBytes(c, "pubC").bytes, meta()).committedSeq).toBe(4);
    await w2.close();
  });

  it("reclaims a stale lock left by a restart that reused the pid, but not a live writer's", async () => {
    const c = makeCreator();
    const cdir = join(dir, "catalog-lock");
    await mkdir(cdir, { recursive: true });
    // A crashed container restarts with the same pid: the leftover lock names this process.
    await writeFile(join(cdir, "catalog.lock"), JSON.stringify({ pid: process.pid, start: null }));
    const w = await CatalogWriter.open(cdir, c.trust(), c.server);
    await w.close();
    // A legacy plain-pid lock of another live process is still honoured.
    const other = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], {
      stdio: "ignore",
    });
    try {
      await writeFile(join(cdir, "catalog.lock"), String(other.pid));
      await expect(CatalogWriter.open(cdir, c.trust(), c.server)).rejects.toThrow(
        /locked by writer/,
      );
    } finally {
      other.kill();
    }
  });

  it("rejects manifests from another creator or an undelegated key, and non-writer keys", async () => {
    const c = makeCreator();
    const other = makeCreator();
    const w = await CatalogWriter.open(join(dir, "catalog2"), c.trust(), c.server);
    expect(() => w.publish(manifestBytes(other, "x").bytes, meta())).toThrow(InputError);
    await w.close();
    // The desktop key may publish manifests but may not write the catalog.
    await expect(CatalogWriter.open(join(dir, "catalog3"), c.trust(), c.desktop)).rejects.toThrow(
      /not delegated/,
    );
  });
});

describe("scheduled release and private key withholding", () => {
  it("withholds the key before publishAt and releases to entitled viewers after", async () => {
    const c = makeCreator();
    const w = await CatalogWriter.open(join(dir, "catalog4"), c.trust(), c.server);
    const keys = await KeyStore.open(join(dir, "keys4"), parseKek(toHex(randomBytes(32))));
    const k = keys.getOrCreate("priv");
    const { bytes } = manifestBytes(c, "priv", k.key);
    const at = 1_900_000_000;
    const rec = w.publish(
      bytes,
      meta({ release: "scheduled", publishAt: at, access: { minSubscriptionLevel: 2 } }),
    );
    const member = { roles: [], subscriptionLevel: 2 };
    const free = { roles: [], subscriptionLevel: 0 };
    expect(decideKeyRelease(rec, keys, member, at - 1)).toMatchObject({
      ok: false,
      status: 403,
      reason: "not-released",
    });
    // Withholding applies to publishers too.
    expect(decideKeyRelease(rec, keys, { roles: ["admin"], subscriptionLevel: 0 }, at - 1).ok).toBe(
      false,
    );
    expect(publicView(rec, at - 1)).toMatchObject({
      released: false,
      publishAt: at,
      private: true,
    });
    expect(decideKeyRelease(rec, keys, free, at)).toMatchObject({
      ok: false,
      reason: "not-entitled",
    });
    expect(decideKeyRelease(rec, keys, member, at)).toEqual({
      ok: true,
      key: toHex(k.key),
      keyEpoch: 0,
    });
    w.tombstone("priv");
    expect(decideKeyRelease(w.record("priv"), keys, member, at)).toMatchObject({ status: 404 });
    keys.close();
    await w.close();
  });

  it("readiness latches only with a server copy and enough verified replicas", () => {
    const rec = {
      ...meta({ release: "ready" }),
      publication: "p",
      kind: "vod" as const,
      private: false,
      keyEpoch: 0,
      manifestHash: "00",
      size: 1,
      chunkSize: 1,
      chunkCount: 1,
      createdAt: 0,
      committedSeq: 1,
      releasedAt: null,
      status: "active" as const,
      tombstonedAt: null,
    };
    expect(isReleased(rec, 10)).toBe(false);
    const r = assessReadiness(rec, {
      serverCopyComplete: false,
      verifiedReplicas: 1,
      minReplicas: 3,
      now: 10,
    });
    expect(r.ready).toBe(false);
    expect(r.warnings).toEqual(["server-copy-missing", "insufficient-replicas"]);
    expect(isReleased({ ...rec, releasedAt: 5 }, 10)).toBe(true);
  });
});

describe("server-copy invariant and desktop cleanup gate", () => {
  it("verifies every chunk of the server copy and detects missing ones", async () => {
    const c = makeCreator();
    const store = await ChunkStore.open(join(dir, "store5"), 1 << 30);
    const { p } = manifestBytes(c, "sc");
    const creator = toHex(c.root.publicKey);
    for (const ch of p.chunkData.slice(1)) await store.put(creator, "sc", ch);
    const bad = await verifyServerCopy(store, creator, p.manifestBody as Manifest, 1);
    expect(bad).toMatchObject({ complete: false, missing: [0] });
    await store.put(creator, "sc", p.chunkData[0] as Uint8Array);
    expect((await verifyServerCopy(store, creator, p.manifestBody as Manifest, 1)).complete).toBe(
      true,
    );
    store.close();
  });

  it("refuses cleanup without a fresh verified server copy and N replicas", () => {
    const ok: PublicationStatus = {
      publication: "p",
      committed: true,
      manifestHash: "h",
      serverCopy: { complete: true, verifiedAt: 1000, missing: 0 },
      verifiedReplicas: 2,
    };
    const pol = DEFAULT_CLEANUP_POLICY;
    expect(evaluateCleanup(ok, "h", pol, 1100)).toEqual({ allowed: true, reasons: [] });
    expect(evaluateCleanup(null, "h", pol, 1100).reasons).toEqual(["server-unreachable"]);
    expect(evaluateCleanup({ ...ok, verifiedReplicas: 1 }, "h", pol, 1100).reasons).toEqual([
      "insufficient-replicas",
    ]);
    expect(
      evaluateCleanup(
        { ...ok, serverCopy: { complete: false, verifiedAt: 1000, missing: 3 } },
        "h",
        pol,
        1100,
      ).reasons,
    ).toEqual(["server-copy-incomplete"]);
    expect(evaluateCleanup(ok, "h", pol, 1000 + pol.maxVerificationAgeSeconds + 1).reasons).toEqual(
      ["server-copy-verification-stale"],
    );
    expect(evaluateCleanup(ok, "other", pol, 1100).reasons).toEqual(["manifest-mismatch"]);
    expect(evaluateCleanup({ ...ok, committed: false }, "h", pol, 1100).allowed).toBe(false);
    expect(evaluateCleanup(ok, "h", { ...pol, mode: "never" }, 1100).allowed).toBe(false);
    expect(() => assertNotSource("/data/x", "/data/x/src.mp4")).toThrow();
    expect(() => assertNotSource("/data/work", "/videos/src.mp4")).not.toThrow();
  });
});

describe("signed replication assignments", () => {
  it("issues monotonic signed assignments that an Agent's AssignmentBook accepts", async () => {
    const c = makeCreator();
    const w = await CatalogWriter.open(join(dir, "catalog6"), c.trust(), c.server);
    w.publish(manifestBytes(c, "a1").bytes, meta());
    const iss = await AssignmentIssuer.open(join(dir, "assign6"), w, c.server);
    const s1 = await iss.current();
    expect(s1.body.policies.map((p) => p.publication)).toEqual(["a1"]);
    expect(s1.body.policies[0]!.chunkCount).toBeUndefined();
    // Two 3000-byte files at chunkSize 2048 hold 4 chunks, not ceil(6000 / 2048) = 3.
    const files = [0, 1].map((i) => ({
      path: `f${i}.bin`,
      contentType: "application/octet-stream",
      bytes: randomBytes(3000),
    }));
    const pkg = preparePackage(files, {
      creator: c.root.publicKey,
      publication: "a2",
      kind: "file",
      metadata: {},
      chunkSize: 2048,
      now: 1,
    });
    w.publish(encodeSigned(signObject("manifest", pkg.manifestBody, c.server)), meta());
    const multi = (await iss.current()).body.policies.find((p) => p.publication === "a2");
    expect(multi?.chunkCount).toBe(4);
    w.tombstone("a2");
    w.tombstone("a1");
    const s2 = await iss.current();
    expect(s2.body.seq).toBeGreaterThan(s1.body.seq);
    expect(s2.body.tombstones).toContain("a1");
    const book = new AssignmentBook();
    book.addCreator(c.trust());
    expect(book.accept(s2, Math.floor(Date.now() / 1000))).toBeTruthy();
    await w.close();
  });
});

describe("persistent job queue", () => {
  it("is idempotent per owner key and re-queues running jobs after a crash", async () => {
    const q = await JobQueue.open(join(dir, "jobs7"));
    const spec = {
      kind: "file" as const,
      source: "/x",
      sourceName: "x",
      title: "x",
      private: false,
      release: "immediate" as const,
      publishAt: null,
      access: {},
    };
    const a = q.create(spec, "u1", "k1");
    expect(q.create(spec, "u1", "k1").id).toBe(a.id);
    expect(() => q.create({ ...spec, title: "y" }, "u1", "k1")).toThrow(ConflictError);
    expect(q.create(spec, "u2", "k1").id).not.toBe(a.id);
    expect(q.claimNext()?.id).toBe(a.id);
    q.close();
    const q2 = await JobQueue.open(join(dir, "jobs7"));
    expect(q2.get(a.id)?.status).toBe("queued");
    q2.close();
  });
});

describe("CMS handoff signature", () => {
  it("verifies HMAC and freshness", () => {
    const secret = randomBytes(32);
    const sig = signHandoff(secret, 100, "{}");
    expect(verifyHandoff(secret, 100, "{}", sig, 150)).toBe(true);
    expect(verifyHandoff(secret, 100, "{ }", sig, 150)).toBe(false);
    expect(verifyHandoff(secret, 100, "{}", sig, 1000)).toBe(false);
  });
});

describe("desktop PKCE login (local fixture authorization server; CMS endpoint pending)", () => {
  it("performs S256 PKCE with state validation and stores the credential in the profile", async () => {
    const codes = new Map<string, string>();
    const as = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      if (u.pathname === "/authorize") {
        const code = toHex(randomBytes(8));
        codes.set(code, u.searchParams.get("code_challenge") ?? "");
        expect(u.searchParams.get("code_challenge_method")).toBe("S256");
        const back = new URL(u.searchParams.get("redirect_uri") ?? "");
        back.searchParams.set("code", code);
        back.searchParams.set("state", u.searchParams.get("state") ?? "");
        res.writeHead(302, { location: back.toString() }).end();
        return;
      }
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        const f = new URLSearchParams(body);
        const verifier = f.get("code_verifier") ?? "";
        const expected = codes.get(f.get("code") ?? "");
        const actual = createHash("sha256").update(verifier).digest("base64url");
        if (!expected || expected !== actual) {
          res.writeHead(400).end();
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok", token_type: "Bearer", expires_in: 60 }));
      });
    });
    await new Promise<void>((r) => as.listen(0, "127.0.0.1", r));
    const port = (as.address() as AddressInfo).port;
    try {
      const t = await pkceLogin(
        {
          authorizeUrl: `http://127.0.0.1:${port}/authorize`,
          tokenUrl: `http://127.0.0.1:${port}/token`,
          clientId: "teamshare-desktop",
        },
        async (url) => {
          // Simulates the system browser following the redirect to the loopback listener.
          const r1 = await fetch(url, { redirect: "manual" });
          await fetch(r1.headers.get("location") ?? "");
        },
      );
      expect(t.accessToken).toBe("tok");
      const store = new FileCredentialStore(join(dir, "profile"));
      await mkdir(join(dir, "profile"), { recursive: true });
      await store.save(t);
      expect((await store.load())?.accessToken).toBe("tok");

      // A forged callback with the wrong state is rejected.
      await expect(
        pkceLogin(
          {
            authorizeUrl: `http://127.0.0.1:${port}/authorize`,
            tokenUrl: `http://127.0.0.1:${port}/token`,
            clientId: "c",
          },
          async (url) => {
            const cb = new URL(new URL(url).searchParams.get("redirect_uri") ?? "");
            cb.searchParams.set("code", "x");
            cb.searchParams.set("state", "forged");
            await fetch(cb);
          },
        ),
      ).rejects.toThrow(/state/);
      await expect(
        pkceLogin(
          { authorizeUrl: "http://cms.example/a", tokenUrl: "http://cms.example/t", clientId: "c" },
          () => undefined,
        ),
      ).rejects.toThrow(/https/);
    } finally {
      as.close();
    }
  });
});
