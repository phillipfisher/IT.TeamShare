import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fromHex, randomBytes, toHex } from "@teamshare/crypto";
import {
  decodeSigned,
  decryptChunk,
  type CatalogCheckpoint,
  type CatalogEntry,
  type Manifest,
} from "@teamshare/protocol";
import { decodeAssignment } from "@teamshare/replication";
import {
  HANDOFF_SIGNATURE_HEADER,
  HANDOFF_TIMESTAMP_HEADER,
  HttpHandoffNotifier,
  verifyHandoff,
  type HandoffPayload,
} from "@teamshare/publisher-core";
import {
  haveTools,
  makeVideo,
  removeDir,
  scratch,
  waitFor,
} from "../../../packages/publisher-core/test/fixtures.js";
import {
  abortedPut,
  adminClaims,
  publisherClaims,
  startServer,
  testDir,
  viewerClaims,
  type TestServer,
} from "./helpers.js";

interface JobJson {
  id: string;
  status: string;
  error: string | null;
  state: { publication: string | null; catalogSeq: number | null };
  handoff: HandoffPayload;
}

let dir: string;
let t: TestServer;
let base: string;
let video: Buffer;
const handoffs: { body: string; headers: IncomingMessage["headers"] }[] = [];
const handoffSecret = randomBytes(32);
const receiver = createServer((req, res) => {
  let body = "";
  req.on("data", (c: Buffer) => (body += c.toString()));
  req.on("end", () => {
    handoffs.push({ body, headers: req.headers });
    res.writeHead(204).end();
  });
});

beforeAll(async () => {
  dir = await scratch(testDir, "publish");
  if (!haveTools) return;
  await makeVideo(join(dir, "src.mp4"), 3);
  video = await readFile(join(dir, "src.mp4"));
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", r));
  const port = (receiver.address() as AddressInfo).port;
  t = await startServer(join(dir, "server"), {
    handoff: new HttpHandoffNotifier(`http://127.0.0.1:${port}/teamshare-handoff`, handoffSecret),
  });
  base = t.server.url;
});
afterAll(async () => {
  await t?.server.close();
  receiver.close();
  await removeDir(dir);
});

const auth = (tok: string, extra: Record<string, string> = {}) => ({
  authorization: `Bearer ${tok}`,
  "content-type": "application/json",
  ...extra,
});

describe.runIf(haveTools)("server publishing (real HTTP + FFmpeg)", () => {
  let pub = "";
  let publishAt = 0;

  it("resumes an interrupted upload and publishes a private, scheduled VOD", async () => {
    const tok = await t.cms.token(publisherClaims);
    const up = (await (
      await fetch(`${base}/api/uploads`, {
        method: "POST",
        headers: auth(tok),
        body: JSON.stringify({ name: "My clip.mp4", size: video.length }),
      })
    ).json()) as { id: string };
    const url = `${base}/api/uploads/${up.id}`;
    const half = Math.floor(video.length / 2);
    await abortedPut(`${url}?offset=0`, { authorization: `Bearer ${tok}` }, video, half);

    let offset = -1;
    await waitFor(
      async () => {
        const s = (await (await fetch(url, { headers: auth(tok) })).json()) as { offset: number };
        const stable = s.offset === offset && s.offset > 0;
        offset = s.offset;
        return stable;
      },
      10_000,
      "partial upload persisted",
    );
    expect(offset).toBeLessThan(video.length);

    // A wrong offset is refused; the right one resumes.
    const bad = await fetch(`${url}?offset=${offset + 1}`, {
      method: "PUT",
      headers: { authorization: `Bearer ${tok}` },
      body: new Uint8Array(video.subarray(offset + 1)),
    });
    expect(bad.status).toBe(409);
    const done = await fetch(`${url}?offset=${offset}`, {
      method: "PUT",
      headers: { authorization: `Bearer ${tok}` },
      body: new Uint8Array(video.subarray(offset)),
    });
    expect(done.status).toBe(200);
    expect(await done.json()).toMatchObject({ complete: true, offset: video.length });

    publishAt = t.now() + 3600;
    const created = await fetch(`${base}/api/jobs`, {
      method: "POST",
      headers: auth(tok, { "idempotency-key": "cms-42" }),
      body: JSON.stringify({
        source: { uploadId: up.id },
        kind: "vod",
        title: "Members premiere",
        private: true,
        release: "scheduled",
        publishAt,
        access: { minSubscriptionLevel: 2 },
        maxRenditions: 1,
        segmentSeconds: 1,
        targetBytes: 500_000,
        externalRef: "cms:42",
      }),
    });
    expect(created.status).toBe(201);
    const job = (await created.json()) as JobJson;
    const jobUrl = `${base}/api/jobs/${job.id}`;
    let j = job;
    await waitFor(
      async () => {
        j = (await (await fetch(jobUrl, { headers: auth(tok) })).json()) as JobJson;
        if (j.status === "failed") throw new Error(j.error ?? "failed");
        return j.status === "done";
      },
      50_000,
      "job done",
    );
    pub = j.state.publication as string;
    expect(j.handoff).toMatchObject({ status: "done", externalRef: "cms:42", publication: pub });

    // Upload copy removed after a successful job; the job is idempotent per key.
    expect((await fetch(url, { headers: auth(tok) })).status).toBe(404);
    const again = await fetch(`${base}/api/jobs`, {
      method: "POST",
      headers: auth(tok, { "idempotency-key": "cms-42" }),
      body: JSON.stringify({ source: { uploadId: up.id }, kind: "vod" }),
    });
    expect(again.status).toBe(200);
    expect(((await again.json()) as JobJson).id).toBe(job.id);
    const reused = await fetch(`${base}/api/jobs`, {
      method: "POST",
      headers: auth(tok, { "idempotency-key": "cms-42" }),
      body: JSON.stringify({ source: { uploadId: "other-upload" }, kind: "vod" }),
    });
    expect(reused.status).toBe(409);

    // The CMS handoff callback was signed and carries the metadata return.
    await waitFor(() => handoffs.length > 0, 5_000, "handoff");
    const h = handoffs[0] as (typeof handoffs)[0];
    const ts = Number(h.headers[HANDOFF_TIMESTAMP_HEADER]);
    expect(
      verifyHandoff(handoffSecret, ts, h.body, String(h.headers[HANDOFF_SIGNATURE_HEADER]), ts),
    ).toBe(true);
    expect(JSON.parse(h.body)).toMatchObject({
      publication: pub,
      private: true,
      release: "scheduled",
    });

    // Server-copy invariant holds for the committed publication.
    const st = (await (
      await fetch(`${base}/api/publications/${pub}/status`, { headers: auth(tok) })
    ).json()) as { serverCopy: { complete: boolean } };
    expect(st.serverCopy.complete).toBe(true);

    // Dashboard metrics and independent warnings; slider policy change by an admin.
    const dash = (await (await fetch(`${base}/api/dashboard`, { headers: auth(tok) })).json()) as {
      warnings: string[];
      publications: { publication: string; warnings: string[]; verifiedReplicas: number }[];
      settings: { minReplicas: number };
    };
    expect(dash.warnings).toContain("seeding-disabled");
    expect(dash.publications.find((x) => x.publication === pub)).toMatchObject({
      verifiedReplicas: 0,
      warnings: ["insufficient-replicas", "scheduled-release-not-ready"],
    });
    const admin = await t.cms.token(adminClaims);
    const put = await fetch(`${base}/api/policy`, {
      method: "PUT",
      headers: auth(admin),
      body: JSON.stringify({
        replication: { minReplicas: 5, maxExtraReplicas: 3, recentWindowDays: 7 },
      }),
    });
    expect(put.status).toBe(200);
    const badPolicy = await fetch(`${base}/api/policy`, {
      method: "PUT",
      headers: auth(admin),
      body: JSON.stringify({
        replication: { minReplicas: 0, maxExtraReplicas: 3, recentWindowDays: 7 },
      }),
    });
    expect(badPolicy.status).toBe(400);
    const a = decodeAssignment(
      new Uint8Array(await (await fetch(`${base}/api/assignments`)).arrayBuffer()),
    );
    expect(a.body.policies.find((x) => x.publication === pub)?.minReplicas).toBe(5);
  });

  it("shows pre-release metadata publicly but withholds the key until publishAt", async () => {
    const pubView = (await (await fetch(`${base}/api/publications/${pub}`)).json()) as {
      released: boolean;
      title: string;
    };
    expect(pubView).toMatchObject({ released: false, title: "Members premiere" });
    const manifest = await fetch(`${base}/api/manifests/${pub}`);
    expect(manifest.status).toBe(200);
    const m = decodeSigned<Manifest>(new Uint8Array(await manifest.arrayBuffer()), "manifest");
    expect(m.body.metadata["title"]).toBeUndefined();

    const viewer = await t.cms.token(viewerClaims);
    const keyReq = (tok: string | null, origin?: string) =>
      fetch(`${base}/api/keys/${pub}`, {
        method: "POST",
        headers: {
          ...(tok ? { authorization: `Bearer ${tok}` } : {}),
          ...(origin ? { origin } : {}),
        },
      });
    const early = await keyReq(viewer);
    expect(early.status).toBe(403);
    expect(await early.json()).toEqual({ error: "not-released" });
    // Publishers/admins don't get the key early either.
    expect((await keyReq(await t.cms.token(adminClaims))).status).toBe(403);

    t.setNow(publishAt + 1);
    await t.server.tick();
    expect(
      ((await (await fetch(`${base}/api/publications/${pub}`)).json()) as { released: boolean })
        .released,
    ).toBe(true);

    expect((await keyReq(null)).status).toBe(401);
    expect(
      (await keyReq(await t.cms.token({ ...viewerClaims, SubscriptionLevel: 1 }))).status,
    ).toBe(403);
    expect((await keyReq(viewer, "https://evil.example")).status).toBe(403);
    const ok = await keyReq(viewer, "https://site.example.test");
    expect(ok.status).toBe(200);
    expect(ok.headers.get("cache-control")).toMatch(/no-store/);
    expect(ok.headers.get("access-control-allow-origin")).toBe("https://site.example.test");
    const k = (await ok.json()) as { key: string; keyEpoch: number };
    expect(k.keyEpoch).toBe(0);

    // The released key decrypts the server's stored chunk 0.
    const creatorHex = toHex(t.creator.root.publicKey);
    const c0 = (await t.server.store.get(
      creatorHex,
      pub,
      toHex(m.body.chunks[0] as Uint8Array),
    )) as Uint8Array;
    expect(decryptChunk(m.body, 0, c0, fromHex(k.key)).length).toBeGreaterThan(0);
  });

  it("tombstones a publication: signed catalog op, manifest/key gone, Agents told to drop it", async () => {
    const pubTok = await t.cms.token(publisherClaims);
    const del = (tok: string) =>
      fetch(`${base}/api/publications/${pub}/tombstone`, { method: "POST", headers: auth(tok) });
    expect((await del(pubTok)).status).toBe(403);
    const admin = await t.cms.token(adminClaims);
    const r = await del(admin);
    expect(r.status).toBe(200);
    const { seq } = (await r.json()) as { seq: number };

    const cat = (await (await fetch(`${base}/api/catalog?since=0`)).json()) as {
      head: { seq: number };
      entries: { seq: number; entry: string }[];
    };
    expect(cat.head.seq).toBe(seq);
    const last = decodeSigned<CatalogEntry>(
      new Uint8Array(Buffer.from((cat.entries.at(-1) as { entry: string }).entry, "base64")),
      "catalog-entry",
    );
    expect(last.body).toMatchObject({ op: "tombstone", publication: pub, seq });
    const cpRes = await fetch(`${base}/api/catalog/checkpoint`);
    expect(cpRes.headers.get("content-type")).toContain("application/cbor");
    const cp = decodeSigned<CatalogCheckpoint>(
      new Uint8Array(await cpRes.arrayBuffer()),
      "catalog-checkpoint",
    );
    expect(cp.body.seq).toBe(seq);
    expect(cp.body.tombstones).toContain(pub);
    expect(cp.body.publications.map((x) => x.publication)).not.toContain(pub);
    expect((await fetch(`${base}/api/manifests/${pub}`)).status).toBe(404);
    expect((await fetch(`${base}/api/publications/${pub}`)).status).toBe(404);
    const viewer = await t.cms.token(viewerClaims);
    expect(
      (await fetch(`${base}/api/keys/${pub}`, { method: "POST", headers: auth(viewer) })).status,
    ).toBe(404);
    const a = decodeAssignment(
      new Uint8Array(await (await fetch(`${base}/api/assignments`)).arrayBuffer()),
    );
    expect(a.body.tombstones).toContain(pub);
    expect(a.body.policies.map((p) => p.publication)).not.toContain(pub);
    expect((await del(admin)).status).toBe(409);
  });
});
