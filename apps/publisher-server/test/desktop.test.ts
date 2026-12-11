import { access, readdir } from "node:fs/promises";
import { createServer as createHttpServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toHex } from "@teamshare/crypto";
import { HyperDHT, connectChunkClient, createDht, serveChunks } from "@teamshare/native-network";
import { decodeSigned, type Manifest } from "@teamshare/protocol";
import { ChunkStore } from "@teamshare/storage";
import {
  DesktopPublisher,
  FileCredentialStore,
  profileDir,
  signAgentClaim,
  type JobSpec,
} from "@teamshare/publisher-core";
import {
  createTestnet,
  haveTools,
  makeCreator,
  makeVideo,
  removeDir,
  scratch,
  tools,
  waitFor,
  type Testnet,
} from "../../../packages/publisher-core/test/fixtures.js";
import { cmsFixture, publisherClaims, startServer, testDir, type TestServer } from "./helpers.js";

/**
 * A pass-through HTTP proxy in front of the Publisher Server, so a server outage can be injected
 * deterministically in the middle of a desktop upload (after N chunk PUTs).
 */
class OutageProxy {
  target = "";
  down = false;
  chunkPuts = 0;
  failAfterPuts = Infinity;
  onOutage: (() => void) | null = null;
  readonly http: Server;

  constructor() {
    this.http = createHttpServer((req, res) => {
      const isChunk = req.method === "PUT" && /\/chunks\/\d+$/.test(req.url ?? "");
      if (this.down || (isChunk && this.chunkPuts >= this.failAfterPuts)) {
        if (!this.down) {
          this.down = true;
          this.onOutage?.();
        }
        req.socket.destroy();
        return;
      }
      if (isChunk) this.chunkPuts++;
      const up = request(
        new URL(req.url ?? "/", this.target),
        { method: req.method, headers: req.headers },
        (r) => {
          res.writeHead(r.statusCode ?? 502, r.headers);
          r.pipe(res);
        },
      );
      up.on("error", () => req.socket.destroy());
      req.pipe(up);
    });
  }

  async listen(): Promise<string> {
    await new Promise<void>((r) => this.http.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(this.http.address() as AddressInfo).port}`;
  }

  close(): Promise<void> {
    return new Promise((r) => {
      this.http.close(() => r());
      this.http.closeAllConnections();
    });
  }
}

let dir: string;
let testnet: Testnet | undefined;
const dhts: HyperDHT[] = [];
const closers: (() => Promise<void>)[] = [];

beforeAll(async () => {
  dir = await scratch(testDir, "desktop");
  if (haveTools) testnet = await createTestnet(4);
});
afterAll(async () => {
  for (const c of closers.reverse()) await c().catch(() => undefined);
  for (const d of dhts) await d.destroy().catch(() => undefined);
  await testnet?.destroy();
  await removeDir(dir);
});

const dht = (kp?: { publicKey: Uint8Array; secretKey: Uint8Array }): HyperDHT => {
  const d = createDht({ name: "teamshare-test", bootstrap: (testnet as Testnet).bootstrap }, kp);
  dhts.push(d);
  return d;
};

describe.runIf(haveTools)(
  "desktop publisher end-to-end (real HTTP, FFmpeg, HyperDHT testnet)",
  () => {
    it("prepares offline, survives a server outage mid-upload, seeds Agents first and cleans up only after verified replicas", async () => {
      const creator = makeCreator();
      const cms = await cmsFixture();
      const source = join(dir, "source.mp4");
      await makeVideo(source, 3);

      const proxy = new OutageProxy();
      const serverUrl = await proxy.listen();
      closers.push(() => proxy.close());

      // ---- desktop profile with a CMS credential (the PKCE login itself is tested in core)
      const baseDir = join(dir, "desktop");
      const creds = new FileCredentialStore(profileDir(baseDir, "creator-a"));
      const desktop = await DesktopPublisher.open({
        baseDir,
        profile: "creator-a",
        creator: creator.root.publicKey,
        serverUrl,
        credentials: creds,
        signer: creator.desktop,
        tools,
        chunkSize: 16 * 1024,
        retryDelaySeconds: 1,
        cleanup: { mode: "after-verified", minVerifiedReplicas: 1, maxVerificationAgeSeconds: 600 },
      });
      closers.push(() => desktop.close());
      await creds.save({
        accessToken: await cms.token(publisherClaims),
        tokenType: "Bearer",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        refreshToken: null,
      });

      const spec: JobSpec = {
        kind: "vod",
        source,
        sourceName: "source.mp4",
        title: "Desktop upload",
        private: false,
        release: "immediate",
        publishAt: null,
        access: {},
        maxRenditions: 1,
        segmentSeconds: 1,
      };
      // ---- offline preparation: the server is unreachable (proxy has no target yet)
      proxy.down = true;
      const job = desktop.add(spec);
      desktop.start();
      await waitFor(
        () => desktop.queue.get(job.id)?.status === "waiting",
        40_000,
        "prepared job waiting for the server",
      );
      const prepared = desktop.queue.get(job.id);
      expect(prepared?.state.manifestHash).toBeTruthy();
      expect(prepared?.state.catalogSeq).toBeUndefined();
      const total = prepared?.state.totalChunks as number;
      expect(total).toBeGreaterThan(6);

      // ---- server comes up; it goes down again after 3 chunk uploads (outage + restart)
      const serverDir = join(dir, "server");
      const now = { t: Math.floor(Date.now() / 1000) };
      const serverKeyPair = HyperDHT.keyPair();
      const serverDht = dht(serverKeyPair);
      const shared = { creator, cms, now };
      const opts = { dht: serverDht, dhtKeyPair: serverKeyPair };
      let t: TestServer = await startServer(serverDir, opts, shared);
      let restarted: Promise<void> | null = null;
      proxy.failAfterPuts = 3;
      proxy.onOutage = () => {
        restarted = (async () => {
          await t.server.close();
          t = await startServer(serverDir, opts, shared);
          proxy.target = t.server.url;
          proxy.failAfterPuts = Infinity;
          const before = proxy.chunkPuts;
          proxy.chunkPuts = 0;
          expect(before).toBe(3);
          proxy.down = false;
        })();
      };
      closers.push(async () => {
        await restarted;
        await t.server.close();
      });
      proxy.target = t.server.url;
      proxy.down = false;
      desktop.runner.kick();

      await waitFor(() => restarted !== null, 30_000, "outage injected");
      await restarted;
      await waitFor(() => desktop.queue.get(job.id)?.status === "done", 40_000, "desktop job done");
      // Resumed: only the chunks the server did not already hold were uploaded after restart.
      expect(proxy.chunkPuts).toBe(total - 3);
      const pub = desktop.queue.get(job.id)?.state.publication as string;
      const rec = t.server.catalog.record(pub);
      expect(rec).toMatchObject({ origin: "desktop", status: "active" });
      const status = await t.server.publicationStatus(pub);
      expect(status?.serverCopy.complete).toBe(true);

      // ---- cleanup is refused without verified swarm replicas (server copy alone is not enough)
      expect(await desktop.cleanup(job.id)).toEqual({
        allowed: false,
        reasons: ["insufficient-replicas"],
      });

      // ---- desktop-first seeding: an Agent fetches the chunks from the desktop over HyperDHT
      const desktopKeyPair = HyperDHT.keyPair();
      const seeder = await desktop.startSeeding(dht(desktopKeyPair), desktopKeyPair);
      const manifest = decodeSigned<Manifest>(
        new Uint8Array(await (await fetch(`${t.server.url}/api/manifests/${pub}`)).arrayBuffer()),
        "manifest",
      ).body;
      const agentKeyPair = HyperDHT.keyPair();
      const agentDht = dht(agentKeyPair);
      const agentStore = await ChunkStore.open(join(dir, "agent-chunks"), 1 << 30);
      closers.push(async () => agentStore.close());
      const creatorHex = toHex(creator.root.publicKey);
      const client = await connectChunkClient(agentDht, desktopKeyPair.publicKey, 20_000);
      for (const c of manifest.chunks) {
        const bytes = await client.fetch(c);
        expect(bytes).not.toBeNull();
        await agentStore.put(creatorHex, pub, bytes as Uint8Array);
      }
      client.close();
      expect(seeder.stats.requests).toBeGreaterThanOrEqual(manifest.chunks.length);

      // The Agent serves its replica and claims it; the server verifies it over HyperDHT itself.
      const served = await serveChunks(agentDht, agentKeyPair, {
        get: (id) => agentStore.get(creatorHex, pub, id),
      });
      closers.push(() => served.close());
      const claim = signAgentClaim(
        {
          agentKey: toHex(agentKeyPair.publicKey),
          creator: creatorHex,
          publications: [pub],
          ts: now.t,
        },
        agentKeyPair.secretKey,
      );
      const post = (body: unknown) =>
        fetch(`${t.server.url}/api/agents/inventory`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
      const r = await post(claim);
      expect(r.status).toBe(202);
      expect((await post(claim)).status).toBe(400); // replayed claim
      expect((await post({ ...claim, ts: now.t + 1 })).status).toBe(400); // forged signature
      const fresh = signAgentClaim(
        { agentKey: claim.agentKey, creator: creatorHex, publications: [pub], ts: now.t + 2 },
        agentKeyPair.secretKey,
      );
      expect((await post(fresh)).status).toBe(429); // one claim per agent per 5 s
      await t.server.flushVerifications();
      expect((await t.server.publicationStatus(pub))?.verifiedReplicas).toBe(1);

      // ---- now cleanup is allowed: local encoded chunks go, the source file stays
      expect(await desktop.cleanup(job.id)).toEqual({ allowed: true, reasons: [] });
      expect(desktop.store.has(creatorHex, pub, toHex(manifest.chunks[0] as Uint8Array))).toBe(
        false,
      );
      await access(source);
      expect(await readdir(dir)).toContain("source.mp4");
    });
  },
);
