import { access, readdir } from "node:fs/promises";
import { createServer as createHttpServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toHex } from "@teamshare/crypto";
import { HyperDHT, createDht } from "@teamshare/native-network";
import { decodeSigned, type Manifest } from "@teamshare/protocol";
import {
  DesktopPublisher,
  FileCredentialStore,
  profileDir,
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
import { startAgent, testConfig } from "../../agent/test/helpers.js";
import {
  adminClaims,
  cmsFixture,
  publisherClaims,
  startServer,
  testDir,
  type TestServer,
} from "./helpers.js";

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

      // ---- desktop-first seeding: a real Agent replicates from the desktop over the peer protocol
      const desktopKeyPair = HyperDHT.keyPair();
      const seeder = await desktop.startSeeding(dht(desktopKeyPair), desktopKeyPair, undefined, {
        refreshMs: 500,
      });
      const manifest = decodeSigned<Manifest>(
        new Uint8Array(await (await fetch(`${t.server.url}/api/manifests/${pub}`)).arrayBuffer()),
        "manifest",
      ).body;
      const creatorHex = toHex(creator.root.publicKey);
      const agent = await startAgent(
        testConfig(join(dir, "agent"), (testnet as Testnet).bootstrap),
      );
      closers.push(() => agent.stop());
      const admin = await cms.token(adminClaims);
      const block = (keys: string[]) =>
        fetch(`${t.server.url}/api/policy`, {
          method: "PUT",
          headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" },
          body: JSON.stringify({ membership: { mode: "open", allow: [], block: keys } }),
        });
      // The server refuses this Agent for now, so every chunk must come from the desktop (which
      // also relays the server's signed assignment and trust objects).
      expect((await block([agent.id])).status).toBe(200);
      await agent.ts.enroll({
        invitation: {
          v: 1,
          creator: creatorHex,
          name: "Creator A",
          publisherKey: toHex(desktopKeyPair.publicKey),
          delegations: creator.delegations.map(toHex),
        },
        storageBytes: "3 MiB",
        consent: true,
      });
      await waitFor(
        () =>
          manifest.chunks.every((c) => agent.ts.store.has(creatorHex, pub, toHex(c))) &&
          agent.ts.holdings.chunks(creatorHex, pub).size === manifest.chunks.length,
        60_000,
        "Agent replicated from the desktop",
      );
      expect(seeder.stats.requests).toBeGreaterThanOrEqual(manifest.chunks.length);
      expect(seeder.stats.bytesServed).toBeGreaterThan(0);

      // Once allowed, the Agent reports to the server, which verifies the replica over HyperDHT.
      expect((await block([])).status).toBe(200);
      await waitFor(
        async () => ((await t.server.publicationStatus(pub))?.verifiedReplicas ?? 0) >= 1,
        60_000,
        "server verified the Agent replica",
      );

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
