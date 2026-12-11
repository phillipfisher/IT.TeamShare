import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPair, hash, randomBytes, toHex, type KeyPair } from "@teamshare/crypto";
import { HyperDHT } from "@teamshare/native-network";
import {
  encodeSigned,
  objectId,
  preparePackage,
  preparePublication,
  signObject,
  type Delegation,
} from "@teamshare/protocol";
import { encodeAssignment, signAssignment, type PublicationPolicy } from "@teamshare/replication";
import { expect } from "vitest";
import {
  AgentDaemon,
  createLogger,
  defaultConfig,
  silentLogger,
  TeamShareModule,
  validateConfig,
  type AgentConfig,
  type Invitation,
  type TeamShareConfig,
} from "../src/index.js";

export type Bootstrap = { host: string; port: number }[];

interface DhtNode {
  fullyBootstrapped(): Promise<void>;
  address(): { port: number };
  destroy(): Promise<void>;
}
type DhtCtor = new (opts: Record<string, unknown>) => DhtNode;

/** Same topology as hyperdht/testnet.js (hyperdht is not a direct dependency of the Agent). */
export async function createTestnet(
  size = 4,
): Promise<{ bootstrap: Bootstrap; destroy(): Promise<void> }> {
  const Ctor = HyperDHT as unknown as DhtCtor;
  const nodes: DhtNode[] = [];
  const first = new Ctor({
    ephemeral: false,
    firewalled: false,
    bootstrap: [],
    port: 0,
    host: "127.0.0.1",
  });
  await first.fullyBootstrapped();
  nodes.push(first);
  const bootstrap = [{ host: "127.0.0.1", port: first.address().port }];
  while (nodes.length < size) {
    const n = new Ctor({ ephemeral: false, firewalled: false, bootstrap, host: "127.0.0.1" });
    await n.fullyBootstrapped();
    nodes.push(n);
  }
  return {
    bootstrap,
    async destroy() {
      for (let i = nodes.length - 1; i >= 0; i--) await nodes[i]?.destroy().catch(() => undefined);
    },
  };
}

const DATA_ROOT = fileURLToPath(new URL("./.data/", import.meta.url));

/** Per-test data directories live under apps/agent/test/.data (gitignored), never in /tmp. */
export async function dataDirs(): Promise<{
  make(name: string): string;
  cleanup(): Promise<void>;
}> {
  const root = join(DATA_ROOT, `${Date.now()}-${toHex(randomBytes(4))}`);
  await mkdir(root, { recursive: true });
  return {
    make: (name) => join(root, name),
    cleanup: () => rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }),
  };
}

export const nowSec = (): number => Math.floor(Date.now() / 1000);

export interface World {
  root: KeyPair;
  server: KeyPair;
  hex: string;
  delegations: Uint8Array[];
  assignment(policies: PublicationPolicy[], seq?: number, key?: KeyPair): Uint8Array;
}

export function creatorWorld(): World {
  const root = generateKeyPair();
  const server = generateKeyPair();
  const del = signObject<Delegation>(
    "delegation",
    {
      creator: root.publicKey,
      delegate: server.publicKey,
      role: "server",
      scopes: ["catalog", "publish", "assign"],
      epoch: 1,
      notBefore: 0,
      expires: nowSec() + 10_000_000,
    },
    root,
  );
  return {
    root,
    server,
    hex: toHex(root.publicKey),
    delegations: [encodeSigned(del)],
    assignment: (policies, seq = 1, key = server) =>
      encodeAssignment(
        signAssignment(
          {
            creator: root.publicKey,
            seq,
            issuedAt: nowSec() - 5,
            expires: nowSec() + 86_400,
            policies,
            tombstones: [],
          },
          key,
        ),
      ),
  };
}

export interface Publication {
  name: string;
  chunks: Uint8Array[];
  manifest: Uint8Array;
  policy: PublicationPolicy;
}

export function publication(
  w: World,
  name: string,
  size = 48 * 1024,
  chunkSize = 16 * 1024,
  over: Partial<PublicationPolicy> = {},
): Publication {
  const data = randomBytes(size);
  const { manifestBody, chunkData } = preparePublication(data, {
    creator: w.root.publicKey,
    publication: name,
    kind: "file",
    chunkSize,
    now: nowSec(),
  });
  const signed = signObject("manifest", manifestBody, w.server);
  return {
    name,
    chunks: chunkData,
    manifest: encodeSigned(signed),
    policy: {
      publication: name,
      kind: "file",
      manifestHash: objectId(signed),
      size,
      chunkSize,
      minReplicas: 2,
      maxExtraReplicas: 0,
      recentUntil: 0,
      priority: 0,
      ...over,
    },
  };
}

/** Multi-file package (each file chunked separately, as HLS output is). */
export function packagePublication(
  w: World,
  name: string,
  fileSizes = [20 * 1024, 5 * 1024, 17 * 1024],
  chunkSize = 16 * 1024,
): Publication {
  const files = fileSizes.map((n, i) => ({
    path: `f${i}.bin`,
    contentType: "application/octet-stream",
    bytes: randomBytes(n),
  }));
  const { manifestBody, chunkData } = preparePackage(files, {
    creator: w.root.publicKey,
    publication: name,
    kind: "vod",
    chunkSize,
    now: nowSec(),
  });
  const signed = signObject("manifest", manifestBody, w.server);
  return {
    name,
    chunks: chunkData,
    manifest: encodeSigned(signed),
    policy: {
      publication: name,
      kind: "vod",
      manifestHash: objectId(signed),
      size: manifestBody.size,
      chunkSize,
      chunkCount: chunkData.length,
      minReplicas: 2,
      maxExtraReplicas: 0,
      recentUntil: 0,
      priority: 0,
    },
  };
}

export function chunkSource(...pubs: Publication[]): { get(id: string): Uint8Array | null } {
  const m = new Map<string, Uint8Array>();
  for (const p of pubs) for (const c of p.chunks) m.set(toHex(hash(c)), c);
  return { get: (id) => m.get(id) ?? null };
}

export function invitation(w: World, publisherKey?: Uint8Array): Invitation {
  return {
    v: 1,
    creator: w.hex,
    name: "Test Creator",
    ...(publisherKey ? { publisherKey: toHex(publisherKey) } : {}),
    delegations: w.delegations.map(toHex),
  };
}

export function testConfig(
  dataDir: string,
  bootstrap: Bootstrap,
  over: Partial<TeamShareConfig> = {},
  control = false,
): AgentConfig {
  const d = defaultConfig();
  return validateConfig({
    ...d,
    dataDir,
    region: "test",
    logLevel: "debug",
    control: { enabled: control, host: "127.0.0.1", port: 0 },
    network: { name: "testnet", bootstrap },
    modules: {
      teamshare: {
        ...d.modules.teamshare,
        storageBytes: 4 * 1024 * 1024,
        liveBytes: 0,
        graceSeconds: 3600,
        scheduler: {
          reportFreshSeconds: 5,
          verifyFreshSeconds: 30,
          hysteresis: 0,
          minScanSeconds: 1,
          baseScanSeconds: 1,
          maxScanSeconds: 2,
          jitter: 0,
        },
        minRoundDelayMs: 150,
        maxRoundDelayMs: 400,
        discoveryIntervalMs: 500,
        announceIntervalMs: 1000,
        verifyIntervalMs: 250,
        requestTimeoutMs: 3000,
        connectTimeoutMs: 3000,
        ...over,
      },
    },
  });
}

export interface TestAgent {
  daemon: AgentDaemon;
  ts: TeamShareModule;
  config: AgentConfig;
  id: string;
  stop(): Promise<void>;
}

export async function startAgent(config: AgentConfig): Promise<TestAgent> {
  const ts = new TeamShareModule(config.modules.teamshare);
  const log = process.env.AGENT_TEST_LOG ? createLogger("debug") : silentLogger;
  const daemon = new AgentDaemon(config, [ts], { log });
  await daemon.start();
  let stopped = false;
  return {
    daemon,
    ts,
    config,
    id: daemon.agentId,
    stop: async () => {
      if (stopped) return;
      stopped = true;
      await daemon.stop();
    },
  };
}

/** Number of chunks of `pub` the Agent holds (holdings and store agree). */
export function heldChunks(a: TestAgent, creator: string, pub: Publication): number {
  return a.ts.holdings.chunks(creator, pub.name).size;
}

/** Holdings are recorded before the chunk write completes, so also require the store to agree. */
export const holdsAll = (a: TestAgent, creator: string, pub: Publication): boolean =>
  heldChunks(a, creator, pub) === pub.chunks.length &&
  pub.chunks.every((c) => a.ts.store.has(creator, pub.name, toHex(hash(c))));

export async function waitFor(
  cond: () => boolean | Promise<boolean>,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  expect.fail(`timed out after ${timeoutMs} ms waiting for: ${label}`);
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
