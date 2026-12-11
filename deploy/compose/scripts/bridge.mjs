// TeamShare compose demo: Publisher -> Agent hand-off bridge. DEMO ADAPTER, NOT A PRODUCT PART.
//
// Why this exists: the Publisher Server seeds chunks with the native-network chunk protocol
// (`serveChunks`) and publishes assignments/manifests over HTTP, while the Agent expects the
// Agent wire protocol (hello, trust, assignment and manifest pushes, `get`/`data`). Until the
// Publisher Server speaks the Agent wire protocol itself (an open integration gap, see
// docs/DEPLOYMENT.md), this bridge runs in the Agent image and:
//   1. reads the public trust, signed assignment and signed manifests from the Publisher Server
//      HTTP API (all signature-checked again by every Agent; the bridge can not forge them);
//   2. fetches chunk bytes from the Publisher Server over HyperDHT (`connectChunkClient`
//      hash-verifies every chunk against its id);
//   3. serves them to Agents with the Agent's own reference seed (`startSeed`, role
//      "publisher", so it is never counted as a replica).
import { readFileSync } from "node:fs";
import { fromHex, keyPairFromSeed, toHex } from "@teamshare/crypto";
import { HyperDHT, connectChunkClient, createDht } from "@teamshare/native-network";
import { startSeed } from "../dist/seed.js";

const env = (n, d) => process.env[n] ?? d;
const PUBLISHER_URL = env("BRIDGE_PUBLISHER_URL", "http://publisher-server:8080");
const SECRETS = env("BRIDGE_SECRETS_DIR", "/run/teamshare-demo");
const POLL_MS = Number(env("BRIDGE_POLL_MS", "3000"));
const network = {
  name: env("TEAMSHARE_NETWORK_NAME", "teamshare-demo"),
  bootstrap: env("TEAMSHARE_BOOTSTRAP", "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
};
if (network.bootstrap.length === 0) throw new Error("TEAMSHARE_BOOTSTRAP is required");

const log = (msg, extra = {}) =>
  console.log(JSON.stringify({ t: new Date().toISOString(), c: "bridge", msg, ...extra }));
const readSecret = (n) => readFileSync(`${SECRETS}/${n}`, "utf8").trim();
const identity = keyPairFromSeed(fromHex(readSecret("bridge.seed")));
const publisherKey = HyperDHT.keyPair(
  Buffer.from(readSecret("publisher-dht.seed"), "hex"),
).publicKey;

async function http(path, type = "json") {
  const res = await fetch(`${PUBLISHER_URL}${path}`, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`GET ${path}: ${res.status}`);
  return type === "json" ? res.json() : new Uint8Array(await res.arrayBuffer());
}

// ---- chunk source: the Publisher Server's HyperDHT seeder (serialized, reconnecting, cached)
const fetchDht = createDht(network);
let client = null;
let chain = Promise.resolve();
const cache = new Map();
const CACHE_MAX = 256 * 1024 * 1024;
let cacheBytes = 0;

async function fetchChunk(idHex) {
  if (cache.has(idHex)) return cache.get(idHex);
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      client ??= await connectChunkClient(fetchDht, publisherKey, 15_000);
      const data = await client.fetch(fromHex(idHex));
      if (data && cacheBytes + data.length <= CACHE_MAX) {
        cache.set(idHex, data);
        cacheBytes += data.length;
      }
      return data;
    } catch (e) {
      log("publisher fetch failed", { id: idHex.slice(0, 16), err: e.message, attempt });
      client?.close();
      client = null;
    }
  }
  return null;
}
const getChunk = (idHex) => {
  const p = chain.then(() => fetchChunk(idHex));
  chain = p.catch(() => undefined);
  return p;
};

// ---- trust, assignment and manifests from the HTTP API
async function waitForPublisher() {
  for (;;) {
    try {
      return await http("/api/trust");
    } catch (e) {
      log("waiting for publisher-server", { err: e.message });
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

const trust = await waitForPublisher();
const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const manifests = new Set();
let assignmentHex = "";

async function newManifests() {
  const { publications } = await http("/api/publications");
  const out = [];
  for (const p of publications) {
    const id = p.publication ?? p.id;
    if (typeof id !== "string" || manifests.has(id)) continue;
    out.push([id, await http(`/api/manifests/${encodeURIComponent(id)}`, "bytes")]);
  }
  return out;
}

const initialAssignment = await http("/api/assignments", "bytes");
assignmentHex = toHex(initialAssignment);
const initialManifests = await newManifests();
for (const [id] of initialManifests) manifests.add(id);

const seed = await startSeed({
  network,
  identity,
  role: "publisher",
  region: "demo",
  creator: fromHex(trust.root),
  delegations: trust.delegations.map(b64),
  revocations: trust.revocations.map(b64),
  assignment: initialAssignment,
  manifests: initialManifests.map(([, m]) => m),
  chunks: { get: getChunk },
  announce: true,
});
log("bridge seeding", {
  bridgeKey: toHex(seed.publicKey),
  publisherKey: toHex(publisherKey),
  creator: trust.root,
  manifests: manifests.size,
});

let linkSummary = "";
async function poll() {
  const summary = JSON.stringify({
    connections: seed.stats.connections,
    requests: seed.stats.requests,
    links: seed.links().map((l) => `${l.remoteKey.slice(0, 12)}:${l.remoteRole ?? "no-hello"}`),
  });
  if (summary !== linkSummary) {
    linkSummary = summary;
    log("links", JSON.parse(summary));
  }
  for (const [id, bytes] of await newManifests()) {
    seed.addManifest(bytes);
    manifests.add(id);
    log("manifest added", { publication: id });
  }
  const a = await http("/api/assignments", "bytes");
  const hex = toHex(a);
  if (hex !== assignmentHex) {
    assignmentHex = hex;
    seed.setAssignment(a);
    log("assignment updated", { bytes: a.length, links: seed.links().length });
  }
}

const timer = setInterval(() => {
  poll().catch((e) => log("poll failed", { err: e.message }));
}, POLL_MS);

const stop = async () => {
  clearInterval(timer);
  client?.close();
  await seed.close().catch(() => undefined);
  await fetchDht.destroy().catch(() => undefined);
  process.exit(0);
};
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
