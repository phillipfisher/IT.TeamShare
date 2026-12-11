// TeamShare compose demo diagnostics (runs in the Agent image, e.g. the `bridge` container).
//
//   node demo/tool.mjs manifest <publication>
//       Prints {publication, chunks, size} of the signed manifest served by the Publisher Server.
//   node demo/tool.mjs verify <agentKeyHex> <publication>
//       Connects to that Agent over HyperDHT with the Agent wire protocol, requests EVERY chunk of
//       the publication, checks each against its BLAKE2b-256 object id and prints the SHA-256 of
//       the concatenated chunk bytes (for a public file this equals the SHA-256 of the file).
import { createHash } from "node:crypto";
import { equalBytes, fromHex, hash } from "@teamshare/crypto";
import { createDht } from "@teamshare/native-network";
import { decodeSigned } from "@teamshare/protocol";
import { PeerLink } from "../dist/wire.js";

const PUBLISHER_URL = process.env.BRIDGE_PUBLISHER_URL ?? "http://publisher-server:8080";
const [cmd, a, b] = process.argv.slice(2);

async function manifest(pub) {
  const res = await fetch(`${PUBLISHER_URL}/api/manifests/${encodeURIComponent(pub)}`);
  if (!res.ok) throw new Error(`manifest ${pub}: ${res.status}`);
  const m = decodeSigned(new Uint8Array(await res.arrayBuffer()), "manifest");
  return m.body;
}

async function verify(agentKey, pub) {
  const body = await manifest(pub);
  const network = {
    name: process.env.TEAMSHARE_NETWORK_NAME ?? "teamshare-demo",
    bootstrap: (process.env.TEAMSHARE_BOOTSTRAP ?? "").split(",").filter(Boolean),
  };
  const dht = createDht(network);
  const socket = dht.connect(fromHex(agentKey));
  socket.on("error", () => undefined);
  const link = new PeerLink(socket, {
    role: "publisher",
    region: "verify",
    requestTimeoutMs: 15_000,
    onMessage: () => undefined,
  });
  const timeout = setTimeout(() => link.close(), 30_000);
  try {
    if (!(await link.ready)) throw new Error("wire handshake with the Agent failed");
    clearTimeout(timeout);
    const sha = createHash("sha256");
    let bytes = 0;
    for (const [i, id] of body.chunks.entries()) {
      const data = await link.request(id);
      if (!data) throw new Error(`agent does not serve chunk ${i}`);
      if (!equalBytes(hash(data), id)) throw new Error(`chunk ${i} failed hash verification`);
      sha.update(data);
      bytes += data.length;
    }
    return {
      agent: agentKey,
      publication: pub,
      chunks: body.chunks.length,
      bytes,
      sha256: sha.digest("hex"),
    };
  } finally {
    link.close();
    await dht.destroy().catch(() => undefined);
  }
}

try {
  if (cmd === "manifest" && a) {
    const m = await manifest(a);
    console.log(
      JSON.stringify({ publication: m.publication, chunks: m.chunks.length, size: m.size ?? null }),
    );
  } else if (cmd === "verify" && a && b) {
    console.log(JSON.stringify(await verify(a, b)));
  } else {
    console.error("usage: tool.mjs manifest <publication> | verify <agentKeyHex> <publication>");
    process.exitCode = 2;
  }
} catch (e) {
  console.error(`tool: ${e.message}`);
  process.exitCode = 1;
}
