// TeamShare compose demo: extra persistent HyperDHT nodes for the isolated demo network.
// DEMO/TEST ONLY.
//
// Why: HyperDHT decides a node's firewall/NAT type from pings to at least 3 distinct DHT nodes.
// With a single bootstrap node every container stays "unknown" and falls back to holepunching,
// which is unreliable even on one Docker bridge. A real network (public DHT or several relays)
// has many nodes; this mirrors what hyperdht's own testnet does. Runs in the Agent image.
import { HyperDHT } from "@teamshare/native-network";

const bootstrap = (process.env.TEAMSHARE_BOOTSTRAP ?? "").split(",").filter(Boolean);
const count = Number(process.env.DHT_NODES ?? "5");
const basePort = Number(process.env.DHT_BASE_PORT ?? "49740");
if (bootstrap.length === 0) throw new Error("TEAMSHARE_BOOTSTRAP is required");

const nodes = [];
for (let i = 0; i < count; i++) {
  const node = new HyperDHT({ bootstrap, ephemeral: false, firewalled: false, port: basePort + i });
  await node.ready();
  nodes.push(node);
  console.log(JSON.stringify({ c: "dht-nodes", msg: "node up", port: basePort + i }));
}

const stop = async () => {
  await Promise.all(nodes.map((n) => n.destroy().catch(() => undefined)));
  process.exit(0);
};
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
