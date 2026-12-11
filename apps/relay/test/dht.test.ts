import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateKeyPair, toHex } from "@teamshare/crypto";
import {
  HyperDHT,
  announce,
  createDht,
  discover,
  type NetworkConfig,
} from "@teamshare/native-network";
import { InfrastructurePool } from "@teamshare/verification";
import { startDhtNode, type DhtNode } from "../src/dht.js";
import { Announcer, fetchDhtAnnouncements } from "../src/announcer.js";
import { InfrastructureDirectory } from "../src/directory.js";
import { freeUdpPort } from "./helpers.js";

describe("HyperDHT bootstrap node (real UDP, local)", () => {
  let netA: DhtNode;
  let netB: DhtNode;
  const nodes: HyperDHT[] = [];
  const join = async (net: NetworkConfig): Promise<HyperDHT> => {
    const d = createDht(net);
    nodes.push(d);
    await d.fullyBootstrapped();
    return d;
  };

  beforeAll(async () => {
    netA = await startDhtNode({
      mode: "isolated",
      host: "127.0.0.1",
      port: await freeUdpPort(),
      networkName: "test-a",
    });
    netB = await startDhtNode({
      mode: "isolated",
      host: "127.0.0.1",
      port: await freeUdpPort(),
      networkName: "test-b",
    });
  });

  afterAll(async () => {
    for (const n of nodes) await n.destroy();
    await netA.close();
    await netB.close();
  });

  it("two nodes bootstrap through the relay and find each other; the isolated network cannot", async () => {
    expect(netA.bootstrapEndpoint).toMatch(/^127\.0\.0\.1:\d+$/);
    const a1 = await join(netA.network);
    const a2 = await join(netA.network);
    const b1 = await join(netB.network);
    const creatorRoot = generateKeyPair().publicKey;
    const kp = HyperDHT.keyPair();
    await announce(a1, creatorRoot, kp);
    const seenA = await discover(a2, creatorRoot);
    expect(seenA.map(toHex)).toContain(toHex(kp.publicKey));
    expect(await discover(b1, creatorRoot)).toHaveLength(0);

    // Real authenticated Holepunch connection between the two nodes of network A.
    const server = a1.createServer();
    server.on("connection", (s) => {
      s.on("error", () => undefined);
      s.end(Buffer.from("over-relay-bootstrapped-dht"));
    });
    await server.listen(kp);
    const sock = a2.connect(kp.publicKey);
    sock.on("error", () => undefined);
    const got = await new Promise<string>((res) =>
      sock.once("data", (d: Buffer) => res(d.toString())),
    );
    expect(got).toBe("over-relay-bootstrapped-dht");
    sock.destroy();
    await server.close();
  });

  it("publishes signed announcements on the DHT; peers on the same network fetch and verify them", async () => {
    const operator = generateKeyPair();
    const announcer = new Announcer({
      operator,
      services: [
        {
          kind: "bootstrap",
          serviceId: "relay-bootstrap",
          endpoints: [netA.bootstrapEndpoint as string],
          capabilities: ["hyperdht"],
          region: "eu",
          capacity: { maxSessions: 100, bandwidthMbps: 10 },
        },
      ],
      dht: netA.dht,
      allowPrivateAddresses: true,
      lifetimeMs: 60_000,
    });
    // A handful of ordinary nodes so the record has somewhere to be stored.
    for (let i = 0; i < 4; i++) {
      const d = new HyperDHT({
        bootstrap: netA.network.bootstrap,
        ephemeral: false,
        host: "127.0.0.1",
      } as never);
      nodes.push(d);
      await d.fullyBootstrapped();
    }
    await announcer.publish();
    expect(announcer.dhtErrors).toBe(0);
    expect(announcer.dhtPublishes).toBe(1);

    const consumer = await join(netA.network);
    const fetched = await fetchDhtAnnouncements(consumer);
    expect(fetched).toHaveLength(1);
    expect(toHex(fetched[0]!.envelope.signer)).toBe(toHex(operator.publicKey));

    // A strict (production) pool refuses the loopback endpoint; a dev pool accepts it.
    const strict = new InfrastructureDirectory();
    const r1 = await strict.refreshFromDht(consumer);
    expect(r1.accepted).toBe(0);
    expect(r1.rejected[0]?.reason).toMatch(/bad endpoint/);
    const dev = new InfrastructureDirectory({ allowPrivateAddresses: true });
    expect((await dev.refreshFromDht(consumer)).accepted).toBe(1);
    expect(dev.selectHealthy("bootstrap")).toHaveLength(1);

    // The isolated network B never sees network A's infrastructure records.
    const other = await join(netB.network);
    expect(await fetchDhtAnnouncements(other)).toHaveLength(0);
    await announcer.stop();
  });

  it("a pool fed from the DHT never accepts a replayed older record", async () => {
    const operator = generateKeyPair();
    let now = Date.now();
    const announcer = new Announcer({
      operator,
      services: [
        {
          kind: "turn",
          serviceId: "replay-turn",
          endpoints: ["turn:127.0.0.1:3478?transport=udp"],
          region: "eu",
          capacity: { maxSessions: 1, bandwidthMbps: 1 },
        },
      ],
      allowPrivateAddresses: true,
      clock: () => now,
    });
    const old = announcer.current()[0]!;
    now += 1000;
    await announcer.publish();
    const fresh = announcer.current()[0]!;
    expect(fresh.body.sequence).toBeGreaterThan(old.body.sequence);
    const pool = new InfrastructurePool({ allowPrivateAddresses: true });
    expect(pool.submit(fresh, "dht:x").ok).toBe(true);
    expect(pool.submit(old, "dht:y")).toEqual({ ok: false, reason: "sequence rollback/replay" });
  });
});
