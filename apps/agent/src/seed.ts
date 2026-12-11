import { generateKeyPair, toHex, type KeyPair } from "@teamshare/crypto";
import { announce, createDht, type NetworkConfig } from "@teamshare/native-network";
import { decodeSigned, objectId } from "@teamshare/protocol";
import { PeerLink, type Socket, type WireMessage, type WireReport } from "./wire.js";

export interface SeedOptions {
  network: NetworkConfig;
  identity?: KeyPair;
  /** "publisher" (default) is never counted as a replica; "agent" simulates a volunteer peer. */
  role?: "publisher" | "agent";
  region?: string;
  /** Creator root public key whose content this seed holds. */
  creator: Uint8Array;
  /** Root-signed delegation/revocation objects pushed to Agents on connect. */
  delegations?: Uint8Array[];
  revocations?: Uint8Array[];
  /** Signed assignment and manifests pushed to Agents on connect. */
  assignment?: Uint8Array;
  manifests?: Uint8Array[];
  /** Serves chunk bytes by object id hex. Returned bytes are NOT checked here (tests use this to lie). */
  chunks: { get(idHex: string): Promise<Uint8Array | null> | Uint8Array | null };
  /** Announce on the creator topic so Agents discover the seed without a pinned key. */
  announce?: boolean;
  /** Inventory claim sent periodically (only meaningful with role "agent"). */
  claims?: Omit<WireReport, "reportedAt">;
  claimIntervalMs?: number;
  requestTimeoutMs?: number;
}

export interface Seed {
  publicKey: Uint8Array;
  stats: { connections: number; requests: number; bytesServed: number };
  /** Replaces the assignment and pushes it to connected Agents. */
  setAssignment(bytes: Uint8Array): void;
  addManifest(bytes: Uint8Array): void;
  links(): PeerLink[];
  close(): Promise<void>;
}

/**
 * A minimal Publisher-like source speaking the Agent wire protocol: it pushes trust objects, the
 * signed assignment and manifests, and serves chunks. Used by the integration tests and as the
 * reference for how the Phase 5 Publisher hands content to Agents. It never sends inventory claims
 * unless `claims` is set, so it is excluded from replica counts.
 */
export async function startSeed(opts: SeedOptions): Promise<Seed> {
  const identity = opts.identity ?? generateKeyPair();
  const dht = createDht(opts.network, identity);
  const stats = { connections: 0, requests: 0, bytesServed: 0 };
  const manifests = new Map<string, Uint8Array>();
  for (const m of opts.manifests ?? [])
    manifests.set(toHex(objectId(decodeSigned(m, "manifest"))), m);
  let assignment = opts.assignment;
  const links = new Set<PeerLink>();
  const role = opts.role ?? "publisher";
  let closed = false;

  const claim = (link: PeerLink): void => {
    if (!opts.claims) return;
    link.send({
      t: "report",
      creator: opts.creator,
      report: { ...opts.claims, reportedAt: Math.floor(Date.now() / 1000) },
    });
  };

  const onMessage = async (link: PeerLink, msg: WireMessage): Promise<void> => {
    if (msg.t === "get") {
      stats.requests++;
      const data = (await opts.chunks.get(toHex(msg.id))) ?? null;
      if (data) stats.bytesServed += data.length;
      link.send({ t: "data", rid: msg.rid, data });
    } else if (msg.t === "want") {
      const m = manifests.get(toHex(msg.hash));
      if (m) link.send({ t: "manifest", bytes: m });
    }
  };

  const server = dht.createServer();
  server.on("connection", (socket: Socket) => {
    socket.on("error", () => undefined);
    if (closed) return socket.destroy();
    stats.connections++;
    const link = new PeerLink(socket, {
      role,
      region: opts.region ?? "seed",
      requestTimeoutMs: opts.requestTimeoutMs ?? 10_000,
      onMessage,
      onClose: (l) => links.delete(l),
    });
    links.add(link);
    void link.ready.then((ok) => {
      if (!ok) return;
      if (opts.delegations?.length || opts.revocations?.length)
        link.send({
          t: "trust",
          creator: opts.creator,
          delegations: opts.delegations ?? [],
          revocations: opts.revocations ?? [],
        });
      if (assignment) link.send({ t: "assignment", bytes: assignment });
      for (const m of manifests.values()) link.send({ t: "manifest", bytes: m });
      claim(link);
    });
  });
  await server.listen(identity);
  if (opts.announce) await announce(dht, opts.creator, identity);
  const timer = opts.claims
    ? setInterval(() => {
        for (const l of links) claim(l);
      }, opts.claimIntervalMs ?? 1000)
    : null;

  return {
    publicKey: identity.publicKey,
    stats,
    setAssignment(bytes) {
      assignment = bytes;
      for (const l of links) l.send({ t: "assignment", bytes });
    },
    addManifest(bytes) {
      manifests.set(toHex(objectId(decodeSigned(bytes, "manifest"))), bytes);
      for (const l of links) l.send({ t: "manifest", bytes });
    },
    links: () => [...links],
    async close() {
      closed = true;
      if (timer) clearInterval(timer);
      for (const l of links) l.close();
      await server.close().catch(() => undefined);
      await dht.destroy().catch(() => undefined);
    },
  };
}
