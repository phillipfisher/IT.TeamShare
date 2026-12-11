import { HyperDHT, type NetworkConfig } from "@teamshare/native-network";

/** Members of hyperdht/dht-rpc used here that native-network's typings do not declare. */
export interface DhtExtras {
  ready(): Promise<void>;
  address(): { host: string; port: number };
  mutablePut(
    keyPair: { publicKey: Uint8Array; secretKey: Uint8Array },
    value: Uint8Array,
    opts: { seq: number },
  ): Promise<unknown>;
  mutableGet(
    publicKey: Uint8Array,
    opts: { latest: boolean },
  ): Promise<{ value: Uint8Array; seq: number; signature: Uint8Array } | null>;
}

interface HyperDhtStatics {
  bootstrapper(port: number, host: string, opts?: Record<string, unknown>): HyperDHT;
  BOOTSTRAP: string[];
}
type HyperDhtCtor = new (opts: Record<string, unknown>) => HyperDHT;

export const extras = (dht: HyperDHT): DhtExtras => dht as unknown as DhtExtras;

export type DhtMode = "isolated" | "public";

export interface DhtNodeOptions {
  /**
   * "isolated": run a bootstrap node for an independent TeamShare network (ADR-001). Clients join
   * it with `bootstrap: ["<publicHost>:<port>"]` and never see the public HyperDHT.
   * "public": run a long-lived node on the public HyperDHT (default Holepunch bootstrap list or
   * `bootstrap`); it is not a bootstrap node for that network.
   */
  mode: DhtMode;
  /** Local IPv4 to bind. */
  host: string;
  /** UDP port. Required (non-zero) for isolated mode; 0 = any for public mode. */
  port: number;
  /** IPv4 other nodes reach this node at (defaults to host). */
  publicHost?: string;
  /** Isolated: other bootstrap nodes of the same network. Public: overrides the default list. */
  bootstrap?: string[];
  /** Network name recorded in the NetworkConfig handed to clients. */
  networkName?: string;
}

export interface DhtNode {
  mode: DhtMode;
  dht: HyperDHT;
  /** "host:port" entry other nodes can use as bootstrap (isolated mode only). */
  bootstrapEndpoint: string | null;
  /** Network configuration clients should use to join the same DHT. */
  network: NetworkConfig;
  close(): Promise<void>;
}

/** Starts the relay's DHT presence: an isolated-network bootstrapper or a public-network node. */
export async function startDhtNode(o: DhtNodeOptions): Promise<DhtNode> {
  const statics = HyperDHT as unknown as HyperDhtStatics;
  const publicHost = o.publicHost ?? o.host;
  let dht: HyperDHT;
  if (o.mode === "isolated") {
    if (!o.port) throw new Error("isolated bootstrap node needs an explicit UDP port");
    dht = statics.bootstrapper(o.port, publicHost, {
      host: o.host,
      bootstrap: o.bootstrap ?? [],
    });
  } else {
    const Ctor = HyperDHT as unknown as HyperDhtCtor;
    dht = new Ctor({
      bootstrap: o.bootstrap ?? statics.BOOTSTRAP,
      host: o.host,
      ...(o.port ? { port: o.port } : {}),
    });
  }
  await extras(dht).ready();
  const port = extras(dht).address().port;
  const bootstrapEndpoint = o.mode === "isolated" ? `${publicHost}:${port}` : null;
  const network: NetworkConfig =
    o.mode === "isolated"
      ? {
          name: o.networkName ?? "teamshare-isolated",
          bootstrap: [{ host: publicHost, port }, ...(o.bootstrap ?? [])],
        }
      : { name: o.networkName ?? "hyperdht-public", bootstrap: o.bootstrap ?? statics.BOOTSTRAP };
  return {
    mode: o.mode,
    dht,
    bootstrapEndpoint,
    network,
    close: () => dht.destroy(),
  };
}
