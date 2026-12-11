declare module "hyperdht" {
  import type { Duplex } from "node:stream";

  export interface DhtKeyPair {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  }
  export interface SecretStream extends Duplex {
    remotePublicKey: Uint8Array;
    publicKey: Uint8Array;
    rawStream: { remoteHost?: string };
  }
  export interface DhtServer {
    listen(keyPair: DhtKeyPair): Promise<void>;
    close(): Promise<void>;
    on(event: "connection", cb: (socket: SecretStream) => void): this;
  }
  export interface LookupResult {
    peers: { publicKey: Uint8Array }[];
  }
  export interface Announcement {
    finished(): Promise<void>;
  }
  export default class HyperDHT {
    constructor(opts?: {
      bootstrap?: (string | { host: string; port: number })[];
      keyPair?: DhtKeyPair;
      connectionKeepAlive?: number;
    });
    static keyPair(seed?: Uint8Array): DhtKeyPair;
    createServer(opts?: {
      firewall?: (remotePublicKey: Uint8Array) => boolean | Promise<boolean>;
    }): DhtServer;
    connect(publicKey: Uint8Array, opts?: { keyPair?: DhtKeyPair }): SecretStream;
    announce(topic: Uint8Array, keyPair: DhtKeyPair): Announcement;
    lookup(topic: Uint8Array): AsyncIterable<LookupResult>;
    fullyBootstrapped(): Promise<void>;
    destroy(opts?: { force?: boolean }): Promise<void>;
  }
}

declare module "hyperdht/testnet.js" {
  import type HyperDHT from "hyperdht";
  interface Testnet {
    bootstrap: { host: string; port: number }[];
    nodes: HyperDHT[];
    createNode(opts?: object): HyperDHT;
    destroy(): Promise<void>;
  }
  export default function createTestnet(size?: number, opts?: object): Promise<Testnet>;
}
