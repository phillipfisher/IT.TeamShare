// Minimal typings for node-turn@0.0.6 internals used by the relay's policy layer. Declared on the
// "lib/server.js" subpath so they do not clash with the test-only "node-turn" declaration used by
// packages/webrtc-gateway tests.
declare module "node-turn/lib/server.js" {
  import type { EventEmitter } from "node:events";
  import type { Socket } from "node:dgram";

  export interface NodeTurnAddress {
    address: string;
    port: number;
    family: number;
  }

  export interface NodeTurnTransport {
    src: NodeTurnAddress;
    dst: NodeTurnAddress;
    socket: Socket;
    get5Tuple(): string;
  }

  export interface NodeTurnUser {
    username: string;
  }

  export interface NodeTurnAllocation {
    fiveTuple: string;
    user: NodeTurnUser | null;
    sockets: Socket[];
    lifetime: number;
    timer: ReturnType<typeof setTimeout>;
    timeToExpiry: number;
    transport: NodeTurnTransport;
    mappedAddress: NodeTurnAddress;
    relayedTransportAddress: NodeTurnAddress;
    permissions: Record<string, number>;
    channelBindings: Record<string, NodeTurnAddress>;
    update(lifetime?: number): number;
  }

  export interface NodeTurnMessage {
    class: number;
    method: number;
    transport: NodeTurnTransport;
    allocation: NodeTurnAllocation | null;
    user: NodeTurnUser | null;
    getAttribute(name: string): unknown;
    getAttributes(name: string): unknown[];
    getMethodName(): string;
    reply(): NodeTurnMessage;
    addAttribute(name: string, value?: unknown): void;
    resolve(): void;
    reject(code: number, reason: string): void;
    discard(): void;
  }

  export interface NodeTurnOptions {
    listeningPort?: number;
    listeningIps?: string[];
    relayIps?: string[];
    externalIps?: string | Record<string, string> | null;
    minPort?: number;
    maxPort?: number;
    maxAllocateLifetime?: number;
    defaultAllocatetLifetime?: number;
    authMech?: "none" | "short-term" | "long-term";
    credentials?: Record<string, string>;
    realm?: string;
    debugLevel?: string;
    log?: (msg: unknown) => void;
  }

  export default class NodeTurnServer extends EventEmitter {
    constructor(opts: NodeTurnOptions);
    realm: string;
    relayIps: string[];
    listeningIps: string[];
    listeningPort: number;
    maxAllocateLifetime: number;
    defaultAllocatetLifetime: number;
    allocations: Record<string, NodeTurnAllocation>;
    authentification: {
      credentials: Record<string, string>;
      generateNonce(): string;
      checkNonce(nonce: string): boolean;
    };
    allocate: { checkQuota(username: string): boolean };
    network: { sockets: Socket[] };
    start(): void;
    stop(): void;
  }
}
