declare module "node-turn" {
  interface TurnOptions {
    listeningPort?: number;
    listeningIps?: string[];
    relayIps?: string[];
    authMech?: "none" | "short-term" | "long-term";
    credentials?: Record<string, string>;
    realm?: string;
    debugLevel?: string;
    minPort?: number;
    maxPort?: number;
  }
  export default class Turn {
    constructor(opts: TurnOptions);
    start(): void;
    stop(): void;
  }
}
