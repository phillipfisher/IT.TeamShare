import type { KeyPair } from "@teamshare/crypto";
import type { NetworkConfig } from "@teamshare/native-network";
import type { Logger } from "./log.js";

/** Thrown by control route handlers to produce a specific HTTP status. */
export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string = code,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export type HttpMethod = "GET" | "POST" | "PUT" | "DELETE";

export interface ControlRequest {
  method: HttpMethod;
  path: string;
  params: Record<string, string>;
  body: unknown;
}

export interface ControlRoute {
  method: HttpMethod;
  /** Path relative to the module prefix, e.g. "/creators/:creator/allocation". */
  path: string;
  handler(req: ControlRequest): Promise<unknown> | unknown;
}

/** What the daemon gives each module. Data directories are per module and never shared. */
export interface ModuleContext {
  agentId: string;
  identity: KeyPair;
  dataDir: string;
  region: string;
  network: NetworkConfig;
  log: Logger;
}

/**
 * A pluggable Agent module. TeamShare is the first; a future backup module would implement the same
 * interface with its own data directory, allocations and routes (spec section 1: isolated modules).
 */
export interface AgentModule {
  /** Stable identifier, also the control API prefix (/v1/<id>) and data subdirectory. */
  readonly id: string;
  start(ctx: ModuleContext): Promise<void>;
  /** Must be idempotent and leave persistent state consistent. */
  stop(): Promise<void>;
  status(): unknown;
  routes(): ControlRoute[];
}

export const MODULE_ID_RE = /^[a-z][a-z0-9-]{0,31}$/;
