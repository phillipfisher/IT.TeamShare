import { join } from "node:path";
import { toHex, type KeyPair } from "@teamshare/crypto";
import type { AgentConfig } from "./config.js";
import { startControlServer, type ControlServer, type MountedRoute } from "./control.js";
import { ensureDataDir, loadOrCreateIdentity, loadOrCreateToken } from "./identity.js";
import { createLogger, type Logger } from "./log.js";
import { MODULE_ID_RE, type AgentModule } from "./module.js";

export const AGENT_VERSION = "0.4.0";

export interface DaemonOptions {
  log?: Logger;
}

/**
 * The modular Agent daemon: owns the persistent identity, the control API and the module lifecycle.
 * Modules start in order and stop in reverse; a failed start rolls back the modules already started.
 */
export class AgentDaemon {
  readonly log: Logger;
  private started = false;
  private control: ControlServer | null = null;
  private identityKp: KeyPair | null = null;
  private tokenValue: string | null = null;
  private startedAt = 0;
  private running: AgentModule[] = [];

  constructor(
    readonly config: AgentConfig,
    readonly modules: AgentModule[],
    opts: DaemonOptions = {},
  ) {
    const ids = new Set<string>();
    for (const m of modules) {
      if (!MODULE_ID_RE.test(m.id)) throw new Error(`bad module id ${m.id}`);
      if (ids.has(m.id)) throw new Error(`duplicate module ${m.id}`);
      ids.add(m.id);
    }
    this.log = opts.log ?? createLogger(config.logLevel);
  }

  get identity(): KeyPair {
    if (!this.identityKp) throw new Error("daemon not started");
    return this.identityKp;
  }

  get agentId(): string {
    return toHex(this.identity.publicKey);
  }

  /** Bearer token of the control API (also stored in the data directory). */
  get token(): string {
    if (!this.tokenValue) throw new Error("daemon not started");
    return this.tokenValue;
  }

  get isRunning(): boolean {
    return this.started;
  }

  get controlUrl(): string | null {
    return this.control?.url ?? null;
  }

  module<T extends AgentModule>(id: string): T {
    const m = this.modules.find((x) => x.id === id);
    if (!m) throw new Error(`no module ${id}`);
    return m as T;
  }

  async start(): Promise<void> {
    if (this.started) return;
    const c = this.config;
    await ensureDataDir(c.dataDir);
    this.identityKp = await loadOrCreateIdentity(c.dataDir);
    this.tokenValue = await loadOrCreateToken(c.dataDir);
    this.startedAt = Date.now();
    const agentId = toHex(this.identityKp.publicKey);
    this.log.info("agent starting", { agent: agentId, version: AGENT_VERSION, dataDir: c.dataDir });
    try {
      for (const m of this.modules) {
        const dataDir = join(c.dataDir, "modules", m.id);
        await ensureDataDir(dataDir);
        await m.start({
          agentId,
          identity: this.identityKp,
          dataDir,
          region: c.region,
          network: { name: c.network.name, bootstrap: c.network.bootstrap },
          log: this.log.child({ module: m.id }),
        });
        this.running.push(m);
      }
      if (c.control.enabled) {
        const routes: MountedRoute[] = [
          { method: "GET", path: "/v1/status", handler: () => this.status() },
        ];
        for (const m of this.modules)
          for (const r of m.routes()) routes.push({ ...r, path: `/v1/${m.id}${r.path}` });
        this.control = await startControlServer({
          host: c.control.host,
          port: c.control.port,
          token: this.tokenValue,
          routes,
          log: this.log.child({ component: "control" }),
        });
        this.log.info("control API listening", { url: this.control.url });
      }
    } catch (e) {
      await this.stop();
      throw e;
    }
    this.started = true;
  }

  async stop(): Promise<void> {
    const control = this.control;
    this.control = null;
    await control?.close();
    for (const m of this.running.splice(0).reverse()) {
      try {
        await m.stop();
      } catch (e) {
        this.log.error("module stop failed", { module: m.id, err: (e as Error).message });
      }
    }
    if (this.started) this.log.info("agent stopped");
    this.started = false;
  }

  status(): {
    agent: { id: string; region: string; version: string; uptimeSeconds: number; network: string };
    modules: Record<string, unknown>;
  } {
    const modules: Record<string, unknown> = {};
    for (const m of this.running) modules[m.id] = m.status();
    return {
      agent: {
        id: this.agentId,
        region: this.config.region,
        version: AGENT_VERSION,
        uptimeSeconds: Math.floor((Date.now() - this.startedAt) / 1000),
        network: this.config.network.name,
      },
      modules,
    };
  }
}
