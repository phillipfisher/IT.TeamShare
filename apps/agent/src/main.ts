#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { shutdownWebRtc } from "@teamshare/webrtc-gateway";
import { defaultConfig, loadConfig, type AgentConfig } from "./config.js";
import { AgentDaemon } from "./daemon.js";
import { readToken } from "./identity.js";
import { createLogger } from "./log.js";
import { TeamShareModule } from "./teamshare/module.js";

const USAGE = `Usage: teamshare-agent <command> [options]

Commands:
  start                     Run the Agent daemon in the foreground (headless)
  status                    Print the running Agent's status (JSON)
  enroll --invite <file|https-url> --storage <size> [--live <size>] --yes
                            Enroll a creator with explicit consent and a manual allocation

Options:
  --config <file>           JSON config file (default: $TEAMSHARE_CONFIG or <data>/agent.json)
  --data <dir>              Data directory (default: $TEAMSHARE_DATA_DIR or ~/.teamshare-agent)
`;

interface Args {
  cmd: string | undefined;
  opts: Map<string, string | true>;
}

export function parseArgs(argv: string[]): Args {
  const opts = new Map<string, string | true>();
  let cmd: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a.startsWith("--")) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        opts.set(a.slice(2), next);
        i++;
      } else opts.set(a.slice(2), true);
    } else if (cmd === undefined) cmd = a;
    else throw new Error(`unexpected argument ${a}`);
  }
  return { cmd, opts };
}

function str(opts: Args["opts"], k: string): string | undefined {
  const v = opts.get(k);
  if (v === true) throw new Error(`--${k} needs a value`);
  return v;
}

export function resolveConfig(opts: Args["opts"], env = process.env): AgentConfig {
  const data = str(opts, "data");
  const dataDir = data ?? env.TEAMSHARE_DATA_DIR ?? defaultConfig().dataDir;
  const explicit = str(opts, "config") ?? env.TEAMSHARE_CONFIG;
  return loadConfig({
    file: explicit ?? join(dataDir, "agent.json"),
    required: explicit !== undefined,
    env,
    overrides: data ? { dataDir: resolve(data) } : undefined,
  });
}

async function control(
  cfg: AgentConfig,
  method: string,
  path: string,
  body?: unknown,
): Promise<unknown> {
  const token = await readToken(cfg.dataDir);
  if (!token) throw new Error(`no control token in ${cfg.dataDir}; is the Agent initialised?`);
  const host = cfg.control.host.includes(":") ? `[${cfg.control.host}]` : cfg.control.host;
  const url = `http://${host}:${cfg.control.port}${path}`;
  const res = await fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  }).catch((e: Error) => {
    throw new Error(`control API not reachable at ${url} (is the Agent running?): ${e.message}`);
  });
  const json = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  if (!res.ok) throw new Error(`${res.status} ${json.message ?? json.error ?? ""}`.trim());
  return json;
}

async function loadInvitation(src: string): Promise<unknown> {
  if (/^https:\/\//.test(src)) {
    const res = await fetch(src, { redirect: "error" });
    if (!res.ok) throw new Error(`invitation fetch failed: ${res.status}`);
    return res.json();
  }
  if (/^[a-z]+:\/\//i.test(src)) throw new Error("invitation URLs must use https");
  return JSON.parse(await readFile(src, "utf8")) as unknown;
}

export async function runCli(argv: string[], out = process.stdout): Promise<number> {
  const args = parseArgs(argv);
  const cfg = (): AgentConfig => resolveConfig(args.opts);
  switch (args.cmd) {
    case "start": {
      const config = cfg();
      const log = createLogger(config.logLevel);
      const daemon = new AgentDaemon(config, [new TeamShareModule(config.modules.teamshare)], {
        log,
      });
      await daemon.start();
      out.write(
        `agent ${daemon.agentId} running; control API ${daemon.controlUrl ?? "disabled"}\n`,
      );
      await new Promise<void>((done) => {
        let stopping = false;
        const stop = (sig: string): void => {
          if (stopping) return;
          stopping = true;
          log.info("signal received, stopping", { sig });
          void daemon.stop().finally(done);
        };
        process.once("SIGINT", () => stop("SIGINT"));
        process.once("SIGTERM", () => stop("SIGTERM"));
      });
      shutdownWebRtc();
      return 0;
    }
    case "status":
      out.write(`${JSON.stringify(await control(cfg(), "GET", "/v1/status"), null, 2)}\n`);
      return 0;
    case "enroll": {
      const invite = str(args.opts, "invite");
      const storage = str(args.opts, "storage");
      if (!invite || !storage) throw new Error("enroll needs --invite and --storage");
      if (args.opts.get("yes") !== true)
        throw new Error(
          "enrollment stores this creator's content on your machine; pass --yes to consent",
        );
      const invitation = await loadInvitation(invite);
      const res = await control(cfg(), "POST", "/v1/teamshare/enroll", {
        invitation,
        storageBytes: storage,
        liveBytes: str(args.opts, "live") ?? 0,
        consent: true,
      });
      out.write(`${JSON.stringify(res)}\n`);
      return 0;
    }
    default:
      out.write(USAGE);
      return args.cmd === undefined || args.cmd === "help" ? 0 : 2;
  }
}

const invoked = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : "";
if (import.meta.url === invoked) {
  runCli(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e: Error) => {
      process.stderr.write(`error: ${e.message}\n`);
      process.exit(1);
    },
  );
}
