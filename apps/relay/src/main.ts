#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { loadConfig } from "./config.js";
import { coturnConfigFor, startRelayServices } from "./services.js";

const USAGE = `teamshare-relay [--config <file.json>] [--print-coturn-config <out|->]

Community infrastructure relay: HyperDHT bootstrap, signaling, TURN credentials (embedded
node-turn for dev/test or external coturn), signed service announcements, contribution
verification, public stats and creator analytics.

Secrets (env, or *_FILE pointing at a file):
  TEAMSHARE_RELAY_OPERATOR_SEED      32-byte hex operator seed (announcement signing identity)
  TEAMSHARE_RELAY_TURN_SECRET        TURN REST shared secret (>=16 chars; same as coturn's)
  TEAMSHARE_RELAY_TURN_ACCESS_TOKEN  optional bearer token required to obtain TURN credentials
  TEAMSHARE_RELAY_ADMIN_TOKEN        bearer token for challenge-token/issuance endpoints
Overrides: TEAMSHARE_RELAY_PUBLIC_HOST, TEAMSHARE_RELAY_REGION, TEAMSHARE_RELAY_HTTP_PORT
State:     TEAMSHARE_RELAY_DATA_DIR  crash-safe state directory (unset: in memory only)`;

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

async function main(): Promise<void> {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    console.log(USAGE);
    return;
  }
  const cfg = loadConfig(arg("--config") ?? process.env.TEAMSHARE_RELAY_CONFIG);
  const log = (m: string): void => console.log(`${new Date().toISOString()} ${m}`);

  const coturnOut = arg("--print-coturn-config");
  if (coturnOut !== undefined) {
    const text = cfg.turn
      ? coturnConfigFor({ ...cfg, turn: { ...cfg.turn, enabled: true, mode: "external" } })
      : null;
    if (!text) throw new Error("coturn config needs a turn section and TURN secret");
    if (coturnOut === "-") process.stdout.write(text);
    else writeFileSync(coturnOut, text, { mode: 0o600 });
    return;
  }

  const services = await startRelayServices(cfg, { log });
  log(`relay: operator ${services.operatorId}`);
  let stopping = false;
  const stop = (sig: string): void => {
    if (stopping) return;
    stopping = true;
    log(`relay: ${sig} received, shutting down`);
    const force = setTimeout(() => process.exit(1), 10_000);
    force.unref();
    services.close().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  };
  process.on("SIGINT", () => stop("SIGINT"));
  process.on("SIGTERM", () => stop("SIGTERM"));
}

main().catch((e: unknown) => {
  console.error(`relay: fatal: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
