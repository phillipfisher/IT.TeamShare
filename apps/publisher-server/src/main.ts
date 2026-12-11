#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { fromHex, keyPairFromSeed, toHex } from "@teamshare/crypto";
import { HyperDHT, createDht } from "@teamshare/native-network";
import {
  encodeSigned,
  signObject,
  type Delegation,
  type Revocation,
  type Role,
} from "@teamshare/protocol";
import { ConflictError, HttpHandoffNotifier } from "@teamshare/publisher-core";
import { CmsJwtAuthenticator } from "./auth.js";
import { loadConfig, readTrustFiles } from "./config.js";
import { PublisherServer } from "./server.js";

const USAGE = `teamshare-publisher-server <command>

  serve                 Start the server (configuration from TEAMSHARE_* environment, see PUBLISHER.md)
  keygen                Print a fresh 32-byte seed (hex) and its Ed25519 public key
  delegate              Offline: sign a delegation with the creator root seed
      --root-seed-file F --delegate HEX --role server|desktop|live
      [--scopes catalog,publish,assign] [--days 365] [--epoch 1]
  revoke                Offline: sign a revocation  --root-seed-file F --delegate HEX
`;

function arg(args: string[], name: string, dflt?: string): string {
  const i = args.indexOf(`--${name}`);
  const v = i >= 0 ? args[i + 1] : dflt;
  if (v === undefined) throw new Error(`missing --${name}\n\n${USAGE}`);
  return v;
}

function rootKey(args: string[]) {
  const seed = readFileSync(arg(args, "root-seed-file"), "utf8").trim();
  if (!/^[0-9a-f]{64}$/i.test(seed)) throw new Error("root seed file must hold 64 hex characters");
  return keyPairFromSeed(fromHex(seed.toLowerCase()));
}

function dhtSeed(dataDir: string, configured?: Uint8Array): Uint8Array {
  if (configured) return configured;
  const file = join(dataDir, "dht-seed");
  try {
    return fromHex(readFileSync(file, "utf8").trim());
  } catch {
    const s = new Uint8Array(randomBytes(32));
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(file, toHex(s), { mode: 0o600, flag: "wx" });
    return s;
  }
}

async function serve(): Promise<void> {
  const c = loadConfig();
  const authenticator = await CmsJwtAuthenticator.create({
    jwk: c.cmsJwk,
    ...(c.jwtAudience ? { expectedAudience: c.jwtAudience } : {}),
    ...(c.jwtMaxAgeSeconds ? { maxTokenAgeSeconds: c.jwtMaxAgeSeconds } : {}),
  });
  const dhtKeyPair = HyperDHT.keyPair(dhtSeed(c.dataDir, c.dhtSeed));
  const dht = c.bootstrap
    ? createDht({ name: c.dhtName, bootstrap: c.bootstrap })
    : new HyperDHT({});
  const server = await PublisherServer.start({
    dataDir: c.dataDir,
    creator: c.creator,
    signer: c.signer,
    delegations: c.delegations,
    revocations: c.revocations,
    ...(c.trustFiles.delegations || c.trustFiles.revocations
      ? {
          reloadTrust: async () => {
            try {
              return readTrustFiles(c.trustFiles);
            } catch (e) {
              throw new ConflictError(`cannot read trust files: ${(e as Error).message}`);
            }
          },
        }
      : {}),
    authenticator,
    publicOrigin: c.publicOrigin,
    allowedOrigins: c.allowedOrigins,
    keyReleaseOrigins: c.keyReleaseOrigins,
    csrfSecret: c.csrfSecret,
    ...(c.kek ? { kek: c.kek } : {}),
    ...(c.importRoot ? { importRoot: c.importRoot } : {}),
    dht,
    dhtKeyPair,
    quotaBytes: c.quotaBytes,
    maxUploadBytes: c.maxUploadBytes,
    storageLowBytes: c.storageLowBytes,
    ...(c.handoffUrl && c.handoffSecret
      ? { handoff: new HttpHandoffNotifier(c.handoffUrl, c.handoffSecret) }
      : {}),
    host: c.host,
    port: c.port,
    log: (m) => console.log(m),
  });
  console.log(`TeamShare Publisher Server listening on ${server.url}`);
  console.log(`creator ${toHex(c.creator)} server key ${toHex(c.signer.publicKey)}`);
  console.log(`agent seeding key ${toHex(dhtKeyPair.publicKey)}`);
  const stop = (): void => {
    void server
      .close()
      .then(() => dht.destroy())
      .finally(() => process.exit(0));
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
}

async function main(argv: string[]): Promise<void> {
  const [cmd, ...args] = argv;
  const now = Math.floor(Date.now() / 1000);
  switch (cmd) {
    case "serve":
      return serve();
    case "keygen": {
      const seed = new Uint8Array(randomBytes(32));
      console.log(`seed ${toHex(seed)}\npublic ${toHex(keyPairFromSeed(seed).publicKey)}`);
      return;
    }
    case "delegate": {
      const root = rootKey(args);
      const role = arg(args, "role") as Role;
      if (!["server", "desktop", "live"].includes(role)) throw new Error("bad --role");
      const scopes = arg(args, "scopes", role === "server" ? "catalog,publish,assign" : "publish")
        .split(",")
        .filter(Boolean);
      const body: Delegation = {
        creator: root.publicKey,
        delegate: fromHex(arg(args, "delegate")),
        role,
        scopes,
        epoch: Number(arg(args, "epoch", "1")),
        notBefore: now - 60,
        expires: now + Number(arg(args, "days", "365")) * 86_400,
      };
      console.log(
        Buffer.from(encodeSigned(signObject("delegation", body, root))).toString("base64"),
      );
      return;
    }
    case "revoke": {
      const root = rootKey(args);
      const body: Revocation = {
        creator: root.publicKey,
        delegate: fromHex(arg(args, "delegate")),
        at: now,
      };
      console.log(
        Buffer.from(encodeSigned(signObject("revocation", body, root))).toString("base64"),
      );
      return;
    }
    default:
      console.log(USAGE);
      process.exitCode = cmd ? 2 : 0;
  }
}

main(process.argv.slice(2)).catch((e: unknown) => {
  console.error((e as Error).message);
  process.exit(1);
});
