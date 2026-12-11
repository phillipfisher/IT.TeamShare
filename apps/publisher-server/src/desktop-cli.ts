#!/usr/bin/env node
/**
 * Desktop Publisher CLI (the GUI shell is pending). Each --profile is an isolated creator
 * profile with its own key, CMS credential, chunk store, key store and sequential job queue.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fromHex, toHex } from "@teamshare/crypto";
import { HyperDHT, createDht } from "@teamshare/native-network";
import {
  DesktopPublisher,
  FileCredentialStore,
  atomicWriteFile,
  loadOrCreateDesktopKey,
  pkceLogin,
  profileDir,
  type JobSpec,
  type ReleaseMode,
} from "@teamshare/publisher-core";

const USAGE = `teamshare-desktop <command> --profile NAME [options]

  init     --server URL --creator HEX   Create a profile; prints the desktop key to delegate
  login                                 System-browser PKCE login (PENDING CMS support)
  set-token --token-file F              Interim/dev: store a CMS JWT obtained out of band
  add      --source PATH [--title T] [--kind vod|file] [--private] [--target-bytes N]
           [--release immediate|scheduled|ready] [--publish-at UNIX]
  run      [--bootstrap host:port,...]  Process the queue (offline-safe), seed after commit
  status                                List jobs
  cleanup  --job ID                     Delete local encoded data if the server-copy gate allows
Base dir: TEAMSHARE_DESKTOP_HOME or ~/.teamshare-desktop`;

const opt = (args: string[], name: string): string | undefined => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const need = (args: string[], name: string): string => {
  const v = opt(args, name);
  if (v === undefined) throw new Error(`missing --${name}\n\n${USAGE}`);
  return v;
};

interface ProfileConfig {
  server: string;
  creator: string;
}

function openBrowser(url: string): void {
  // No shell: the URL is passed as a single argument.
  const [cmd, args] =
    process.platform === "win32"
      ? ["rundll32", ["url.dll,FileProtocolHandler", url]]
      : process.platform === "darwin"
        ? ["open", [url]]
        : ["xdg-open", [url]];
  spawn(cmd, args, { stdio: "ignore", detached: true }).unref();
}

async function main(argv: string[]): Promise<void> {
  const [cmd, ...args] = argv;
  if (!cmd || cmd === "help") {
    console.log(USAGE);
    return;
  }
  const base = process.env["TEAMSHARE_DESKTOP_HOME"] ?? join(homedir(), ".teamshare-desktop");
  const profile = need(args, "profile");
  const dir = profileDir(base, profile);
  await mkdir(dir, { recursive: true });
  const cfgFile = join(dir, "config.json");
  const creds = new FileCredentialStore(dir);

  if (cmd === "init") {
    const cfg: ProfileConfig = {
      server: new URL(need(args, "server")).origin,
      creator: need(args, "creator"),
    };
    if (!/^[0-9a-f]{64}$/.test(cfg.creator)) throw new Error("--creator must be 64 lowercase hex");
    await atomicWriteFile(cfgFile, JSON.stringify(cfg));
    const kp = await loadOrCreateDesktopKey(dir);
    console.log(
      `profile ${profile} ready; delegate this desktop key (role desktop, scope publish):`,
    );
    console.log(toHex(kp.publicKey));
    return;
  }
  if (cmd === "login") {
    const env = process.env;
    if (!env["TEAMSHARE_CMS_AUTHORIZE_URL"] || !env["TEAMSHARE_CMS_TOKEN_URL"])
      throw new Error(
        "PKCE login needs the pending CMS extension (TEAMSHARE_CMS_AUTHORIZE_URL/TOKEN_URL)",
      );
    const t = await pkceLogin(
      {
        authorizeUrl: env["TEAMSHARE_CMS_AUTHORIZE_URL"] ?? "",
        tokenUrl: env["TEAMSHARE_CMS_TOKEN_URL"] ?? "",
        clientId: env["TEAMSHARE_CMS_CLIENT_ID"] ?? "teamshare-desktop",
      },
      openBrowser,
    );
    await creds.save(t);
    console.log("signed in");
    return;
  }
  if (cmd === "set-token") {
    const token = readFileSync(need(args, "token-file"), "utf8").trim();
    const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as {
      exp?: number;
    };
    await creds.save({
      accessToken: token,
      tokenType: "Bearer",
      expiresAt: typeof payload.exp === "number" ? payload.exp : null,
      refreshToken: null,
    });
    console.log("credential stored (the server verifies it on every request)");
    return;
  }

  const cfg = JSON.parse(await readFile(cfgFile, "utf8")) as ProfileConfig;
  const pub = await DesktopPublisher.open({
    baseDir: base,
    profile,
    creator: fromHex(cfg.creator),
    serverUrl: cfg.server,
    credentials: creds,
  });
  try {
    switch (cmd) {
      case "add": {
        const source = resolve(need(args, "source"));
        const release = (opt(args, "release") ?? "immediate") as ReleaseMode;
        const at = opt(args, "publish-at");
        const tb = opt(args, "target-bytes");
        const spec: JobSpec = {
          kind: (opt(args, "kind") ?? "vod") as JobSpec["kind"],
          source,
          sourceName: basename(source),
          title: opt(args, "title") ?? basename(source),
          private: args.includes("--private"),
          release,
          publishAt: at ? Number(at) : null,
          access: {},
          ...(tb ? { targetBytes: Number(tb) } : {}),
        };
        console.log(`queued job ${pub.add(spec).id}`);
        return;
      }
      case "status":
        for (const j of pub.queue.list())
          console.log(
            `${j.id} ${j.status.padEnd(9)} ${j.stage.padEnd(7)} ${Math.round(j.progress * 100)}% ${j.spec.title}${j.error ? ` (${j.error})` : ""}`,
          );
        return;
      case "cleanup": {
        const d = await pub.cleanup(need(args, "job"));
        console.log(d.allowed ? "local encoded data removed" : `refused: ${d.reasons.join(", ")}`);
        return;
      }
      case "run": {
        const bs = opt(args, "bootstrap");
        const dht = bs ? createDht({ name: "custom", bootstrap: bs.split(",") }) : new HyperDHT({});
        let seed: Uint8Array;
        try {
          seed = fromHex((await readFile(join(dir, "dht-seed"), "utf8")).trim());
        } catch {
          seed = new Uint8Array(randomBytes(32));
          await atomicWriteFile(join(dir, "dht-seed"), toHex(seed), 0o600);
        }
        await pub.startSeeding(dht, HyperDHT.keyPair(seed));
        pub.start();
        console.log("processing queue; Ctrl+C to stop (jobs resume on next run)");
        await new Promise<void>((r) => process.once("SIGINT", () => r()));
        await dht.destroy();
        return;
      }
      default:
        console.log(USAGE);
        process.exitCode = 2;
    }
  } finally {
    await pub.close();
  }
}

main(process.argv.slice(2)).catch((e: unknown) => {
  console.error((e as Error).message);
  process.exit(1);
});
