#!/usr/bin/env node
// Builds self-contained per-platform bundles of the TeamShare services for a release:
//   node scripts/build-bundles.mjs <outDir> [version]
// Each bundle holds the compiled app, its production node_modules (with this platform's native
// prebuilds), launchers and a README. Node.js 24 must be installed on the target machine. FFmpeg is
// not bundled; the Publisher Server uses the system ffmpeg/ffprobe or TEAMSHARE_FFMPEG/FFPROBE.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync, copyFileSync, chmodSync } from "node:fs";
import { join, resolve } from "node:path";

const out = resolve(process.argv[2] ?? "dist-bundles");
const version = process.argv[3] ?? "dev";
const platform = { win32: "windows", darwin: "macos", linux: "linux" }[process.platform];
if (!platform) throw new Error(`unsupported platform ${process.platform}`);
const target = `${platform}-${process.arch}`;
const isWin = process.platform === "win32";
const [pnpm, ...pnpmPrefix] = (process.env.PNPM ?? "pnpm").split(" ");

const apps = [
  {
    dir: "agent",
    name: "@teamshare/agent",
    bins: { "teamshare-agent": "dist/main.js" },
    about: "TeamShare Agent: headless volunteer daemon (enroll, store, repair, serve viewers).",
  },
  {
    dir: "relay",
    name: "@teamshare/relay",
    bins: { "teamshare-relay": "dist/main.js" },
    about: "TeamShare community relay: DHT bootstrap, signaling, TURN credentials, announcements.",
  },
  {
    dir: "publisher-server",
    name: "@teamshare/publisher-server",
    bins: {
      "teamshare-publisher-server": "dist/main.js",
      "teamshare-desktop": "dist/desktop-cli.js",
    },
    about:
      "TeamShare Publisher Server (authoritative catalog, jobs, dashboard) and the desktop publisher CLI.",
  },
];

const run = (cmd, args) =>
  cmd === pnpm
    ? execFileSync(cmd, [...pnpmPrefix, ...args], { stdio: "inherit", shell: isWin })
    : execFileSync(cmd, args, { stdio: "inherit" });

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
run(pnpm, ["exec", "tsc", "-b", ...apps.map((a) => `apps/${a.dir}`)]);

for (const app of apps) {
  const base = `teamshare-${app.dir}-${version}-${target}`;
  const dir = join(out, base);
  // Hoisted layout: real directories, no symlinks, so zip archives work on Windows.
  run(pnpm, [
    "--config.node-linker=hoisted",
    "--filter",
    app.name,
    "deploy",
    "--prod",
    "--legacy",
    dir,
  ]);
  for (const [bin, entry] of Object.entries(app.bins)) {
    if (!existsSync(join(dir, entry))) throw new Error(`${app.name}: missing ${entry}`);
    if (isWin) {
      writeFileSync(join(dir, `${bin}.cmd`), `@echo off\r\nnode "%~dp0${entry}" %*\r\n`);
    } else {
      const sh = join(dir, bin);
      writeFileSync(sh, `#!/bin/sh\nexec node "$(dirname "$0")/${entry}" "$@"\n`);
      chmodSync(sh, 0o755);
    }
  }
  writeFileSync(
    join(dir, "README.txt"),
    [
      `${app.about}`,
      ``,
      `Version: ${version}  Platform: ${target}`,
      `PRE-RELEASE. Not production ready; see docs/STATUS.md in the source archive.`,
      ``,
      `Requires Node.js 24 on PATH. Run: ${Object.keys(app.bins)
        .map((b) => (isWin ? `${b}.cmd --help` : `./${b} --help`))
        .join("  |  ")}`,
      app.dir === "publisher-server"
        ? `FFmpeg is not included: install ffmpeg/ffprobe or set TEAMSHARE_FFMPEG and TEAMSHARE_FFPROBE.`
        : ``,
      `Documentation: docs/DEPLOYMENT.md and docs/phase*/ in the source archive.`,
      ``,
    ].join("\n"),
  );
  for (const f of ["LICENSE"]) if (existsSync(f)) copyFileSync(f, join(dir, f));

  // Smoke test: the bundle must load from its own node_modules.
  execFileSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      "const m = await import('./dist/index.js'); if (!Object.keys(m).length) process.exit(1);",
    ],
    { cwd: dir, stdio: "inherit" },
  );

  if (isWin) {
    run("powershell", [
      "-NoProfile",
      "-Command",
      `Compress-Archive -Path '${dir}' -DestinationPath '${dir}.zip' -Force`,
    ]);
  } else {
    run("tar", ["-czf", `${dir}.tar.gz`, "-C", out, base]);
  }
  rmSync(dir, { recursive: true, force: true });
  console.log(`built ${base}`);
}
