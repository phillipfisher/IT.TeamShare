// Builds the embeddable browser bundle: dist-embed/teamshare-player.{js,css} plus a license notice.
import { build } from "esbuild";
import { mkdir, copyFile, writeFile, readFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, process.argv[2] ?? "dist-embed");
const pkgSrc = (p) => join(root, "packages", p, "src", "index.ts");
await mkdir(out, { recursive: true });

const entry = join(out, "entry.ts");
await writeFile(
  entry,
  'export * from "@teamshare/browser-core";\nexport * from "@teamshare/player";\n',
);
const result = await build({
  entryPoints: [entry],
  bundle: true,
  minify: true,
  sourcemap: true,
  format: "iife",
  globalName: "TeamShare",
  platform: "browser",
  target: "es2022",
  outfile: join(out, "teamshare-player.js"),
  alias: {
    "@teamshare/browser-core": pkgSrc("browser-core"),
    "@teamshare/player": pkgSrc("player"),
    "@teamshare/cbor": pkgSrc("cbor"),
  },
  nodePaths: [
    join(root, "packages", "player", "node_modules"),
    join(root, "packages", "browser-core", "node_modules"),
  ],
  legalComments: "eof",
  metafile: true,
});
await copyFile(
  join(root, "packages", "player", "src", "player.css"),
  join(out, "teamshare-player.css"),
);

// Third-party notice for every bundled package, with its declared license.
const pkgs = new Map();
for (const input of Object.keys(result.metafile.inputs)) {
  const m =
    /node_modules[\\/](?:\.pnpm[\\/][^\\/]+[\\/]node_modules[\\/])?((?:@[^\\/]+[\\/])?[^\\/]+)/.exec(
      input,
    );
  if (m) pkgs.set(m[1].replace(/\\/g, "/"), input.slice(0, m.index + m[0].length));
}
const lines = ["Third-party software bundled in teamshare-player.js", ""];
for (const [name, dir] of [...pkgs].sort()) {
  let meta = { version: "?", license: "?" };
  try {
    meta = JSON.parse(await readFile(join(root, dir, "package.json"), "utf8"));
  } catch {
    /* keep unknown */
  }
  lines.push(`${name}@${meta.version}: ${meta.license}`);
}
await writeFile(join(out, "THIRD-PARTY-NOTICES.txt"), lines.join("\n") + "\n");
await rm(entry);
console.log(`bundle written to ${out} (${pkgs.size} third-party packages)`);
