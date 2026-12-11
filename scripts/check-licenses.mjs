// Fails if any production dependency uses a license outside the allow-list (permissive or GPL-compatible).
import { execFileSync } from "node:child_process";

const ALLOWED = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "0BSD",
  "MPL-2.0",
  "Unlicense",
  "CC0-1.0",
  "BlueOak-1.0.0",
  "Python-2.0",
]);

const out = execFileSync("npx --yes pnpm@12.29.0 -r licenses list --prod --json", {
  encoding: "utf8",
  shell: true,
  maxBuffer: 64 * 1024 * 1024,
});
const json = JSON.parse(out.slice(out.indexOf("{")));
const bad = [];
let total = 0;
// Some packages publish non-SPDX spellings.
const ALIASES = { "MPL 2.0": "MPL-2.0", "Apache 2.0": "Apache-2.0" };
for (const [raw, pkgs] of Object.entries(json)) {
  const license = ALIASES[raw] ?? raw;
  for (const p of pkgs) {
    total++;
    const parts = license.replace(/[()]/g, "").split(/\s+(?:OR|AND)\s+/);
    const ok = license.includes(" OR ")
      ? parts.some((x) => ALLOWED.has(x))
      : parts.every((x) => ALLOWED.has(x));
    if (!ok) bad.push(`${p.name}@${(p.versions ?? []).join(",")}: ${license}`);
  }
}
if (total === 0) {
  console.error("No production packages found; license check is not valid");
  process.exit(1);
}
if (bad.length) {
  console.error("Disallowed licenses:\n" + bad.join("\n"));
  process.exit(1);
}
console.log(`license check ok: ${total} production packages`);
