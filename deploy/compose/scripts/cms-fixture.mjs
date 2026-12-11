// TEST FIXTURE - NOT THE REAL CMS.
//
// Mints short-lived ES256 JWTs shaped like the CMS tokens documented in
// docs/phase0/CMS-FINDINGS.md (claims `sub`, `Id`, `Display`, repeated `role`,
// `SubscriptionLevel`), signed with the locally generated fixture key that init.mjs created.
// The Publisher Server only trusts this key because the compose demo configures the fixture's
// PUBLIC JWK as TEAMSHARE_CMS_JWK. A real deployment configures the real CMS public key instead
// and never runs this tool.
//
// Usage: docker compose run --rm -T cms-fixture [--role con_publisher] [--sub demo-publisher]
//                                               [--level 0] [--ttl 3600]
import { createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";

const KEY_FILE =
  process.env.CMS_FIXTURE_PRIVATE_JWK_FILE ?? "/run/cms-fixture/cms-fixture.private.jwk.json";

function arg(name, dflt) {
  const all = [];
  for (let i = 2; i < process.argv.length; i++)
    if (process.argv[i] === `--${name}`) all.push(process.argv[i + 1]);
  return all.length ? all : [dflt];
}

const roles = arg("role", "con_publisher");
const sub = arg("sub", "demo-publisher")[0];
const level = Number(arg("level", "0")[0]);
const ttl = Number(arg("ttl", "3600")[0]);
if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > 86_400) throw new Error("bad --ttl");

const key = createPrivateKey({ key: JSON.parse(readFileSync(KEY_FILE, "utf8")), format: "jwk" });
const now = Math.floor(Date.now() / 1000);
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const header = b64u({ alg: "ES256", typ: "JWT" });
const payload = b64u({
  sub,
  Id: sub,
  Display: `${sub} (TEST FIXTURE)`,
  role: roles.length === 1 ? roles[0] : roles,
  SubscriptionLevel: level,
  iat: now,
  exp: now + ttl,
});
const sig = sign("sha256", Buffer.from(`${header}.${payload}`), {
  key,
  dsaEncoding: "ieee-p1363",
}).toString("base64url");
process.stdout.write(`${header}.${payload}.${sig}\n`);
