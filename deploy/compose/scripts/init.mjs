// TeamShare compose demo: one-shot key/secret generation. DEMO ONLY - NOT FOR PRODUCTION.
//
// Runs inside the publisher-server image (cwd /app) as the non-root `node` user. It writes:
//   /data        (volume demo-secrets)      server + relay secrets, public trust material,
//                                           the demo invitation and the TEST FIXTURE public JWK
//   /home/node   (volume cms-fixture-keys)  the TEST FIXTURE CMS *private* JWK (only the
//                                           cms-fixture tool mounts this volume)
// Nothing here is committed to git. In production the creator root seed is generated and kept
// OFFLINE (see docs/DEPLOYMENT.md); this demo keeps it in a volume for convenience only.
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { keyPairFromSeed, sign, toHex } from "@teamshare/crypto";
import { HyperDHT } from "@teamshare/native-network";
import { encode } from "@teamshare/protocol";

const OUT = process.env.DEMO_SECRETS_DIR ?? "/data";
const CMS_OUT = process.env.DEMO_CMS_FIXTURE_DIR ?? "/home/node";
const SIGNALING = (process.env.DEMO_SIGNALING_URLS ?? "").split(",").filter(Boolean);
const DONE = join(OUT, ".initialised");

if (existsSync(DONE)) {
  console.log("init: demo secrets already present; nothing to do");
  process.exit(0);
}

const write = (dir, name, data) =>
  writeFileSync(join(dir, name), data.endsWith("\n") ? data : `${data}\n`, { mode: 0o600 });
const seedHex = () => randomBytes(32).toString("hex");
const bytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));

// Creator root (offline in production) and the Publisher Server's delegated signing key.
const rootSeed = seedHex();
write(OUT, "creator-root.seed", rootSeed);
const root = keyPairFromSeed(bytes(rootSeed));
write(OUT, "creator-root.pub", toHex(root.publicKey));

const serverSeed = seedHex();
write(OUT, "server-key.seed", serverSeed);
const serverPub = toHex(keyPairFromSeed(bytes(serverSeed)).publicKey);
// Exercise the real operator CLI for the delegation (role server: catalog,publish,assign).
const delegation = execFileSync(
  process.execPath,
  [
    "dist/main.js",
    "delegate",
    "--root-seed-file",
    join(OUT, "creator-root.seed"),
    "--delegate",
    serverPub,
    "--role",
    "server",
    "--days",
    "30",
  ],
  { encoding: "utf8" },
).trim();
write(OUT, "server.delegation", delegation);

write(OUT, "kek", seedHex());
write(OUT, "csrf-secret", seedHex());
const publisherDhtSeed = seedHex();
write(OUT, "publisher-dht.seed", publisherDhtSeed);
write(
  OUT,
  "publisher-dht.pub",
  toHex(HyperDHT.keyPair(Buffer.from(publisherDhtSeed, "hex")).publicKey),
);

// Relay operator identity, TURN REST secret, admin token.
write(OUT, "relay-operator.seed", seedHex());
write(OUT, "turn-secret", randomBytes(24).toString("base64url"));
write(OUT, "relay-admin-token", randomBytes(32).toString("base64url"));

// Demo publisher bridge identity (see bridge.mjs): the HyperDHT key Agents are invited to.
const bridgeSeed = seedHex();
write(OUT, "bridge.seed", bridgeSeed);
const bridgePub = toHex(keyPairFromSeed(bytes(bridgeSeed)).publicKey);

// TEST FIXTURE standing in for the CMS signing key (ES256 / P-256). NOT the real CMS.
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const pubJwk = publicKey.export({ format: "jwk" });
write(
  OUT,
  "cms-fixture.public.jwk.json",
  JSON.stringify({ kty: pubJwk.kty, crv: pubJwk.crv, x: pubJwk.x, y: pubJwk.y }),
);
write(
  CMS_OUT,
  "cms-fixture.private.jwk.json",
  JSON.stringify(privateKey.export({ format: "jwk" })),
);

// Root-signed invitation (same canonical form as signInvitation in apps/agent/src/invitation.ts).
const invitation = {
  v: 1,
  creator: toHex(root.publicKey),
  name: "TeamShare compose demo creator (TEST)",
  publisherKey: bridgePub,
  ...(SIGNALING.length ? { signalingUrls: SIGNALING } : {}),
  delegations: [Buffer.from(delegation, "base64").toString("hex")],
};
invitation.sig = toHex(sign("teamshare/v1/invitation", encode(invitation), root.secretKey));
write(OUT, "invitation.json", JSON.stringify(invitation, null, 2));

write(OUT, ".initialised", new Date().toISOString());
console.log(`init: creator ${toHex(root.publicKey)}`);
console.log(`init: server key ${serverPub}, bridge key ${bridgePub}`);
console.log("init: demo secrets written (TEST FIXTURE CMS key generated; not the real CMS)");
