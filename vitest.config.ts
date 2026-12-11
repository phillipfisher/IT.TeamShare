import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const src = (p: string) => fileURLToPath(new URL(`./packages/${p}/src/index.ts`, import.meta.url));
const app = (p: string) => fileURLToPath(new URL(`./apps/${p}/src/index.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@teamshare/cbor": src("cbor"),
      "@teamshare/crypto": src("crypto"),
      "@teamshare/protocol": src("protocol"),
      "@teamshare/storage": src("storage"),
      "@teamshare/native-network": src("native-network"),
      "@teamshare/webrtc-gateway": src("webrtc-gateway"),
      "@teamshare/browser-core": src("browser-core"),
      "@teamshare/distributed-engine": src("distributed-engine"),
      "@teamshare/replication": src("replication"),
      "@teamshare/verification": src("verification"),
      "@teamshare/media": src("media"),
      "@teamshare/player": src("player"),
      "@teamshare/publisher-core": src("publisher-core"),
      "@teamshare/live": src("live"),
      "@teamshare/agent": app("agent"),
      "@teamshare/publisher-server": app("publisher-server"),
      "@teamshare/relay": app("relay"),
    },
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "apps/*/test/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    pool: "forks",
  },
});
