# TeamShare community relay (bootstrap / signaling / TURN credentials / announcements /
# contribution verification / stats). Build context: the repository root.
#   docker build -f apps/relay/Dockerfile -t teamshare/relay .
# Nothing secret is baked in. Mount a config (see apps/relay/relay.example.json and
# docs/phase7/RELAY.md) and pass secrets as env vars or *_FILE (Docker/Kubernetes secrets):
#   TEAMSHARE_RELAY_OPERATOR_SEED[_FILE], TEAMSHARE_RELAY_TURN_SECRET[_FILE],
#   TEAMSHARE_RELAY_ADMIN_TOKEN[_FILE], TEAMSHARE_RELAY_TURN_ACCESS_TOKEN[_FILE]
# Production TURN is an external coturn container sharing TEAMSHARE_RELAY_TURN_SECRET; generate
# its config with: docker run --rm ... teamshare/relay --print-coturn-config -
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64.
# Persistent state (receipts/replay protection, opt-outs, analytics, TURN usage and, if no
# operator seed is supplied, the generated operator seed) lives in /data: mount a volume there.

FROM node:24-bookworm-slim AS build
WORKDIR /src
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile \
 && pnpm exec tsc -b apps/relay \
 && pnpm --filter @teamshare/relay deploy --prod --legacy /out

FROM node:24-bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /config /data \
 && chown node:node /data \
 && chmod 700 /data
ENV NODE_ENV=production \
    TEAMSHARE_RELAY_CONFIG=/config/relay.json \
    TEAMSHARE_RELAY_DATA_DIR=/data
WORKDIR /app
COPY --from=build --chown=root:root /out /app
COPY --chown=root:root apps/relay/relay.example.json /config/relay.json
VOLUME ["/data"]
USER node
# HTTP API, signaling (TCP), embedded dev TURN (UDP), HyperDHT bootstrap (UDP).
EXPOSE 8080/tcp 8443/tcp 3478/udp 49737/udp
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:8080/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--", "node", "dist/main.js"]
