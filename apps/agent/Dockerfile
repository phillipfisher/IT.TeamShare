# TeamShare Agent (headless volunteer daemon). Build context: the repository root.
#   docker build -f apps/agent/Dockerfile -t teamshare/agent .
#   docker run -d --name teamshare-agent -v teamshare-agent:/data \
#     -e TEAMSHARE_BOOTSTRAP=host:port[,host:port] -e TEAMSHARE_STORAGE_BYTES="50 GiB" teamshare/agent
# Nothing secret is baked in: the Ed25519 identity and the control token are generated on first
# start inside the /data volume. The control API stays on loopback inside the container; use
#   docker exec teamshare-agent node dist/main.js status
#   docker exec teamshare-agent node dist/main.js enroll --invite https://creator.example/invite.json --storage "20 GiB" --yes
# HyperDHT uses UDP; host networking (--network host) gives the best hole-punching results.
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 (see docs/phase4/AGENT.md).

FROM node:24-bookworm-slim AS build
WORKDIR /src
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile \
 && pnpm exec tsc -b apps/agent \
 && pnpm --filter @teamshare/agent deploy --prod --legacy /out

FROM node:24-bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data \
 && chown node:node /data
ENV NODE_ENV=production \
    TEAMSHARE_DATA_DIR=/data
WORKDIR /app
COPY --from=build --chown=root:root /out /app
USER node
VOLUME ["/data"]
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s CMD ["node", "dist/main.js", "status"]
ENTRYPOINT ["/usr/bin/tini", "--", "node", "dist/main.js"]
CMD ["start"]
