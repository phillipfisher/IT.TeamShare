# TeamShare Publisher Server. Build context: the repository root.
#   docker build -f apps/publisher-server/Dockerfile -t teamshare/publisher-server .
# Nothing secret is baked in: configure with TEAMSHARE_* env vars or *_FILE secrets (see
# docs/phase5/PUBLISHER.md). Multi-arch: docker buildx build --platform linux/amd64,linux/arm64.

FROM node:24-bookworm-slim AS build
WORKDIR /src
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile \
 && pnpm exec tsc -b apps/publisher-server \
 && pnpm --filter @teamshare/publisher-server deploy --prod --legacy /out

FROM node:24-bookworm-slim AS runtime
# Debian's ffmpeg build (GPL); operators may instead mount their own and set TEAMSHARE_FFMPEG.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg tini \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data /import \
 && chown node:node /data
ENV NODE_ENV=production \
    TEAMSHARE_DATA_DIR=/data \
    TEAMSHARE_HOST=0.0.0.0 \
    TEAMSHARE_PORT=8080
WORKDIR /app
COPY --from=build --chown=root:root /out /app
USER node
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--", "node", "dist/main.js"]
CMD ["serve"]
