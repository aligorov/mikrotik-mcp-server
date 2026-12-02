FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

ARG APP_VERSION=""

WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --ignore-scripts
COPY src ./src
RUN PKG_VERSION="$(node -p "require('./package.json').version")" && \
    if [ -n "$APP_VERSION" ] && [ "$APP_VERSION" != "$PKG_VERSION" ]; then \
      echo "ERROR: APP_VERSION ($APP_VERSION) != package.json version ($PKG_VERSION)" >&2; \
      exit 1; \
    fi && \
    npx tsc --noEmit && \
    ./node_modules/.bin/esbuild src/index.ts \
      --bundle \
      --platform=node \
      --format=cjs \
      --minify-whitespace \
      --minify-syntax \
      --keep-names \
      --define:process.env.MIKROTIK_MCP_VERSION="\"${PKG_VERSION}\"" \
      --outfile=/build/index.cjs

FROM alpine:3.24

ARG APP_VERSION=2.3.0
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="mikrotik-mcp-gateway" \
      org.opencontainers.image.source="https://github.com/aligorov/routeros-aligorov" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.description="Multi-Router MCP Gateway for MikroTik RouterOS 7.24+ (v2.3 Fleet, Security & Auto-Ban IDS Edition)"

WORKDIR /app
ENV NODE_ENV=production \
    MCP_TRANSPORT=http \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=3000 \
    MCP_PATH=/mcp \
    MCP_DB_PATH=/app/data/gateway.db \
    MCP_INCIDENTS_DB_PATH=/app/data/incidents.db \
    MCP_AUDIT_LOG_PATH=/app/data/mcp-audit.jsonl \
    MCP_SNAPSHOT_DIR=/app/data/snapshots \
    MIKROTIK_ROUTER_AUDIT_LOG=true \
    MIKROTIK_ROUTER_LOG_MARKERS=true \
    TMPDIR=/tmp \
    SQLITE_TMPDIR=/tmp \
    MCP_HEALTH_STATE_FILE=/tmp/mcp-gateway.health \
    TZ=UTC

RUN apk upgrade --no-cache && \
    apk add --no-cache nodejs ca-certificates tzdata && \
    addgroup -S -g 10001 mcp && \
    adduser -S -D -H -u 10001 -G mcp mcp && \
    mkdir -p /app/dist /app/config /app/data /app/data/snapshots && \
    chown -R mcp:mcp /app/config /app/data && \
    chmod 750 /app/config && \
    chmod 700 /app/data /app/data/snapshots

COPY --from=builder --chmod=0444 /build/index.cjs /app/dist/index.cjs
COPY --chmod=0555 docker/entrypoint.sh /entrypoint.sh
COPY --chmod=0555 docker/healthcheck.sh /usr/local/bin/healthcheck.sh

STOPSIGNAL SIGTERM
USER 10001:10001

EXPOSE 3000/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/entrypoint.sh"]
