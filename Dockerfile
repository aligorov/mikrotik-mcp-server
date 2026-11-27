FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN APP_VERSION="$(node -p "require('./package.json').version")" && \
    npx tsc --noEmit && \
    ./node_modules/.bin/esbuild src/index.ts \
      --bundle \
      --platform=node \
      --format=cjs \
      --minify \
      --define:process.env.MIKROTIK_MCP_VERSION="\"${APP_VERSION}\"" \
      --outfile=/build/index.cjs

FROM alpine:3.21

ARG APP_VERSION=2.0.5

LABEL org.opencontainers.image.source="https://github.com/aligorov/routeros-aligorov" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.description="Multi-Router MCP Gateway for MikroTik RouterOS 7.24+ (v2.0 Fleet Edition)"

WORKDIR /app
ENV NODE_ENV=production \
    MCP_TRANSPORT=http \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=3000 \
    MCP_PATH=/mcp \
    MCP_DB_PATH=/app/data/gateway.db \
    MCP_AUDIT_LOG_PATH=/app/data/mcp-audit.jsonl \
    MCP_SNAPSHOT_DIR=/app/data/snapshots \
    MIKROTIK_ROUTER_AUDIT_LOG=true \
    MIKROTIK_ROUTER_LOG_MARKERS=true \
    TZ=UTC

RUN apk add --no-cache nodejs ca-certificates && \
    addgroup -S -g 10001 mcp && \
    adduser -S -D -H -u 10001 -G mcp mcp && \
    mkdir -p /app/dist /app/config /app/data /app/data/snapshots && \
    chown -R mcp:mcp /app/config /app/data && \
    chmod 700 /app/data /app/data/snapshots

COPY --from=builder /build/index.cjs /app/dist/index.cjs
COPY docker/entrypoint.sh /entrypoint.sh
COPY docker/healthcheck.sh /usr/local/bin/healthcheck.sh
RUN chmod +x /entrypoint.sh /usr/local/bin/healthcheck.sh

USER 10001:10001

EXPOSE 3000/tcp

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/entrypoint.sh"]
