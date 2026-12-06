FROM rust:1-alpine AS builder

ARG APP_VERSION=""

RUN apk add --no-cache musl-dev ca-certificates tzdata binutils

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY rs ./rs

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    CRATE_VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)" && \
    if [ -n "$APP_VERSION" ] && [ "$APP_VERSION" != "$CRATE_VER" ]; then \
      echo "ERROR: APP_VERSION ($APP_VERSION) != Cargo.toml version ($CRATE_VER)" >&2; \
      exit 1; \
    fi && \
    RUST_TARGET="$(uname -m)-unknown-linux-musl" && \
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "$RUST_TARGET" --bin mikrotik-mcp-gateway && \
    BIN_PATH="target/${RUST_TARGET}/release/mikrotik-mcp-gateway" && \
    if readelf -l "$BIN_PATH" | grep -q 'INTERP'; then \
      echo "ERROR: Binary has PT_INTERP (dynamically linked); refusing FROM scratch image!" >&2; \
      readelf -l "$BIN_PATH" >&2; \
      exit 1; \
    fi && \
    ls -lh "$BIN_PATH" && \
    cp "$BIN_PATH" /tmp/mikrotik-mcp-gateway-bin && \
    chmod 0555 /tmp/mikrotik-mcp-gateway-bin

RUN mkdir -p /rootfs/app/config /rootfs/app/data/snapshots /rootfs/tmp /rootfs/etc/ssl/certs /rootfs/usr/share && \
    chown -R 10001:10001 /rootfs/app /rootfs/tmp && \
    chmod 0750 /rootfs/app /rootfs/app/config && \
    chmod 0700 /rootfs/app/data /rootfs/app/data/snapshots && \
    chmod 1777 /rootfs/tmp && \
    printf 'root:x:0:0:root:/root:/sbin/nologin\nmcp:x:10001:10001:mcp:/tmp:/sbin/nologin\n' > /rootfs/etc/passwd && \
    printf 'root:x:0:\nmcp:x:10001:\n' > /rootfs/etc/group && \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt && \
    cp -a /usr/share/zoneinfo /rootfs/usr/share/zoneinfo && \
    mv /tmp/mikrotik-mcp-gateway-bin /rootfs/mikrotik-mcp-gateway

FROM scratch

ARG APP_VERSION=3.0.0
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="mikrotik-mcp-gateway" \
      org.opencontainers.image.source="https://github.com/aligorov/routeros-aligorov" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.description="Ultra-lightweight Rust Multi-Router MCP Gateway for MikroTik RouterOS 7.24+ (v3.0 Static musl Edition)"

COPY --from=builder /rootfs /

WORKDIR /app
ENV PATH=/ \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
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
    MCP_CONTAINER_MODE=true \
    TZ=UTC

STOPSIGNAL SIGTERM
USER 10001:10001

EXPOSE 3000/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/mikrotik-mcp-gateway", "--healthcheck"]

ENTRYPOINT ["/mikrotik-mcp-gateway"]
