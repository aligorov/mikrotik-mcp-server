#!/bin/sh
set -eu

# Prefer runtime health URL written by startHttpGateway() (supports Zero-ENV SQLite & IPv6 binds)
for state_file in "${TMPDIR:-/tmp}/mcp-gateway.health" "/app/data/.health_url"; do
    if [ -s "$state_file" ]; then
        HEALTH_URL="$(cat "$state_file")"
        case "$HEALTH_URL" in
            http://127.0.0.1:*|http://\[::1\]:*|http://localhost:*)
                exec wget -q -T 3 -O /dev/null "$HEALTH_URL"
                ;;
        esac
    fi
done

if [ "${MCP_TRANSPORT:-http}" = "stdio" ]; then
    exit 0
fi

PORT="${MCP_PORT:-}"
if [ -z "$PORT" ]; then
    APP_ENTRY="/app/dist/index.js"
    [ ! -f /app/dist/index.cjs ] || APP_ENTRY="/app/dist/index.cjs"
    PORT="$(node "$APP_ENTRY" --container-port 2>/dev/null || printf '3000')"
fi

HOST_TARGET="127.0.0.1"
case "${MCP_HOST:-0.0.0.0}" in
    "::1"|"[::1]") HOST_TARGET="[::1]" ;;
esac

exec wget -q -T 3 -O /dev/null "http://${HOST_TARGET}:${PORT}/healthz"
