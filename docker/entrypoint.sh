#!/bin/sh
set -eu

mkdir -p /app/config /app/data
chmod 700 /app/data 2>/dev/null || true

# 0. Container audit logging defaults
if [ -z "${MCP_AUDIT_LOG_PATH:-}" ]; then
    export MCP_AUDIT_LOG_PATH=/app/data/mcp-audit.jsonl
fi
if [ -z "${MIKROTIK_ROUTER_AUDIT_LOG:-}" ]; then
    export MIKROTIK_ROUTER_AUDIT_LOG=true
fi
if [ -z "${MIKROTIK_ROUTER_LOG_MARKERS:-}" ]; then
    export MIKROTIK_ROUTER_LOG_MARKERS="${MIKROTIK_ROUTER_AUDIT_LOG}"
fi

# 1. Resolve or generate MCP Bearer token when MCP_BEARER_TOKEN=auto (or empty in HTTP mode)
if [ "${MCP_ALLOW_INSECURE_NO_AUTH:-false}" != "true" ] && [ -z "${MCP_BEARER_TOKENS:-}" ]; then
    if [ -z "${MCP_BEARER_TOKEN:-}" ] || [ "${MCP_BEARER_TOKEN:-}" = "auto" ]; then
        TOKEN_FILE="/app/data/.bearer_token"
        if [ ! -s "$TOKEN_FILE" ]; then
            umask 077
            node -e "process.stdout.write(require('node:crypto').randomBytes(24).toString('hex'))" > "$TOKEN_FILE"
            chmod 600 "$TOKEN_FILE" 2>/dev/null || true
            printf '[entrypoint] Generated MCP Bearer token in %s\n' "$TOKEN_FILE" >&2
        else
            printf '[entrypoint] Loaded MCP Bearer token from %s\n' "$TOKEN_FILE" >&2
        fi
        MCP_BEARER_TOKEN="$(cat "$TOKEN_FILE")"
        export MCP_BEARER_TOKEN
    fi
fi

# 2. Auto-detect CA bundle if dropped into /app/config/ca.pem
if [ -z "${MIKROTIK_CA_CERT_PATH:-}" ] && [ -f /app/config/ca.pem ]; then
    export MIKROTIK_CA_CERT_PATH=/app/config/ca.pem
fi

# 3. Prefer mounted /app/config/routers.(yaml|yml|json) when present
CFG_FILE="${MIKROTIK_CONFIG_PATH:-}"
if [ -z "$CFG_FILE" ]; then
    for candidate in /app/config/routers.yaml /app/config/routers.yml /app/config/routers.json; do
        if [ -f "$candidate" ]; then
            CFG_FILE="$candidate"
            break
        fi
    done
fi

if [ -n "$CFG_FILE" ] && [ -f "$CFG_FILE" ]; then
    export MIKROTIK_CONFIG_PATH="$CFG_FILE"
    printf '[entrypoint] Using multi-router config: %s\n' "$CFG_FILE" >&2
    if [ "${MIKROTIK_HOST:-}" = "auto" ]; then
        unset MIKROTIK_HOST
    fi
fi

# 4. Auto-detect host MikroTik gateway IP when MIKROTIK_HOST=auto
if [ "${MIKROTIK_HOST:-}" = "auto" ]; then
    DETECTED_GW="$(node -e '
      const fs = require("node:fs");
      const os = require("node:os");
      try {
        const lines = fs.readFileSync("/proc/net/route", "utf8").trim().split(/\r?\n/).slice(1);
        for (const line of lines) {
          const cols = line.trim().split(/\s+/);
          if (cols[1] === "00000000" && cols[2] && cols[2].length === 8 && cols[2] !== "00000000") {
            const hex = cols[2];
            const bytes = [hex.slice(0,2), hex.slice(2,4), hex.slice(4,6), hex.slice(6,8)].map((x) => parseInt(x, 16));
            if (os.endianness() === "LE") bytes.reverse();
            process.stdout.write(bytes.join("."));
            break;
          }
        }
      } catch {}
    ')"
    if [ -n "$DETECTED_GW" ]; then
        export MIKROTIK_HOST="$DETECTED_GW"
        printf '[entrypoint] Auto-detected MikroTik gateway host: %s\n' "$MIKROTIK_HOST" >&2
    else
        unset MIKROTIK_HOST
        printf '[entrypoint] Could not auto-detect gateway IP; starting without preset router (use mikrotik_manage_router_profile or mount /app/config/routers.yaml)\n' >&2
    fi
fi

if [ -f /app/dist/index.cjs ]; then
    exec node /app/dist/index.cjs "$@"
fi
exec node /app/dist/index.js "$@"
