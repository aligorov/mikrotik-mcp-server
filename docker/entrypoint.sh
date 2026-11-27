#!/bin/sh
set -eu

mkdir -p /app/config /app/data
chmod 700 /app/data 2>/dev/null || true

# 0. Container SQLite state DB, audit & snapshot storage defaults
if [ -z "${MCP_DB_PATH:-}" ]; then
    export MCP_DB_PATH=/app/data/gateway.db
fi
if [ -z "${MCP_AUDIT_LOG_PATH:-}" ]; then
    export MCP_AUDIT_LOG_PATH=/app/data/mcp-audit.jsonl
fi
if [ -z "${MCP_SNAPSHOT_DIR:-}" ]; then
    export MCP_SNAPSHOT_DIR=/app/data/snapshots
fi
if [ -z "${MIKROTIK_ROUTER_AUDIT_LOG:-}" ]; then
    export MIKROTIK_ROUTER_AUDIT_LOG=true
fi
if [ -z "${MIKROTIK_ROUTER_LOG_MARKERS:-}" ]; then
    export MIKROTIK_ROUTER_LOG_MARKERS="${MIKROTIK_ROUTER_AUDIT_LOG}"
fi

# 1. Resolve or generate MCP Bearer token when initializing auth (or if gateway.db is not yet bootstrapped)
if [ "${MCP_ALLOW_INSECURE_NO_AUTH:-false}" != "true" ] && [ -z "${MCP_BEARER_TOKENS:-}" ]; then
    if [ "${MCP_BEARER_TOKEN:-}" = "auto" ] || { [ -z "${MCP_BEARER_TOKEN:-}" ] && [ -z "${MCP_READONLY_TOKENS:-}" ] && [ ! -s "${MCP_DB_PATH}" ]; }; then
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

# Always provide a writable persistence target inside the /app/config volume
if [ -z "${MIKROTIK_PERSIST_PATH:-}" ]; then
    export MIKROTIK_PERSIST_PATH="${CFG_FILE:-/app/config/routers.yaml}"
fi

# 4. Auto-detect host MikroTik gateway IP for any "auto" token in MIKROTIK_HOST / MIKROTIK_HOSTS
# Supports: "auto", "auto,10.10.20.1", "core=auto,branch=10.10.20.1", "core=https://auto:443,..."
detect_gateway_ip() {
    node -e '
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
    '
}

expand_auto_hosts() {
    RAW_LIST="$1"
    GW_IP="$2"
    DEFAULT_ID="${MIKROTIK_ROUTER_ID:-local-router}"
    RAW_LIST="$RAW_LIST" GW_IP="$GW_IP" DEFAULT_ID="$DEFAULT_ID" node -e '
      const rawStr = process.env.RAW_LIST || "";
      const raw = [];
      let cur = "", depth = 0;
      for (const ch of rawStr) {
        if (ch === "[") { depth++; cur += ch; }
        else if (ch === "]") { depth = Math.max(0, depth - 1); cur += ch; }
        else if ((ch === "," || ch === ";" || ch === "\n") && depth === 0) {
          if (cur.trim()) raw.push(cur.trim());
          cur = "";
        } else { cur += ch; }
      }
      if (cur.trim()) raw.push(cur.trim());
      const gw = process.env.GW_IP || "";
      const defaultId = process.env.DEFAULT_ID || "local-router";
      const multi = raw.length > 1;
      const autoRe = /^(([a-zA-Z0-9._-]+)=)?(https?:\/\/)?auto(:(\d+))?(\[[a-zA-Z0-9._-]+(?:,[a-zA-Z0-9._-]+)*\])?$/i;
      const out = [];
      for (const token of raw) {
        const m = autoRe.exec(token);
        if (!m) {
          out.push(token);
          continue;
        }
        if (!gw) {
          process.stderr.write(`[entrypoint] Could not auto-detect gateway IP for token "${token}"; skipping\n`);
          continue;
        }
        const explicitPrefix = m[1] || "";
        const scheme = m[3] || "";
        const portPart = m[4] || "";
        const tagPart = m[6] || "";
        const prefix = explicitPrefix || (multi ? `${defaultId}=` : "");
        out.push(`${prefix}${scheme}${gw}${portPart}${tagPart}`);
      }
      process.stdout.write(out.join(","));
    '
}

if printf '%s,%s' "${MIKROTIK_HOST:-}" "${MIKROTIK_HOSTS:-}" | grep -Eiq '(^|[,;])[[:space:]]*([A-Za-z0-9._-]+=)?(https?://)?auto(:[0-9]+)?(\[[A-Za-z0-9._,-]+\])?([[:space:]]*([,;]|$))'; then
    DETECTED_GW="$(detect_gateway_ip)"
    if [ -n "$DETECTED_GW" ]; then
        printf '[entrypoint] Auto-detected MikroTik gateway host: %s\n' "$DETECTED_GW" >&2
    fi
    if [ -n "${MIKROTIK_HOST:-}" ]; then
        EXPANDED_HOST="$(expand_auto_hosts "$MIKROTIK_HOST" "$DETECTED_GW")"
        if [ -n "$EXPANDED_HOST" ]; then
            export MIKROTIK_HOST="$EXPANDED_HOST"
        else
            unset MIKROTIK_HOST
        fi
    fi
    if [ -n "${MIKROTIK_HOSTS:-}" ]; then
        EXPANDED_HOSTS="$(expand_auto_hosts "$MIKROTIK_HOSTS" "$DETECTED_GW")"
        if [ -n "$EXPANDED_HOSTS" ]; then
            export MIKROTIK_HOSTS="$EXPANDED_HOSTS"
        else
            unset MIKROTIK_HOSTS
        fi
    fi
fi

# 5. Default Host allowlist for MikroTik /app reverse proxy & container interfaces when unset
if [ -z "${MCP_ALLOWED_HOSTS:-}" ] && [ "${MCP_ALLOW_INSECURE_NO_AUTH:-false}" != "true" ]; then
    AUTO_HOSTS="$(node -e '
      const os = require("node:os");
      const hosts = new Set(["127.0.0.1", "localhost", "[::1]", "*.routingthecloud.com"]);
      for (const addrs of Object.values(os.networkInterfaces())) {
        for (const a of addrs || []) {
          if (!a.internal && a.address && !a.address.startsWith("fe80:") && !a.address.includes("%")) {
            hosts.add(a.family === "IPv6" ? `[${a.address}]` : a.address);
          }
        }
      }
      process.stdout.write(Array.from(hosts).join(","));
    ')"
    if [ -n "$AUTO_HOSTS" ]; then
        export MCP_ALLOWED_HOSTS="$AUTO_HOSTS"
        printf '[entrypoint] Defaulting MCP_ALLOWED_HOSTS to: %s\n' "$MCP_ALLOWED_HOSTS" >&2
    fi
fi

if [ -f /app/dist/index.cjs ]; then
    exec node /app/dist/index.cjs "$@"
fi
exec node /app/dist/index.js "$@"
