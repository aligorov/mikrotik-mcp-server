#!/usr/bin/env sh
set -eu

if [ -n "${MIKROTIK_MCP_BIN:-}" ] && [ -x "${MIKROTIK_MCP_BIN}" ]; then
  exec "${MIKROTIK_MCP_BIN}" "$@"
fi

if command -v mikrotik-mcp-gateway >/dev/null 2>&1; then
  exec mikrotik-mcp-gateway "$@"
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_RELEASE_BIN="${SCRIPT_DIR}/../../../target/release/mikrotik-mcp-gateway"
if [ -x "${REPO_RELEASE_BIN}" ]; then
  exec "${REPO_RELEASE_BIN}" "$@"
fi

exec npx -y mikrotik-mcp-gateway "$@"
