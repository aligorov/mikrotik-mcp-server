#!/bin/sh
set -eu
PORT="${MCP_PORT:-3000}"
exec wget -q -T 3 -O /dev/null "http://127.0.0.1:${PORT}/healthz"
