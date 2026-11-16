# Changelog

All notable changes to `mikrotik-mcp-server` are documented in this file.

## [1.1.0] - 2026-11-16

### Added
- Dedicated RouterOS MCP audit logging (`McpAuditLogger`):
  - Auto-provisions `mcpdisk` (`/system/logging/action` preferring mounted non-NAND/non-tmpfs storage such as `file--volume` or USB/NVMe, falling back to `flash/mcpaudit` or `mcpaudit`) and `[MCP-LOG]` rules (`info,!account`, `warning`, `error`) when `MIKROTIK_ROUTER_AUDIT_LOG=true`.
  - Emits `[MCP]` markers via `/log/info` and `/log/warning` on mutating tool calls when `MIKROTIK_ROUTER_LOG_MARKERS=true`.
  - Writes rotated structured JSONL audit records with credential redaction to `MCP_AUDIT_LOG_PATH` (`/app/data/mcp-audit.jsonl` in container).
- `mikrotik_get_logs` gains `source` (`router_log` | `mcp_disk_log` | `gateway_audit`) and `mcp_only` filtering.
- Container defaults in `Dockerfile`, `docker/entrypoint.sh`, and `.env.example` enable audit logging out of the box.
- Dynamic `SERVER_VERSION` synchronization from `package.json` / build-time `MIKROTIK_MCP_VERSION` and OCI image version label.

### Fixed
- `RouterOsRestClient` now orders RouterOS discriminator keys (`target`, `type`, `action`, `mode`, `chain`) first in JSON payloads (fixing `400 unknown parameter` on `/system/logging/action` `PUT`/`PATCH`) and defaults empty `POST` bodies to `{}` with `Content-Type: application/json` (fixing `415 Unsupported Media Type`).
- `mikrotik_execute_script` now reports `isError: true` when `/execute` returns `syntax error (...)` or `expected end of command`.

## [1.0.0] - 2026-11-15

### Added
- Initial release of Multi-Router MikroTik RouterOS 7.24+ MCP Gateway over REST API and Binary API (`8728`/`8729`) with 35 tools, 4 resources, 5 prompts, Streamable HTTP Bearer auth, and stdio transport.
