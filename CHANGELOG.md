# Changelog

All notable changes to `mikrotik-mcp-gateway` (formerly `mikrotik-mcp-server`) are documented in this file.

## [1.2.0] - 2026-11-20

### Added
- **Native RouterOS 7.18+ Safe Mode Controller (`mikrotik_safe_mode`)**:
  - Implements native `/safe-mode` commands (`status`, `take on-error=unroll`, `release`, `unroll`) via both REST and Binary API without relying on shell hacks or temporary schedulers.
- **Transactional Safe Mode in `mikrotik_execute_script`**:
  - Added `safe_mode: true` parameter to wrap inline script execution in native RouterOS 7.18+ `:onerror` + `/safe-mode/take on-error=unroll ... /safe-mode/release` with automatic `/safe-mode/unroll` on any script failure.
- **Dedicated QoS & Queues Tool (`mikrotik_manage_queues`)**:
  - Inspect and configure RouterOS 7.24+ QoS: `/queue/type` (CAKE parameters: `cake-bandwidth`, `cake-diffserv`, `cake-flowmode`, `cake-nat`, `cake-rtt`, `cake-ack-filter`, plus PCQ, FQ-CoDel, RED, PFIFO), `/queue/tree` (HTB), `/queue/simple`, and `/queue/interface`.
- **Extended Netwatch 2.0 Controls (`mikrotik_diagnostics`)**:
  - Added `netwatch_set`, `netwatch_enable`, and `netwatch_disable` actions with full property update support.
- **Storage Health & NAND Flash Wear Monitoring in `mikrotik_router_snapshot`**:
  - Expanded `/system/resource` queries to include `free-hdd-space`, `total-hdd-space`, `write-sect-since-reboot`, `write-sect-total`, and `bad-blocks`.
  - Added automated `storage_health` calculation and critical warnings for low disk space (<15%), NAND sector write wear, or bad blocks.
- **Graceful Truncation for Responses >32KB**:
  - Replaced hard `throw Error` on responses exceeding `MAX_RESPONSE_BYTES` with a clean UTF-8 bounded cut and informative truncation notice, keeping LLM reasoning loops uninterrupted.
- **Router Parameter Tolerance**:
  - Added support for `router_id` and `routerId` aliases across key tool schemas.

### Added
- Dynamic MCP server `instructions` (`buildServerInstructions`) guiding clients immediately when `0` routers are configured or summarizing active routers and safety workflow.
- Actionable setup guide (`mikrotik_manage_router_profile`, `env`, `--config`, `--http`, and RouterOS `mcp` user group commands) returned by `mikrotik_list_routers` when no routers are configured.
- Packaged skill bundle (`agensi-package/`, `mikrotik-agensi-skill.zip`) and logo assets.

### Changed
- Aligned `SERVER_NAME` (`mikrotik-mcp-gateway`), CLI/gateway log prefixes, `package.json`, `package-lock.json`, and `Dockerfile` `APP_VERSION` to `1.1.3`.

## [1.1.2] - 2026-11-17

### Changed
- Published npm package under `mikrotik-mcp-gateway` with `mikrotik-mcp-gateway` CLI bin (keeping `mikrotik-mcp-server` alias), `files`, and `prepack` build hook.
- Changed default CLI transport to `stdio` for desktop/npx MCP clients (while Docker image keeps `MCP_TRANSPORT=http`).
- Added `--help` / `-h` and `--version` / `-v` CLI flags and updated `README.md` with `npx -y mikrotik-mcp-gateway` Quick Start examples.

## [1.1.1] - 2026-11-17

### Fixed
- Security audit fixes across gateway, clients, audit logging, and hardening (`AUDIT-2026-11-17.md`), including HTTP session bearer-token binding, wildcard `Host` validation, disconnect-safe stateless slot lifecycle, tagged Binary API `/cancel`, FIFO REST semaphore, custom CA fail-closed checks, audit boundary redaction, `.id`-based logging rule repair, multiset `compare_routers` diff with firewall order check, TLS downgrade guards, and non-root Docker execution (`10001:10001`).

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
