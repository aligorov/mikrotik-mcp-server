# Changelog

All notable changes to `mikrotik-mcp-gateway` (formerly `mikrotik-mcp-server`) are documented in this file.

## [3.0.6] - 2026-12-30

### Added
- **Admin Token Recovery from Container / Data Volume**:
  - **CLI Recovery (`--reset-admin-token`, `--reset-token-code`, `--policy-id`, `--revoke-other-admins`, `--token-stdin`, `--db-path`)**: Resets or rotates an administrator Bearer token directly in SQLite (`gateway.db`) while preserving configured router profiles and gateway settings, works both via `docker exec` on a running container (without touching `.mcp-gateway.health`) and on stopped containers, and blocks plaintext `--token` CLI flags to avoid exposing secrets in `ps`.
  - **Live DB Auth Sync (`PRAGMA data_version`)**: Running HTTP gateways automatically reload external SQLite policy updates on the next request (`GatewayHttpState::sync_security_if_db_changed`) without requiring a container restart.
  - **Zero-Shell WinBox Volume Trigger (`reset-admin-token` → `reset-code.txt` + `/dashboard`)**: Dropping a regular file named `reset-admin-token` in `/app/data` (`mcp-data` in WinBox → Files) consumes the trigger cleanly (rejecting symlinks), writes a `0600` one-time reset code to `reset-code.txt` (SHA-256 stored in `schema_meta`), and unlocks the `/dashboard` reset form (`POST /api/dashboard/reset-token`, protected by IP allowlists, `Origin == Host`, rate limiting, and `policy:reset_admin_token` audit logging).

## [3.0.5] - 2026-12-30

### Added
- **Streaming Progress (`notifications/progress`) & `GET /mcp` SSE Fan-Out**: Added staged `notifications/progress` notifications in `mikrotik_export_config`, per-second ticks in `mikrotik_packet_capture`, start/complete notifications in `mikrotik_torch`, `mikrotik_monitor_traffic`, and `mikrotik_watch_logs`, and automatic `GET /mcp` SSE stream fan-out when `POST /mcp` uses `application/json` (`rs/server/http_gateway.rs`).
- **Interactive MCP Elicitation (`elicitation/create`)**: Added `ElicitationBroker` (`rs/server/elicitation.rs`) tracking `capabilities.elicitation` during `initialize` and requesting operator confirmation before high-risk mutations (`mikrotik_fleet_execute`, `mikrotik_execute_script`, power actions, firewall/interface/IP/routing removals, IDS quarantine, user/service edits, router profile removal, and token revocation) over both `stdio` and Streamable HTTP (`202 Accepted` on client reply), controlled via `elicitationEnabled` (`MCP_ELICITATION_ENABLED`) and `requireElicitationForRisky` (`MCP_REQUIRE_ELICITATION`).
- **Granular RBAC (`rs/rbac.rs`)**: Expanded Bearer roles beyond `admin`/`readonly`/`ingest` to include `operator`, `firewall-admin`, and `vpn-operator` (`MCP_OPERATOR_TOKENS`, `MCP_FIREWALL_TOKENS`, `MCP_VPN_TOKENS`), with automatic SQLite `access_policies` table migration (`rs/storage.rs`), raw REST/API escape-hatch guards, secret redaction for all non-`admin` roles, centralized `RouterManager` policy mutations (`rs/clients/mod.rs`), and updated `/dashboard` role controls.
- **Zero-Dependency OpenTelemetry OTLP/HTTP Tracing (`rs/telemetry.rs`)**: Added optional async batch span export (`POST .../v1/traces`) with W3C `traceparent` propagation (`traceparent` HTTP header & `_meta.traceparent`), SSRF/metadata protections (`rs/net_safety.rs`), and live reconfiguration via `OTEL_EXPORTER_OTLP_*` / `MCP_OTLP_*`, `mikrotik_manage_gateway_policy`, and `/dashboard`.
- **One-Command Multi-Client Plugin Packaging (`plugins/mikrotik-mcp/`)**: Packaged a unified plugin bundle and marketplace manifests for Claude Code (`.claude-plugin/`), Codex (`.agents/plugins/`, `.codex-plugin/`), Google Antigravity (`plugin.json`, `mcp_config.json`), Cursor (`.cursor-plugin/`), and Gemini CLI (`gemini-extension.json`).

### Security
- Updated `serde_json` to 1.0.157 and authorized protected requests before JSON extraction. Replaced `chrono` with `jiff`, preserving UTC millisecond timestamps and RouterOS certificate date parsing. Updated legacy Node dependencies `axios` and `hono`.
- Enforced native startup restrictions across restarts and live reloads. Ignored persisted authentication opt-outs. Hardened `denyPowerActions` for normalized command paths, arbitrary scripts and deferred execution. Restricted fleet sync generation to write-capable sessions.
- Required bidirectional UDP evidence or an explicitly verified CrowdSec ban for automatic remediation. Flagged disabled or incorrect IDS guard rules before making changes.

### Reliability
- Kept admitted operations alive through HTTP response timeouts and client disconnects. Marked uncertain Binary API writes for reconciliation and retired stalled connections.
- Moved watcher writes off async workers, retained failed incident batches, and added audit backpressure, retries and loss counters. Added bounded webhook delivery retries with per-occurrence idempotency keys and notifications for severity escalation and repeated VRRP failover.
- Added default and container tests and strict Clippy checks to `scripts/release.sh`.

## [3.0.4] - 2026-12-19

### Changed
- **YAML Parser Migration (`serde-saphyr`)**: Replaced deprecated `serde_yaml` / `unsafe-libyaml` (`RUSTSEC-2024-0449`) with pure-Rust `serde-saphyr` v3.1.0; malformed or duplicate-key YAML config files are now rejected strictly.
- **Dependency Upgrades & Hygiene**: Upgraded `rusqlite` to `0.44.0` (`libsqlite3-sys` `v0.41.0`, SQLite >= 3.54, mitigating `RUSTSEC-2026-0459` / `CVE-2026-119375`), replaced `rustls-pemfile` (`RUSTSEC-2025-0134`) with `rustls-pki-types` (`PemObject`), added a bounded regex cache (256 entries) in `schema_validator.rs`, and cleared all remaining `clippy` warnings.
- **OpenSpec Spec-Driven Workflow**: Added `openspec/` configuration, synced 4 capability specifications (`gateway-security-controls`, `async-storage-resilience`, `ids-defense-hardening`, `dependency-supply-chain`), and archived `2026-12-19-harden-audit-followups`.

### Security & Hardening
- **Gateway Controls**: Centralized settings mutation in `RouterManager::apply_settings_patch` (full validation parity between dashboard and MCP `update_settings`), added HTTP header-read and request timeouts (exempting active SSE streams), bounded per-IP rate limiting for failed auth and `/api/dashboard/setup*` (`429`), enforced `readOnlyMode` on dashboard admin mutations (allowing `{"readOnlyMode": false}` unlock), redacted `username`/`caCertPath`/`detectedGatewayIp` on `GET /api/dashboard/routers` for `mikrotik:read`, and added missing audit records for CA, policy, default-router, setup-test, snapshot view/download, and `resources/read` actions.
- **Async Storage & File Safety**: Added symlink-safe `0600` file creation and scoped `0700` directory creation (never chmodding pre-existing parent dirs), tail-based audit log reading with a bounded background writer, single-transaction `IncidentsDatabase::upsert_batch`, fail-closed non-container DB bootstrap/settings reads, poison-safe DB mutex handling, and `tokio::task::spawn_blocking` offloading across dashboard, snapshot tools, and resources.
- **IDS Hardening**: Capped `AlertIngestor.burst_seen_at_ms` at 10,000 entries, isolated NSM alert eviction from open watcher incidents, required explicit `"crowdsec_verified": true` alongside a `"ban"` decision (rather than trusting `source="crowdsec"` alone) to bypass stateless-UDP anti-spoofing guardrails, sanitized control chars/quotes in scenarios and RouterOS login-failure logs, switched `provision_static_guard_rules` to strict queries, re-checked `resolve_config()` inside `with_router_lock`, ensured `FleetWatcher::new` initializes the rustls crypto provider, and added per-item `.id` fallback with `failed_connection_removals` reporting.

## [3.0.3] - 2026-12-19

### Changed
- **DB-only Container Mode (`--features container`)**: Container builds now load configuration, router profiles, and Bearer policies exclusively from `/app/data/gateway.db`, ignore conflicting env flags, validate listener `httpPath`, and store health state in `/app/data/.mcp-gateway.health`.

### Security & Hardening
- **Crash & Runtime Safety**: Prevented `read_snapshot_chunk` integer overflow panic, UTF-8 slice panic in `strip_ipv4_mapped_prefix`, and moved `env::set_var`/`remove_var` before Tokio runtime creation.
- **Auth, RBAC & Power-Action Guards**: Removed `allowInsecureNoAuth` from MCP settings updates (and blocked DB-driven runtime auth disable), closed the `mikrotik_config_snapshots` fleet-flag `show_sensitive` bypass, masked webhook/CA secrets in `mikrotik_manage_gateway_policy`, blocked `import_dry_run` in read-only mode, routed generic REST/API reads through `RouterAccountRole::Read`, scrubbed fenced JSON blocks and `contents`/`source`/`on-event`, and hardened `denyPowerActions` (`saved_script` fail-closed, `backup/load`, `package/update/install`, `script/run`, `import`, `write_file`, `reset-conf`).
- **SSRF, TLS & Credentials**: Added leaf module `rs/net_safety.rs` with IP canonicalization, transition-IPv6/private/metadata blocking, DNS-pinned outbound clients for webhooks and changelog feeds, `Policy::none()`, bounded bodies/caches, `channel` allowlisting, `RouterProfile::validate()` host/basePath checks, `caCertPath` disabled via dashboard/MCP, `tls_verify=true` defaults, shared `ensure_credentials_resupplied`, aligned Binary API custom CA semantics onto WebPKI roots, and `Content-Type`/`Origin` checks.
- **DoS Limits, Policy Transactions & Headers**: Added JSON-RPC batch/size limits, Binary API word/item/non-canonical length limits + RAII `/cancel` drop guard, per-client session & SSE caps, `stdio` bounds, in-memory cached Bearer policy digests, transactional last-active-admin enforcement, strict `/api/dashboard/settings` validation with live watcher/audit reload, CSPRNG `0600` + `sync_all()` atomic writes, global security headers and SHA-256 `script-src` CSP, expanded audit redaction, and removed hardcoded `*.routingthecloud.com` defaults.

## [3.0.2] - 2026-12-09

### Fixed
- **Literal `*` in RouterOS REST `.id` Segments (`rs/clients/rest_client.rs`, `rs/logging.rs`, `rs/monitoring.rs`)**: Preserve literal `*` when encoding REST path segments so RouterOS `.id` values (e.g. `*1A`) are not double-encoded into `%2A` during `PATCH`/`DELETE`.
- **IDS Auto-Ban Settings Normalization & NAT Conntrack Resilience (`rs/monitoring.rs`, `rs/storage.rs`, `rs/server/dashboard.rs`)**: Normalize `idsAutoBanMinSeverity` legacy aliases (`high`/`medium` -> `critical`/`warning`), canonicalize `idsAutoBanCrowdSecOnly` / `idsAutoBanCrowdsecOnly`, match NAT `reply-src-address`/`reply-dst-address` in `IdsAutoRemediator`, chunk conntrack removals in batches of 50, and treat conntrack cleanup as best-effort after address-list upsert.
- **RouterOS Binary API `numbers` Parameter in IDS Remediation (`rs/tools/ids_remediation_tools.rs`, `rs/monitoring.rs`)**: Send `numbers` instead of `.id` on Binary API `.../set` and `.../remove` commands.
- **Immediate Drain on `RouterOsBinaryClient::close()` (`rs/clients/binary_client.rs`)**: Drain `pending_by_tag` and `untagged_queue` on close so in-flight commands fail immediately instead of hanging until timeout.
- **Live HTTP Security Reload & Active Session Policy Tightening (`rs/clients/mod.rs`, `rs/server/http_gateway.rs`, `rs/tools/gateway_tools.rs`)**: Trigger `GatewayHttpState::reload_security_from_db()` immediately after `mikrotik_manage_gateway_policy(action="update_settings")` and apply tightened `denyPowerActions` / `readonly` policy to active HTTP sessions.
- **SQLite Root CA Propagation in Discovery Probing (`rs/tools/discovery_tools.rs`)**: Pass `manager.default_root_ca()` into `RouterOsRestClient::with_root_ca` and `RouterOsBinaryClient::with_root_ca` during `mikrotik_discover_routers(probe=true)`.
- **Deterministic Parity Tests & Agent Guardrails (`rs/tests/parity.rs`, `AGENTS.md`, `.deslop-please.allow`)**: Replace `tokio::time::sleep` polling loop with `ids_auto_remediator.flush_pending().await`, add regression tests for live security reload and Binary API `close()` draining, and add `deslop-please` baseline gate.

## [3.0.1] - 2026-12-06

### Added

- First-run setup at `/dashboard` uses a one-time code from `setup-code.txt` in the gateway data volume. Enter the router address and credentials, test the connection, then save and copy the generated admin Bearer token.
- SQLite saves the first router, settings and Bearer token hashes in one transaction and consumes the setup code. The wizard also supports an unconfigured `3.0.0` database with a matching legacy `.bearer_token`.
- **Settings & Routers** manages router profiles, access policies, IP allowlists and custom CA certificates from the dashboard.
- The dashboard shows the running gateway version.

## [3.0.0] - 2026-12-06

### Changed (Full Rust Rewrite + Ultra-Minimal Static `musl` `FROM scratch` Container)
- **Complete Rust Port (`rs/`, 100% Protocol, Schema & SQLite Parity)**: Rewrote the entire gateway in native Rust (`tokio`, `axum`, `reqwest` + `rustls`, `rusqlite` bundled SQLite, `serde_json`, `mimalloc` on `musl`) keeping 100% compatibility with existing `gateway.db`, `incidents.db`, `routers.yaml`, CLI flags, Streamable HTTP + `stdio` transports, `/dashboard`, `/api/ingest/alerts`, all 56 MCP tools, 6 static + `2N` dynamic resources, 2 resource templates, and 7 prompts.
- **`FROM scratch` Static `musl` Container (`Dockerfile`, `docker-compose.yml`)**: Switched from `alpine:3.24` + Node.js (`81.3 MiB` container / `143.0 MiB` idle RAM on RB5009) to a statically linked `+crt-static` `musl` binary on `FROM scratch` with `USER 10001:10001`, built-in `--entrypoint` & `--healthcheck`, `/etc/ssl/certs/ca-certificates.crt`, and `/usr/share/zoneinfo` — shrinking compressed container size to **3.74 MB** (**11.7 MB** unpacked Docker usage) and measured idle container memory to **10.16 MiB** (**39.76 MiB** at 20 concurrent active SSE sessions).
- **In-Process Security & Lifecycle Parity**: Native `--entrypoint` resolves Docker `*_FILE` secrets, `auto` gateway IP detection via `/proc/net/route`, `MCP_STRIP_ENV=true` secret scrubbing, `Stdio` EOF task draining via `JoinSet`, and `SIGTERM`/`SIGINT` graceful SQLite WAL checkpoints.

## [2.3.1] - 2026-12-02

### Fixed (Security & Large Address-List Resilience)
- **Strict Fail-Closed `evaluateIdsGuardrails` (`src/tools/ids-remediation-tools.ts`)**: Replaced silent `catch -> []` error swallowing on security-critical topology/allowlist lookups (`My_IP`, `BF_Allowlist`, `/ip/address`, `/interface/list/member`) and network/timeout errors on optional topology menus with explicit fail-closed rejections so large router timeouts can never bypass `My_IP` / `BF_Allowlist` protection.
- **Targeted `.query` Address-List Lookups + 60s Query Timeout (`ids-remediation-tools.ts`, `ids-auto-remediator.ts`, `router-manager.ts`, `rest-client.ts`)**: Switched all IDS `address-list` queries (`My_IP`/`BF_Allowlist`, `unban`, upsert) to server-side `.query` filtering with `timeoutMs: 60000`, avoiding 29k+ entry full-table scans on large CAPI/blocklist routers.

## [2.3.0] - 2026-12-02

### Added (Guarded Autonomous IDS Auto-Ban & TLS/IPv6 Hardening Support)
- **Guarded Autonomous IDS Auto-Remediator (`src/monitoring/ids-auto-remediator.ts`)**: Added non-blocking asynchronous auto-remediation for confirmed NSM/CrowdSec alerts (`idsAutoBanEnabled`, `idsAutoBanRouter`, `idsAutoBanTimeout`, `idsAutoBanCrowdSecOnly`, `idsAutoBanMinSeverity`), backed by both `MCP_IDS_AUTO_BAN_*` env vars and live SQLite `gateway.db` `update_settings` toggles.
- **Fail-Closed Safety Guarantees**: Every auto-ban runs `evaluateIdsGuardrails` (protecting `My_IP`, `BF_Allowlist`, internal/LAN subnets, WireGuard/BGP/OSPF peers, DNS resolvers, and blocking unverified stateless UDP), installs RAM-only TTL'd `Suricata_Drop` rules (`ip`/`ipv6`) **before** terminating matching active/FastTrack conntrack flows, deduplicates per-target bursts with cooldown tracking, and logs outcomes into `McpAuditLogger` and `incidents.db`.

## [2.2.0] - 2026-12-02

### Added (Suricata / CrowdSec / EveBox IDS Integration — 56 Tools Total)
- **Dedicated SQLite Incident Store (`src/storage/incidents-db.ts`)**: Added `IncidentsDatabase` and `resolveIncidentsDbPath` (`/app/data/incidents.db` by default) to store normalized external IDS alerts and remediation audit state independently from `gateway.db`.
- **Authenticated Alert Ingest Endpoint (`POST /api/ingest/alerts`, `src/monitoring/alert-ingest.ts`)**: Added `AlertIngestor` and `normalizeAlertPayload` supporting Suricata EVE JSON, CrowdSec HTTP notifications, and generic alerts, protected by dedicated `'ingest'`-role Bearer tokens (blocked with HTTP `403` on `/mcp` and `/api/dashboard/*`) and `ingestAllowedIps` CIDR filtering (`MCP_INGEST_TOKENS` / `MCP_INGEST_ALLOWED_IPS`).
- **Automated Safe-Mode RouterOS IDS Remediation (`mikrotik_ids_remediate`, `src/tools/ids-remediation-tools.ts`)**: Added the 56th MCP tool (`evaluateIdsGuardrails`, Safe Mode provisioning for `mcp-ids-raw` subchain and `Suricata_Quarantine` forward/raw blocklists with `My_IP` and `BF_Allowlist` protection).
- **Dashboard & Fleet Watcher Integration**: Surfaced IDS incidents and ingest visibility in `/dashboard`, `/api/dashboard/incidents`, and `mikrotik_fleet_incidents`.

## [2.1.1] - 2026-12-01

### Fixed (Live RB5009 Container Runtime & Payload Bounding)
- **Graceful `SIGTERM` & SQLite WAL Checkpoint on MikroTik `/container` (`Dockerfile`, `docker-compose.yml`)**: Removed `/sbin/tini` from the image `ENTRYPOINT` (keeping `init: true` in `docker-compose.yml`) because RouterOS `/container` checks PID 1's `SigCgt` bitmask before sending `SIGTERM` — `tini` leaves `SigCgt=0` and caused RouterOS to immediately `SIGKILL` the container, whereas `node` directly registers `SIGTERM`/`SIGINT` handlers (`SigCgt=0x4602`), allowing `gateway.close()` and `PRAGMA wal_checkpoint(TRUNCATE)` to execute cleanly on stop.
- **32 KiB MCP Budget Enforcement in Certificate & Bridge VLAN Diagnostics**:
  - `mikrotik_manage_certificates(action='audit_expiry')`: excludes healthy unmodified third-party `ca-store` root CAs from the `certificates` array by default (`ca_roots_healthy_omitted`, opt-in via `include_ca_store=true`) and adaptively caps serialized output below 24 KiB so routers with 150+ CA roots never truncate JSON.
  - `mikrotik_diagnose_bridge_vlan`: queries compact `/interface/bridge/host` `proplist`, defaults `fdb_limit` to `30`, and adaptively bounds `fdb_summary.entries` below 24 KiB so large switch FDB tables always return valid JSON.

## [2.1.0] - 2026-12-01

### Fixed & Hardened (Docker, SQLite SSOT & RBAC Audit — `AUDIT-2026-12-01.md`)
- **Container Base & OS CVE Remediation (`CRITICAL`)**: Upgraded runtime base image from `alpine:3.21` (17 CVEs: 1 Critical `CVE-2026-4738` in `zlib 1.3.2-r1`, 6 High in `sqlite 3.48.0-r4`) to `alpine:3.24` with `apk upgrade --no-cache`, delivering `zlib 1.4-r0`, `sqlite-libs 3.53.4-r0`, and `nodejs 24.22.3-r0` LTS across `linux/arm64`, `linux/amd64`, `linux/arm/v7`, and `linux/386`.
- **PID 1 Init, Timezones, Immutable Code & Read-Only Rootfs (`HIGH`/`MEDIUM`)**: Added `/sbin/tini` as PID 1, `tzdata` for accurate container `TZ`, root-owned immutable code/scripts (`0444`/`0555`), BuildKit npm cache mount + `--keep-names` bundle stack traces, `TMPDIR`/`SQLITE_TMPDIR=/tmp`, read-only `/app/config:ro` fallback for `MIKROTIK_PERSIST_PATH`, lightweight state-file healthcheck (`MCP_HEALTH_STATE_FILE`), and a hardened first-party `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs: /tmp`, `pids_limit: 128`, log rotation).
- **Docker `*_FILE` Secrets & Native Zero-ENV SQLite Mode (`HIGH`/`MEDIUM`)**: Added `*_FILE` secret loading in both `docker/entrypoint.sh` and `src/config/loader.ts` (`readSecretEnvOrFile`), native `--container-ready` / `--container-import` / `--container-run` / `--container-port` + `MCP_STRIP_ENV=true` (`env -i` runtime secret wiping), seamless absorption of legacy `container-runtime.db`, `PRAGMA busy_timeout = 15000`, `PRAGMA foreign_keys = ON`, `-wal`/`-shm` `0600` hardening, and `PRAGMA wal_checkpoint(TRUNCATE)` on graceful shutdown.
- **Dynamic Read-Only Secret Scrubbing & Build Context Hygiene (`MEDIUM`)**: Fixed `mcp-factory.ts` so dynamically enabling `readOnlyMode: true` in SQLite immediately scrubs secrets on already-initialized sessions, scrubbed SNMP community `name` in read-only outputs and `McpAuditLogger`, excluded `*.db*`, `.bearer_token`, `data/`, logos, and zip archives from `.dockerignore`/`.gitignore`, and enabled SLSA `--provenance=mode=max --sbom=true` in `scripts/release.sh`.

### Added (6 New RouterOS 7.24+ MCP Tools — 55 Tools Total)
- **`mikrotik_manage_certificates`**: TLS certificate expiration & service-binding audit (`audit_expiry` across `www-ssl`, `api-ssl`, DoH, SSTP, OVPN, IPsec), local Root CA + SAN server certificate provisioning (`create_ca_and_sign`), ACME / Let's Encrypt (`acme_letsencrypt`), CRL inspection, and passphrase-enforced private key export.
- **`mikrotik_manage_aaa_radius`**: Unified AAA & RADIUS orchestrator (`/radius` UDP & RadSec, live `/radius/monitor` counters, `/radius/incoming` CoA/PoD, `/user/aaa`, and IEEE 802.1X `dot1x`).
- **`mikrotik_diagnose_bridge_vlan`**: Read-only Bridge VLAN filtering & L2 switching analyzer detecting SVI CPU-port tag lockouts (`svi-missing-bridge-cpu-tagged`), inactive `vlan-filtering`, port PVID mismatches, inactive L2HW offloading, and FDB MAC lookups (`/interface/bridge/host`).
- **`mikrotik_packet_capture`**: Safe, bounded in-memory packet header sniffer (`/tool/sniffer` with `only-headers=yes`, `64..1024 KiB` RAM cap, zero NAND flash writes, guaranteed `/tool/sniffer/stop`, and automatic filter restoration).
- **`mikrotik_manage_telemetry_export`**: External telemetry exporter manager for SNMPv2c/v3 (`/snmp`, `/snmp/community`), NetFlow v5/v9 & IPFIX (`/ip/traffic-flow`, `/ip/traffic-flow/target`, `/ip/traffic-flow/ipfix`), and `/tool/graphing`.
- **`mikrotik_manage_ipv6_nd_dhcp`**: Dual-Stack IPv6 control-plane manager covering `/ipv6/settings`, SLAAC Router Advertisements (`/ipv6/nd`, `/ipv6/nd/prefix`), ISP DHCPv6-PD client (`release_client`/`renew_client`), and DHCPv6 server/bindings/options/relay.

## [2.0.5] - 2026-11-27

### Fixed & Hardened
- **Fail-Closed Script Validation (`P0`)**: Replaced broken `/console/inspect request=error` validation with shared `validateRouterOsScript` using `/console/inspect request=highlight` plus `/import verbose=yes dry-run` for `.rsc` exports, failing closed (`unknown`) instead of treating empty responses as valid.
- **Canary & Managed Safe Mode (`P0`)**: Verified `verify_after` and `verify_ping` strictly **before** `/safe-mode/release` (via persistent Binary API session or inline `:onerror` pre-release checks over REST), surfaced explicit `commit_status` (`committed`, `rolled_back`, `unknown`, `not_applicable`) and `canary_outcome`, and warned about RouterOS's 100-change Safe Mode limit.
- **VRRP Roles & Poll Failure Preservation (`P1`)**: Read explicit `master`, `backup`, `failure`, and `invalid` flags instead of deriving `MASTER`/`BACKUP` solely from `running`; preserved last confirmed telemetry and kept open incidents intact when log or submenu queries fail (`null`).
- **REST Queuing, Separated Read/Write Accounts & Timeout Reconciliation (`P1`)**: Serialized REST requests at `maxConcurrent=1` per `(device, account)` while allowing separate `readUsername` and `username` accounts on the same router to queue independently; enforced the 60s REST ceiling, avoided side-effectful `/print` retries (`file=`), and reconciled router state after ambiguous write timeouts before reporting/retrying.
- **Snapshots & Encrypted Backups (`P1`)**: Detected byte truncation and `#error exporting` partial export lines in `exportFullRouterConfig`, aborted `mikrotik_fleet_execute` when pre-snapshots are incomplete, required a password on `save_backup` unless `allow_unencrypted=true` / `dont-encrypt='yes'`, and documented `.rsc` vs encrypted `.backup` usage.

### Added
- **Unified `/routing/route` Diagnostics**: Added `mikrotik_diagnose_route` and read-only `routing_route` target in `mikrotik_manage_routing` supporting CIDR/longest-prefix lookup, VRF/table filtering, active/ECMP/filtered/unreachable breakdown, and resolved `immediate-gw` next hops.
- **STP, LACP, REST Traffic & Torch FastTrack Warning**: Added `stp_status` and `lacp_status` to `mikrotik_diagnostics`, REST `once` support to `mikrotik_monitor_traffic`, and explicit IPv4 FastTrack deactivation warning to `mikrotik_torch`.
- **Official RouterOS Firmware Changelog Analyzer**: Added `mikrotik_analyze_firmware_changelog` and `include_changelog` option in `mikrotik_fleet_updates` comparing installed version and RouterBOOT firmware against official MikroTik changelogs (`fixed_in_current_firmware` vs `unfixed_on_current_firmware`, CVEs).
- **SQLite Single Source of Truth (`node:sqlite`)**: Added `GatewayDatabase` (`MCP_DB_PATH` / `--db-path`) and `mikrotik_manage_gateway_policy` persisting gateway settings, SHA-256 Bearer policies, and router profiles in SQLite across restarts without ENV variables (Runtime updated to Alpine 3.21 / Node 22+).

## [2.0.4] - 2026-11-25

### Fixed (Full Security, RBAC, Audit & Reliability Remediation — `AUDIT-2026-11-25.md`)
- **Trusted Proxy & IP Whitelist Hardening (`H1`, `M1`)**: Ignore `X-Forwarded-For` / `X-Real-IP` by default unless peer IP matches `MCP_TRUSTED_PROXIES` (`--trusted-proxies`), parse `X-Forwarded-For` right-to-left skipping trusted hops, disable automatic loopback bypass for forwarded headers, handle uppercase `::FFFF:` IPv4-mapped IPv6 addresses, strictly validate CIDR prefix masks, HTML-escape `403 Forbidden` error responses, and add `Content-Security-Policy` + `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY`.
- **Read-Only RBAC & Secret Protection (`H2`, `M4`, `M5`)**: Classify `POST .../print` / Binary `/print` with `file`/`append` parameters, `mikrotik_diagnostics(tool='cable_test')`, `mikrotik_discover_routers(probe=true)`, `mikrotik_manage_files_and_backups(action='read_file'|'check_updates')`, `mikrotik_fleet_updates(check_online=true)`, and `mikrotik_fleet_incidents(action='check_now')` as mutating; block `showSensitive=true` snapshots, `GET .../diff?to=live`, and `POST /api/dashboard/incidents/sweep` for read-only tokens; scrub secret fields (`private-key`, `preshared-key`, `password`, `secret`, `passphrase`, Wi-Fi/BGP/SNMP/LTE secrets) in read-only tool outputs; replace raw `snmp.community` with `communityConfigured: boolean`; use per-seed credentials during `all_routers` discovery probing; wrap Dashboard mutations in `withRouterLock` and record them in `McpAuditLogger`; redact `wpa*-pre-shared-key`, `tcp-md5-key`, `community`, `pin`, `webhook_url`, and `per_router_vars` in audit logs.
- **Runtime Config & SSRF Guards (`H3`, `L1`, `L4`)**: Wire `snapshotDir`, `FleetWatcher` (`MCP_WATCH_*`, `MCP_ALERT_WEBHOOK_*`), and `--deny-power` / `--watch` / `--watch-interval` / `--no-dashboard` from `src/index.ts`; prevent `docker/entrypoint.sh` from generating an admin `.bearer_token` when only `MCP_READONLY_TOKENS` is set; enforce `maxRedirects: 0` + size limits in `RouterOsRestClient` and block metadata/loopback webhook SSRF in `FleetWatcher` unless `MCP_ALLOW_PRIVATE_WEBHOOKS=true`.
- **Security Audit Engine (`H4`)**: Replace permissive `some(drop|reject)` checks in `mikrotik_security_audit` with `isBroadWanDropRule()`, detect unconditional `accept` before WAN `drop` (`firewall-input-accept-before-drop`), flag open DNS resolvers accurately, and add checks for unrestricted default `admin`, `/ip/ssh strong-crypto`, unauthenticated `bandwidth-server`, `smb`, SNMP `write-access` / open `public`, and missing `/ipv6/firewall/filter` drop rules.
- **Power-Action Guard, Snapshots & Safe Rollout (`M2`, `M3`, `M6`)**: Block power actions in `/execute` `body.script` / `params.script`, `per_router_vars`, `upsert_script`/`upsert_scheduler`, `saved_script` `source`, CLI abbreviations (`/sys reboot`), and `/system/reset-configuration`; add persistent monotonic `seq` tie-breaker in `ConfigSnapshotStore`; reject `as_string=false` with `safe_mode=true` or `canary_router` and validate wrapped scripts in `mikrotik_fleet_execute` Phase 1.
- **Hardening Script, Strict Test Types & Packaging (`L2`, `L3`, `L5`, `L6`, `L7`)**: Keep base `input` rules before reused Anti-BF jump hook on re-import in `mikrotik-standard-hardening.rsc`; add `tsconfig.test.json` to `npm test` (`100/100` passing tests with `0` TS errors); add `.mikrotik-snapshots` to ignore files; fix `agensi-package/SKILL.md` tool parameters and rebuild `mikrotik-agensi-skill.zip`; sync `README.md`, `.env.example`, and `--help`.

## [2.0.0] - 2026-11-22

### Added (Stage 1: Core Hardening & Discovery)
- **Deep Security Audit & Hardening Engine (`mikrotik_security_audit`)**:
  - Full automated audit returning a 0–100 hardening score and comprehensive posture report across 10+ critical vectors: weak/default admin credentials, unencrypted legacy management services (Telnet/FTP/HTTP/WinBox/MAC-Telnet), API/REST TLS enforcement, brute-force & port-scan RAW firewall filters, DNS open-resolver protection, default MNDP/CDP/LLDP neighbor exposure, RouterBOOT firmware parity (`upgrade-firmware` vs `current-firmware`), unprotected NTP/SNMP, unprotected WAN interfaces, and NAND bad blocks.
  - Generates ready-to-execute, copy-pasteable RouterOS remediation commands for each detected finding.
- **Automated Router Discovery & Provisioning (`mikrotik_discover_routers`)**:
  - Multi-vector scanner discovering neighboring and connected MikroTik devices across MNDP/CDP/LLDP neighbor tables, WireGuard peer endpoints & allowed IPs, active OSPF neighbors, BGP sessions, and DHCP server leases.
  - Non-destructive automated probing (`probe=true`) and one-click gateway profile registration (`auto_register=true`).
- **Granular Security Controls & Role-Based Access Control**:
  - Read-only tokens (`MCP_READONLY_TOKENS`) issuing `mikrotik:read` scope: blocks all mutating tool calls while allowing discovery, monitoring, audits, and diagnostics.
  - Global read-only mode (`MCP_READONLY_MODE=true` / `--read-only`).
  - Power action protection (`MCP_DENY_POWER_ACTIONS=true`): blocks accidental router reboot and shutdown actions.
- **ZeroTier & Cloud Orchestrator (`mikrotik_manage_cloud_and_zerotier`)**:
  - Manage MikroTik Cloud DDNS (`/ip/cloud`), Back-To-Home VPN (`/ip/cloud/back-to-home-users`), and ZeroTier instances, networks/interfaces, and controllers (`/zerotier`, `/zerotier/interface`, `/zerotier/controller`).
- **Extended Hardware & Network Diagnostics (`mikrotik_diagnostics`)**:
  - `sfp_ddm`: SFP/SFP+ optical diagnostic monitoring (Tx/Rx optical power, bias current, voltage, temperature, wavelength).
  - `poe_status` & `poe_set`: PoE-out monitoring and remote port power toggling (`auto`, `forced-on`, `off`, `power-cycle`).
  - `cpu_profile`: Real-time multi-core CPU profiling via Binary API streaming (`/tool/profile`).
  - `top_connections`: Connection tracking top talkers sorted by byte/packet count with protocol and address filtering.
  - `switch_info`: Switch chip hardware capabilities, L3HW offload stats, and port VLAN configuration.

### Added (Stage 2: Fleet Config Time-Machine & Rollout Orchestrator)
- **Fleet Config Time-Machine (`mikrotik_config_snapshots`)**:
  - Atomic local `.rsc` export storage (`/app/data/snapshots` / `MCP_SNAPSHOT_DIR`) with configurable retention and automatic pruning.
  - High-performance unified diff algorithm with automatic RouterOS timestamp/software-id banner stripping (`normalizeRscForDiff`).
  - Supports snapshot-to-snapshot and snapshot-to-live diffing, instant rollback script generation, and SHA-256 change detection.
- **Safe Staged Rollout in `mikrotik_fleet_execute`**:
  - Canary deployment support (`canary_router`): runs change on canary router first, tests health, and halts before touching the rest of the fleet if canary fails.
  - Dynamic template interpolation: supports `{{router.id}}`, `{{router.host}}`, `{{vars.xxx}}` in shared rollout scripts.
  - Automatic pre-change snapshot (`snapshot_before=true`).
  - Post-flight verification (`verify_after` script or `verify_ping`).
- **Fleet Configuration Diffing (`mikrotik_fleet_diff`)**:
  - N-way multiset comparison of interfaces, IP addresses, firewall filters, NAT, routing, and services across all fleet routers against a golden baseline router, generating an idempotent `.rsc` synchronization script.
- **Fleet Update & Parity Matrix (`mikrotik_fleet_updates`)**:
  - Cross-fleet RouterOS channel checks, installed vs latest version matrix, RouterBOOT firmware alignment, and staged fleet upgrade workflows.

### Added (Stage 3: Observability, Incident Management & UI)
- **Live Network Topology Map (`mikrotik_topology_map`)**:
  - Correlates WireGuard peers, VRRP virtual router IDs, BGP autonomous systems, OSPF areas, and MNDP neighbors into an interactive topology graph returned in both Mermaid flowchart format and structured JSON graph format.
- **Proactive Fleet Health Watcher (`FleetWatcher` & `mikrotik_fleet_incidents`)**:
  - Continuous background monitoring loop (`MCP_WATCH_ENABLED=true`, `MCP_WATCH_INTERVAL_SEC=60`).
  - Detects unreachable routers, high CPU (>=90%), memory exhaustion (<10%), storage/flash wear, stale WireGuard handshakes (>600s), VRRP state flips, and BGP session drops.
  - Incident lifecycle management (`open`, `acknowledged`, `resolved`) with automatic resolution upon recovery and webhook alert dispatch with cooldown.
- **Built-in Web Dashboard (`/dashboard`)**:
  - Dark-mode, zero-dependency responsive single-page web console mounted directly on the MCP HTTP gateway.
  - Real-time SVG topology visualization, interactive fleet security scorecard, snapshot browser with unified diff viewer, incident manager with manual sweep trigger, and audit trail query console.

### Changed
- Total MCP registered tools expanded from 38 to 46 tools.
- Registered resources expanded to include live router health, snapshot inventories, and audit logs.
- Added prompt templates: `audit-fleet-security` and `fleet-rollout-safe`.
- Incremented package version to `2.0.0`.

## [1.3.0] - 2026-11-22

### Added
- **Multi-Router Comma-Separated `MIKROTIK_HOST` / `MIKROTIK_HOSTS` (`src/config/loader.ts`, `docker/entrypoint.sh`)**:
  - Configure 2+ MikroTik routers directly via `MIKROTIK_HOST` (shared credentials), supporting `auto,10.10.20.1,192.168.88.1` and named/per-host overrides like `core=auto,branch1=10.10.20.1,office=https://192.168.88.1:443`.
  - When 2+ routers are loaded without explicit `MIKROTIK_DEFAULT_ROUTER`, `defaultRouter` stays unset to prevent accidental mutations on the wrong device.
- **Parallel Multi-Router Script Execution (`mikrotik_fleet_execute`)**:
  - Execute shared `script` or asymmetric `per_router_scripts` (`{ routerId: script }`) across 2+ routers concurrently (or sequentially with `stop_on_error`).
  - Pre-flight `/console/inspect request=error` validation across ALL target routers before mutating any router (`validate_first=true`, `dry_run=true`), per-router RouterOS 7.18+ `/safe-mode` wrapping, per-router mutation locking, and redacted per-router audit logging.
- **Fleet Connectivity Probe (`mikrotik_test_connection`)**:
  - Added `all_routers` and `routers` parameters to probe multiple routers in parallel in a single tool call.
- **Per-Router Mutation Serialization (`RouterManager.withRouterLock`)**:
  - Serializes concurrent mutating operations targeting the same router FIFO while preserving full parallelism across different routers.
- **Profile Management Upgrades (`mikrotik_manage_router_profile`)**:
  - Added `action='clear_default'`, optional `restCaCertPath`/`apiCaCertPath` (protected by password re-supply guard), atomic temp-file + rename persistence (`MIKROTIK_PERSIST_PATH`, defaulting to `/app/config/routers.yaml` in Docker), and persistence support on `set_default`/`clear_default`.

### Fixed
- **Host Validation & Reverse Proxy Compatibility (`src/server/http-gateway.ts`, `docker/entrypoint.sh`)**:
  - Support `*` (when Bearer auth is active; refused when `MCP_ALLOW_INSECURE_NO_AUTH=true`) and subdomain wildcard patterns such as `*.routingthecloud.com` in `MCP_ALLOWED_HOSTS`.
  - Always keep loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) allowed so container `HEALTHCHECK` (`http://127.0.0.1:3000/healthz`) never fails with HTTP 403 when custom `MCP_ALLOWED_HOSTS` domains are configured.
  - Safely ignore unexpanded RouterOS `/app` variable placeholders (e.g. `[accessIP]`, `[routerIP]`, `[containerIP]`) and reject malformed Host headers.
  - In `docker/entrypoint.sh`, default `MCP_ALLOWED_HOSTS` when unset (and auth is active) to loopback + container interface IPs + `*.routingthecloud.com`.
- **Safe Mode Transport Guard (`mikrotik_safe_mode`)**:
  - Enforces persistent Binary API (`protocol='api'`) for session-bound `take`/`release`/`unroll` operations and returns an actionable error on stateless REST API.
- **Fleet Overview Fail-Fast & Pagination (`mikrotik_fleet_overview`)**:
  - Accurately sets `reachable: false` and skips `interconnects` / `log` queries on unreachable routers instead of stalling for 60–90s; exposes `limit`/`offset` pagination parameters and reports unknown router IDs explicitly.
- **Unified `router` / `router_id` / `routerId` & Audit Classification (`src/logging/mcp-audit.ts`, all 38 tools)**:
  - Unified `RouterParamShape` across all single-router tools, fixed `classifyToolExecution` to honor `router_id`/`routerId`, classified `netwatch_set`/`enable`/`disable` as mutating and `mikrotik_safe_mode(action='status')` as read-only, redacted `per_router_scripts`, and tagged fleet tools accurately in audit logs.
- **IPv6 REST Authority Formatting (`src/clients/rest-client.ts`)**:
  - Properly brackets bare IPv6 hosts in REST `baseUrl`.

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
