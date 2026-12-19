# Proposal

## Why

The `v3.0.3` release (`1b62fe8`) resolved the critical and high-priority runtime crashes, auth/RBAC bypasses, SSRF/TLS gaps, and initial DoS limits identified in the security audit, leaving a set of medium/residual Phase 3 hardening items and Phase 4.1 dependency advisories open in `rs/` and `Cargo.lock`. Closing these gaps now eliminates remaining event-loop stalls on Tokio's 2-worker runtime, closes dashboard/MCP validation and audit-trail inconsistencies, hardens IDS auto-remediation against spoofed or noisy alert floods, and removes vulnerable/unmaintained crates (`libsqlite3-sys`, `serde_yaml`, `rustls-pemfile`).

## What Changes

- **HTTP hardening, centralized settings validation, and RBAC/audit parity (`gateway-security-controls`)**:
  - Add HTTP header/request timeouts and a bounded per-IP rate limiter for authentication failures and `/api/dashboard/setup*` endpoints.
  - Centralize settings mutation behind a single owning `RouterManager::apply_settings_patch(...)` method so `mikrotik_manage_gateway_policy(action="update_settings")` enforces the same strict JSON type, range, enum, CIDR, origin, and `allowedHosts` validation (using live runtime flags) as `POST /api/dashboard/settings`.
  - Redact sensitive deployment metadata (`caCertPath`, `detectedGatewayIp`, write `username`) from `GET /api/dashboard/routers` responses for `mikrotik:read` tokens.
  - Add missing audit log records for `post_ca_cert`, `post_policy_toggle`, `delete_policy`, `post_router_default`, `post_setup_test`, `get_snapshot_view`, `get_snapshot_download`, and `resources/read`.
  - Enforce `readOnlyMode` on dashboard admin mutation routes while explicitly allowing `POST /api/dashboard/settings` to clear `readOnlyMode` (and retaining token/policy recovery if needed for emergency lockout prevention).
- **Off-worker I/O, fail-closed bootstrap, and file-permission hygiene (`async-storage-resilience`)**:
  - Move blocking SQLite queries, snapshot file operations, tail-based audit log reading (replacing full-file `fs::read_to_string`), audit JSONL writes, and `detect_linux_gateway_ip()` off Tokio worker threads via `tokio::task::spawn_blocking` (or a bounded background writer).
  - Batch `FleetWatcher::flush_persisted_incidents()` upserts into a single SQLite transaction.
  - Replace non-container `bootstrap_and_load` / `get_persisted_settings` error swallowing with fail-closed error propagation matching container mode.
  - Pre-create DB and audit log files with `0600` and symlink protection (`O_NOFOLLOW` / `symlink_metadata` check on Unix), and apply `chmod 0700` only to parent directories created by the gateway itself rather than pre-existing shared directories.
- **IDS ingestion, anti-spoofing, and remediation hardening (`ids-defense-hardening`)**:
  - Enforce a hard upper bound on `AlertIngestor.state.burst_seen_at_ms` even when entries remain within `dedup_window_ms`.
  - Separate NSM-flood incident eviction from critical/watcher incidents so high-volume alerts cannot evict non-NSM operational incidents.
  - Stop setting `crowdsec_verified = true` solely from `alert.source == "crowdsec"` JSON shape; require an explicit verified decision/trusted channel indicator.
  - Strip control characters and quotes from `alert.scenario` and RouterOS login-failure log strings before placing them into firewall comments, audit args, or incident fields.
  - Switch `provision_static_guard_rules` from `query_safe` to strict error-propagating queries so transient read errors never create duplicate firewall rules.
  - Re-check `IdsAutoRemediator::resolve_config()` inside `with_router_lock`, and add per-item fallback when batched connection removal (`chunks(50)`) fails.
- **Dependency upgrades and code hygiene (`dependency-supply-chain`)**:
  - **BREAKING (internal dependency swap)**: Upgrade `rusqlite` so `libsqlite3-sys >= 0.39.0` (SQLite `>= 3.54.0`, mitigating `RUSTSEC-2026-0459` / `CVE-2026-119375`), keeping bundled builds working across native and multi-arch musl targets.
  - Replace `rustls-pemfile 2.2.0` (`RUSTSEC-2025-0134`) with `rustls_pki_types::pem::PemObject` in `rs/clients/binary_client.rs` and `rs/server/dashboard.rs`.
  - Replace `serde_yaml 0.9.34+deprecated` / `unsafe-libyaml 0.2.11` (`RUSTSEC-2024-0449`) with a maintained pure-Rust YAML parser (or explicit evaluation documented in `design.md`) while preserving existing YAML config parsing and serialization format.
  - Pre-compile regexes in `rs/server/schema_validator.rs` and clear the remaining 24 `clippy` warnings.

### Out of Scope

- **Phase 4.2 AEAD at-rest encryption (`H15`)**: Encrypting `gateway.db` secrets (`password`, `read_password`, `alert_webhook_secret`) and `show_sensitive=true` `.rsc` snapshots requires agreeing on the master-key management model (secret mount outside `/app/data`, rotation, backup, loss recovery). This stays deferred to a separate change once that decision is made.
- **Legacy Node/TypeScript v2 codebase (`src/`, `tests/`)**: Not modified; legacy v2 parity for MCP tool names, payloads, and core behaviors remains intact.
- **CI workflow provisioning (`.github/workflows/`)**: The repository currently has no `.github/workflows/`; adding GitHub Actions CI for `cargo-audit`/`cargo-deny` is deferred unless requested.
- **Container-mode (`--features container`) behavior changes**: Container mode keeps its DB-only startup contract and `CONTAINER_HEALTH_STATE_FILE` location (`/app/data/.mcp-gateway.health`). Changes here harmonize non-container `bootstrap_and_load` error propagation to match container mode's fail-closed behavior and do not weaken container-mode guards.

## Capabilities

### New Capabilities
- `gateway-security-controls`: HTTP timeouts and auth/setup rate limiting, centralized settings validation parity across HTTP dashboard and MCP tools, `readOnlyMode` enforcement on dashboard mutations, `mikrotik:read` router metadata redaction, and complete audit logging for sensitive endpoints/resources.
- `async-storage-resilience`: Non-blocking Tokio execution for SQLite, snapshot, audit, and gateway-IP I/O; batched incident persistence; fail-closed database bootstrap/settings reads; and symlink-safe private file/directory permissions.
- `ids-defense-hardening`: Bounded alert burst tracking, isolated NSM incident eviction, explicit CrowdSec verification semantics, control-character sanitization, strict firewall rule provisioning reads, lock-scoped auto-ban config re-checks, and resilient connection-removal fallbacks.
- `dependency-supply-chain`: Elimination of vulnerable and unmaintained Rust dependencies (`libsqlite3-sys`, `serde_yaml`, `rustls-pemfile`) with preserved YAML config and PEM certificate compatibility.

### Modified Capabilities
<!-- No existing specs exist under openspec/specs/. -->

## Impact

- **Affected Rust modules**: `rs/clients/binary_client.rs`, `rs/config.rs`, `rs/logging.rs`, `rs/monitoring.rs`, `rs/server/dashboard.rs`, `rs/server/http_gateway.rs`, `rs/server/mcp_handler.rs`, `rs/server/schema_validator.rs`, `rs/snapshots.rs`, `rs/storage.rs`, `rs/tools/gateway_tools.rs`, `rs/tools/ids_remediation_tools.rs`, `rs/tools/l2_ipv6_sniffer_tools.rs`, `rs/tools/pki_aaa_telemetry_tools.rs`, `rs/tools/security_audit_tools.rs`, and `rs/tests/security_audit_tests.rs`.
- **Dependencies**: `Cargo.toml` and `Cargo.lock` (`rusqlite`/`libsqlite3-sys`, removal of `rustls-pemfile`, replacement of `serde_yaml` / `unsafe-libyaml`).
- **Tests & verification**: New deterministic security regression tests added in `rs/tests/security_audit_tests.rs` (keeping `rs/tests/parity.rs` under 2000 lines); no new entries added to `.deslop-please.allow`.
- **Container / deployment**: Multi-arch (`linux/arm64,linux/amd64`) musl Docker builds must be re-verified after upgrading `rusqlite`/`libsqlite3-sys` and replacing `serde_yaml`.
