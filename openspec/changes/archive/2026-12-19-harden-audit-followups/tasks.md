# Tasks

## 1. Gateway Security Controls (`gateway-security-controls`)

- [x] 1.1 Extract pure CIDR/settings validation helpers into `rs/net_safety.rs` and add centralized `RouterManager::apply_settings_patch(...)` (validating JSON types, ranges, enums, CIDRs, origins, and `allowedHosts` against live runtime flags, persisting to SQLite, releasing the DB lock, then updating watcher, router-logging flags, and HTTP security snapshot), wiring both `POST /api/dashboard/settings` (`rs/server/dashboard.rs`) and `mikrotik_manage_gateway_policy(action="update_settings")` (`rs/tools/gateway_tools.rs`) to it; verify with regression tests in `rs/tests/security_audit_tests.rs` rejecting invalid MCP settings patches without partial writes.
- [x] 1.2 Add HTTP header/idle request timeouts (exempting active MCP SSE `GET` streams) and bounded per-IP `AuthRateLimiter` buckets for failed auth attempts and `/api/dashboard/setup*` in `rs/server/http_gateway.rs`, returning `429 Too Many Requests` on overflow; verify via tests in `rs/tests/security_audit_tests.rs` covering slow requests, auth failure throttling, setup throttling, and healthy SSE delivery.
- [x] 1.3 Enforce `readOnlyMode` (`403 Forbidden`) on dashboard admin mutations in `rs/server/dashboard.rs` while permitting `POST /api/dashboard/settings` to clear `readOnlyMode`, and redact `caCertPath`, `detectedGatewayIp`, and write `username` in `GET /api/dashboard/routers` for `mikrotik:read` tokens; verify via tests in `rs/tests/security_audit_tests.rs` for both `mikrotik:read` and `mikrotik:admin` scopes.
- [x] 1.4 Add redacted audit log records for `post_ca_cert`, `post_policy_toggle`, `delete_policy`, `post_router_default`, `post_setup_test`, `get_snapshot_view`, `get_snapshot_download` (`rs/server/dashboard.rs`), and `resources/read` (`rs/server/mcp_handler.rs`); verify audit entries are emitted and secret-redacted via `rs/tests/security_audit_tests.rs`.

## 2. Async Storage Resilience (`async-storage-resilience`)

- [x] 2.1 Implement symlink-safe `0600` file creation and scoped `0700` directory hardening (only chmodding directories created by the gateway, rejecting symlinks on Unix via `symlink_metadata` / portable non-magic flags) and apply it to `GatewayDatabase::open` (`rs/storage.rs`) and `McpAuditLogger::record` (`rs/logging.rs`); verify with unit/integration tests confirming pre-existing parent directory permissions stay untouched and symlink audit paths are refused.
- [x] 2.2 Remove non-container error swallowing in `GatewayDatabase::bootstrap_and_load` / `get_persisted_settings` (`rs/storage.rs`) and replace `.lock().unwrap()` on `GatewayDatabase::conn` with poison-safe `AppError` returns; verify with tests in `rs/tests/security_audit_tests.rs` simulating corrupted `gateway_settings` JSON and confirming startup fails closed.
- [x] 2.3 Replace full-file `fs::read_to_string` in `McpAuditLogger::query()` (`rs/logging.rs`) with bounded tail reads (`SeekFrom::End`), move audit JSONL appends/rotations onto a bounded background writer channel with a deterministic `flush()` hook, and batch `FleetWatcher::flush_persisted_incidents()` (`rs/monitoring.rs`) into a single `TransactionBehavior::Immediate` SQLite transaction without holding `watcher.state` and `incidents_db.conn` simultaneously; verify with deterministic tests in `rs/tests/security_audit_tests.rs`.
- [x] 2.4 Offload blocking SQLite, snapshot, audit query, and `detect_linux_gateway_ip()` calls in `rs/server/dashboard.rs`, `rs/tools/snapshot_tools.rs`, and `rs/server/resources.rs` to `tokio::task::spawn_blocking`; verify with `cargo test --test parity` and `cargo test --features container`.

## 3. IDS Defense Hardening (`ids-defense-hardening`)

- [x] 3.1 Cap `AlertIngestor.state.burst_seen_at_ms` (`rs/monitoring.rs`) with oldest-entry eviction inside `dedup_window_ms` and isolate NSM alert eviction from watcher/critical incidents in `FleetWatcher::record_incident`; verify with tests in `rs/tests/security_audit_tests.rs` flooding unique alert keys past `max_incidents` and asserting open watcher incidents survive.
- [x] 3.2 Stop assigning `crowdsec_verified = true` from `alert.source == "crowdsec"` alone (`rs/monitoring.rs`), requiring explicit verified decision metadata/trusted channel indicator; sanitize control characters and quotes from `alert.scenario` and RouterOS login-failure log strings before firewall comments, audit logs, and incidents, and document the opt-in verified-decision field in `CHANGELOG.md` / `README.md`; verify with tests in `rs/tests/security_audit_tests.rs`.
- [x] 3.3 Switch `provision_static_guard_rules` (`rs/tools/ids_remediation_tools.rs:691-705`) from `query_safe` to `query_strict`, re-check `IdsAutoRemediator::resolve_config()` inside `with_router_lock` (`rs/monitoring.rs`), and add per-item `.id` fallback when batched connection removal (`rs/tools/ids_remediation_tools.rs:1203-1216`) fails; verify deterministically using `ids_auto_remediator.flush_pending().await` in `rs/tests/security_audit_tests.rs`.

## 4. Dependency Supply Chain & Code Hygiene (`dependency-supply-chain`)

- [x] 4.1 Upgrade `rusqlite` in `Cargo.toml` / `Cargo.lock` so `libsqlite3-sys >= 0.39.0` (bundled SQLite `>= 3.54.0`, mitigating `RUSTSEC-2026-0459` / `CVE-2026-119375`); verify existing `v3.0.3` `gateway.db` opens cleanly and `Cargo.lock` shows `libsqlite3-sys >= 0.39.0`.
- [x] 4.2 Remove `rustls-pemfile` (`RUSTSEC-2025-0134`) from `Cargo.toml` and migrate `rs/clients/binary_client.rs` and `rs/server/dashboard.rs` to `rustls_pki_types::pem::PemObject`, keeping `webpki_roots` + custom CA append semantics; verify with `cargo test --test parity` (including multi-cert PEM and invalid PEM rejection cases).
- [x] 4.3 Replace `serde_yaml` / `unsafe-libyaml` (`RUSTSEC-2024-0449`) with `serde-saphyr` in `Cargo.toml` and `rs/config.rs`, documenting any strict duplicate-key policy change in `CHANGELOG.md`; verify YAML loading, `${ENV_VAR}` interpolation, and serialization tests pass.
- [x] 4.4 Add a bounded compiled-regex cache (`OnceLock` + `Mutex`, capped at 256 patterns) in `rs/server/schema_validator.rs` and resolve all 24 existing `clippy` warnings across `rs/`; verify `cargo clippy --all-targets` and `cargo clippy --all-targets --features container` produce zero warnings.

## 5. Final Integration Verification

- [x] 5.1 Run full verification gate: `cargo clippy --all-targets`, `cargo clippy --all-targets --features container`, `cargo test --test parity`, `cargo test --features container`, and `deslop-please --lang rust --ignore wide-directory --allow .deslop-please.allow`, confirming exit code `0` and zero new entries in `.deslop-please.allow`.
- [x] 5.2 Run a multi-arch static musl build check (`docker buildx build --platform linux/arm64,linux/amd64 .`) confirming `readelf` reports no `PT_INTERP` after the `rusqlite` and `serde-saphyr` changes.

## Workflow follow-up

- Before applying Phase 4.2 (AEAD at-rest encryption, `H15`), agree on master-key management and open a separate OpenSpec change.
- Archive `harden-audit-followups` with `openspec-archive-change` after verification passes and update `CHANGELOG.md` if cutting a new release (never overwrite tag `v3.0.3`).
