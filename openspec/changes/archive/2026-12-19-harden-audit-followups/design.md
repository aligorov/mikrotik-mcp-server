# Design

## Context

See [proposal.md](proposal.md) for motivation and scope boundaries.

Current baseline at `4870fc9` (`v3.0.3`):
- Tokio runs with `worker_threads(2)`. Bearer policy auth already uses an in-memory `RuntimeHttpSecurity` snapshot refreshed on mutation (`rs/server/http_gateway.rs`), whereas dashboard snapshot reads/diffs, `audit_logger.query()` (`fs::read_to_string` at `rs/logging.rs:1167`), audit JSONL appends, `IncidentsDatabase` flushes (`rs/monitoring.rs:277-297`), and `detect_linux_gateway_ip()` (`rs/config.rs:1106`) still execute synchronously on Tokio workers.
- `GatewayDatabase::conn` (`rs/storage.rs:244`) is guarded by `std::sync::Mutex<Option<Connection>>` and `McpAuditLogger::inner` by `std::sync::Mutex`.
- `POST /api/dashboard/settings` (`rs/server/dashboard.rs:2280-2470`) performs strict validation, while `mikrotik_manage_gateway_policy(action="update_settings")` (`rs/tools/gateway_tools.rs:777-799`) bypasses it and mutates `db.update_persisted_settings_json` directly.
- `Cargo.lock` pins `rusqlite 0.32.1` (`libsqlite3-sys 0.30.1`), `rustls-pemfile 2.2.0`, and `serde_yaml 0.9.34+deprecated` (`unsafe-libyaml 0.2.11`).
- `Dockerfile` builds a static musl binary (`+crt-static`, verified free of `PT_INTERP`) using `rust:1-alpine` for `linux/amd64` and `linux/arm64`.

## Goals / Non-Goals

**Goals:**
- Keep Tokio worker threads free of blocking `std::fs`, SQLite, and `/proc` I/O on HTTP/MCP request paths.
- Eliminate validation drift between HTTP dashboard settings updates and MCP settings updates via one owning method on `RouterManager`.
- Enforce explicit, deterministic lock ordering and zero `.await` calls while holding `std::sync::Mutex` guards.
- Remove vulnerable/unmaintained dependencies without introducing new `.deslop-please.allow` entries or upward module dependencies (`clients/`, `logging/`, `monitoring/`, `net_safety.rs` must never import `tools/` or `server/`).

**Non-Goals:**
- Redesigning SQLite schemas or migrating `gateway.db` secrets to AEAD envelopes (deferred Phase 4.2).
- Replacing `RouterManager`'s peer `Arc` service fields with forwarding getters.
- Adding a distributed rate limiter or external metrics stack; single-process bounded in-memory maps suffice for the gateway's deployment model.

## Decisions

### 1. Centralized Settings Mutation via `RouterManager::apply_settings_patch`
- **Choice**: Move JSON type/range/enum validation, CIDR validation (using pure helpers from `rs/net_safety.rs` rather than `server::ip_filter`), `allowedHosts` validation (receiving the real runtime flags `(base_http_host, allow_insecure_no_auth, has_admin_auth)` stored on `RouterManager` or passed via a small struct), SQLite persistence (`update_persisted_settings_json`), `fleet_watcher.configure(...)`, `audit_logger.refresh_router_logging_from_db(...)`, and `reload_http_security()` into one owning method `RouterManager::apply_settings_patch(...)`.
- **Rationale**: Prevents divergence between `dashboard.rs::post_settings` and `gateway_tools.rs::update_settings` and respects the upward-dependency rule (`tools/` and `server/` both call into `clients/`/`RouterManager`, never the reverse).
- **Alternative considered**: Extracting a shared helper into `server::dashboard` and importing it from `tools::gateway_tools`. Rejected because it couples `tools/` to `server/` and still risks callers skipping `reload_http_security()`.

### 2. HTTP Timeouts and Bounded Per-IP Rate Limiter
- **Choice**: Wrap the Axum listener / HTTP serving path in Hyper/Tower header-read and idle timeouts while exempting long-lived MCP SSE `GET` responses from a hard total-body timeout (relying on session max-age and keep-alive cancellation). Implement a compact `AuthRateLimiter` inside `rs/server/http_gateway.rs` tracking per-IP sliding-window timestamps for (a) auth failures and (b) `/api/dashboard/setup*` attempts, bounded by a fixed bucket cap (e.g., 4,096 IPs) with oldest-entry eviction.
- **Rationale**: A single global `TimeoutLayer` would kill legitimate long-lived SSE streams; separating header/request timeouts from SSE streams keeps streaming healthy while stopping slowloris connections. Bounding the IP map avoids converting a brute-force defense into an OOM vector.
- **Alternative considered**: Adding `tower_governor`. Rejected to avoid extra dependency surface when a small `Mutex<HashMap<IpAddr, ...>>` (never held across `.await`) fits existing `http_gateway.rs` conventions.

### 3. `readOnlyMode` Policy on Dashboard Admin Routes
- **Choice**: Reject admin mutations in `rs/server/dashboard.rs` (router upsert/delete/default, CA upload, policy mutations) with `403 Forbidden` when `sec.global_read_only == true`, except `POST /api/dashboard/settings` when the payload explicitly requests disabling `readOnlyMode` (and optionally disallowing unrelated keys in that unlock call).
- **Rationale**: Aligns admin dashboard mutations with the principle of least surprise under `readOnlyMode` while ensuring operators are never permanently locked out of flipping `readOnlyMode` back to `false` over HTTP.
- **Alternative considered**: Leaving all admin dashboard routes exempt from `readOnlyMode`. Rejected because accidental CA or router edits remain possible while an operator assumes the gateway is read-only.

### 4. Offloading Blocking Work and Lock Ordering
- **Choice**:
  - Wrap dashboard SQLite/snapshot/diff/audit-query/`detect_linux_gateway_ip()` work and `snapshot_tools.rs` / `resources.rs` disk calls in `tokio::task::spawn_blocking`, cloning cheap `Arc` handles into the closure.
  - Route `McpAuditLogger::record(...)` JSONL file rotation/appends to a bounded background `mpsc` writer channel (keeping `memory_entries` updated synchronously under a short `Mutex` so callers and tests stay deterministic via a `flush()` hook for tests/shutdown).
  - Replace full-file `fs::read_to_string(p)` in `McpAuditLogger::query()` with reverse chunked tail reads (`SeekFrom::End`, capped at a safe byte window such as `512 KiB`–`5 MiB`).
  - Wrap `FleetWatcher::flush_persisted_incidents()` upserts inside a single `TransactionBehavior::Immediate` SQLite transaction inside `spawn_blocking` (or synchronous shutdown path).
  - Replace `.lock().unwrap()` on `GatewayDatabase::conn` with `map_err` returning `AppError` on poison so poisoned mutexes fail closed rather than cascading panics.
- **Lock ordering invariant**:
  1. Never hold any `std::sync::Mutex` or `std::sync::RwLock` across `.await`.
  2. In `FleetWatcher::flush_persisted_incidents()`, take a cloned snapshot of dirty `IncidentCard`s while holding `watcher.state`, **drop** `watcher.state`, then acquire `incidents_db.conn` (never hold both locks simultaneously).
  3. In `RouterManager::apply_settings_patch(...)`, finish the `GatewayDatabase::conn` transaction and **drop** the DB lock before invoking `fleet_watcher.configure(...)`, `audit_logger.refresh_router_logging_from_db(...)`, or `reload_http_security()` (which acquires `state.security` write lock).
  4. In `IdsAutoRemediator`, acquire the async per-router lock (`with_router_lock`) first, then perform short synchronous reads of `resolve_config()` / `cooldown_until_ms` without holding any sync mutex across RouterOS network `.await` calls.
- **Alternative considered**: Switching `rusqlite` to an async pool crate (`deadpool-sqlite`, `tokio-rusqlite`). Rejected to keep binary size small and avoid unnecessary dependency churn when `spawn_blocking` around existing `Arc<GatewayDatabase>` solves the 2-worker stall cleanly.

### 5. Symlink-Safe File Creation and Scoped `0700` Directory Hardening
- **Choice**: Add a small shared helper (in `rs/net_safety.rs` or a focused `fs` helper module without upward deps) that:
  - Tracks which parent directories did **not** exist prior to `create_dir_all` and applies `chmod 0700` only to newly created directories (never mutating pre-existing shared directories like `/tmp`).
  - On Unix, opens DB pre-creation and audit log files with `O_NOFOLLOW` via `libc`/POSIX-safe `symlink_metadata` + `OpenOptionsExt::mode(0o600)` (avoiding hardcoded magic flags like `0x20000` that differ between Linux and macOS!). Note: prefer `fs::symlink_metadata` rejection plus `create_new(true)` for atomic temp files, or check `cfg(any(target_os = "linux", target_os = "macos"))` constants if using `custom_flags` — do **not** introduce a raw `libc` dependency unless necessary.
- **Rationale**: Hardcoded hex flags caused portability bugs on macOS during v3.0.3 review; checking `symlink_metadata` before open plus `create_new(true)` / `0600` on newly created files keeps behavior portable across Linux musl and macOS while avoiding unintended `chmod 0700` on `/tmp`.

### 6. IDS Hardening Choices
- **Choice**:
  - Cap `AlertIngestor.state.burst_seen_at_ms` at `MAX_BURST_CACHE_ENTRIES = 10_000`; when full even after pruning expired entries, evict oldest timestamp entries so memory stays strictly bounded.
  - Partition incident eviction in `FleetWatcher::record_incident`: maintain a reserved cap for non-NSM/watcher incidents (e.g., separate quota or evict oldest `source != "watcher"` / NSM alert first) so alert floods never drop critical router-health incidents.
  - Remove `crowdsec_verified: alert.source == "crowdsec"` in `rs/monitoring.rs:2231`. Only mark `crowdsec_verified = true` when the normalized alert explicitly carries a verified CrowdSec ban decision flag (e.g., trusted header/token scope or explicit decision field validated at ingest, defaulting `false` for generic alert payloads).
  - Add a pure `sanitize_single_line_comment` / `sanitize_control_and_quotes` helper stripping all `char::is_control()`, `"`, `'`, and `\`, capped in length, applied to `alert.scenario` and RouterOS login-failure log strings before firewall comments, audit entries, and incident details.
  - Change `provision_static_guard_rules` (`rs/tools/ids_remediation_tools.rs:691-705`) from `query_safe` to `query_strict` so read errors abort rule creation with an explicit error.
  - In `IdsAutoRemediator`, re-call `self.resolve_config(&manager)` inside `with_router_lock` (checking `enabled`, `router_id`, `timeout`, `min_severity`, `crowd_sec_only`, and `readOnlyMode`) before calling `evaluate_ids_guardrails` or writing firewall rules.
  - In `rs/tools/ids_remediation_tools.rs:1203-1216`, if a `chunks(50)` connection removal fails, retry each `.id` in that chunk individually, counting successful removals and tolerating "no such item" errors (reporting partial failures in metadata without aborting after the IP is already quarantined).
- **Note on testing**: Use `ids_auto_remediator.flush_pending().await` in `rs/tests/security_audit_tests.rs` instead of `tokio::time::sleep` polling loops.

### 7. Dependency Upgrades (`rusqlite`, `rustls-pemfile`, `serde_yaml`)
- **Choice**:
  - Upgrade `rusqlite` to `0.39` (pulling `libsqlite3-sys >= 0.39.0`, bundled SQLite `>= 3.54.0`; verify MSRV compatibility with `rust:1-alpine` in Docker and native toolchain — both `>= 1.88`).
  - Remove `rustls-pemfile`; switch `rs/clients/binary_client.rs:122` and `rs/server/dashboard.rs:1086` to `rustls_pki_types::pem::PemObject` (`CertificateDer::pem_slice_iter` / `CertificateDer::pem_file_iter`), keeping `webpki_roots` + custom CA append semantics unchanged.
  - Replace `serde_yaml` (`unsafe-libyaml`) with `serde-saphyr` (pure Rust, actively maintained, Serde-compatible). Check duplicate-key behavior and YAML round-trip serialization against existing tests in `rs/config.rs:757,1424`.
  - Pre-compile schema `pattern` regexes in `rs/server/schema_validator.rs` using a bounded `Mutex<HashMap<String, Option<Regex>>>` cache (e.g., `OnceLock` + cap `<= 256` entries) so untrusted schemas cannot leak unbounded regex cache memory.
  - Fix all 24 existing `clippy` warnings (using small options structs for >7-arg functions or local refactors, `match` for `vid`, `sort_by_key`, removing needless borrows).

## Risks / Trade-offs

- **[Risk] `rusqlite 0.39` / `serde-saphyr` API or musl static-build breaks** → Mitigation: Verify `cargo test --test parity`, `cargo test --features container`, and `docker buildx build --platform linux/arm64,linux/amd64` (checking `readelf` for no `PT_INTERP`). Rollback is reverting the `Cargo.toml`/`Cargo.lock` dependency commit cleanly since SQLite schema format is unchanged.
- **[Risk] `serde-saphyr` rejects legacy YAML files with duplicate keys** → Mitigation: Explicitly test duplicate-key and `${ENV_VAR}` YAML fixtures; decide whether to reject duplicates strictly (safer default) and document in `CHANGELOG.md`.
- **[Risk] Changing `crowdsec_verified` breaks automated bans for existing CrowdSec alert forwarders** → Mitigation: Document the exact opt-in verified-decision field required on `/api/ingest/alerts` (or ingest-token policy) and add tests covering both unverified and verified CrowdSec payloads.
- **[Risk] Background audit writer loses last entry on abrupt crash/panic** → Mitigation: Keep `memory_entries` updated immediately, flush writer channel on graceful shutdown (`HttpGatewayHandle::shutdown`), and expose a deterministic `flush()` helper for tests.
- **[Risk] `spawn_blocking` closure captures stale state or triggers lock inversion** → Mitigation: Enforce the lock-ordering invariant above (drop sync guards before DB calls and before `.await`); keep closures pure over `Arc` handles and owned values.
- **[Risk] `readOnlyMode` blocking dashboard mutations surprises operators using `readOnlyMode` only for RouterOS writes** → Mitigation: Explicitly allow `POST /api/dashboard/settings` to clear `readOnlyMode` and note the stricter dashboard guard in `CHANGELOG.md`.

## Migration Plan

1. Implement in cohesive commits following the task groups: (a) gateway security controls, (b) async I/O & storage resilience, (c) IDS hardening, (d) dependency upgrades & hygiene.
2. Verify each step with `cargo clippy --all-targets`, `cargo clippy --all-targets --features container`, `cargo test --test parity`, `cargo test --features container`, and `deslop-please --lang rust --ignore wide-directory --allow .deslop-please.allow`.
3. No SQLite schema migration is required; existing `v3.0.3` `gateway.db` and `incidents.db` remain readable and writable. Rollback to `v3.0.3` image/binary works cleanly if needed.
4. For the subsequent release, bump versions consistently across `Cargo.toml`, `Dockerfile`, `docker-compose.yml`, and `package.json`, and build multi-arch images without overwriting `v3.0.3`.
