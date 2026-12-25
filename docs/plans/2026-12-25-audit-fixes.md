# Gateway audit fixes — Implementation Plan

> **Verification results:** [2026-12-25 audit report](../../AUDIT-2026-12-25.md).

**Goal:** Resolve C1, H1–H4, M1–M8 and the dependency, release and I/O findings from the 2026-12-25 review.

**Architecture:** Keep policy enforcement at admission and validate the command representation used by the transport. Keep admitted operations alive through response timeouts, and move incident writes off the async workers. Retain the SQLite configuration and existing wire formats.

**Tech Stack:** Rust, Axum, Tokio, SQLite, local HTTP and Binary API fixtures.

---

### 1. Request admission and dependencies

1. In `rs/tests/audit_fixes.rs`, check that unauthenticated malformed JSON gets 401 and an unauthorized scope gets 403 before parsing.
2. Update `Cargo.toml`, `Cargo.lock` and `package-lock.json`; replace timestamp calls, preserving UTC precision, certificate dates and snapshot names.
3. Gate requests before body extraction in `rs/server/http_gateway.rs`; keep setup code verification in `rs/server/dashboard.rs`.

### 2. Policy and IDS

1. Test restart, reload, restricted commands, read-only fleet output, inactive rules and UDP evidence with `cargo test --test parity`.
2. Fix `rs/storage.rs`, `rs/clients/mod.rs`, `rs/logging.rs`, `rs/server/mcp_handler.rs`, `rs/tools/ids_remediation_tools.rs` and `rs/monitoring.rs` at the owning checks. Check stored policy and startup restrictions independently.

### 3. Completion and delivery

1. Use local socket fixtures to check deadlines, reconnect, ambiguous writes and final audit events in `rs/clients/binary_client.rs` and `rs/server/http_gateway.rs`.
2. Exercise transient and persistent failures with a local webhook, SQLite transaction failure and unavailable audit file. Fix retry and visibility in `rs/monitoring.rs`, `rs/storage.rs` and `rs/logging.rs`.

### 4. Verification

1. Update `scripts/release.sh` to check both default and container configurations. Document policy and timeout behavior in `README.md`.
2. Require clean `cargo clippy --locked --all-targets` and `cargo test --locked` in both configurations, `cargo test --test parity`, `deslop-please --lang rust --ignore wide-directory --allow .deslop-please.allow`, `npm audit` and `npm run test:node`. Check the release build locally without publishing it.
