# Agent Guidelines (`mcp_mikrotik`)

## Active Codebase & Verification
- Primary implementation: Rust v3.0+ gateway in `rs/` ([Cargo.toml](Cargo.toml)). `src/` and `tests/` are the Node/TypeScript v2 implementation kept for parity reference.
- After Rust changes, verify with:
  - `cargo clippy --all-targets`
  - `cargo test --test parity`
  - `deslop-please --lang rust --ignore wide-directory --allow .deslop-please.allow`

## Architectural & `deslop-please` Rules
- Use `deslop-please` as a regression gate for **new** structural debt, not as a quota to zero mechanically:
  - **Do not** add new items to `.deslop-please.allow` to hide regressions in code you introduce.
  - **Do not** create new upward dependencies from `clients/`, `logging/`, or `monitoring/` into `tools/` or `server/` (keep pure URL/IP/CIDR helpers in leaf modules, not `server::ip_filter` or `tools::helpers`).
  - **Centralize state mutations instead of duplicating invariants:** any updates to settings, access policies, router profiles, or snapshot sequences must go through a single owning method (with validation, cache invalidation, and `GatewayHttpState` security reload) rather than mutating `manager.db` or `manager.registry` directly in `dashboard.rs` or `gateway_tools.rs`.
  - **Do not** wrap `RouterManager`'s peer `Arc` services (`registry`, `audit_logger`, `fleet_watcher`, `snapshot_store`, `db`) in dozens of 1-line forwarding getters solely to appease `field-leak`.
  - Keep `rs/tools/` and `src/tools/` flat by domain; `--ignore wide-directory` is intentional here.
  - In Rust integration tests, prefer deterministic completion hooks (e.g., `ids_auto_remediator.flush_pending().await`) over `tokio::time::sleep` polling loops.
- `deslop-please` does not check runtime correctness or security: still audit blocking `std::fs`/SQLite calls under `std::sync::Mutex` on the Tokio runtime, `readOnlyMode` / `denyPowerActions` enforcement, TLS/Root CA propagation, and MikroTik Binary API `numbers` vs `.id` requirements.
