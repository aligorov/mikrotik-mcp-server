# gateway-security-controls Specification

## Purpose

Defines observable HTTP gateway, dashboard, and MCP policy security controls covering request timeouts, authentication/setup rate limiting, validation parity, read-only enforcement, metadata redaction, and audit logging.

## Requirements

### Requirement: Bounded HTTP Request Timeouts
The HTTP gateway SHALL enforce bounded header and request handling timeouts so slow or stalled clients cannot exhaust connection or worker capacity indefinitely.

#### Scenario: Slow request stalls before completion
- **WHEN** a client opens an HTTP connection and stalls sending headers or body past the configured timeout
- **THEN** the gateway closes or rejects the request with a timeout response (`408 Request Timeout` or connection drop) while continuing to serve healthy requests

#### Scenario: Long-lived SSE stream remains unaffected by non-streaming request timeout
- **WHEN** an authenticated client holds an active MCP SSE stream on `GET <httpPath>`
- **THEN** the non-streaming request timeout does not prematurely terminate healthy SSE keep-alive delivery within session age limits

### Requirement: Per-IP Auth Failure and Setup Rate Limiting
The HTTP gateway SHALL apply a memory-bounded per-IP rate limiter to failed authentication attempts and `/api/dashboard/setup*` requests, failing with `429 Too Many Requests` when a source IP exceeds its threshold.

#### Scenario: Repeated invalid Bearer tokens from one IP
- **WHEN** a client IP exceeds the authentication failure limit within the sliding window using invalid Bearer credentials
- **THEN** subsequent requests from that IP receive `429 Too Many Requests` until the window resets, while other client IPs remain unaffected

#### Scenario: Excessive setup endpoint attempts
- **WHEN** a client IP exceeds the `/api/dashboard/setup*` rate limit
- **THEN** the gateway rejects further setup attempts with `429 Too Many Requests` and caps tracked IP buckets to prevent unbounded memory growth

### Requirement: Settings Validation Parity Across Dashboard and MCP
Updating gateway settings through `mikrotik_manage_gateway_policy` (`action="update_settings"`) SHALL enforce the exact same validation rules and live runtime checks as `POST /api/dashboard/settings`.

#### Scenario: Invalid type, CIDR, range, enum, or host list submitted via MCP
- **WHEN** an admin submits invalid `allowedClientIps`, non-boolean flags, out-of-range `watchIntervalSec`, invalid `idsAutoBanMinSeverity`, or wildcard `allowedHosts` without auth safeguards via `update_settings`
- **THEN** the gateway rejects the update with a validation error without persisting partial changes to SQLite or disabling authentication

#### Scenario: Valid settings update refreshes runtime policy atomically
- **WHEN** an admin submits a valid settings patch through either the dashboard or MCP
- **THEN** the gateway persists the update, updates watcher and router-logging state, and reloads active HTTP security rules before reporting success

### Requirement: Read-Only Mode Enforcement on Dashboard Mutations
When `readOnlyMode` is enabled, dashboard administrative mutations SHALL be rejected except for `POST /api/dashboard/settings` when clearing `readOnlyMode` (and emergency policy recovery if configured), preventing accidental state mutation while avoiding lockout.

#### Scenario: Router or CA mutation rejected while readOnlyMode is active
- **WHEN** an admin invokes router upsert/delete/default or CA upload endpoints while `readOnlyMode` is `true`
- **THEN** the gateway returns `403 Forbidden` and leaves stored router profiles and Root CA certificates unchanged

#### Scenario: Admin can disable readOnlyMode via settings endpoint
- **WHEN** an admin posts `{"readOnlyMode": false}` to `POST /api/dashboard/settings` while `readOnlyMode` is `true`
- **THEN** the gateway accepts the request, updates `readOnlyMode` to `false`, and reloads runtime security state

### Requirement: Router Metadata Redaction for Read-Only Dashboard Scope
`GET /api/dashboard/routers` SHALL redact deployment-sensitive fields (`caCertPath`, `detectedGatewayIp`, and write `username`) when invoked with a `mikrotik:read` token.

#### Scenario: Read-only token lists routers in dashboard
- **WHEN** a client authenticated with only `mikrotik:read` calls `GET /api/dashboard/routers`
- **THEN** the response omits or nulls `caCertPath`, `detectedGatewayIp`, and write `username` while retaining non-sensitive identifiers and status fields

#### Scenario: Admin token lists routers in dashboard
- **WHEN** a client authenticated with `mikrotik:admin` calls `GET /api/dashboard/routers`
- **THEN** the response includes full UI-safe configuration fields (still excluding passwords and secrets)

### Requirement: Audit Logging for Sensitive Dashboard and Resource Actions
The gateway SHALL record structured, redacted audit entries for CA updates, policy toggles/deletions, default-router changes, setup tests, snapshot view/download endpoints, and MCP `resources/read` requests.

#### Scenario: Admin performs CA update or policy mutation
- **WHEN** an admin calls `POST /api/dashboard/ca`, `POST /api/dashboard/policies/{id}/toggle`, `DELETE /api/dashboard/policies/{id}`, `POST /api/dashboard/routers/{router_id}/default`, or `POST /api/dashboard/setup/test`
- **THEN** an audit entry capturing action, target, status, and duration is recorded with secrets redacted

#### Scenario: Client reads snapshots or MCP resources
- **WHEN** an authenticated client calls snapshot view/download endpoints or MCP `resources/read`
- **THEN** an audit entry capturing the accessed router/URI and outcome is recorded
