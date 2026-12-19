# ids-defense-hardening Specification

## Purpose

Hardens NSM alert ingestion and automated IDS remediation against memory-exhaustion bursts, incident eviction floods, spoofed CrowdSec verification, log/comment injection, partial read failures, and stale auto-ban state.

## Requirements

### Requirement: Bounded Alert Burst Deduplication Cache
The alert ingestor SHALL enforce a hard upper bound on its in-memory burst deduplication map even when all entries fall within the active deduplication window.

#### Scenario: High-cardinality unique alert flood within dedup window
- **WHEN** a burst sends more unique alert keys than the configured maximum cache size within a single deduplication window
- **THEN** the burst cache size remains capped at or below its maximum bound by evicting oldest entries first

### Requirement: Isolated NSM Flood Incident Eviction
Incident retention SHALL isolate NSM-ingested alerts from critical and watcher-generated incidents so an alert flood cannot evict non-NSM operational incidents.

#### Scenario: Alert flood exceeds incident retention limit
- **WHEN** a large volume of NSM alerts arrives when critical watcher incidents are already open
- **THEN** excess NSM alerts evict only older NSM alerts and leave open watcher incidents intact

### Requirement: Explicit CrowdSec Verification Semantics
Automated remediation SHALL NOT set `crowdsec_verified` solely because an ingested alert specifies `source="crowdsec"`; explicit verification evidence from a trusted decision field/channel is required before bypassing stateless-UDP anti-spoofing guardrails.

#### Scenario: Unverified CrowdSec-labeled stateless UDP alert
- **WHEN** an ingested alert carries `source="crowdsec"` without an explicit verified ban decision indicator on a stateless UDP flow
- **THEN** the anti-spoofing guardrail rejects automatic blocking and records the incident as rejected rather than quarantining the IP

#### Scenario: Explicit verified CrowdSec ban decision
- **WHEN** an alert carries verified CrowdSec decision metadata (or operator explicitly opts in via manual `allow_stateless_udp=true`)
- **THEN** anti-spoofing evaluation proceeds according to normal safety checks (allowlists, private/router IP guards, and `readOnlyMode`)

### Requirement: Control-Character and Quote Sanitization for Alert and Log Strings
The gateway SHALL strip control characters and unsafe quotes from `alert.scenario` and RouterOS login-failure log strings before embedding them into firewall comments, audit arguments, or incident details.

#### Scenario: Malicious scenario string with newlines and quotes
- **WHEN** an alert includes `\r`, `\n`, control bytes, or quote characters in `scenario`
- **THEN** stored incident text, audit fields, and generated RouterOS firewall comment strings contain sanitized single-line output without control characters or raw quotes

### Requirement: Strict Read Error Propagation During Static Guard Provisioning
Provisioning static IDS guard rules SHALL propagate router read failures instead of treating failed queries as empty rule lists.

#### Scenario: Firewall raw or filter query fails transiently during provisioning
- **WHEN** reading existing `firewall/raw`, `firewall/filter`, or `interface/list` entries returns an error
- **THEN** provisioning fails closed with that error and does not add potentially duplicate guard rules

### Requirement: Lock-Scoped Auto-Ban Config Re-Check and Resilient Connection Removal
Auto-remediation SHALL re-read effective auto-ban configuration (enabled state, target router, timeout, severity, crowdsec-only, and `readOnlyMode`) inside the per-router lock before mutating firewall state, and batched connection removal SHALL fall back to per-item removal if a batch fails.

#### Scenario: Auto-ban disabled while task waits for router lock
- **WHEN** an administrator disables `idsAutoBanEnabled` or switches to `readOnlyMode` while a queued auto-ban task waits on the router lock
- **THEN** the task re-checks configuration inside the lock and skips mutation without modifying address lists or connections

#### Scenario: One stale connection `.id` causes a batch remove to fail
- **WHEN** removing a batch of matched firewall connections (`numbers` list) fails due to a single missing or stale `.id`
- **THEN** the gateway retries removals per `.id`, succeeds for valid remaining connections, and reports the accurate count removed without aborting the entire quarantine outcome
