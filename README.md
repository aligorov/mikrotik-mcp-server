# MikroTik RouterOS 7.24+ MCP Gateway (`mikrotik-mcp-gateway`)

Multi-router Model Context Protocol (MCP) gateway for **MikroTik RouterOS 7.24+**, built strictly around the official RouterOS documentation ([manual.mikrotik.com](https://manual.mikrotik.com/) and legacy [help.mikrotik.com RouterOS portal](https://help.mikrotik.com/docs/spaces/ROS/pages/328059/RouterOS)) using **REST API** (`/rest`) and **Binary API** (`8728` / `8729` `api-ssl`) — no SSH required.

Supports **stdio** (default for Claude Desktop, Cursor, Codex) and **Streamable HTTP** (with mandatory Bearer token authentication, Host/Origin DNS-rebinding checks, stateful/stateless sessions).

---

## First-time setup in the dashboard

For a fresh RouterOS `/app` installation, open the app’s HTTPS dashboard at `/dashboard`. In **WinBox → Files**, find `setup-code.txt` in the app’s `mcp-data` folder and choose **Download**. For example, the file may be under `usb2/apps/A-mikrotik-mcp/mcp-data/`. Each gateway restart before setup replaces the code. [RouterOS Files](https://manual.mikrotik.com/docs/system-information-and-utilities/files/)

For a local Docker Compose installation, use the commands below to start the gateway and read the setup code.

```bash
docker compose up -d --build
docker compose cp mikrotik-mcp-gateway:/app/data/setup-code.txt ./setup-code.txt
```

Open [the local dashboard](http://127.0.0.1:3000/dashboard) from the Docker host.

1. Open the downloaded file and enter the code.
2. Enter the first router’s management IP address and RouterOS API credentials. Use `auto` if the container’s detected default gateway IP belongs to that router. Select **Test connection**.
3. Select **Save setup** and copy the Admin Bearer token displayed in the browser. Use that token to reconnect to the dashboard and authenticate to `/mcp`.
4. Open **Settings & Routers** to manage router profiles, token roles and IP allowlists.

The container loads settings, router profiles and Bearer token hashes from `/app/data/gateway.db`. A fresh volume starts the dashboard and MCP endpoint on port `3000`, and the gateway removes `setup-code.txt` after successful setup. Keep the existing `mcp-data` volume when upgrading. An unconfigured `3.0.0` installation with its original automatic token opens the wizard after upgrade. A configured gateway continues to use its current Admin Bearer token. If an existing Docker Compose router profile refers to a CA under `/app/config`, keep its previous config mount until switching that profile to the uploaded SQLite CA in Settings.

### Resetting a lost Admin Bearer token (with container or data volume access)

Configured routers and gateway settings stay preserved in `/app/data/gateway.db`.

**Option A — Docker CLI (`docker exec` or stopped container):**

```bash
# Live container (reloads automatically, no restart needed; add --revoke-other-admins to disable old admins):
docker exec -it mikrotik-mcp-gateway /mikrotik-mcp-gateway --reset-admin-token

# Or read a chosen replacement token from stdin (avoids exposing tokens in ps):
printf '%s\n' "your-new-admin-token" | docker exec -i mikrotik-mcp-gateway /mikrotik-mcp-gateway --reset-admin-token --token-stdin

# Stopped container (same persistent /app/data volume):
docker compose run --rm --no-deps mikrotik-mcp-gateway --reset-admin-token
```

**Option B — Zero-shell container / RouterOS `/app` (WinBox → Files):**

Because the container image is `FROM scratch` without `/bin/sh`, you can also trigger recovery strictly through the `/app/data` volume (`mcp-data` in WinBox → Files):

1. Upload/create an empty file named `reset-admin-token` inside the gateway data directory (`mcp-data/reset-admin-token` or `/app/data/reset-admin-token`).
2. Within ~2 seconds (or immediately when opening `/dashboard`), the gateway consumes `reset-admin-token` and writes a single-use code to `reset-code.txt` (`0600`).
3. Download/read `reset-code.txt`, open `/dashboard`, enter the one-time reset code to set or generate a new Admin Bearer token, and save. `reset-code.txt` is deleted automatically once redeemed.

## One-Command Plugin Install (Claude Code, Codex, Antigravity, Cursor & Gemini CLI)

The repository ships a multi-client plugin bundle in `plugins/mikrotik-mcp/` (bundling the MCP server config, the `mikrotik-routeros` skill, and RouterOS 7.24+ safety guardrails):

- **Claude Code**:
  ```bash
  claude plugin marketplace add aligorov/mikrotik-mcp-server
  claude plugin install mikrotik-mcp-gateway@mikrotik-mcp-gateway
  ```
- **Google Antigravity**:
  ```bash
  mkdir -p ~/.gemini/config/plugins && cp -R ./plugins/mikrotik-mcp ~/.gemini/config/plugins/mikrotik-mcp
  ```
- **Codex**: auto-discovered via `.agents/plugins/marketplace.json` (or copy `./plugins/mikrotik-mcp` to `~/.codex/plugins/mikrotik-mcp`).
- **Cursor**: auto-discovered via `.cursor-plugin/marketplace.json` (or load `./plugins/mikrotik-mcp`).
- **Gemini CLI**:
  ```bash
  gemini extensions install https://github.com/aligorov/mikrotik-mcp-server
  ```

## Quick Start (Claude Desktop / Cursor Manual JSON)

Add the gateway directly to your Claude Desktop (`claude_desktop_config.json`) or Cursor MCP settings:

```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "npx",
      "args": ["-y", "mikrotik-mcp-gateway"],
      "env": {
        "MIKROTIK_HOST": "192.168.88.1",
        "MIKROTIK_USERNAME": "mcp-admin",
        "MIKROTIK_PASSWORD": "your-password"
      }
    }
  }
}
```

Or for multiple routers, point to your `routers.yaml`:

```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "npx",
      "args": ["-y", "mikrotik-mcp-gateway", "--config", "/path/to/routers.yaml"]
    }
  }
}
```

---

## RouterOS 7.24+ Prerequisites

On each target MikroTik router:

1. **Create an API/REST user group** with **both** `rest-api` and `api` policies (plus `read`, `write`, `test`, `ftp`, `sensitive` as needed):
   ```rsc
   /user/group/add name=mcp policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox
   /user/add name=mcp-admin group=mcp password="REPLACE_WITH_STRONG_PASSWORD"
   ```
2. **Enable REST API (`www-ssl` recommended, or `www`) and Binary API (`api-ssl` recommended, or `api`)**:
   ```rsc
   /ip/service/set www-ssl disabled=no certificate=your-router-cert
   /ip/service/set api-ssl disabled=no certificate=your-router-cert
   # Optional in RouterOS 7.24+: verify webserver REST access flags
   /ip/service/webserver/print
   ```
3. **If using VRRP High Availability + Connection Tracking Sync**:
   - Ensure identical RouterOS v7 versions on both cluster nodes.
   - Explicitly set `/ip/firewall/connection/tracking/set enabled=yes` on both nodes.
   - Assign `/32` virtual IPs on VRRP interfaces when sharing a subnet with base interface IPs.
   - Set `group-authority=self` on the lead VRRP interface, `group-authority=<lead>` on follower VRRP interfaces, and `sync-connection-tracking=yes` on **only** the group-authority VRRP interface (allow IP protocol `112` / `224.0.0.18` and UDP `8275` in input firewall).

---

## Build & Verification (Rust)

```bash
cargo build --release
cargo test --locked
cargo test --locked --features container
```

---

## Configuration

### Security and recovery in 3.0.6

- The native `--read-only` and `--deny-power` switches remain in force when SQLite settings are restored or reloaded. Restart without a switch to remove that process restriction. Check the stored policy as well: a stricter database setting still applies. A legacy `allowInsecureNoAuth` value in SQLite cannot disable authentication on restart. Check that configured gateways have an enabled Bearer policy before upgrading. An empty, unconfigured database uses the setup wizard.
- `denyPowerActions` blocks direct power commands, arbitrary inline and saved script execution, fleet execution, script and scheduler writes, file writes, and executable hooks. It also restricts Netwatch edits and enabling existing probes. Fleet dry runs and ordinary read operations remain available. Use a least-privilege RouterOS account. Read-only sessions can compare fleet drift but cannot request `generate_sync_script=true`.
- The gateway authenticates protected HTTP writes before parsing JSON. First-run setup still takes a setup code in its JSON body. The body limit is 256 KiB. Up to 100 POST/DELETE operations can run concurrently, including MCP calls returning SSE. A stalled upload gets HTTP 408. If a JSON response exceeds its 120-second deadline, HTTP 504 with `outcome: "unknown"` means the admitted operation can still finish. Check the audit log and router state before retrying. The same precaution applies to ambiguous Binary API writes. A timed-out Binary session is retired; the gateway never automatically replays the timed-out command.
- Automatic UDP blocking requires evidence of packets in both directions (`flow.pkts_toserver` and `flow.pkts_toclient`), or a verified CrowdSec ban decision. `flow_id` is only a correlation identifier. Set positive auto-ban durations up to seven days. For `provision_rules`, inspect dry-run warnings and resolve disabled, invalid or mismatched rules on the router before applying changes.
- `GET /api/dashboard/overview` exposes `auditWriter.failedWrites`, `pendingRetries`, `dropped`, and watcher counters `pending_incident_writes`, `incident_flush_failures`, `webhook_failures`. The audit writer waits for queue space and retries file failures on subsequent writes and flushes. The retry buffer holds 1,024 records. Fix disk or permission errors promptly. Failed incident transactions retain the latest in-memory changes for the next flush.
- Webhooks use a 256-event queue. Transient errors receive up to three attempts with a stable `Idempotency-Key` per occurrence. Receivers should deduplicate by this header. Severity increases and VRRP transitions produce distinct events. Cooldown begins after successful delivery. Both the webhook queue and pending persistence retries are in memory; prolonged outages or process termination can lose pending events.

### 1. Legacy startup options

The following startup options apply to the native CLI build. Container installations use the SQLite settings and dashboard setup described above.

- `--http` / `MCP_TRANSPORT=http`, `--host` (`MCP_HOST=127.0.0.1`), `--port` (`MCP_PORT=3000`), `--path` (`MCP_PATH=/mcp`), `--config` (`MIKROTIK_CONFIG_PATH`)
- `--stdio` / `MCP_TRANSPORT=stdio` for local stdio MCP hosts (native default)
- **HTTP Security & Role-Based Access Control**:
  - `MCP_BEARER_TOKEN` or comma-separated `MCP_BEARER_TOKENS` (`mikrotik:admin` scope — full router, PKI/AAA, and gateway policy control; required in HTTP mode unless another role token is set or `MCP_ALLOW_INSECURE_NO_AUTH=true`)
  - `MCP_OPERATOR_TOKENS` (comma-separated `mikrotik:operator` tokens — day-to-day network/firewall/VPN/routing/container writes enabled; gateway policy, router credentials, RouterOS users/services, AAA/RADIUS, and PKI mutations blocked)
  - `MCP_FIREWALL_TOKENS` (comma-separated `mikrotik:firewall` / `firewall-admin` tokens — full fleet read visibility + write access strictly limited to `mikrotik_manage_firewall`, `mikrotik_ids_remediate`, `mikrotik_fleet_incidents` acknowledge/resolve/check_now, `mikrotik_config_snapshots` capture/diff, `mikrotik_packet_capture`, and `mikrotik_safe_mode`)
  - `MCP_VPN_TOKENS` (comma-separated `mikrotik:vpn` / `vpn-operator` tokens — full fleet read visibility + write access strictly limited to `mikrotik_manage_wireguard`, `mikrotik_manage_ppp_ipsec`, `mikrotik_manage_cloud_and_zerotier`, `mikrotik_config_snapshots` capture/diff, `mikrotik_packet_capture`, and `mikrotik_safe_mode`)
  - `MCP_READONLY_TOKENS` (comma-separated `mikrotik:read` tokens that block all mutating tools, active discovery probes, Dashboard mutations, and sensitive secret/file reads; secrets are automatically redacted for all non-`admin` roles)
  - `MCP_INGEST_TOKENS` / `MCP_INGEST_TOKEN` (comma-separated `mikrotik:ingest` tokens restricted strictly to `POST /api/ingest/alerts` for CrowdSec/EveBox NSM sensors; receives HTTP 403 on `/mcp` and `/api/dashboard/*`, stored in isolated `incidents.db` via `MCP_INCIDENTS_DB_PATH`)
  - **Interactive MCP Elicitation & Progress Streaming**:
    - Long operations (`mikrotik_fleet_execute`, `mikrotik_packet_capture`, `mikrotik_export_config`, `mikrotik_security_audit`, `mikrotik_topology_map`, `mikrotik_discover_routers`, `mikrotik_config_snapshots`, `mikrotik_torch`, `mikrotik_monitor_traffic`, `mikrotik_watch_logs`) emit real-time `notifications/progress` events when `_meta.progressToken` is supplied (over stdio, `POST /mcp` SSE, and `GET /mcp` SSE streams).
    - High-risk mutations (fleet rollouts, script execution, power actions, deleting/disabling firewall/interface/IP/routing items, user/service mutations, removing router profiles, revoking/disabling token policies) trigger MCP `elicitation/create` confirmation prompts when the connected client advertises `capabilities.elicitation`. Controlled via `MCP_ELICITATION_ENABLED=true|false` (`elicitationEnabled`) and `MCP_REQUIRE_ELICITATION=true|false` (`requireElicitationForRisky`).
  - **Optional OpenTelemetry OTLP/HTTP Tracing**:
    - Zero-dependency OTLP/HTTP JSON span exporter (`POST .../v1/traces`) with W3C `traceparent` propagation (via HTTP `traceparent` header or MCP `_meta.traceparent`), recording safe tool/resource metadata without leaking raw tool arguments or secrets.
    - Configure via `OTEL_EXPORTER_OTLP_ENDPOINT` / `MCP_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` / `MCP_OTLP_SERVICE_NAME`, and `OTEL_EXPORTER_OTLP_HEADERS` / `MCP_OTLP_HEADERS` (or live at runtime in `/dashboard` and `mikrotik_manage_gateway_policy`).
  - `MCP_INGEST_ALLOWED_IPS` (optional IP/CIDR allowlist specifically for `/api/ingest/alerts`)
  - `MCP_READONLY_MODE=true` / `--read-only` (global read-only lock across all HTTP and stdio sessions)
  - `MCP_DENY_POWER_ACTIONS=true` / `--deny-power` (blocks router `reboot`, `shutdown`, and `reset-configuration` across all tools, scripts, and schedulers)
  - `MCP_ALLOWED_HOSTS` (comma-separated, portless hostnames/IPs, subdomain wildcards like `*.example.org`, or `*` when Bearer auth is enabled). Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) are always permitted for healthchecks/local clients. Binding `0.0.0.0`/`::` keeps validation enabled. A fresh container defaults to loopback and detected interface IPs.
  - `MCP_ALLOWED_ORIGINS` (allowed browser `Origin` headers)
  - `MCP_DASHBOARD_ALLOWED_IPS` (comma-separated client IP addresses or CIDR subnets, e.g. `192.168.200.0/24,10.0.0.5`, restricting access to `/dashboard` and `/api/dashboard/*`; direct loopback sockets are always permitted)
  - `MCP_ALLOWED_CLIENT_IPS` (comma-separated client IP addresses or CIDR subnets restricting access to the entire MCP gateway; `/healthz` remains accessible for healthchecks)
  - `MCP_TRUSTED_PROXIES` (comma-separated reverse proxy IPs/CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP`; empty by default so untrusted clients cannot spoof forwarded headers)
  - `MCP_DASHBOARD_ENABLED=true|false` (`--no-dashboard` disables `/dashboard`)
  - `MCP_SESSION_MODE=stateful|stateless`, `MCP_JSON_RESPONSE=true|false`. Stateful sessions belong to their initializing token and preserve its `admin` or `readonly` role; stateless mode admits at most 100 active requests (excess requests receive HTTP 503).
  - The gateway serves plain HTTP: use an HTTPS reverse proxy for remote connections; Bearer authentication alone does not encrypt traffic.
- **Snapshots & Proactive Fleet Health Watcher**:
  - `MCP_SNAPSHOT_DIR` / `--snapshot-dir` (default `/app/data/snapshots` in container, `./.mikrotik-snapshots` locally)
  - `MCP_WATCH_ENABLED=true` / `--watch`, `MCP_WATCH_INTERVAL_SEC=60` / `--watch-interval`
  - `MCP_ALERT_WEBHOOK_URL` and `MCP_ALERT_WEBHOOK_SECRET` (optional Bearer-authenticated incident webhook; private targets are blocked by default)
- **MCP Audit Logging** (enabled by default in the container image):
  - `MCP_AUDIT_LOG_PATH` (default `/app/data/mcp-audit.jsonl` in container): rotated structured JSONL audit trail with redacted credentials
  - `MIKROTIK_ROUTER_AUDIT_LOG=true`: idempotently provisions a dedicated `mcpdisk` target (`/system/logging/action` on mounted non-NAND disk when present, e.g. `file--volume/mcpaudit`) and `[MCP-LOG]` rules (`/system/logging` capturing config changes by the MCP user, warnings, and errors while excluding `!account` login noise)
  - `MIKROTIK_ROUTER_LOG_MARKERS=true`: emits `[MCP] tool=... action=... status=...` markers via `/log/info` or `/log/warning` on router mutations
  - Read via `mikrotik_get_logs` (`source='router_log'` with `mcp_only=true`, `source='mcp_disk_log'`, or `source='gateway_audit'`)

### 2. Multi-Router Inventory (`routers.yaml`)
Copy `routers.example.yaml` to `routers.yaml` (`${VAR}` and `${VAR:-default}` env substitution supported):

```yaml
defaultRouter: core-gw

routers:
  core-gw:
    host: 192.168.88.1
    description: Core gateway router (RouterOS 7.24+)
    tags: [core, vrrp]
    transportPreference: auto
    username: mcp-admin
    password: ${CORE_GW_PASSWORD:-}
    rest:
      enabled: true
      protocol: https
      port: 443
      basePath: /rest
      tlsVerify: false
    api:
      enabled: true
      tls: true
      port: 8729
      tlsVerify: false
```

Alternatives:
- `MIKROTIK_ROUTERS_JSON`: inline JSON array of router profiles or `{ defaultRouter, routers: { ... } }` map.
- Single-router quick fallback: `MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`, `MIKROTIK_TLS_VERIFY`, `MIKROTIK_REST_PROTOCOL`, `MIKROTIK_API_TLS`, etc.

### Container storage

The `linux/arm64` and `linux/amd64` images run the static Rust binary as UID/GID `10001:10001` with a read-only root filesystem and writable `/tmp`. The process handles `SIGTERM` to close the SQLite WAL on shutdown.

Docker Compose publishes the dashboard on `127.0.0.1:3000`. Its `mcp-data` volume mounts at `/app/data` and contains `gateway.db`, `incidents.db`, snapshots and the audit log. On RouterOS, preserve the existing `/app/data` mount when updating the container and keep it writable by UID `10001`.

### Start Server

```bash
# Streamable HTTP gateway (endpoints: GET /healthz, POST/GET/DELETE /mcp, /dashboard, POST /api/ingest/alerts)
MCP_BEARER_TOKEN="your-long-random-secret" ./target/release/mikrotik-mcp-gateway --http --config ./routers.yaml

# Local stdio mode
./target/release/mikrotik-mcp-gateway --stdio --config ./routers.yaml
```

---

## Capabilities Overview

### 56 MCP Tools

- **Gateway, Profiles, Policy & Discovery**:
  - `mikrotik_list_routers` — list configured router profiles and health overview
  - `mikrotik_test_connection` — probe REST, Binary API, and separated read-only account connectivity across single or fleet routers
  - `mikrotik_manage_router_profile` — add, update, remove, set/clear default router profiles with atomic SQLite/file persistence
  - `mikrotik_manage_gateway_policy` — inspect and update SQLite gateway settings and SHA-256 Bearer token policies (`get`, `update_settings`, `upsert_token_policy`, `enable_token_policy`, `disable_token_policy`, `revoke_token_policy`)
  - `mikrotik_discover_routers` — multi-vector auto-discovery (MNDP/LLDP, WireGuard peers, OSPF, BGP, DHCP leases) with safe probing and auto-registration
- **Security, PKI, AAA/RADIUS & Hardening**:
  - `mikrotik_security_audit` — comprehensive 10+ vector automated security audit (0–100 hardening score, actionable remediation commands)
  - `mikrotik_manage_certificates` — TLS certificate expiry & service-binding audit (`audit_expiry`), local CA + SAN server cert provisioning (`create_ca_and_sign`), ACME / Let's Encrypt (`acme_letsencrypt`), CRL listing, and passphrase-enforced import/export
  - `mikrotik_manage_aaa_radius` — AAA login policy (`/user/aaa`), RADIUS UDP/RadSec servers & live `/radius/monitor` counters, CoA/PoD incoming (`/radius/incoming`), and IEEE 802.1X (`dot1x`)
  - `mikrotik_safe_mode` — RouterOS 7.18+ native Safe Mode controller (`status`, `take on-error=unroll`, `release`, `unroll`)
- **Fleet Orchestration, Changelog Analysis & Config Time-Machine**:
  - `mikrotik_config_snapshots` — capture, list, read, and diff local configuration `.rsc` snapshots with partial-export detection (`truncated`, `#error exporting`)
  - `mikrotik_fleet_diff` — N-way multiset drift comparison against baseline golden router + idempotent `.rsc` sync generator
  - `mikrotik_fleet_updates` — cross-fleet RouterOS version, RouterBOOT firmware alignment, and optional official changelog analysis
  - `mikrotik_analyze_firmware_changelog` — analyze official RouterOS changelogs (`fixed_in_current_firmware` vs `unfixed_on_current_firmware`, CVEs, and RouterBOOT parity)
  - `mikrotik_fleet_execute` — parallel/sequential script rollout with canary testing (`canary_router`), verify-before-release Safe Mode (`committed` | `rolled_back` | `unknown`), 100-change limit warnings, incomplete pre-snapshot abort, and template interpolation (`{{router.id}}`, `{{vars.xxx}}`)
  - `mikrotik_fleet_overview` — fail-fast cross-router status and interconnect map
  - `mikrotik_compare_routers` — side-by-side section-by-section router comparison
- **Observability, Monitoring & Network Topology**:
  - `mikrotik_topology_map` — live L2/L3/WireGuard/VRRP/BGP/OSPF network topology graph in Mermaid and JSON formats
  - `mikrotik_fleet_incidents` — fleet incident management with real RouterOS 7.24+ VRRP role tracking (`master`, `backup`, `failure`, `invalid`) and poll-failure incident preservation
  - `mikrotik_router_snapshot` — comprehensive state snapshot (system, storage health, NAND flash wear, interfaces, routing, firewall)
  - `mikrotik_watch_logs` — real-time streaming RouterOS log listener
  - `mikrotik_analyze_logs` — single-router or cross-fleet log pattern analysis
  - `mikrotik_manage_logging` — `/system/logging` and logging actions
- **Universal Protocol & Script Primitives**:
  - `mikrotik_console_inspect` — syntax validation and command execution via console inspector
  - `mikrotik_rest_request` — direct RouterOS 7 REST API call (1-concurrent per `(device, account)` queue, 60s ceiling awareness)
  - `mikrotik_api_command` — direct RouterOS Binary API sentence execution
  - `mikrotik_execute_script` — run RouterOS scripts with managed Safe Mode and explicit `commit_status`
  - `mikrotik_validate_script` — fail-closed pre-flight syntax check via `/console/inspect request=highlight` plus `/import verbose=yes dry-run` for `.rsc`
  - `mikrotik_export_config` — multi-page chunked `/export` exporter with partial-export detection and `.rsc` vs encrypted `.backup` guidance
  - `mikrotik_item_action` — universal CRUD item manipulator across any RouterOS menu path
- **System, Services, Users, Files & Containers**:
  - `mikrotik_system_info` — hardware, resources, RouterBOARD, and package information
  - `mikrotik_get_logs` — fetch and filter logs from router memory, disk, or MCP gateway audit trail
  - `mikrotik_manage_services_and_users` — `/ip/service`, `/user`, and `/user/group` management
  - `mikrotik_manage_files_and_backups` — `/file` and `/system/backup` (requires password for `save_backup` unless explicitly `allow_unencrypted=true` / `dont-encrypt='yes'`)
  - `mikrotik_manage_containers_and_apps` — `/container` and `/app` Docker-in-RouterOS management
- **Networking, Interfaces, Routing & QoS**:
  - `mikrotik_list_interfaces` — interface list with status and traffic counters
  - `mikrotik_manage_interface` — Ethernet, Bridge, VLAN, VRRP, bonding, and interface lists
  - `mikrotik_manage_ip` — addresses, ARP, pools, routes, and services with post-timeout write state reconciliation
  - `mikrotik_manage_routing` — `/routing/route` (read-only), IPv4/IPv6 routes, BGP, OSPF, BFD, routing tables, and rules
  - `mikrotik_diagnose_route` — unified `/routing/route` diagnostic lookup by IP/CIDR prefix and VRF/routing-table (active, ECMP, `immediate-gw`, filtered, and unreachable routes)
  - `mikrotik_diagnose_bridge_vlan` — read-only Bridge VLAN filtering, SVI CPU-tag lockout detector, PVID consistency, L2HW offload status, and FDB MAC lookup (`/interface/bridge/host`)
  - `mikrotik_manage_queues` — CAKE, PCQ, FQ-CoDel, HTB tree, simple queues, and interface queues
  - `mikrotik_manage_dhcp_dns` — DHCP server/client, leases, options, DNS static records, and ROS 7 DNS adlists
  - `mikrotik_manage_ipv6_nd_dhcp` — Dual-Stack IPv6 control plane: `/ipv6/settings`, SLAAC/RA Neighbor Discovery (`/ipv6/nd`), DHCPv6-PD client (`release_client`/`renew_client`), and DHCPv6 server/bindings/relay
- **Firewall & Security Filtering**:
  - `mikrotik_manage_firewall` — filter rules, NAT, mangle, raw, address-lists, connections, and conntrack settings
  - `mikrotik_ids_remediate` — guarded Suricata/CrowdSec incident remediation (`provision_rules`, `ban_external`, `block_ioc`, `quarantine_internal`, `unban`/`release_quarantine`) with topology allowlist/routing/DNS guardrails, stateless UDP anti-spoofing, L3HW warnings, dynamic RAM address-lists, and active FastTrack conntrack teardown
- **VPN, Wireless & Cloud**:
  - `mikrotik_manage_wireguard` — WireGuard interfaces, peers, and keys
  - `mikrotik_manage_wifi` — Wi-Fi 6 / 7 (wifi-qcom / wifiwave2) interfaces, security, and configuration profiles
  - `mikrotik_manage_ppp_ipsec` — L2TP, SSTP, PPTP, OpenVPN, IPsec proposals and peers
  - `mikrotik_manage_cloud_and_zerotier` — MikroTik Cloud DDNS, Back-To-Home VPN, and ZeroTier networks
- **Diagnostics & Hardware Telemetry**:
  - `mikrotik_ping` — ICMP ping with loss and latency stats
  - `mikrotik_traceroute` — hop-by-hop route tracing
  - `mikrotik_monitor_traffic` — live interface throughput monitor (Binary API streaming or REST `once`)
  - `mikrotik_torch` — real-time packet sniffer/torch tool (notes temporary IPv4 FastTrack deactivation while active)
  - `mikrotik_packet_capture` — bounded in-memory packet header sniffer (`/tool/sniffer` with `only-headers=yes`, zero NAND flash writes, guaranteed `/tool/sniffer/stop`, and config restore)
  - `mikrotik_manage_telemetry_export` — SNMPv2c/v3 (`/snmp`, `/snmp/community`), NetFlow v5/v9 & IPFIX exporters (`/ip/traffic-flow`), and RRD `/tool/graphing`
  - `mikrotik_diagnostics` — SFP DDM optics, PoE status/control, CPU profiling, top connections, switch/L3HW info, bridge STP root & port roles (`stp_status`), LACP partner telemetry (`lacp_status`), Netwatch, cable-test, and IP scan

### Web Dashboard (`/dashboard`)
Mounted directly on the HTTP gateway when running in HTTP transport mode (`http://host:3000/dashboard`):
- Interactive SVG network topology visualization.
- Fleet security audit scorecard with one-click remediation script preview.
- Configuration snapshot browser with side-by-side unified diffing.
- Proactive incident triage center with manual sweep trigger.
- Live MCP audit log trail viewer.

### 8 MCP Resources & Resource Templates
- `mikrotik://routers` — sanitized configured router profiles
- `mikrotik://audit/recent` — recent redacted MCP gateway audit trail
- `mikrotik://fleet/incidents` — current active and resolved fleet incidents
- `mikrotik://router/{routerId}/health` — live health status resource template per router
- `mikrotik://router/{routerId}/snapshots` — snapshot inventory resource template per router
- `mikrotik://docs/ros7-api-reference`, `mikrotik://docs/ros7-scripting-guide`, `mikrotik://docs/ros7-vrrp-ha-guide`

### 7 MCP Prompts
- `audit-fleet-security` — run comprehensive security posture review across all fleet routers
- `fleet-rollout-safe` — staged rollout plan with canary validation and auto-rollback
- `design-solution-with-full-config`
- `interconnect-routers`
- `triage-logs-and-remediate`
- `write-ros7-script`
- `build-vrrp-ha-cluster`
