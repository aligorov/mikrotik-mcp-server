# MikroTik RouterOS 7.24+ MCP Gateway (`mikrotik-mcp-gateway`)

Multi-router Model Context Protocol (MCP) gateway for **MikroTik RouterOS 7.24+**, built strictly around the official RouterOS documentation ([manual.mikrotik.com](https://manual.mikrotik.com/) and legacy [help.mikrotik.com RouterOS portal](https://help.mikrotik.com/docs/spaces/ROS/pages/328059/RouterOS)) using **REST API** (`/rest`) and **Binary API** (`8728` / `8729` `api-ssl`) — no SSH required.

Supports **stdio** (default for Claude Desktop, Cursor, Codex) and **Streamable HTTP** (with mandatory Bearer token authentication, Host/Origin DNS-rebinding checks, stateful/stateless sessions).

---

## Quick Start (Claude Desktop / Cursor)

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

## Installation & Verification

```bash
npm install
npm run build
npm test
```

---

## Configuration

### 1. Gateway Environment (`.env`)
Copy `.env.example` to `.env` (or pass environment variables / CLI flags):

- `--http` / `MCP_TRANSPORT=http` (default), `--host` (`MCP_HOST=127.0.0.1`), `--port` (`MCP_PORT=3000`), `--path` (`MCP_PATH=/mcp`), `--config` (`MIKROTIK_CONFIG_PATH`)
- `--stdio` / `MCP_TRANSPORT=stdio` for local stdio MCP hosts
- **HTTP Security**:
  - `MCP_BEARER_TOKEN` or comma-separated `MCP_BEARER_TOKENS` (required in HTTP mode unless `MCP_ALLOW_INSECURE_NO_AUTH=true`)
  - `MCP_ALLOWED_HOSTS` (comma-separated, portless hostnames/IPs, subdomain wildcards like `*.routingthecloud.com`, or `*` when Bearer auth is enabled). Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) are always permitted for healthchecks/local clients; binding `0.0.0.0`/`::` does **not** disable validation. In Docker with Bearer auth, unset `MCP_ALLOWED_HOSTS` defaults to loopback + container interface IPs + `*.routingthecloud.com`.
  - `MCP_ALLOWED_ORIGINS` (allowed browser `Origin` headers)
  - `MCP_SESSION_MODE=stateful|stateless`, `MCP_JSON_RESPONSE=true|false`. Stateful sessions belong to their initializing token; stateless mode admits at most 100 active requests (excess requests receive HTTP 503). All configured tokens still have the same router-admin privileges.
  - The gateway serves plain HTTP: use an HTTPS reverse proxy for remote connections; Bearer authentication alone does not encrypt traffic.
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

### Container permissions

The image runs as UID/GID `10001:10001`, not root. `/app/data` must be writable by this user (audit log and generated Bearer token); mounted CA/config files must be readable. Inventory persistence additionally requires write access to the chosen config file. Existing root-owned bind mounts need an operator-approved ownership/ACL migration before upgrading; the entrypoint does not recursively change ownership. Fresh image directories are prepared at build time.

### Start Server

```bash
# Streamable HTTP gateway (endpoints: GET /healthz, POST/GET/DELETE /mcp)
MCP_BEARER_TOKEN="your-long-random-secret" node dist/index.js --config ./routers.yaml

# Local stdio mode
node dist/index.js --stdio --config ./routers.yaml
```

---

## Capabilities Overview

### 38 MCP Tools
- **Gateway & Multi-Router Profiles**: `mikrotik_list_routers`, `mikrotik_test_connection` (single or parallel fleet probe), `mikrotik_manage_router_profile` (`add`, `update`, `remove`, `set_default`, `clear_default`, atomic persist)
- **Architecture, HA Clustering, Fleet Orchestration, Safe Mode, Scripting & Logs**:
  - `mikrotik_safe_mode` — RouterOS 7.18+ native Safe Mode controller (`status`, `take on-error=unroll`, `release`, `unroll` over Binary API)
  - `mikrotik_router_snapshot` — compact full-config & state loader (system, storage health & NAND wear, interfaces, VLANs/bridges, IPs, routes/BGP/OSPF, firewall, NAT, DHCP/DNS, WireGuard/Wi-Fi, VRRP, scripts, error logs)
  - `mikrotik_fleet_overview` — cross-router health & interconnect map (fail-fast + pagination)
  - `mikrotik_fleet_execute` — parallel or sequential multi-router script rollout (`script` or `per_router_scripts`) with pre-flight `/console/inspect` validation across all targets, `dry_run`, and per-router Safe Mode rollback
  - `mikrotik_compare_routers` — side-by-side ROS version, VRRP, conntrack sync, IP, firewall, NAT, DHCP, DNS, WireGuard, and script parity checker
  - `mikrotik_validate_script` — live `/console/inspect request=error` syntax validation before applying
  - `mikrotik_watch_logs` — real-time Binary API `/log/listen` stream with `/cancel`
  - `mikrotik_analyze_logs` — single-router or fleet log aggregation and pattern triage
  - `mikrotik_manage_logging` — `/system/logging` & `/system/logging/action`
- **Universal Protocol & Export Primitives**: `mikrotik_console_inspect`, `mikrotik_rest_request`, `mikrotik_api_command`, `mikrotik_execute_script` (with optional `safe_mode=true` auto-rollback wrapper), `mikrotik_export_config` (chunked `/export` + `/file/read` > 60 KiB + temp cleanup), `mikrotik_item_action`
- **System, Services, Users, Files & Backups**: `mikrotik_system_info`, `mikrotik_get_logs`, `mikrotik_manage_services_and_users`, `mikrotik_manage_files_and_backups`
- **Networking, VRRP, Routing, Queues/QoS, DHCP & DNS**: `mikrotik_list_interfaces`, `mikrotik_manage_interface` (Ethernet, Bridge, VLAN, VRRP, bonding, list), `mikrotik_manage_ip`, `mikrotik_manage_routing`, `mikrotik_manage_queues` (`/queue/type` with CAKE/PCQ/FQ-CoDel, `/queue/tree` HTB, `/queue/simple`, `/queue/interface`), `mikrotik_manage_dhcp_dns`
- **Firewall & Conntrack**: `mikrotik_manage_firewall` (IPv4/IPv6 filter, NAT, mangle, raw, address-list, connection, connection-tracking, `move`, `reset_counters`)
- **VPN & Wi-Fi**: `mikrotik_manage_wireguard`, `mikrotik_manage_wifi`, `mikrotik_manage_ppp_ipsec`
- **RouterOS 7.24+ Apps, Containers & Disks**: `mikrotik_manage_containers_and_apps` (`/app` including `update`/`cleanup`, `/container` including `start`/`stop`, envs, mounts, `/disk`)
- **Diagnostics & Live Telemetry**: `mikrotik_ping`, `mikrotik_traceroute`, `mikrotik_monitor_traffic`, `mikrotik_torch`, `mikrotik_diagnostics` (Netwatch list/add/set/remove/enable/disable, neighbors, cable-test, scans, DNS lookup)

### 4 MCP Resources
- `mikrotik://routers` — sanitized configured router profiles
- `mikrotik://docs/ros7-api-reference` — official REST & Binary API rules
- `mikrotik://docs/ros7-scripting-guide` — RouterOS 7.24+ scripting guide (`:onerror`, `:retry`, `in`/`has`, `order-by`)
- `mikrotik://docs/ros7-vrrp-ha-guide` — official VRRP + conntrack sync + 2-node cluster guide

### 5 MCP Prompts
- `design-solution-with-full-config`
- `interconnect-routers`
- `triage-logs-and-remediate`
- `write-ros7-script`
- `build-vrrp-ha-cluster`
