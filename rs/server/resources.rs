use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager};
use crate::errors::{AppError, AppResult};
use crate::server::schema_validator::MANIFEST;
use serde_json::Value;

const ROS7_API_REFERENCE: &str = r###"# MikroTik RouterOS 7.24+ Official API & REST API Reference (v2.0)

Official documentation: https://manual.mikrotik.com/ (and legacy RouterOS portal https://help.mikrotik.com/docs/spaces/ROS/pages/328059/RouterOS).

## 1. User Group Policies Required (Separated Read & Write Recommended)
To connect via REST API and Binary API in RouterOS 7.24+:
- Dedicated **read-only account** (`readUsername` / `readPassword`): `/user/group/add name=mcp-read policy=read,api,rest-api,!write,!local,!telnet,!ssh,!winbox`
- Write / full automation account (`username` / `password`): `/user/group/add name=mcp-write policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox`
- Separating read and write accounts lets RouterOS itself reject writes attempted via the read account, and allows read-only REST traffic to queue independently from writes.

## 2. REST API (/rest)
- Served by `www` (HTTP) or `www-ssl` (HTTPS), granularly toggled in `/ip/service/webserver` (`rest-plain`, `rest-secure`).
- RouterOS processes REST requests per user sequentially — the gateway serializes REST concurrency at 1 request at a time per (router, account).
- Auth: HTTP Basic Auth. Always send `Content-Type: application/json` when sending a body (otherwise 415).
- HTTP Methods:
  - `GET /rest/<menu>` or `GET /rest/<menu>/<id>`: print records (supports `?.proplist=a,b`).
  - `PUT /rest/<menu>`: create item (`add`), returns `201 Created`.
  - `PATCH /rest/<menu>/<id>`: modify item by `.id` or name (`set`).
  - `DELETE /rest/<menu>/<id>`: delete item (`remove`).
  - `POST /rest/<menu>/<cmd>`: execute any command, including `print` with JSON body `{ ".proplist": "a,b", ".query": [...], "order-by": "..." }` and singleton `set` (e.g. `POST /rest/ip/dns/set`).
- REST `.query` RPN stack operators: `#&` (AND), `#|` (OR), `!` (NOT). Example: `["chain=dstnat", "chain=srcnat", "#|"]`.
- ROS 7.24+ `order-by` on `print`: up to 3 fields, prefix `-` for descending (e.g. `"-link-downs,name"`).
- Hard 60-second request limit in REST API -> returns `400 Session closed`. Client timeouts do NOT abort an already-started RouterOS command; after a mutating timeout, reconcile router state before retrying.
- File reads > 60 KiB: use `POST /rest/file/read` with `{"file": "...", "chunk-size": "32768", "offset": "0"}`.

## 3. Binary API (8728 plaintext / 8729 api-ssl TLS)
- Length-prefixed words, sentences terminated by `0x00`.
- Single-step login: `/login` with `=name=` and `=password=`.
- Reply types: `!re`, `!done`, `!trap` (`=message=`, `=category=`), `!fatal`, and `!empty` (introduced ROS 7.18+).
- Required for session-bound `mikrotik_safe_mode` (`take`/`release`/`unroll`) and streaming diagnostics (`/interface/monitor-traffic`, `/tool/torch`, `/tool/profile`, `/log/listen`). Note: `/tool/torch` temporarily disables IPv4 FastTrack while active, and `/interface/monitor-traffic once` works over REST as well.

## 4. Gateway Safety, Persistence & Diagnostics (v2.0)
- **SQLite Single Source of Truth**: Settings, router profiles, and SHA-256 Bearer token policies persist in SQLite (`MCP_DB_PATH` / `--db-path`), managed via `mikrotik_manage_gateway_policy`. ENV/YAML seeds once when DB is empty.
- **Snapshots & Backups**: `.rsc` (`mikrotik_config_snapshots` / `mikrotik_export_config`) is for comparison and migration; encrypted `.backup` (`mikrotik_manage_files_and_backups action='save_backup'`) is for same-device / same-version disaster recovery. Fleet execution aborts if a requested pre-snapshot is truncated or contains `#error exporting`.
- **Safe Mode Limits**: Safe Mode retains at most **100 changes**; verify checks (`verify_after`, `verify_ping`) run strictly BEFORE `/safe-mode/release`, reporting `commit_status` (`committed` | `rolled_back` | `unknown`).
- **Route, Switching & Changelog Tools**: Use `mikrotik_diagnose_route` (`/routing/route` prefix/VRF/ECMP/filtered/unreachable), `mikrotik_diagnose_bridge_vlan` (Bridge VLAN filtering, CPU SVI tag lockouts, L2HW offload & FDB MAC table), `mikrotik_diagnostics` (`stp_status`, `lacp_status`), `mikrotik_packet_capture` (bounded in-memory header sniffer `/tool/sniffer`), and `mikrotik_analyze_firmware_changelog`.
- **PKI, AAA/RADIUS, Telemetry & IPv6 Tools**: Use `mikrotik_manage_certificates` (expiry/binding audit, local CA signing, ACME Let's Encrypt), `mikrotik_manage_aaa_radius` (RADIUS UDP/RadSec, CoA, `/user/aaa`, 802.1X), `mikrotik_manage_telemetry_export` (SNMPv2c/v3, NetFlow/IPFIX `/ip/traffic-flow`, graphing), and `mikrotik_manage_ipv6_nd_dhcp` (SLAAC/ND & DHCPv6-PD).
- **Read-Only Access**: Tokens with `readonly` role (or `MCP_READONLY_MODE=true`) are restricted to non-mutating inspection, audits, topology, and diagnostics.
"###;

const ROS7_SCRIPTING_GUIDE: &str = r#"# MikroTik RouterOS 7.24+ Scripting Best Practices

1. **Error handling (ROS 7)**: Use `:onerror errVar in={ ... } do={ ... }` (and optional `:onerror err,attr in={...} do={...}` for fetch HTTP code/headers) instead of legacy v6 `:do {} on-error={}`.
2. **Atomic Safe Mode (ROS 7.18+, 100-change limit)**: Pass `safe_mode=true` to `mikrotik_execute_script` or `mikrotik_fleet_execute`. Verification runs strictly BEFORE `/safe-mode/release` (`verify_after`, `verify_ping`); keep batches well below 100 configuration mutations.
3. **Retries**: Use built-in `:retry command={ ... } delay=1 max=3`.
4. **Arrays & Membership (ROS 7.24+)**: Use `in` and `has` array operators, and `order-by=` on `print` (up to 3 properties, `-` for descending).
5. **Scheduler (ROS 7.24+)**: `days` is supported as an interval modifier alongside `w`, `d`, `h`, `m`, `s`.
6. **Live Syntax Validation**: Before saving or running scripts, validate via `mikrotik_validate_script` (or `mikrotik_fleet_execute(dry_run=true)`), which uses `/console/inspect request=highlight` plus `/import verbose=yes dry-run` for `.rsc` and fails closed on `unknown` results.
7. **Fleet Templates**: In `mikrotik_fleet_execute`, write a single script using `{{router.id}}`, `{{router.host}}`, `{{router.tags}}`, and `{{vars.<name>}}` with `per_router_vars`.
8. **Idempotency**: Always check existing items (`[find where ...]`) before `add` so scripts can safely re-run.
"#;

const ROS7_VRRP_HA_GUIDE: &str = r#"# MikroTik RouterOS 7.24+ VRRP & High-Availability Clustering Guide (Official Manual)

1. **RouterOS Version Parity**: Both routers MUST run the same RouterOS v7 version for connection tracking sync. Verify across the fleet with `mikrotik_fleet_updates` or `mikrotik_security_audit`.
2. **Connection Tracking**: Explicitly set `/ip/firewall/connection/tracking/set enabled=yes` on BOTH routers (not `auto`, because an idle node with no active rules may disable tracking).
3. **Virtual IP Addressing**: Add the VRRP virtual IP on the VRRP interface with a `/32` netmask (e.g., `192.168.1.1/32` on `vrrp1`) when sharing a subnet with a physical/bridge/VLAN interface that holds the node's own IP (e.g., `.2/24` and `.3/24`).
4. **VRRP Grouping & `sync-connection-tracking`**:
   - When multiple VLAN/WAN VRRP interfaces exist, set `group-authority=self` on the lead VRRP interface and `group-authority=<lead-vrrp>` on the remaining VRRP interfaces so all groups fail over atomically.
   - Set `sync-connection-tracking=yes` on **ONLY ONE** VRRP interface (the `group-authority` interface).
   - Set `remote-address=<peer-ip>` to speed up initial sync and run sync traffic over a dedicated link; conntrack sync uses UDP port `8275` (or custom `connection-tracking-port` in `connection-tracking-mode=active-active`).
   - Firewall: allow VRRP (IP protocol `112`, multicast `224.0.0.18` IPv4 / `FF02::12` IPv6) and UDP `8275` from peer's real IP on `input`.
   - ROS 7.24+ supports both `preemption-mode=yes` and `no` with `sync-connection-tracking=yes` (using `preemption-mode=no` prevents unnecessary failback flaps; `v3-checksum-as-v2` is available for v3 interoperability), plus `on-master` / `on-backup` script hooks.
5. **Configuration Synchronization & Drift Audits**:
   - VRRP syncs connection tracking state, NOT static config (firewall, NAT, DHCP, DNS, routes, scripts).
   - Use `mikrotik_compare_routers` (2-node HA) or `mikrotik_fleet_diff(generate_sync_script=true)` (N-node fleet) to detect drift and synchronize safely with `mikrotik_fleet_execute(snapshot_before=true, safe_mode=true)`.
"#;

pub fn list_resources(manager: &RouterManager) -> Value {
    let mut resources = MANIFEST.manifest.resources.clone();
    for p in manager.registry.list() {
        let enc_id = urlencoding::encode(&p.id);
        resources.push(serde_json::json!({
            "uri": format!("mikrotik://router/{enc_id}/health"),
            "name": format!("Health: {}", p.id),
            "title": "Live Router Health Resource",
            "description": format!("Live CPU, memory, storage & version health for router '{}' ({})", p.id, p.host),
            "mimeType": "application/json",
        }));
        resources.push(serde_json::json!({
            "uri": format!("mikrotik://router/{enc_id}/snapshots"),
            "name": format!("Snapshots: {}", p.id),
            "title": "Router Config Snapshots Inventory",
            "description": format!("Stored local .rsc configuration snapshots for router '{}'", p.id),
            "mimeType": "application/json",
        }));
    }
    serde_json::json!({ "resources": resources })
}

pub fn list_resource_templates() -> Value {
    serde_json::json!({
        "resourceTemplates": MANIFEST.manifest.templates,
    })
}

pub async fn read_resource(manager: &RouterManager, uri: &str) -> AppResult<Value> {
    match uri {
        "mikrotik://routers" => {
            let default_router = manager.registry.get_default_router_id();
            let routers: Vec<Value> = manager
                .registry
                .list()
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id,
                        "isDefault": default_router.as_deref() == Some(p.id.as_str()),
                        "host": p.host,
                        "description": p.description,
                        "tags": p.tags,
                        "transportPreference": p.transport_preference,
                        "rest": {
                            "enabled": p.rest.enabled,
                            "protocol": p.rest.protocol,
                            "port": p.rest.resolved_port(),
                        },
                        "api": {
                            "enabled": p.api.enabled,
                            "tls": p.api.tls,
                            "port": p.api.resolved_port(),
                        },
                    })
                })
                .collect();
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "defaultRouter": default_router,
                "routers": routers,
            }))
            .unwrap_or_default();
            Ok(serde_json::json!({
                "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
            }))
        }
        "mikrotik://fleet/incidents" => {
            let incidents = manager
                .fleet_watcher
                .list_incidents(None, None, None, None, Some("all"))
                .into_iter()
                .take(50)
                .collect::<Vec<_>>();
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "status": manager.fleet_watcher.get_status(),
                "incidents": incidents,
            }))
            .unwrap_or_default();
            Ok(serde_json::json!({
                "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
            }))
        }
        "mikrotik://audit/recent" => {
            let entries: Vec<_> = manager
                .audit_logger
                .query(None, false, None, None, true)
                .into_iter()
                .take(50)
                .collect();
            let text = serde_json::to_string_pretty(&entries).unwrap_or_default();
            Ok(serde_json::json!({
                "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
            }))
        }
        "mikrotik://docs/ros7-api-reference" => Ok(serde_json::json!({
            "contents": [{ "uri": uri, "mimeType": "text/markdown", "text": ROS7_API_REFERENCE }]
        })),
        "mikrotik://docs/ros7-scripting-guide" => Ok(serde_json::json!({
            "contents": [{ "uri": uri, "mimeType": "text/markdown", "text": ROS7_SCRIPTING_GUIDE }]
        })),
        "mikrotik://docs/ros7-vrrp-ha-guide" => Ok(serde_json::json!({
            "contents": [{ "uri": uri, "mimeType": "text/markdown", "text": ROS7_VRRP_HA_GUIDE }]
        })),
        other => {
            if let Some(rest) = other.strip_prefix("mikrotik://router/") {
                if let Some(raw_id) = rest.strip_suffix("/health") {
                    let router_id = urlencoding::decode(raw_id)
                        .map(|c| c.into_owned())
                        .unwrap_or_else(|_| raw_id.to_string());
                    let profile = manager.registry.resolve(Some(&router_id))?;
                    let proto_str = manager.resolve_protocol(&profile, RequestedProtocol::Auto)?;
                    let proto = RequestedProtocol::parse_opt(Some(proto_str));
                    let (id_res, res_res, rb_res) = tokio::join!(
                        manager.query_menu(QueryMenuOptions {
                            router_id: Some(profile.id.clone()),
                            menu_path: "system/identity".to_string(),
                            proplist: Some("name".to_string()),
                            protocol: proto,
                            ..Default::default()
                        }),
                        manager.query_menu(QueryMenuOptions {
                            router_id: Some(profile.id.clone()),
                            menu_path: "system/resource".to_string(),
                            proplist: Some("version,board-name,uptime,cpu-load,free-memory,total-memory,free-hdd-space,total-hdd-space,bad-blocks".to_string()),
                            protocol: proto,
                            ..Default::default()
                        }),
                        manager.query_menu(QueryMenuOptions {
                            router_id: Some(profile.id.clone()),
                            menu_path: "system/routerboard".to_string(),
                            proplist: Some("current-firmware,upgrade-firmware".to_string()),
                            protocol: proto,
                            ..Default::default()
                        }),
                    );
                    let identity = id_res
                        .ok()
                        .and_then(|r| r.items.into_iter().next())
                        .and_then(|m| m.get("name").cloned())
                        .unwrap_or(Value::Null);
                    let resource = res_res
                        .ok()
                        .and_then(|r| r.items.into_iter().next())
                        .map(Value::Object)
                        .unwrap_or(Value::Null);
                    let routerboard = rb_res
                        .ok()
                        .and_then(|r| r.items.into_iter().next())
                        .map(Value::Object)
                        .unwrap_or(Value::Null);
                    let text = serde_json::to_string_pretty(&serde_json::json!({
                        "router": profile.id,
                        "host": profile.host,
                        "protocol": proto_str,
                        "identity": identity,
                        "resource": resource,
                        "routerboard": routerboard,
                    }))
                    .unwrap_or_default();
                    return Ok(serde_json::json!({
                        "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
                    }));
                }

                if let Some(raw_id) = rest.strip_suffix("/snapshots") {
                    let router_id = urlencoding::decode(raw_id)
                        .map(|c| c.into_owned())
                        .unwrap_or_else(|_| raw_id.to_string());
                    manager.registry.resolve(Some(&router_id))?;
                    let ss = std::sync::Arc::clone(&manager.snapshot_store);
                    let rid = router_id.clone();
                    let snapshots = tokio::task::spawn_blocking(move || ss.list_snapshots(Some(&rid)))
                        .await
                        .map_err(|e| AppError::msg(e.to_string()))??;
                    let text = serde_json::to_string_pretty(&serde_json::json!({
                        "router": router_id,
                        "count": snapshots.len(),
                        "snapshots": snapshots,
                    }))
                    .unwrap_or_default();
                    return Ok(serde_json::json!({
                        "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
                    }));
                }
            }
            Err(AppError::msg(format!("Resource not found: {uri}")))
        }
    }
}
