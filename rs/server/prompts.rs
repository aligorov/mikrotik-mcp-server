use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::server::schema_validator::MANIFEST;
use serde_json::{Map, Value};

pub fn list_prompts() -> Value {
    serde_json::json!({
        "prompts": MANIFEST.manifest.prompts,
    })
}

pub fn get_prompt(name: &str, raw_args: Option<&RosMap>) -> AppResult<Value> {
    let empty = Map::new();
    let args = raw_args.unwrap_or(&empty);

    let require_arg = |key: &str| -> AppResult<String> {
        args.opt_str(key)
            .map(ToString::to_string)
            .ok_or_else(|| AppError::validation(format!("Missing required prompt argument '{key}'")))
    };

    let text = match name {
        "design-solution-with-full-config" => {
            let router = args
                .opt_str("router")
                .unwrap_or("(default router — inspect mikrotik_list_routers first)");
            let goal = require_arg("goal")?;
            [
                format!("Target router: {router}"),
                format!("Goal: {goal}"),
                String::new(),
                "Follow this exact RouterOS 7.24+ engineering workflow:".to_string(),
                "1. Call `mikrotik_router_snapshot` (and `mikrotik_export_config` if deep inspection is needed) to understand ALL existing interfaces, bridges/VLANs, IP/routing tables, firewall chains/lists, WireGuard/VPNs, ZeroTier, QoS queues, DNS/DHCP, scripts, and recent problem logs.".to_string(),
                "2. Capture a pre-change local snapshot via `mikrotik_config_snapshots(action='capture', label='pre-change')` so exact line-by-line diffs can be reviewed afterward.".to_string(),
                "3. If using unfamiliar or ROS 7.24+ specific menus, call `mikrotik_console_inspect(request='syntax')` to verify exact parameter names on the live device.".to_string(),
                "4. Validate any RouterOS commands/scripts via `mikrotik_validate_script` before applying.".to_string(),
                "5. Apply changes using domain tools or `mikrotik_execute_script(safe_mode=true)` (or persistent Binary API `mikrotik_safe_mode`), then verify with `mikrotik_config_snapshots(action='diff')`, `mikrotik_get_logs`, and `mikrotik_ping`.".to_string(),
            ]
            .join("\n")
        }
        "interconnect-routers" => {
            let routers = require_arg("routers")?;
            let topology = require_arg("topology")?;
            [
                format!("Routers to interconnect: {routers}"),
                format!("Requested topology: {topology}"),
                String::new(),
                "Workflow:".to_string(),
                "1. Call `mikrotik_topology_map` and `mikrotik_fleet_overview(include_interconnects=true)` to map all existing subnets, WAN IPs, WireGuard ports/keys, BGP ASNs, OSPF instances, and VRRP pairs.".to_string(),
                "2. Call `mikrotik_router_snapshot` on each participating router to check firewall input/forward rules, interface lists, NAT exemptions, and MTU.".to_string(),
                "3. Capture pre-change snapshots (`mikrotik_config_snapshots(action='capture', routers=[...])`).".to_string(),
                "4. Plan non-overlapping tunnel /30 or /31 subnets, firewall accept rules, NAT bypass, and routing. Validate asymmetric scripts across all targets in one shot using `mikrotik_fleet_execute(per_router_scripts=..., dry_run=true)`.".to_string(),
                "5. Apply with `mikrotik_fleet_execute(per_router_scripts=..., safe_mode=true, verify_after=true)`, then re-run `mikrotik_topology_map` and `mikrotik_ping` to verify handshakes and end-to-end reachability.".to_string(),
            ]
            .join("\n")
        }
        "triage-logs-and-remediate" => {
            let router = args.opt_str("router").unwrap_or("all configured routers");
            let symptom = args
                .opt_str("symptom")
                .unwrap_or("General health, incidents, and error log audit");
            [
                format!("Target: {router}"),
                format!("Symptom: {symptom}"),
                String::new(),
                "Workflow:".to_string(),
                "1. Run `mikrotik_fleet_incidents(action='check_now')` and `mikrotik_analyze_logs(all_routers=true)` to identify open router incidents AND ingested Suricata/CrowdSec NSM alerts (`source='suricata'` / `'crowdsec'`).".to_string(),
                "2. For performance/link symptoms, run `mikrotik_diagnostics(tool='cpu_profile')`, `mikrotik_diagnostics(tool='top_connections')`, `mikrotik_diagnostics(tool='sfp_ddm')`, `mikrotik_watch_logs`, or `mikrotik_torch`.".to_string(),
                "3. For Suricata/CrowdSec alerts, correlate the `flow_id` / tuple in EveBox with RouterOS NAT/conntrack (`mikrotik_manage_firewall(table='connection', action='list')`) and bridge FDB (`mikrotik_diagnose_bridge_vlan`) to verify true LAN/WAN identity before blocking.".to_string(),
                "4. Always validate guardrails first with `mikrotik_ids_remediate(dry_run=true)`, then enforce RAM-only bans/quarantines (`ban_external`, `block_ioc`, or `quarantine_internal`) and resolve via `mikrotik_fleet_incidents`.".to_string(),
                "5. Cross-reference findings against live config (`mikrotik_router_snapshot` or `mikrotik_config_snapshots(action='diff')`) and confirm fix in `mikrotik_watch_logs` / `mikrotik_packet_capture`.".to_string(),
            ]
            .join("\n")
        }
        "write-ros7-script" => {
            let router = args.opt_str("router").unwrap_or("(default router)");
            let task = require_arg("task")?;
            [
                format!("Target router: {router}"),
                format!("Automation task: {task}"),
                String::new(),
                "Workflow:".to_string(),
                "1. Inspect the router first with `mikrotik_router_snapshot` so interface names, address lists, comments, and existing scripts/schedulers match reality.".to_string(),
                "2. Write clean RouterOS 7.24+ script syntax using `:local`, `:onerror err in={...} do={...}`, `:retry`, and idempotent `[find where ...]` checks.".to_string(),
                "3. Validate the exact script via `mikrotik_validate_script` against the target router BEFORE saving or running it.".to_string(),
                "4. Save via `mikrotik_manage_files_and_backups(action='upsert_script')` (or deploy fleet-wide via `mikrotik_fleet_execute(dry_run=true)`), test execution with `safe_mode=true`, and confirm in `mikrotik_get_logs`.".to_string(),
            ]
            .join("\n")
        }
        "build-vrrp-ha-cluster" => {
            let primary = require_arg("primary_router")?;
            let secondary = require_arg("secondary_router")?;
            let reqs = args
                .opt_str("requirements")
                .unwrap_or("Full HA VRRP + connection tracking sync + config parity/sync");
            [
                format!("Primary router: {primary}"),
                format!("Secondary router: {secondary}"),
                format!("Requirements: {reqs}"),
                String::new(),
                "Follow this exact RouterOS 7.24+ VRRP HA Cluster workflow:".to_string(),
                "1. Run `mikrotik_compare_routers`, `mikrotik_fleet_updates`, and `mikrotik_security_audit` on BOTH routers to verify RouterOS version parity, firmware parity, VRRP configuration, and firewall rules.".to_string(),
                "2. Capture pre-change snapshots of both nodes with `mikrotik_config_snapshots(action='capture', routers=[...], label='pre-vrrp')`.".to_string(),
                "3. Ensure `/ip/firewall/connection/tracking` (`enabled=yes`) on BOTH nodes, configure VRRP interfaces with `group-authority=self` on the lead VRRP and `group-authority=<lead-vrrp>` on followers, and enable `sync-connection-tracking=yes` ONLY on that lead VRRP interface (with `remote-address` over the sync link and firewall input allow for protocol 112 + UDP 8275).".to_string(),
                "4. Generate and validate sync changes via `mikrotik_fleet_diff(baseline_router=..., generate_sync_script=true)` and apply with `mikrotik_fleet_execute(safe_mode=true, verify_after=true)`.".to_string(),
                "5. Verify parity with `mikrotik_compare_routers`, `mikrotik_topology_map`, and `mikrotik_watch_logs`.".to_string(),
            ]
            .join("\n")
        }
        "audit-fleet-security" => {
            let scope = match args.opt_str("tag") {
                Some(t) => format!("routers with tag '{t}'"),
                None => "entire configured MikroTik fleet".to_string(),
            };
            let baseline = args
                .opt_str("baseline_router")
                .unwrap_or("(auto-select highest-scoring router if comparing drift)");
            [
                format!("Scope: {scope}"),
                format!("Baseline router: {baseline}"),
                String::new(),
                "Follow this Fleet Audit & Hardening workflow:".to_string(),
                "1. Run `mikrotik_test_connection(all_routers=true)` and `mikrotik_security_audit(all_routers=true)` (or filtered by `tag`) to score every router and list all critical/high/medium security & storage findings.".to_string(),
                "2. Run `mikrotik_fleet_updates` to inspect RouterOS version skew and pending RouterBOARD firmware upgrades.".to_string(),
                "3. Run `mikrotik_topology_map` to verify all WireGuard, VRRP, BGP, and OSPF links are healthy.".to_string(),
                "4. If 2+ routers are active, run `mikrotik_fleet_diff(baseline_router=..., generate_sync_script=true)` to identify firewall/DNS/address-list/NTP/script drift.".to_string(),
                "5. Present a prioritized remediation plan (Critical -> High -> Medium) and, once approved by the user, execute safely with `mikrotik_fleet_execute(snapshot_before=true, dry_run=true)` followed by canary rollout.".to_string(),
            ]
            .join("\n")
        }
        "fleet-rollout-safe" => {
            let canary = require_arg("canary_router")?;
            let targets = require_arg("target_description")?;
            let change = require_arg("change")?;
            [
                format!("Canary router: {canary}"),
                format!("Targets: {targets}"),
                format!("Requested change: {change}"),
                String::new(),
                "Follow this exact production rollout workflow:".to_string(),
                "1. Inspect current state via `mikrotik_fleet_overview` (and `mikrotik_router_snapshot` on the canary) to ensure scripts are idempotent and won't lock out management access.".to_string(),
                "2. Write a shared templated script (`{{router.id}}`, `{{vars.xxx}}`) or `per_router_scripts` map.".to_string(),
                "3. Validate syntax across ALL target routers with zero mutations: `mikrotik_fleet_execute(..., dry_run=true)`.".to_string(),
                format!("4. Execute with full safeguards: `mikrotik_fleet_execute(..., canary_router='{canary}', snapshot_before=true, safe_mode=true, verify_after=true)`."),
                format!("5. Review exact config changes with `mikrotik_config_snapshots(action='diff', router='{canary}', from_snapshot='latest', to_snapshot='live')` and verify fleet health via `mikrotik_fleet_incidents(action='check_now')`."),
            ]
            .join("\n")
        }
        other => return Err(AppError::validation(format!("Unknown prompt '{other}'"))),
    };

    Ok(serde_json::json!({
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text,
                }
            }
        ]
    }))
}
