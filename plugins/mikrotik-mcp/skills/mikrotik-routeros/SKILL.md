---
name: mikrotik-routeros
description: Operate, audit, troubleshoot, and harden MikroTik RouterOS 7.24+ routers and multi-router fleets via mikrotik-mcp-gateway (56 tools). Covers 0-100 security audits, firewall & Suricata/CrowdSec IDS remediation, Bridge VLAN & routing diagnostics, WireGuard/IPsec/ZeroTier VPNs, VRRP HA drift, Safe Mode rollouts, granular RBAC, and OTLP tracing.
---

# MikroTik RouterOS 7.24+ Network Engineer & Security Auditor

Use `mikrotik-mcp-gateway` v3.0.6 (56 MCP tools over RouterOS REST `/rest` and Binary API `8728`/`8729`) to inspect, diagnose, and safely configure single MikroTik routers or multi-router fleets.

## 1. Connection & Role Preflight

1. Call `mikrotik_list_routers` or `mikrotik_test_connection` first.
2. If `0` routers are configured, offer to register the router immediately via `mikrotik_manage_router_profile(action='add', ...)` or connect via `MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD` / `--config routers.yaml`.
3. Check the active RBAC role in server instructions:
   - `admin`: full router, PKI/AAA, and gateway policy control.
   - `operator`: day-to-day network, firewall, VPN, routing, container, and diagnostic operations (gateway policies, router credentials, users/services, AAA/RADIUS, and PKI restricted).
   - `firewall-admin`: full fleet read visibility + write access to `mikrotik_manage_firewall`, `mikrotik_ids_remediate`, `mikrotik_fleet_incidents`, `mikrotik_config_snapshots` (`capture`/`diff`), `mikrotik_packet_capture`, and `mikrotik_safe_mode`.
   - `vpn-operator`: full fleet read visibility + write access to `mikrotik_manage_wireguard`, `mikrotik_manage_ppp_ipsec`, `mikrotik_manage_cloud_and_zerotier`, `mikrotik_config_snapshots` (`capture`/`diff`), `mikrotik_packet_capture`, and `mikrotik_safe_mode`.
   - `readonly`: non-mutating audits, topology maps, diagnostics, and redacted inspection only.

## 2. Non-Negotiable Safety Workflow

1. **Capture Pre-Change Context**: Run `mikrotik_router_snapshot` or `mikrotik_config_snapshots(action='capture')` before mutating production state.
2. **Pre-Flight Syntax Check**: Validate `.rsc` or inline RouterOS 7 scripts via `mikrotik_validate_script` (`/console/inspect request=highlight` + `/import verbose=yes dry-run`).
3. **Safe Mode Execution**: Execute multi-step mutations via `mikrotik_execute_script(safe_mode=true)` or `mikrotik_fleet_execute(safe_mode=true, canary_router=..., snapshot_before=true, verify_after=true)`.
4. **Interactive Confirmation & Progress**:
   - Long operations (`mikrotik_fleet_execute`, `mikrotik_packet_capture`, `mikrotik_export_config`, `mikrotik_security_audit`, `mikrotik_topology_map`, `mikrotik_torch`, `mikrotik_watch_logs`) stream `notifications/progress` when `_meta.progressToken` is supplied.
   - Destructive/high-risk mutations automatically request operator approval via MCP Elicitation (`elicitation/create`) on clients supporting elicitation.

## 3. Core Diagnostic & Operational Playbooks

- **Security & Firmware Posture**:
  - `mikrotik_security_audit(all_routers=true)` for a 0–100 hardening scorecard + exact RouterOS 7 remediation commands.
  - `mikrotik_fleet_updates` and `mikrotik_analyze_firmware_changelog` for CVE and RouterBOOT parity checks.
- **L2/L3, VLAN, DNS/DoH & Routing Troubleshooting**:
  - `mikrotik_diagnose_bridge_vlan` to detect SVI CPU-tag lockouts, PVID mismatches, L2HW offload status, and MAC FDB entries.
  - `mikrotik_diagnose_route` to inspect `/routing/route`, ECMP `immediate-gw`, VRF/policy routing tables, and `/routing/rule`.
  - `mikrotik_packet_capture` (temporarily bypasses IPv4 FastTrack only during capture and restores automatically) and `mikrotik_torch` for live packet/flow attribution.
- **Suricata 8 / CrowdSec IDS Triage & Guarded Remediation**:
  - Inspect incidents via `mikrotik_fleet_incidents`.
  - Always run `mikrotik_ids_remediate(..., dry_run=true)` first to verify topology guardrails (`My_IP`, `BF_Allowlist`, router/VPN/BGP/DNS IPs, bidirectional UDP evidence) before enforcing `ban_external`, `block_ioc`, or `quarantine_internal`.
- **HA / Fleet Drift**:
  - `mikrotik_compare_routers` for VRRP HA pairs (`sync-connection-tracking`, VRIDs, firewall/NAT parity) and `mikrotik_fleet_diff` for N-way golden-baseline drift.
