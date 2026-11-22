# MikroTik MCP Tools Reference

The `mikrotik-mcp-gateway` (v2.0.0) exposes 46 tools across network management, security, fleet orchestration, and diagnostics:

## Security & Hardening
- `mikrotik_security_audit`: Automated security audit scoring (0–100) across 10+ critical vectors with copy-paste remediation commands.
- `mikrotik_safe_mode`: RouterOS 7.18+ native Safe Mode controller (`status`, `take`, `release`, `unroll`).
- `mikrotik_manage_services_and_users`: Enable/disable services, manage admin users and groups.
- `mikrotik_manage_firewall`: Full CRUD on filter, NAT, mangle, raw, address-lists, connection tracking.

## Fleet Orchestration & Configuration Time-Machine
- `mikrotik_config_snapshots`: Local `.rsc` snapshots time-machine with banner-stripped unified diffing and instant rollback.
- `mikrotik_fleet_diff`: N-way drift comparison against baseline golden router + idempotent `.rsc` sync generator.
- `mikrotik_fleet_updates`: Cross-fleet RouterOS version and RouterBOOT firmware alignment matrix.
- `mikrotik_fleet_execute`: Parallel multi-router rollout with canary testing (`canary_router`), template interpolation (`{{router.id}}`, `{{vars.xxx}}`), pre-change snapshots, and post-flight verification.
- `mikrotik_fleet_overview`: High-level inventory status and interconnect map across multiple routers.
- `mikrotik_compare_routers`: Detect configuration drift, VRRP parity, and firewall differences.
- `mikrotik_validate_script`: Pre-flight `/console/inspect` syntax validator.

## Discovery, Monitoring & Topology
- `mikrotik_discover_routers`: Multi-vector auto-discovery (MNDP, LLDP, WireGuard peers, OSPF, BGP, DHCP leases) with safe probing and auto-registration.
- `mikrotik_topology_map`: Interactive L2/L3/WireGuard/VRRP/BGP/OSPF network topology graph in Mermaid and JSON formats.
- `mikrotik_fleet_incidents`: Continuous health monitoring, incident tracking, and manual fleet sweep.
- `mikrotik_router_snapshot`: Full configuration snapshot of interfaces, storage health & NAND wear, routes, firewall, and services.
- `mikrotik_watch_logs`: Real-time streaming log listener.
- `mikrotik_analyze_logs`: Log triage and pattern aggregation across single or multiple routers.
- `mikrotik_manage_logging`: Configure `/system/logging` and logging actions.

## Diagnostics & Telemetry
- `mikrotik_ping`: ICMP latency and loss testing.
- `mikrotik_traceroute`: Hop-by-hop route path tracing.
- `mikrotik_monitor_traffic`: Real-time interface bandwidth stats.
- `mikrotik_torch`: Deep packet and port inspection per interface.
- `mikrotik_diagnostics`: SFP DDM optics, PoE status/control, CPU profiling, top connections, switch chip capabilities, Netwatch, cable-test, and IP scan.

## Network & Interfaces
- `mikrotik_list_interfaces`: List all physical and logical interfaces.
- `mikrotik_manage_interface`: Configure Ethernet, Bridge, VLAN, VRRP, bonding.
- `mikrotik_manage_ip`: IP address, pool, and ARP management.
- `mikrotik_manage_routing`: Routing tables, static routes, OSPF, and BGP sessions.
- `mikrotik_manage_queues`: QoS, CAKE, PCQ, and HTB queue trees.
- `mikrotik_manage_dhcp_dns`: DHCP servers, clients, leases, options, and static DNS.

## VPN, Wireless, Cloud & Containers
- `mikrotik_manage_wireguard`: WireGuard peers, keys, and listening ports.
- `mikrotik_manage_wifi`: Wi-Fi 6 / 7 interfaces, CAPsMAN, and access points.
- `mikrotik_manage_ppp_ipsec`: L2TP, SSTP, PPTP, OpenVPN, IPsec proposals and peers.
- `mikrotik_manage_cloud_and_zerotier`: MikroTik Cloud DDNS, Back-To-Home VPN, and ZeroTier networks.
- `mikrotik_manage_containers_and_apps`: Docker containers and RouterOS apps on external storage.
- `mikrotik_manage_files_and_backups`: System backups, export files, storage management.

## Gateway Profiles & Primitives
- `mikrotik_list_routers`: List configured router profiles.
- `mikrotik_test_connection`: Probe REST and Binary API connectivity across single or multiple routers.
- `mikrotik_manage_router_profile`: Add, update, remove, set/clear default profiles with persistence.
- `mikrotik_console_inspect`: Syntax validation and command execution via console inspector.
- `mikrotik_rest_request`: Direct RouterOS 7 REST API call.
- `mikrotik_api_command`: Direct RouterOS Binary API sentence execution.
- `mikrotik_execute_script`: Run RouterOS scripts with optional `:onerror` Safe Mode auto-rollback.
- `mikrotik_export_config`: Multi-page chunked `/export` configuration exporter.
- `mikrotik_item_action`: Universal CRUD item manipulator across any RouterOS menu path.
- `mikrotik_system_info`: Hardware, resources, RouterBOARD, and package information.
