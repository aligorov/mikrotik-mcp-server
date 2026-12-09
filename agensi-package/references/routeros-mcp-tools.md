# MikroTik MCP Tools Reference

The `mikrotik-mcp-gateway` (v3.0.1) exposes 56 tools across network management, security, IDS remediation, PKI/ACME, AAA/RADIUS, L2 VLAN diagnostics, packet capture, telemetry export, Dual-Stack IPv6, fleet orchestration, changelog analysis, SQLite policy management, and diagnostics:

## Security, PKI, AAA & Hardening
- `mikrotik_security_audit`: Automated security audit scoring (0–100) across 10+ critical vectors with copy-paste remediation commands.
- `mikrotik_manage_certificates`: TLS certificate expiry & service-binding audit (`audit_expiry`), local CA + SAN server cert creation (`create_ca_and_sign`), ACME / Let's Encrypt (`acme_letsencrypt`), CRL listing, and passphrase-enforced import/export.
- `mikrotik_manage_aaa_radius`: RADIUS UDP/RadSec servers + live `/radius/monitor` counters, CoA incoming (`/radius/incoming`), `/user/aaa`, and IEEE 802.1X (`dot1x`).
- `mikrotik_safe_mode`: RouterOS 7.18+ native Safe Mode controller (`status`, `take`, `release`, `unroll`).
- `mikrotik_manage_services_and_users`: Enable/disable services, manage admin users and groups.
- `mikrotik_manage_firewall`: Full CRUD on filter, NAT, mangle, raw, address-lists, connection tracking.
- `mikrotik_ids_remediate`: Guarded Safe-Mode Suricata 8 / CrowdSec IDS remediation (`provision_rules`, `ban_external`, `block_ioc`, `quarantine_internal`, `unban`) with fail-closed Topology Guardrails (`My_IP`, `BF_Allowlist`, router IPs, WireGuard/BGP/OSPF peers, DNS/DoH, stateless UDP anti-spoof, L3HW check) and RAM-only TTL'd address-lists.

## Fleet Orchestration, Firmware Changelog & Configuration Time-Machine
- `mikrotik_config_snapshots`: Local `.rsc` snapshots time-machine with partial-export detection (`truncated`, `#error exporting`), banner-stripped unified diffing, and instant rollback.
- `mikrotik_fleet_diff`: N-way drift comparison against baseline golden router + idempotent `.rsc` sync generator.
- `mikrotik_fleet_updates`: Cross-fleet RouterOS version, RouterBOOT firmware alignment matrix, and optional changelog analysis (`include_changelog=true`).
- `mikrotik_analyze_firmware_changelog`: Official MikroTik changelog analyzer comparing installed RouterOS & RouterBOOT firmware (`fixed_in_current_firmware` vs `unfixed_on_current_firmware`, CVEs).
- `mikrotik_fleet_execute`: Parallel multi-router rollout with pre-release Canary/Safe Mode verification (`committed` | `rolled_back` | `unknown`), incomplete pre-snapshot abort, template interpolation (`{{router.id}}`, `{{vars.xxx}}`), and pre-flight validation.
- `mikrotik_fleet_overview`: High-level inventory status and interconnect map across multiple routers.
- `mikrotik_compare_routers`: Detect configuration drift, VRRP parity, and firewall differences.
- `mikrotik_validate_script`: Fail-closed syntax validator via `/console/inspect request=highlight` plus `/import verbose=yes dry-run` for `.rsc`.

## Discovery, Monitoring & Topology
- `mikrotik_discover_routers`: Multi-vector auto-discovery (MNDP, LLDP, WireGuard peers, OSPF, BGP, DHCP leases) with safe probing and auto-registration.
- `mikrotik_topology_map`: Interactive L2/L3/WireGuard/VRRP/BGP/OSPF network topology graph in Mermaid and JSON formats.
- `mikrotik_fleet_incidents`: Continuous health monitoring (using RouterOS 7.24+ `master`/`backup`/`failure`/`invalid` VRRP flags and poll-error state preservation), incident tracking, and manual fleet sweep.
- `mikrotik_router_snapshot`: Full configuration snapshot of interfaces, storage health & NAND wear, routes, firewall, and services.
- `mikrotik_watch_logs`: Real-time streaming log listener.
- `mikrotik_analyze_logs`: Log triage and pattern aggregation across single or multiple routers.
- `mikrotik_manage_logging`: Configure `/system/logging` and logging actions.

## Diagnostics & Telemetry
- `mikrotik_diagnose_route`: Unified `/routing/route` diagnostic lookup by CIDR prefix and VRF/table (active, ECMP, `immediate-gw`, filtered, unreachable).
- `mikrotik_diagnose_bridge_vlan`: Read-only Bridge VLAN filtering, SVI CPU-tag lockout detector, PVID consistency, L2HW offload status, and FDB MAC lookup (`/interface/bridge/host`).
- `mikrotik_ping`: ICMP latency and loss testing.
- `mikrotik_traceroute`: Hop-by-hop route path tracing.
- `mikrotik_monitor_traffic`: Real-time interface bandwidth stats (Binary API streaming or REST `once`).
- `mikrotik_torch`: Deep packet and port inspection per interface (temporarily disables IPv4 FastTrack while active).
- `mikrotik_packet_capture`: Bounded in-memory packet header sniffer (`/tool/sniffer`, `only-headers=yes`, zero NAND flash writes, guaranteed stop & restore).
- `mikrotik_manage_telemetry_export`: SNMPv2c/v3, NetFlow v5/v9 & IPFIX (`/ip/traffic-flow`), and RRD `/tool/graphing`.
- `mikrotik_diagnostics`: SFP DDM optics, PoE status/control, CPU profiling, top connections, switch chip capabilities, bridge STP root & port roles (`stp_status`), LACP partner telemetry (`lacp_status`), Netwatch, cable-test, and IP scan.

## Network & Interfaces
- `mikrotik_list_interfaces`: List all physical and logical interfaces.
- `mikrotik_manage_interface`: Configure Ethernet, Bridge, VLAN, VRRP, bonding.
- `mikrotik_manage_ip`: IP address, pool, and ARP management with post-timeout write reconciliation.
- `mikrotik_manage_routing`: Unified `/routing/route` (read-only), routing tables, static routes, OSPF, and BGP sessions.
- `mikrotik_manage_queues`: QoS, CAKE, PCQ, and HTB queue trees.
- `mikrotik_manage_dhcp_dns`: DHCP servers, clients, leases, options, static DNS, and ROS 7 DNS adlists.
- `mikrotik_manage_ipv6_nd_dhcp`: Dual-Stack IPv6 settings, SLAAC/RA Neighbor Discovery (`/ipv6/nd`), DHCPv6-PD client (`release_client`/`renew_client`), and DHCPv6 server/bindings/relay.

## VPN, Wireless, Cloud & Containers
- `mikrotik_manage_wireguard`: WireGuard peers, keys, and listening ports.
- `mikrotik_manage_wifi`: Wi-Fi 6 / 7 interfaces, CAPsMAN, and access points.
- `mikrotik_manage_ppp_ipsec`: L2TP, SSTP, PPTP, OpenVPN, IPsec proposals and peers.
- `mikrotik_manage_cloud_and_zerotier`: MikroTik Cloud DDNS, Back-To-Home VPN, and ZeroTier networks.
- `mikrotik_manage_containers_and_apps`: Docker containers and RouterOS apps on external storage.
- `mikrotik_manage_files_and_backups`: System backups (enforces password unless opted out), export files, storage management.

## Gateway Profiles, SQLite Policies & Primitives
- `mikrotik_list_routers`: List configured router profiles.
- `mikrotik_test_connection`: Probe REST, Binary API, and separated read-only account connectivity across single or multiple routers.
- `mikrotik_manage_router_profile`: Add, update, remove, set/clear default profiles (supports `readUsername`/`readPassword`) with SQLite persistence.
- `mikrotik_manage_gateway_policy`: Inspect and manage SQLite gateway settings and SHA-256 Bearer access policies.
- `mikrotik_console_inspect`: Syntax validation and command execution via console inspector.
- `mikrotik_rest_request`: Direct RouterOS 7 REST API call.
- `mikrotik_api_command`: Direct RouterOS Binary API sentence execution.
- `mikrotik_execute_script`: Run RouterOS scripts with optional `:onerror` Safe Mode auto-rollback.
- `mikrotik_export_config`: Multi-page chunked `/export` configuration exporter.
- `mikrotik_item_action`: Universal CRUD item manipulator across any RouterOS menu path.
- `mikrotik_system_info`: Hardware, resources, RouterBOARD, and package information.
