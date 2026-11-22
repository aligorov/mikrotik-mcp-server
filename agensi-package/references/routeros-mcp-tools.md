# MikroTik MCP Tools Reference

The `mikrotik-mcp-gateway` exposes 38 tools across network management, security, and diagnostics:

## Diagnostics & Telemetry
- `mikrotik_ping`: ICMP latency and loss testing.
- `mikrotik_traceroute`: Hop-by-hop route path tracing.
- `mikrotik_monitor_traffic`: Real-time interface bandwidth stats.
- `mikrotik_torch`: Deep packet and port inspection per interface.
- `mikrotik_diagnostics`: High-level system health and CPU load.

## Architecture & Fleet Management
- `mikrotik_safe_mode`: RouterOS 7.18+ native Safe Mode controller (`status`, `take`, `release`, `unroll`).
- `mikrotik_router_snapshot`: Full configuration snapshot of interfaces, storage health & NAND wear, routes, firewall, and services.
- `mikrotik_fleet_overview`: High-level inventory status across multiple routers.
- `mikrotik_fleet_execute`: Parallel multi-router script execution (`script` or `per_router_scripts`) with pre-flight `/console/inspect` validation and per-router Safe Mode.
- `mikrotik_compare_routers`: Detect configuration drift, VRRP parity, and firewall differences.
- `mikrotik_validate_script`: Pre-flight `/console/inspect` syntax validator.

## System & Security
- `mikrotik_manage_services_and_users`: Enable/disable services, manage admin users.
- `mikrotik_manage_firewall`: Full CRUD on filter, NAT, mangle, raw, address-lists, and connection tracking.
- `mikrotik_get_logs`: Query router logs with pattern filtering and severity levels.
- `mikrotik_manage_files_and_backups`: Create system backups, export configs, manage internal storage.

## Network & Interfaces
- `mikrotik_list_interfaces`: List all physical and logical interfaces.
- `mikrotik_manage_interface`: Configure Ethernet, Bridge, VLAN, VRRP, bonding.
- `mikrotik_manage_ip`: IP address, pool, and ARP management.
- `mikrotik_manage_routing`: Routing tables, static routes, OSPF, and BGP sessions.
- `mikrotik_manage_queues`: QoS, CAKE, PCQ, and HTB queue trees.
- `mikrotik_manage_wireguard`: WireGuard peers, keys, and listening ports.
- `mikrotik_manage_wifi`: Wi-Fi interfaces, CAPsMAN, and access points.
