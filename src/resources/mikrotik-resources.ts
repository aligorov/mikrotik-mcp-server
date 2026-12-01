import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { resolveApiPort, resolveRestPort } from "../config/schema.js";

const ROS7_API_REFERENCE = `# MikroTik RouterOS 7.24+ Official API & REST API Reference (v2.0)

Official documentation: https://manual.mikrotik.com/ (and legacy RouterOS portal https://help.mikrotik.com/docs/spaces/ROS/pages/328059/RouterOS).

## 1. User Group Policies Required (Separated Read & Write Recommended)
To connect via REST API and Binary API in RouterOS 7.24+:
- Dedicated **read-only account** (\`readUsername\` / \`readPassword\`): \`/user/group/add name=mcp-read policy=read,api,rest-api,!write,!local,!telnet,!ssh,!winbox\`
- Write / full automation account (\`username\` / \`password\`): \`/user/group/add name=mcp-write policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox\`
- Separating read and write accounts lets RouterOS itself reject writes attempted via the read account, and allows read-only REST traffic to queue independently from writes.

## 2. REST API (/rest)
- Served by \`www\` (HTTP) or \`www-ssl\` (HTTPS), granularly toggled in \`/ip/service/webserver\` (\`rest-plain\`, \`rest-secure\`).
- RouterOS processes REST requests per user sequentially — the gateway serializes REST concurrency at 1 request at a time per (router, account).
- Auth: HTTP Basic Auth. Always send \`Content-Type: application/json\` when sending a body (otherwise 415).
- HTTP Methods:
  - \`GET /rest/<menu>\` or \`GET /rest/<menu>/<id>\`: print records (supports \`?.proplist=a,b\`).
  - \`PUT /rest/<menu>\`: create item (\`add\`), returns \`201 Created\`.
  - \`PATCH /rest/<menu>/<id>\`: modify item by \`.id\` or name (\`set\`).
  - \`DELETE /rest/<menu>/<id>\`: delete item (\`remove\`).
  - \`POST /rest/<menu>/<cmd>\`: execute any command, including \`print\` with JSON body \`{ ".proplist": "a,b", ".query": [...], "order-by": "..." }\` and singleton \`set\` (e.g. \`POST /rest/ip/dns/set\`).
- REST \`.query\` RPN stack operators: \`#&\` (AND), \`#|\` (OR), \`!\` (NOT). Example: \`["chain=dstnat", "chain=srcnat", "#|"]\`.
- ROS 7.24+ \`order-by\` on \`print\`: up to 3 fields, prefix \`-\` for descending (e.g. \`"-link-downs,name"\`).
- Hard 60-second request limit in REST API -> returns \`400 Session closed\`. Client timeouts do NOT abort an already-started RouterOS command; after a mutating timeout, reconcile router state before retrying.
- File reads > 60 KiB: use \`POST /rest/file/read\` with \`{"file": "...", "chunk-size": "32768", "offset": "0"}\`.

## 3. Binary API (8728 plaintext / 8729 api-ssl TLS)
- Length-prefixed words, sentences terminated by \`0x00\`.
- Single-step login: \`/login\` with \`=name=\` and \`=password=\`.
- Reply types: \`!re\`, \`!done\`, \`!trap\` (\`=message=\`, \`=category=\`), \`!fatal\`, and \`!empty\` (introduced ROS 7.18+).
- Required for session-bound \`mikrotik_safe_mode\` (\`take\`/\`release\`/\`unroll\`) and streaming diagnostics (\`/interface/monitor-traffic\`, \`/tool/torch\`, \`/tool/profile\`, \`/log/listen\`). Note: \`/tool/torch\` temporarily disables IPv4 FastTrack while active, and \`/interface/monitor-traffic once\` works over REST as well.

## 4. Gateway Safety, Persistence & Diagnostics (v2.0)
- **SQLite Single Source of Truth**: Settings, router profiles, and SHA-256 Bearer token policies persist in SQLite (\`MCP_DB_PATH\` / \`--db-path\`), managed via \`mikrotik_manage_gateway_policy\`. ENV/YAML seeds once when DB is empty.
- **Snapshots & Backups**: \`.rsc\` (\`mikrotik_config_snapshots\` / \`mikrotik_export_config\`) is for comparison and migration; encrypted \`.backup\` (\`mikrotik_manage_files_and_backups action='save_backup'\`) is for same-device / same-version disaster recovery. Fleet execution aborts if a requested pre-snapshot is truncated or contains \`#error exporting\`.
- **Safe Mode Limits**: Safe Mode retains at most **100 changes**; verify checks (\`verify_after\`, \`verify_ping\`) run strictly BEFORE \`/safe-mode/release\`, reporting \`commit_status\` (\`committed\` | \`rolled_back\` | \`unknown\`).
- **Route, Switching & Changelog Tools**: Use \`mikrotik_diagnose_route\` (\`/routing/route\` prefix/VRF/ECMP/filtered/unreachable), \`mikrotik_diagnose_bridge_vlan\` (Bridge VLAN filtering, CPU SVI tag lockouts, L2HW offload & FDB MAC table), \`mikrotik_diagnostics\` (\`stp_status\`, \`lacp_status\`), \`mikrotik_packet_capture\` (bounded in-memory header sniffer \`/tool/sniffer\`), and \`mikrotik_analyze_firmware_changelog\`.
- **PKI, AAA/RADIUS, Telemetry & IPv6 Tools**: Use \`mikrotik_manage_certificates\` (expiry/binding audit, local CA signing, ACME Let's Encrypt), \`mikrotik_manage_aaa_radius\` (RADIUS UDP/RadSec, CoA, \`/user/aaa\`, 802.1X), \`mikrotik_manage_telemetry_export\` (SNMPv2c/v3, NetFlow/IPFIX \`/ip/traffic-flow\`, graphing), and \`mikrotik_manage_ipv6_nd_dhcp\` (SLAAC/ND & DHCPv6-PD).
- **Read-Only Access**: Tokens with \`readonly\` role (or \`MCP_READONLY_MODE=true\`) are restricted to non-mutating inspection, audits, topology, and diagnostics.
`;

const ROS7_SCRIPTING_GUIDE = `# MikroTik RouterOS 7.24+ Scripting Best Practices

1. **Error handling (ROS 7)**: Use \`:onerror errVar in={ ... } do={ ... }\` (and optional \`:onerror err,attr in={...} do={...}\` for fetch HTTP code/headers) instead of legacy v6 \`:do {} on-error={}\`.
2. **Atomic Safe Mode (ROS 7.18+, 100-change limit)**: Pass \`safe_mode=true\` to \`mikrotik_execute_script\` or \`mikrotik_fleet_execute\`. Verification runs strictly BEFORE \`/safe-mode/release\` (\`verify_after\`, \`verify_ping\`); keep batches well below 100 configuration mutations.
3. **Retries**: Use built-in \`:retry command={ ... } delay=1 max=3\`.
4. **Arrays & Membership (ROS 7.24+)**: Use \`in\` and \`has\` array operators, and \`order-by=\` on \`print\` (up to 3 properties, \`-\` for descending).
5. **Scheduler (ROS 7.24+)**: \`days\` is supported as an interval modifier alongside \`w\`, \`d\`, \`h\`, \`m\`, \`s\`.
6. **Live Syntax Validation**: Before saving or running scripts, validate via \`mikrotik_validate_script\` (or \`mikrotik_fleet_execute(dry_run=true)\`), which uses \`/console/inspect request=highlight\` plus \`/import verbose=yes dry-run\` for \`.rsc\` and fails closed on \`unknown\` results.
7. **Fleet Templates**: In \`mikrotik_fleet_execute\`, write a single script using \`{{router.id}}\`, \`{{router.host}}\`, \`{{router.tags}}\`, and \`{{vars.<name>}}\` with \`per_router_vars\`.
8. **Idempotency**: Always check existing items (\`[find where ...]\`) before \`add\` so scripts can safely re-run.
`;

const ROS7_VRRP_HA_GUIDE = `# MikroTik RouterOS 7.24+ VRRP & High-Availability Clustering Guide (Official Manual)

1. **RouterOS Version Parity**: Both routers MUST run the same RouterOS v7 version for connection tracking sync. Verify across the fleet with \`mikrotik_fleet_updates\` or \`mikrotik_security_audit\`.
2. **Connection Tracking**: Explicitly set \`/ip/firewall/connection/tracking/set enabled=yes\` on BOTH routers (not \`auto\`, because an idle node with no active rules may disable tracking).
3. **Virtual IP Addressing**: Add the VRRP virtual IP on the VRRP interface with a \`/32\` netmask (e.g., \`192.168.1.1/32\` on \`vrrp1\`) when sharing a subnet with a physical/bridge/VLAN interface that holds the node's own IP (e.g., \`.2/24\` and \`.3/24\`).
4. **VRRP Grouping & \`sync-connection-tracking\`**:
   - When multiple VLAN/WAN VRRP interfaces exist, set \`group-authority=self\` on the lead VRRP interface and \`group-authority=<lead-vrrp>\` on the remaining VRRP interfaces so all groups fail over atomically.
   - Set \`sync-connection-tracking=yes\` on **ONLY ONE** VRRP interface (the \`group-authority\` interface).
   - Set \`remote-address=<peer-ip>\` to speed up initial sync and run sync traffic over a dedicated link; conntrack sync uses UDP port \`8275\` (or custom \`connection-tracking-port\` in \`connection-tracking-mode=active-active\`).
   - Firewall: allow VRRP (IP protocol \`112\`, multicast \`224.0.0.18\` IPv4 / \`FF02::12\` IPv6) and UDP \`8275\` from peer's real IP on \`input\`.
   - ROS 7.24+ supports both \`preemption-mode=yes\` and \`no\` with \`sync-connection-tracking=yes\` (using \`preemption-mode=no\` prevents unnecessary failback flaps; \`v3-checksum-as-v2\` is available for v3 interoperability), plus \`on-master\` / \`on-backup\` script hooks.
5. **Configuration Synchronization & Drift Audits**:
   - VRRP syncs connection tracking state, NOT static config (firewall, NAT, DHCP, DNS, routes, scripts).
   - Use \`mikrotik_compare_routers\` (2-node HA) or \`mikrotik_fleet_diff(generate_sync_script=true)\` (N-node fleet) to detect drift and synchronize safely with \`mikrotik_fleet_execute(snapshot_before=true, safe_mode=true)\`.
`;

export function registerMikrotikResources(
  server: McpServer,
  manager: RouterManager
): void {
  server.registerResource(
    "router-inventory",
    "mikrotik://routers",
    {
      title: "Configured MikroTik Routers Inventory",
      description: "Live JSON inventory of router profiles registered in this MCP gateway (passwords excluded)",
      mimeType: "application/json",
    },
    async (uri) => {
      const defaultRouter = manager.registry.getDefaultRouterId() ?? null;
      const routers = manager.registry.list().map((p) => ({
        id: p.id,
        isDefault: p.id === defaultRouter,
        host: p.host,
        description: p.description,
        tags: p.tags,
        transportPreference: p.transportPreference,
        rest: {
          enabled: p.rest.enabled,
          protocol: p.rest.protocol,
          port: resolveRestPort(p.rest),
        },
        api: {
          enabled: p.api.enabled,
          tls: p.api.tls,
          port: resolveApiPort(p.api),
        },
      }));
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify({ defaultRouter, routers }, null, 2),
          },
        ],
      };
    }
  );

  server.registerResource(
    "fleet-incidents",
    "mikrotik://fleet/incidents",
    {
      title: "Live Fleet Incidents & Watcher Status",
      description: "Current proactive fleet watcher status and open/recent incident cards",
      mimeType: "application/json",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "application/json",
          text: JSON.stringify(
            {
              status: manager.fleetWatcher.getStatus(),
              incidents: manager.fleetWatcher.listIncidents({ status: "all" }).slice(0, 50),
            },
            null,
            2
          ),
        },
      ],
    })
  );

  server.registerResource(
    "gateway-audit-recent",
    "mikrotik://audit/recent",
    {
      title: "Recent MCP Gateway Audit Trail",
      description: "Last 50 redacted MCP tool invocations recorded by the gateway",
      mimeType: "application/json",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "application/json",
          text: JSON.stringify(
            manager.auditLogger.query({ tail: true }).slice(0, 50),
            null,
            2
          ),
        },
      ],
    })
  );

  server.registerResource(
    "router-health-template",
    new ResourceTemplate("mikrotik://router/{routerId}/health", {
      list: async () => ({
        resources: manager.registry.list().map((p) => ({
          uri: `mikrotik://router/${encodeURIComponent(p.id)}/health`,
          name: `Health: ${p.id}`,
          description: `Live CPU, memory, storage & version health for router '${p.id}' (${p.host})`,
          mimeType: "application/json",
        })),
      }),
    }),
    {
      title: "Live Router Health Resource",
      description: "Lightweight live system resource, identity, and RouterBOARD firmware status for a specific router",
      mimeType: "application/json",
    },
    async (uri, variables) => {
      const routerId = String(variables.routerId ?? "");
      const profile = manager.registry.resolve(routerId);
      const proto = manager.resolveProtocol(profile, "auto");
      const [idRes, resRes, rbRes] = await Promise.all([
        manager.queryMenu({ routerId: profile.id, menuPath: "system/identity", proplist: ["name"], protocol: proto }).catch(() => ({ items: [] })),
        manager.queryMenu({
          routerId: profile.id,
          menuPath: "system/resource",
          proplist: ["version", "board-name", "uptime", "cpu-load", "free-memory", "total-memory", "free-hdd-space", "total-hdd-space", "bad-blocks"],
          protocol: proto,
        }).catch(() => ({ items: [] })),
        manager.queryMenu({
          routerId: profile.id,
          menuPath: "system/routerboard",
          proplist: ["current-firmware", "upgrade-firmware"],
          protocol: proto,
        }).catch(() => ({ items: [] })),
      ]);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                router: profile.id,
                host: profile.host,
                protocol: proto,
                identity: idRes.items[0]?.name ?? null,
                resource: resRes.items[0] ?? null,
                routerboard: rbRes.items[0] ?? null,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.registerResource(
    "router-snapshots-template",
    new ResourceTemplate("mikrotik://router/{routerId}/snapshots", {
      list: async () => ({
        resources: manager.registry.list().map((p) => ({
          uri: `mikrotik://router/${encodeURIComponent(p.id)}/snapshots`,
          name: `Snapshots: ${p.id}`,
          description: `Stored local .rsc configuration snapshots for router '${p.id}'`,
          mimeType: "application/json",
        })),
      }),
    }),
    {
      title: "Router Config Snapshots Inventory",
      description: "List of locally stored .rsc configuration snapshots for a specific router",
      mimeType: "application/json",
    },
    async (uri, variables) => {
      const routerId = String(variables.routerId ?? "");
      manager.registry.resolve(routerId);
      const snapshots = manager.snapshotStore.listSnapshots(routerId);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                router: routerId,
                count: snapshots.length,
                snapshots,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.registerResource(
    "ros7-api-reference",
    "mikrotik://docs/ros7-api-reference",
    {
      title: "RouterOS 7.24+ REST & Binary API Reference",
      description: "Official MikroTik RouterOS 7.24+ REST and Binary API protocol rules and gateway v2.0 safety features",
      mimeType: "text/markdown",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: ROS7_API_REFERENCE,
        },
      ],
    })
  );

  server.registerResource(
    "ros7-scripting-guide",
    "mikrotik://docs/ros7-scripting-guide",
    {
      title: "RouterOS 7.24+ Scripting Guide",
      description: "RouterOS 7.24+ scripting patterns (:onerror, /safe-mode, :retry, templates, live syntax validation)",
      mimeType: "text/markdown",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: ROS7_SCRIPTING_GUIDE,
        },
      ],
    })
  );

  server.registerResource(
    "ros7-vrrp-ha-guide",
    "mikrotik://docs/ros7-vrrp-ha-guide",
    {
      title: "RouterOS 7.24+ VRRP & HA Cluster Guide",
      description: "Official VRRP connection tracking sync, group-authority, and multi-node cluster sync rules",
      mimeType: "text/markdown",
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "text/markdown",
          text: ROS7_VRRP_HA_GUIDE,
        },
      ],
    })
  );
}
