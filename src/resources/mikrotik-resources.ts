import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { resolveApiPort, resolveRestPort } from "../config/schema.js";

const ROS7_API_REFERENCE = `# MikroTik RouterOS 7.24+ Official API & REST API Reference

Official documentation: https://manual.mikrotik.com/ (and legacy RouterOS portal https://help.mikrotik.com/docs/spaces/ROS/pages/328059/RouterOS).

## 1. User Group Policies Required
To connect via REST API and Binary API in RouterOS 7.24+:
- User group MUST have BOTH \`rest-api\` and \`api\` policies (plus \`read\`, \`write\`, \`test\`, \`ftp\`, \`sensitive\` as needed).
- Example:
  \`/user/group/add name=mcp policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox\`

## 2. REST API (/rest)
- Served by \`www\` (HTTP) or \`www-ssl\` (HTTPS), granularly toggled in \`/ip/service/webserver\` (\`rest-plain\`, \`rest-secure\`).
- Auth: HTTP Basic Auth. Always send \`Content-Type: application/json\` when sending a body (otherwise 415).
- HTTP Methods:
  - \`GET /rest/<menu>\` or \`GET /rest/<menu>/<id>\`: print records (supports \`?.proplist=a,b\`).
  - \`PUT /rest/<menu>\`: create item (\`add\`), returns \`201 Created\`.
  - \`PATCH /rest/<menu>/<id>\`: modify item by \`.id\` or name (\`set\`).
  - \`DELETE /rest/<menu>/<id>\`: delete item (\`remove\`).
  - \`POST /rest/<menu>/<cmd>\`: execute any command, including \`print\` with JSON body \`{ ".proplist": "a,b", ".query": [...], "order-by": "..." }\` and singleton \`set\` (e.g. \`POST /rest/ip/dns/set\`).
- REST \`.query\` RPN stack operators: \`#&\` (AND), \`#|\` (OR), \`!\` (NOT). Example: \`["chain=dstnat", "chain=srcnat", "#|"]\`.
- ROS 7.24+ \`order-by\` on \`print\`: up to 3 fields, prefix \`-\` for descending (e.g. \`"-link-downs,name"\`).
- Hard 60-second request limit in REST API -> returns \`400 Session closed\`. Use \`/execute\` without \`as-string\` for async tasks, or use Binary API.
- File reads > 60 KiB: use \`POST /rest/file/read\` with \`{"file": "...", "chunk-size": "32768", "offset": "0"}\`.

## 3. Binary API (8728 plaintext / 8729 api-ssl TLS)
- Length-prefixed words, sentences terminated by \`0x00\`.
- Single-step login: \`/login\` with \`=name=\` and \`=password=\`.
- Reply types: \`!re\`, \`!done\`, \`!trap\` (\`=message=\`, \`=category=\`), \`!fatal\`, and \`!empty\` (introduced ROS 7.18+).
- Supports \`.tag=<id>\` multiplexing and \`/cancel\` (\`=tag=<id>\`) for streaming commands (\`/interface/monitor-traffic\`, \`/tool/torch\`, \`/log/listen\`).
`;

const ROS7_SCRIPTING_GUIDE = `# MikroTik RouterOS 7.24+ Scripting Best Practices

1. **Error handling (ROS 7)**: Use \`:onerror errVar in={ ... } do={ ... }\` (and optional \`:onerror err,attr in={...} do={...}\` for fetch HTTP code/headers) instead of legacy v6 \`:do {} on-error={}\`.
2. **Retries**: Use built-in \`:retry command={ ... } delay=1 max=3\`.
3. **Arrays & Membership (ROS 7.24+)**: Use \`in\` and \`has\` array operators, and \`order-by=\` on \`print\` (up to 3 properties, \`-\` for descending).
4. **Scheduler (ROS 7.24+)**: \`days\` is supported as an interval modifier alongside \`w\`, \`d\`, \`h\`, \`m\`, \`s\`.
5. **Live Syntax Validation**: Before saving or running scripts, validate via \`mikrotik_validate_script\` (\`/console/inspect request=error input="..."\`) against the exact target router!
6. **SSH / Script Permissions (ROS 7.24+)**: Ensure scripts executed by scheduler/netwatch have matching policy permissions (or \`dont-require-permissions=yes\` only where intentionally needed).
7. **Idempotency**: Always check existing items (\`[find where ...]\`) before \`add\` so scripts can safely re-run.
`;

const ROS7_VRRP_HA_GUIDE = `# MikroTik RouterOS 7.24+ VRRP & High-Availability Clustering Guide (Official Manual)

1. **RouterOS Version Parity**: Both routers MUST run the same RouterOS v7 version for connection tracking sync.
2. **Connection Tracking**: Explicitly set \`/ip/firewall/connection/tracking/set enabled=yes\` on BOTH routers (not \`auto\`, because an idle node with no active rules may disable tracking).
3. **Virtual IP Addressing**: Add the VRRP virtual IP on the VRRP interface with a \`/32\` netmask (e.g., \`192.168.1.1/32\` on \`vrrp1\`) when sharing a subnet with a physical/bridge/VLAN interface that holds the node's own IP (e.g., \`.2/24\` and \`.3/24\`).
4. **VRRP Grouping & \`sync-connection-tracking\`**:
   - When multiple VLAN/WAN VRRP interfaces exist, set \`group-authority=self\` on the lead VRRP interface and \`group-authority=<lead-vrrp>\` on the remaining VRRP interfaces so all groups fail over atomically.
   - Set \`sync-connection-tracking=yes\` on **ONLY ONE** VRRP interface (the \`group-authority\` interface).
   - Set \`remote-address=<peer-ip>\` to speed up initial sync and run sync traffic over a dedicated link; conntrack sync uses UDP port \`8275\` (or custom \`connection-tracking-port\` in \`connection-tracking-mode=active-active\`).
   - Firewall: allow VRRP (IP protocol \`112\`, multicast \`224.0.0.18\` IPv4 / \`FF02::12\` IPv6) and UDP \`8275\` from peer's real IP on \`input\`.
   - ROS 7.24+ supports both \`preemption-mode=yes\` and \`no\` with \`sync-connection-tracking=yes\` (using \`preemption-mode=no\` prevents unnecessary failback flaps; \`v3-checksum-as-v2\` is available for v3 interoperability), plus \`on-master\` / \`on-backup\` script hooks.
5. **Configuration Synchronization**:
   - VRRP syncs connection tracking state, NOT static config (firewall, NAT, DHCP, DNS, routes, scripts).
   - Use \`mikrotik_compare_routers\` to inspect drift and synchronize configs across both nodes via REST/API.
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
    "ros7-api-reference",
    "mikrotik://docs/ros7-api-reference",
    {
      title: "RouterOS 7.24+ REST & Binary API Reference",
      description: "Official MikroTik RouterOS 7.24+ REST and Binary API protocol rules and edge cases",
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
      description: "RouterOS 7.24+ scripting patterns (:onerror, :retry, order-by, live syntax validation)",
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
      description: "Official VRRP connection tracking sync, group-authority, and 2-node cluster sync rules",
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
