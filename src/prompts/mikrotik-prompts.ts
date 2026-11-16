import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export function registerMikrotikPrompts(server: McpServer): void {
  server.registerPrompt(
    "design-solution-with-full-config",
    {
      title: "Design & Implement RouterOS Solution with Full Config Context",
      description:
        "Workflow prompt: load the complete router context before designing and applying any RouterOS 7.24+ configuration changes",
      argsSchema: {
        router: z.string().optional().describe("Target router profile ID"),
        goal: z.string().describe("What solution/feature to design and implement"),
      },
    },
    async ({ router, goal }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Target router: ${router ?? "(default router — inspect mikrotik_list_routers first)"}`,
              `Goal: ${goal}`,
              "",
              "Follow this exact RouterOS 7.24+ engineering workflow:",
              "1. Call `mikrotik_router_snapshot` (and `mikrotik_export_config` if deep config inspection is needed) to understand ALL existing interfaces, bridges/VLANs, IP/routing tables, firewall chains/lists, WireGuard/VPNs, DNS/DHCP, scripts, and recent problem logs.",
              "2. If using unfamiliar or RouterOS 7.24+ specific menus, call `mikrotik_console_inspect` (`request=syntax`) to verify exact parameter names on the live device.",
              "3. Design a solution that fits cleanly into the existing addressing, interface lists, firewall structure, and routing marks without breaking management access.",
              "4. Validate any RouterOS commands/scripts via `mikrotik_validate_script` before applying.",
              "5. Apply changes using the domain tools (or `mikrotik_rest_request` / `mikrotik_api_command`), verify logs (`mikrotik_get_logs`) and connectivity (`mikrotik_ping` / `mikrotik_monitor_traffic`).",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "interconnect-routers",
    {
      title: "Interconnect Multiple MikroTik Routers",
      description:
        "Workflow prompt for designing and verifying multi-router links (WireGuard, IPsec, GRE, BGP/OSPF, routing, firewall)",
      argsSchema: {
        routers: z.string().describe("Comma-separated router IDs to interconnect"),
        topology: z
          .string()
          .describe("Desired interconnect architecture (e.g. WireGuard hub-and-spoke + OSPF, or site-to-site BGP)"),
      },
    },
    async ({ routers, topology }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Routers to interconnect: ${routers}`,
              `Requested topology: ${topology}`,
              "",
              "Workflow:",
              "1. Call `mikrotik_fleet_overview` with `include_interconnects=true` to map all existing subnets, WAN IPs, WireGuard ports/keys, BGP ASNs, and OSPF instances across the routers.",
              "2. Call `mikrotik_router_snapshot` on each participating router to check firewall input/forward rules, interface lists, NAT exemptions, and MTU.",
              "3. Plan non-overlapping tunnel /30 or /31 subnets, firewall accept rules (e.g. UDP listen-port on input, tunnel traffic on forward, NAT bypass if needed), and routing (static or BGP/OSPF).",
              "4. Configure all routers consistently, then verify handshakes/sessions (`mikrotik_manage_wireguard` / `mikrotik_manage_routing`), end-to-end reachability (`mikrotik_ping`), and logs (`mikrotik_analyze_logs`).",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "triage-logs-and-remediate",
    {
      title: "Monitor & Triage Logs, Root-Cause & Remediate",
      description:
        "Workflow prompt for log monitoring, pattern analysis, root-cause inspection, and applying fixes",
      argsSchema: {
        router: z.string().optional().describe("Router ID (or 'fleet' for all routers)"),
        symptom: z.string().optional().describe("Observed symptom or incident description"),
      },
    },
    async ({ router, symptom }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Target: ${router ?? "all configured routers"}`,
              `Symptom: ${symptom ?? "General health and error log audit"}`,
              "",
              "Workflow:",
              "1. Run `mikrotik_analyze_logs` (set `all_routers=true` for fleet triage) to identify recurring errors, warnings, auth failures, link flaps, BGP/OSPF drops, or script permission errors.",
              "2. If actively reproducing an issue, run `mikrotik_watch_logs` (Binary API `/log/listen`) and/or `mikrotik_torch` / `mikrotik_monitor_traffic`.",
              "3. Cross-reference findings against live config (`mikrotik_router_snapshot` or relevant domain tool).",
              "4. Propose and apply the fix (updating config, firewall, routing, or logging rules via `mikrotik_manage_logging`), then verify the error stops recurring in `mikrotik_watch_logs`.",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "write-ros7-script",
    {
      title: "Write, Validate & Deploy a RouterOS 7.24+ Script",
      description:
        "Workflow prompt for authoring idempotent ROS 7.24+ scripts with :onerror/:retry, validating via /console/inspect, and scheduling",
      argsSchema: {
        router: z.string().optional().describe("Target router ID"),
        task: z.string().describe("What the script should automate"),
      },
    },
    async ({ router, task }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Target router: ${router ?? "(default router)"}`,
              `Automation task: ${task}`,
              "",
              "Workflow:",
              "1. Inspect the router first with `mikrotik_router_snapshot` so interface names, address lists, comments, and existing scripts/schedulers match reality.",
              "2. Write clean RouterOS 7.24+ script syntax using `:local`, `:onerror err in={...} do={...}`, `:retry`, and idempotent `[find where ...]` checks.",
              "3. Validate the exact script via `mikrotik_validate_script` against the target router BEFORE saving or running it.",
              "4. Save via `mikrotik_manage_files_and_backups` (`action='upsert_script'` and optionally `upsert_scheduler`), test execution, and confirm in `mikrotik_get_logs`.",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "build-vrrp-ha-cluster",
    {
      title: "Build / Rework 2-Router VRRP High-Availability Cluster",
      description:
        "Workflow prompt for auditing, reworking, improving, and synchronizing two MikroTik routers into a RouterOS 7.24+ VRRP HA cluster",
      argsSchema: {
        primary_router: z.string().describe("Primary (Master) router profile ID"),
        secondary_router: z.string().describe("Secondary (Backup) router profile ID"),
        requirements: z
          .string()
          .optional()
          .describe("VLANs, WANs, VIPs, sync link, or config sync requirements"),
      },
    },
    async ({ primary_router, secondary_router, requirements }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Primary router: ${primary_router}`,
              `Secondary router: ${secondary_router}`,
              `Requirements: ${requirements ?? "Full HA VRRP + connection tracking sync + config parity/sync"}`,
              "",
              "Follow this exact RouterOS 7.24+ VRRP HA Cluster workflow:",
              "1. Run `mikrotik_compare_routers` and `mikrotik_router_snapshot` on BOTH routers (`primary_router` and `secondary_router`) to understand their complete configs, ROS versions, interfaces, VLANs, IP addresses, firewall, NAT, DHCP, DNS, routing, and scripts.",
              "2. Identify conflicts or improvements: check RouterOS version parity, physical/VLAN interface symmetry, per-node base IPs vs `/32` VIPs on VRRP interfaces, and input firewall rules allowing VRRP (IP protocol `112`, `224.0.0.18` / `FF02::12`) + conntrack sync (UDP `8275`).",
              "3. Configure `/ip/firewall/connection/tracking` (`enabled=yes`) on BOTH nodes, configure VRRP interfaces with `group-authority=self` on the lead VRRP and `group-authority=<lead-vrrp>` on followers for atomic failover, and enable `sync-connection-tracking=yes` ONLY on that lead group-authority VRRP interface (with explicit `remote-address` over the sync link).",
              "4. Synchronize firewall filter/NAT/address-lists, DHCP/DNS/routes/scripts cleanly (and optionally install an automated ROS 7.24+ config-sync script validated with `mikrotik_validate_script`).",
              "5. Verify with `mikrotik_compare_routers`, `mikrotik_manage_interface` (`target='vrrp'`), `mikrotik_watch_logs`, and `mikrotik_ping`.",
            ].join("\n"),
          },
        },
      ],
    })
  );
}
