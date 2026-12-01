import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export function registerMikrotikPrompts(server: McpServer): void {
  server.registerPrompt(
    "design-solution-with-full-config",
    {
      title: "Design & Implement RouterOS Solution with Full Config Context",
      description:
        "Workflow prompt: load complete router context, capture a local snapshot, validate syntax, and apply safely",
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
              "1. Call `mikrotik_router_snapshot` (and `mikrotik_export_config` if deep inspection is needed) to understand ALL existing interfaces, bridges/VLANs, IP/routing tables, firewall chains/lists, WireGuard/VPNs, ZeroTier, QoS queues, DNS/DHCP, scripts, and recent problem logs.",
              "2. Capture a pre-change local snapshot via `mikrotik_config_snapshots(action='capture', label='pre-change')` so exact line-by-line diffs can be reviewed afterward.",
              "3. If using unfamiliar or ROS 7.24+ specific menus, call `mikrotik_console_inspect(request='syntax')` to verify exact parameter names on the live device.",
              "4. Validate any RouterOS commands/scripts via `mikrotik_validate_script` before applying.",
              "5. Apply changes using domain tools or `mikrotik_execute_script(safe_mode=true)` (or persistent Binary API `mikrotik_safe_mode`), then verify with `mikrotik_config_snapshots(action='diff')`, `mikrotik_get_logs`, and `mikrotik_ping`.",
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
        "Workflow prompt for designing, applying in parallel, and verifying multi-router links (WireGuard, ZeroTier, IPsec, BGP/OSPF, VRRP)",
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
              "1. Call `mikrotik_topology_map` and `mikrotik_fleet_overview(include_interconnects=true)` to map all existing subnets, WAN IPs, WireGuard ports/keys, BGP ASNs, OSPF instances, and VRRP pairs.",
              "2. Call `mikrotik_router_snapshot` on each participating router to check firewall input/forward rules, interface lists, NAT exemptions, and MTU.",
              "3. Capture pre-change snapshots (`mikrotik_config_snapshots(action='capture', routers=[...])`).",
              "4. Plan non-overlapping tunnel /30 or /31 subnets, firewall accept rules, NAT bypass, and routing. Validate asymmetric scripts across all targets in one shot using `mikrotik_fleet_execute(per_router_scripts=..., dry_run=true)`.",
              "5. Apply with `mikrotik_fleet_execute(per_router_scripts=..., safe_mode=true, verify_after=true)`, then re-run `mikrotik_topology_map` and `mikrotik_ping` to verify handshakes and end-to-end reachability.",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "triage-logs-and-remediate",
    {
      title: "Monitor & Triage Logs, Incidents, Root-Cause & Remediate",
      description:
        "Workflow prompt for incident sweep, log pattern analysis, hardware/CPU/traffic profiling, and remediation",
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
              `Symptom: ${symptom ?? "General health, incidents, and error log audit"}`,
              "",
              "Workflow:",
              "1. Run `mikrotik_fleet_incidents(action='check_now')` and `mikrotik_analyze_logs(all_routers=true)` to identify open router incidents AND ingested Suricata/CrowdSec NSM alerts (`source='suricata'` / `'crowdsec'`).",
              "2. For performance/link symptoms, run `mikrotik_diagnostics(tool='cpu_profile')`, `mikrotik_diagnostics(tool='top_connections')`, `mikrotik_diagnostics(tool='sfp_ddm')`, `mikrotik_watch_logs`, or `mikrotik_torch`.",
              "3. For Suricata/CrowdSec alerts, correlate the `flow_id` / tuple in EveBox with RouterOS NAT/conntrack (`mikrotik_manage_firewall(table='connection', action='list')`) and bridge FDB (`mikrotik_diagnose_bridge_vlan`) to verify true LAN/WAN identity before blocking.",
              "4. Always validate guardrails first with `mikrotik_ids_remediate(dry_run=true)`, then enforce RAM-only bans/quarantines (`ban_external`, `block_ioc`, or `quarantine_internal`) and resolve via `mikrotik_fleet_incidents`.",
              "5. Cross-reference findings against live config (`mikrotik_router_snapshot` or `mikrotik_config_snapshots(action='diff')`) and confirm fix in `mikrotik_watch_logs` / `mikrotik_packet_capture`.",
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
              "4. Save via `mikrotik_manage_files_and_backups(action='upsert_script')` (or deploy fleet-wide via `mikrotik_fleet_execute(dry_run=true)`), test execution with `safe_mode=true`, and confirm in `mikrotik_get_logs`.",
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
              "1. Run `mikrotik_compare_routers`, `mikrotik_fleet_updates`, and `mikrotik_security_audit` on BOTH routers to verify RouterOS version parity, firmware parity, VRRP configuration, and firewall rules.",
              "2. Capture pre-change snapshots of both nodes with `mikrotik_config_snapshots(action='capture', routers=[...], label='pre-vrrp')`.",
              "3. Ensure `/ip/firewall/connection/tracking` (`enabled=yes`) on BOTH nodes, configure VRRP interfaces with `group-authority=self` on the lead VRRP and `group-authority=<lead-vrrp>` on followers, and enable `sync-connection-tracking=yes` ONLY on that lead VRRP interface (with `remote-address` over the sync link and firewall input allow for protocol 112 + UDP 8275).",
              "4. Generate and validate sync changes via `mikrotik_fleet_diff(baseline_router=..., generate_sync_script=true)` and apply with `mikrotik_fleet_execute(safe_mode=true, verify_after=true)`.",
              "5. Verify parity with `mikrotik_compare_routers`, `mikrotik_topology_map`, and `mikrotik_watch_logs`.",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "audit-fleet-security",
    {
      title: "Full Fleet Security Hardening, Firmware & Drift Audit",
      description:
        "End-to-end workflow prompt for auditing security posture, RouterOS/firmware parity, topology health, and config drift across all routers",
      argsSchema: {
        baseline_router: z
          .string()
          .optional()
          .describe("Optional golden reference router ID for N-way fleet drift comparison"),
        tag: z
          .string()
          .optional()
          .describe("Optional router tag to scope the audit"),
      },
    },
    async ({ baseline_router, tag }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Scope: ${tag ? `routers with tag '${tag}'` : "entire configured MikroTik fleet"}`,
              `Baseline router: ${baseline_router ?? "(auto-select highest-scoring router if comparing drift)"}`,
              "",
              "Follow this Fleet Audit & Hardening workflow:",
              "1. Run `mikrotik_test_connection(all_routers=true)` and `mikrotik_security_audit(all_routers=true)` (or filtered by `tag`) to score every router and list all critical/high/medium security & storage findings.",
              "2. Run `mikrotik_fleet_updates` to inspect RouterOS version skew and pending RouterBOARD firmware upgrades.",
              "3. Run `mikrotik_topology_map` to verify all WireGuard, VRRP, BGP, and OSPF links are healthy.",
              "4. If 2+ routers are active, run `mikrotik_fleet_diff(baseline_router=..., generate_sync_script=true)` to identify firewall/DNS/address-list/NTP/script drift.",
              "5. Present a prioritized remediation plan (Critical -> High -> Medium) and, once approved by the user, execute safely with `mikrotik_fleet_execute(snapshot_before=true, dry_run=true)` followed by canary rollout.",
            ].join("\n"),
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "fleet-rollout-safe",
    {
      title: "Safe Canary Fleet Configuration Rollout",
      description:
        "Production-grade rollout workflow: pre-change snapshots -> dry-run syntax check -> canary router -> parallel rollout -> post-flight diff",
      argsSchema: {
        canary_router: z.string().describe("First router ID to test the change on before rolling out to the rest"),
        target_description: z.string().describe("Target routers or tag (e.g. 'all_routers' or tag='branch')"),
        change: z.string().describe("Configuration change to deploy across the fleet"),
      },
    },
    async ({ canary_router, target_description, change }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Canary router: ${canary_router}`,
              `Targets: ${target_description}`,
              `Requested change: ${change}`,
              "",
              "Follow this exact production rollout workflow:",
              "1. Inspect current state via `mikrotik_fleet_overview` (and `mikrotik_router_snapshot` on the canary) to ensure scripts are idempotent and won't lock out management access.",
              "2. Write a shared templated script (`{{router.id}}`, `{{vars.xxx}}`) or `per_router_scripts` map.",
              "3. Validate syntax across ALL target routers with zero mutations: `mikrotik_fleet_execute(..., dry_run=true)`.",
              "4. Execute with full safeguards: `mikrotik_fleet_execute(..., canary_router='" +
                canary_router +
                "', snapshot_before=true, safe_mode=true, verify_after=true)`.",
              "5. Review exact config changes with `mikrotik_config_snapshots(action='diff', router='" +
                canary_router +
                "', from_snapshot='latest', to_snapshot='live')` and verify fleet health via `mikrotik_fleet_incidents(action='check_now')`.",
            ].join("\n"),
          },
        },
      ],
    })
  );
}
