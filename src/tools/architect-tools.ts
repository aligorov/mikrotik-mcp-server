import crypto from "node:crypto";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { POWER_CMD_RE } from "../logging/mcp-audit.js";
import {
  executeScriptWithManagedSafeMode,
  exportFullRouterConfig,
  wrapScriptWithSafeMode,
  type SafeModeCommitStatus,
} from "./generic-tools.js";
import { validateRouterOsScript } from "./script-validator.js";
import {
  AnyParamsRecordSchema,
  MAX_RESPONSE_BYTES,
  PaginationShape,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildPaginatedResult,
  buildSingleResult,
  createProgressReporter,
  executeCrudAction,
  resolveRouterParam,
  runToolSafely,
  toolErrorResult,
  toolTextResult,
  utf8Bytes,
} from "./helpers.js";

async function safeSectionQuery(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[],
  protocol: "auto" | "rest" | "api"
): Promise<Record<string, unknown>[] | { unavailable: string }> {
  try {
    const res = await manager.queryMenu({
      routerId,
      menuPath,
      proplist,
      protocol,
    });
    return res.items;
  } catch (err) {
    return { unavailable: err instanceof Error ? err.message : String(err) };
  }
}

export function registerArchitectTools(
  server: McpServer,
  manager: RouterManager,
  options?: { denyPowerActions?: boolean }
): void {
  const SnapshotSchema = z
    .object({
      ...RouterParamShape,
      include_firewall_rules: z
        .boolean()
        .default(true)
        .describe("Include compact summary of filter/nat/mangle rules"),
      include_routing: z
        .boolean()
        .default(true)
        .describe("Include routes, routing tables, BGP/OSPF summaries"),
      include_vpn_wifi: z
        .boolean()
        .default(true)
        .describe("Include WireGuard interfaces/peers and Wi-Fi summary"),
      include_recent_errors: z
        .number()
        .int()
        .min(0)
        .max(50)
        .default(15)
        .describe("Number of latest warning/error/critical logs to include (0-50, default 15)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_router_snapshot",
    {
      title: "Full Router Architectural Snapshot (Context Loader)",
      description: `Gather a complete, token-efficient configuration and runtime snapshot of a RouterOS 7.24+ device in a single call.

Designed specifically so you can analyze the ENTIRE existing configuration before writing firewall rules,
routing policies, scripts, or router-to-router links:
  - System resource, identity, version, uptime
  - Interfaces + IPv4/IPv6 addresses + bridges/VLANs
  - Routes, routing tables, BGP & OSPF sessions (optional)
  - Firewall filter/NAT/mangle/address-list summary (optional)
  - DNS, DHCP servers/pools, WireGuard, Wi-Fi (optional)
  - Existing scripts & schedulers
  - Recent error/warning/critical log entries`,
      inputSchema: SnapshotSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);

        const [
          identity,
          resource,
          interfaces,
          ipAddresses,
          ipv6Addresses,
          bridges,
          bridgeVlans,
          dns,
          dhcpServers,
          scripts,
          schedulers,
          logs,
        ] = await Promise.all([
          safeSectionQuery(manager, profile.id, "system/identity", ["name"], proto),
          safeSectionQuery(
            manager,
            profile.id,
            "system/resource",
            [
              "version",
              "board-name",
              "architecture-name",
              "uptime",
              "cpu-load",
              "free-memory",
              "total-memory",
              "free-hdd-space",
              "total-hdd-space",
              "write-sect-since-reboot",
              "write-sect-total",
              "bad-blocks",
            ],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "interface",
            [".id", "name", "type", "running", "disabled", "mtu", "comment"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "ip/address",
            [".id", "address", "network", "interface", "disabled", "dynamic", "comment"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "ipv6/address",
            [".id", "address", "interface", "disabled", "dynamic", "comment"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "interface/bridge",
            [".id", "name", "vlan-filtering", "disabled", "comment"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "interface/bridge/vlan",
            [".id", "bridge", "vlan-ids", "tagged", "untagged", "disabled"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "ip/dns",
            ["servers", "allow-remote-requests", "use-doh-server"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "ip/dhcp-server",
            [".id", "name", "interface", "address-pool", "disabled"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "system/script",
            [".id", "name", "policy", "run-count", "last-started", "comment"],
            proto
          ),
          safeSectionQuery(
            manager,
            profile.id,
            "system/scheduler",
            [".id", "name", "interval", "next-run", "disabled", "on-event", "comment"],
            proto
          ),
          args.include_recent_errors > 0
            ? safeSectionQuery(
                manager,
                profile.id,
                "log",
                [".id", "time", "topics", "message"],
                proto
              )
            : Promise.resolve([]),
        ]);

        const resObj = (Array.isArray(resource) ? resource[0] : resource) as Record<string, unknown> | undefined;
        let storageHealth: Record<string, unknown> | undefined;
        if (resObj && resObj["free-hdd-space"] !== undefined && resObj["total-hdd-space"] !== undefined) {
          const freeBytes = Number(resObj["free-hdd-space"]);
          const totalBytes = Number(resObj["total-hdd-space"]);
          const freeMb = Number((freeBytes / (1024 * 1024)).toFixed(1));
          const totalMb = Number((totalBytes / (1024 * 1024)).toFixed(1));
          const percentFree = totalBytes > 0 ? Number(((freeBytes / totalBytes) * 100).toFixed(1)) : 0;
          const badBlocks = Number(resObj["bad-blocks"] ?? 0);
          const writeSectTotal = Number(resObj["write-sect-total"] ?? 0);

          const warnings: string[] = [];
          if (percentFree < 15) {
            warnings.push(`Low internal storage: ${percentFree}% (${freeMb} MB free of ${totalMb} MB).`);
          }
          if (badBlocks > 0) {
            warnings.push(`Detected ${badBlocks}% bad blocks on NAND flash.`);
          }
          if (writeSectTotal > 10000000) {
            warnings.push(`High NAND sector write count (${writeSectTotal}). Ensure container data is mounted on external storage.`);
          }

          storageHealth = {
            free_hdd_mb: freeMb,
            total_hdd_mb: totalMb,
            percent_free: percentFree,
            write_sect_total: writeSectTotal,
            bad_blocks: badBlocks,
            warnings: warnings.length > 0 ? warnings : undefined,
          };
        }

        const snapshot: Record<string, unknown> = {
          identity: Array.isArray(identity) ? identity[0] : identity,
          resource: resObj,
          storage_health: storageHealth,
          interfaces,
          ip_addresses: ipAddresses,
          ipv6_addresses: ipv6Addresses,
          bridges,
          bridge_vlans: bridgeVlans,
          dns: Array.isArray(dns) ? dns[0] : dns,
          dhcp_servers: dhcpServers,
          scripts,
          schedulers,
        };

        if (args.include_routing) {
          const [routes, tables, rules, bgp, ospf] = await Promise.all([
            safeSectionQuery(
              manager,
              profile.id,
              "ip/route",
              [".id", "dst-address", "gateway", "routing-table", "distance", "active", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "routing/table",
              [".id", "name", "fib", "disabled"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "routing/rule",
              [".id", "src-address", "dst-address", "action", "table", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "routing/bgp/session",
              [".id", "name", "remote.address", "remote.as", "established", "uptime"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "routing/ospf/neighbor",
              [".id", "instance", "address", "router-id", "state", "adjacency"],
              proto
            ),
          ]);
          snapshot.routing = { routes, tables, rules, bgp_sessions: bgp, ospf_neighbors: ospf };
        }

        if (args.include_firewall_rules) {
          const [filter, nat, mangle, addressLists] = await Promise.all([
            safeSectionQuery(
              manager,
              profile.id,
              "ip/firewall/filter",
              [".id", "chain", "action", "protocol", "dst-port", "in-interface-list", "out-interface-list", "src-address-list", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "ip/firewall/nat",
              [".id", "chain", "action", "out-interface-list", "src-address", "dst-address", "dst-port", "to-addresses", "to-ports", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "ip/firewall/mangle",
              [".id", "chain", "action", "new-routing-mark", "new-packet-mark", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "ip/firewall/address-list",
              [".id", "list", "address", "disabled", "comment"],
              proto
            ),
          ]);
          snapshot.firewall = {
            filter: Array.isArray(filter) ? filter.slice(0, 40) : filter,
            filter_total: Array.isArray(filter) ? filter.length : undefined,
            nat: Array.isArray(nat) ? nat.slice(0, 30) : nat,
            nat_total: Array.isArray(nat) ? nat.length : undefined,
            mangle: Array.isArray(mangle) ? mangle.slice(0, 20) : mangle,
            address_list_names: Array.isArray(addressLists)
              ? Array.from(new Set(addressLists.map((a) => String(a.list ?? "")).filter(Boolean)))
              : addressLists,
          };
        }

        if (args.include_vpn_wifi) {
          const [wg, wgPeers, wifi, vrrp, connTracking] = await Promise.all([
            safeSectionQuery(
              manager,
              profile.id,
              "interface/wireguard",
              [".id", "name", "listen-port", "public-key", "disabled", "comment"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "interface/wireguard/peers",
              [".id", "interface", "name", "public-key", "allowed-address", "endpoint-address", "endpoint-port", "last-handshake", "disabled"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "interface/wifi",
              [".id", "name", "configuration.ssid", "disabled", "running"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "interface/vrrp",
              [".id", "name", "interface", "vrid", "priority", "version", "v3-checksum-as-v2", "group-authority", "sync-connection-tracking", "connection-tracking-mode", "connection-tracking-port", "remote-address", "preemption-mode", "on-master", "on-backup", "running", "disabled"],
              proto
            ),
            safeSectionQuery(
              manager,
              profile.id,
              "ip/firewall/connection/tracking",
              ["enabled", "active-ipv4", "max-entries"],
              proto
            ),
          ]);
          snapshot.vpn_wifi_ha = {
            wireguard: wg,
            wireguard_peers: wgPeers,
            wifi,
            vrrp,
            connection_tracking: Array.isArray(connTracking) ? connTracking[0] : connTracking,
          };
        }

        if (args.include_recent_errors > 0 && Array.isArray(logs)) {
          const problemLogs = logs
            .filter((entry) => {
              const t = String(entry.topics ?? "").toLowerCase();
              return (
                t.includes("error") ||
                t.includes("critical") ||
                t.includes("warning")
              );
            })
            .slice(-args.include_recent_errors)
            .reverse();
          snapshot.recent_problem_logs = problemLogs;
        }

        // Enforce MAX_RESPONSE_BYTES cleanly if a huge router exceeds budget
        const tryFormat = (payload: Record<string, unknown>): string =>
          args.response_format === "json"
            ? JSON.stringify({ router: profile.id, protocol: proto, data: payload }, null, 2)
            : [
                `# Router Snapshot: \`${profile.id}\``,
                `- **Protocol**: \`${proto}\``,
                "",
                "```json",
                JSON.stringify(payload, null, 2),
                "```",
              ].join("\n");

        let outputText = tryFormat(snapshot);
        if (utf8Bytes(outputText) > MAX_RESPONSE_BYTES) {
          // Drop heavier optional subsections cleanly while retaining topology & error note
          const compactSnapshot = {
            ...snapshot,
            firewall: snapshot.firewall
              ? {
                  note: "Truncated for snapshot byte budget; query mikrotik_manage_firewall for full rules",
                  filter_total: (snapshot.firewall as Record<string, unknown>).filter_total,
                  nat_total: (snapshot.firewall as Record<string, unknown>).nat_total,
                  address_list_names: (snapshot.firewall as Record<string, unknown>).address_list_names,
                }
              : undefined,
            routing: snapshot.routing
              ? {
                  routes_count: Array.isArray((snapshot.routing as Record<string, unknown>).routes)
                    ? ((snapshot.routing as Record<string, unknown>).routes as unknown[]).length
                    : undefined,
                  tables: (snapshot.routing as Record<string, unknown>).tables,
                  rules: (snapshot.routing as Record<string, unknown>).rules,
                  bgp_sessions: (snapshot.routing as Record<string, unknown>).bgp_sessions,
                  ospf_neighbors: (snapshot.routing as Record<string, unknown>).ospf_neighbors,
                }
              : undefined,
          };
          outputText = tryFormat(compactSnapshot);
        }

        if (utf8Bytes(outputText) > MAX_RESPONSE_BYTES) {
          return buildSingleResult({
            title: `Router Snapshot: ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: {
              identity: snapshot.identity,
              resource: snapshot.resource,
              interfaces_count: Array.isArray(interfaces) ? interfaces.length : undefined,
              ip_addresses: snapshot.ip_addresses,
              recent_problem_logs: snapshot.recent_problem_logs,
              note: "Router config is very large; use mikrotik_export_config or domain tools with pagination.",
            },
            responseFormat: args.response_format,
          });
        }

        return toolTextResult(outputText);
      })
  );

  const FleetOverviewSchema = z
    .object({
      routers: z
        .array(z.string().min(1))
        .max(100)
        .optional()
        .describe("Specific router IDs to query (omit for all configured routers)"),
      tag: z
        .string()
        .optional()
        .describe("Filter routers by tag when 'routers' is omitted"),
      include_interconnects: z
        .boolean()
        .default(true)
        .describe("Also include IP addresses, WireGuard peers, BGP sessions, and OSPF neighbors for designing/verifying router links"),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_fleet_overview",
    {
      title: "Multi-Router Fleet Overview & Interconnect Map",
      description: `Query multiple MikroTik routers in parallel to build a unified fleet health, IP/subnet, WireGuard/BGP/OSPF interconnect, and recent error summary.

Ideal for designing and troubleshooting multi-router links ("связки роутеров").`,
      inputSchema: FleetOverviewSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const unknownEntries: Record<string, unknown>[] = [];
        let targets = manager.registry.list();
        if (args.routers && args.routers.length > 0) {
          const wanted = Array.from(new Set(args.routers));
          targets = [];
          for (const id of wanted) {
            if (manager.registry.has(id)) {
              targets.push(manager.registry.resolve(id));
            } else {
              unknownEntries.push({
                id,
                reachable: false,
                error: `Unknown router profile '${id}'`,
              });
            }
          }
        } else if (args.tag) {
          targets = targets.filter((p) => p.tags.includes(args.tag!));
        }

        const fleetResults = await Promise.all(
          targets.map(async (profile) => {
            try {
              const proto = manager.resolveProtocol(profile, args.protocol);
              // Fast-fail health probe first so an offline router never wastes 5 extra interconnect timeouts
              const [identity, resource] = await Promise.all([
                safeSectionQuery(manager, profile.id, "system/identity", ["name"], proto),
                safeSectionQuery(
                  manager,
                  profile.id,
                  "system/resource",
                  ["version", "board-name", "uptime", "cpu-load", "free-memory", "total-memory"],
                  proto
                ),
              ]);

              const idUnavailable = !Array.isArray(identity) ? identity.unavailable : undefined;
              const resUnavailable = !Array.isArray(resource) ? resource.unavailable : undefined;
              if (idUnavailable !== undefined && resUnavailable !== undefined) {
                return {
                  id: profile.id,
                  host: profile.host,
                  tags: profile.tags,
                  reachable: false,
                  protocol: proto,
                  error: resUnavailable || idUnavailable,
                };
              }

              const logs = await safeSectionQuery(
                manager,
                profile.id,
                "log",
                ["time", "topics", "message"],
                proto
              );

              const recentErrors = Array.isArray(logs)
                ? logs
                    .filter((l) => {
                      const t = String(l.topics ?? "").toLowerCase();
                      return t.includes("error") || t.includes("critical");
                    })
                    .slice(-5)
                    .reverse()
                : [];

              const entry: Record<string, unknown> = {
                id: profile.id,
                host: profile.host,
                tags: profile.tags,
                reachable: true,
                protocol: proto,
                identity: Array.isArray(identity) ? identity[0]?.name : undefined,
                resource: Array.isArray(resource) ? resource[0] : resource,
                recent_error_count: Array.isArray(logs)
                  ? logs.filter((l) => {
                      const t = String(l.topics ?? "").toLowerCase();
                      return t.includes("error") || t.includes("critical");
                    }).length
                  : undefined,
                recent_errors: recentErrors,
              };

              if (args.include_interconnects) {
                const [addrs, wg, wgPeers, bgp, ospf] = await Promise.all([
                  safeSectionQuery(
                    manager,
                    profile.id,
                    "ip/address",
                    ["address", "interface", "disabled"],
                    proto
                  ),
                  safeSectionQuery(
                    manager,
                    profile.id,
                    "interface/wireguard",
                    ["name", "listen-port", "public-key", "disabled"],
                    proto
                  ),
                  safeSectionQuery(
                    manager,
                    profile.id,
                    "interface/wireguard/peers",
                    ["interface", "name", "public-key", "allowed-address", "endpoint-address", "last-handshake"],
                    proto
                  ),
                  safeSectionQuery(
                    manager,
                    profile.id,
                    "routing/bgp/session",
                    ["name", "remote.address", "remote.as", "established"],
                    proto
                  ),
                  safeSectionQuery(
                    manager,
                    profile.id,
                    "routing/ospf/neighbor",
                    ["address", "router-id", "state"],
                    proto
                  ),
                ]);
                entry.interconnects = {
                  ip_addresses: addrs,
                  wireguard: wg,
                  wireguard_peers: wgPeers,
                  bgp_sessions: bgp,
                  ospf_neighbors: ospf,
                };
              }

              return entry;
            } catch (err) {
              return {
                id: profile.id,
                host: profile.host,
                tags: profile.tags,
                reachable: false,
                error: err instanceof Error ? err.message : String(err),
              };
            }
          })
        );

        return buildPaginatedResult({
          title: "Multi-Router Fleet Overview",
          router: "fleet",
          protocol: "rest",
          menu: "fleet",
          allItems: [...fleetResults, ...unknownEntries],
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ValidateScriptSchema = z
    .object({
      ...RouterParamShape,
      script: z
        .string()
        .min(1)
        .describe("RouterOS 7.24+ script, CLI line(s), or .rsc snippet to syntax-check via /console/inspect request=highlight (and /import verbose=yes dry-run for .rsc)"),
      format: z
        .enum(["auto", "inline", "rsc"])
        .default("auto")
        .describe("Script format: 'auto' (auto-detect .rsc exports/multi-context configs), 'inline', or 'rsc' (forces /import verbose=yes dry-run)"),
      import_dry_run: z
        .boolean()
        .optional()
        .describe("Explicitly enable or disable /import verbose=yes dry-run check (defaults to enabled for .rsc)"),
      include_highlight: z
        .boolean()
        .default(false)
        .describe("Include highlight token details in response"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_validate_script",
    {
      title: "Validate RouterOS 7.24+ Script Syntax on Live Router",
      description: `Validate RouterOS script, CLI commands, or .rsc exports against the target router's live parser WITHOUT executing configuration changes.

Uses /console/inspect request=highlight (since request=error returns empty in RouterOS 7.24+) and, for .rsc scripts, also runs /import verbose=yes dry-run. Fails closed (status='unknown', valid=false) if router verification cannot confirm syntax.`,
      inputSchema: ValidateScriptSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetRouter = resolveRouterParam(args);
        const report = await validateRouterOsScript(manager, {
          routerId: targetRouter,
          script: args.script,
          format: args.format,
          importDryRun: args.import_dry_run,
          protocol: args.protocol,
        });

        return buildSingleResult({
          title: `RouterOS Script Syntax Validation (${report.status.toUpperCase()})`,
          router: report.router,
          protocol: report.protocol,
          data: {
            valid: report.valid,
            status: report.status,
            detected_format: report.detectedFormat,
            errors: report.highlight.issues,
            ...(report.reason ? { reason: report.reason } : {}),
            ...(args.include_highlight ? { highlight: report.highlight } : {}),
            ...(report.importDryRun ? { import_dry_run: report.importDryRun } : {}),
            safe_mode_estimate: report.safeModeEstimate,
          },
          responseFormat: args.response_format,
        });
      })
  );

  const WatchLogsSchema = z
    .object({
      ...RouterParamShape,
      duration_sec: z
        .number()
        .int()
        .min(1)
        .max(20)
        .default(5)
        .describe("How many seconds to listen for live log events via Binary API /log/listen (1-20, default 5)"),
      max_items: z
        .number()
        .int()
        .min(1)
        .max(200)
        .default(50)
        .describe("Maximum live log entries to collect before /cancel"),
      topics_contains: z
        .string()
        .optional()
        .describe("Optional filter on log topics"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_watch_logs",
    {
      title: "Stream Live RouterOS Logs (Binary API /log/listen)",
      description: `Listen for real-time RouterOS log events via Binary API /log/listen for up to duration_sec or max_items, then cleanly send /cancel. Ideal for watching live firewall/VPN/script behavior while testing changes.`,
      inputSchema: WatchLogsSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const res = await manager.streamBinary(resolveRouterParam(args), {
          command: "/log/listen",
          durationMs: args.duration_sec * 1000,
          maxItems: args.max_items,
        });

        let items = res.items;
        if (args.topics_contains) {
          const needle = args.topics_contains.toLowerCase();
          items = items.filter((item) =>
            String(item.topics ?? "").toLowerCase().includes(needle)
          );
        }

        return buildPaginatedResult({
          title: `Live Log Stream (${args.duration_sec}s)`,
          router: res.routerId,
          protocol: "api",
          menu: "log/listen",
          allItems: items,
          limit: args.max_items,
          offset: 0,
          responseFormat: args.response_format,
        });
      })
  );

  const AnalyzeLogsSchema = z
    .object({
      ...RouterParamShape,
      all_routers: z
        .boolean()
        .default(false)
        .describe("Aggregate and triage logs across all configured routers"),
      topics: z
        .array(z.string().min(1))
        .max(30)
        .optional()
        .describe("Filter log topics (e.g. ['error', 'critical', 'warning', 'bgp', 'wireguard'])"),
      tail_per_router: z
        .number()
        .int()
        .min(10)
        .max(1000)
        .default(300)
        .describe("Inspect last N log lines per router (default 300)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_analyze_logs",
    {
      title: "Triage & Summarize Router Logs (Single or Fleet)",
      description: `Analyze RouterOS logs on one router or across the entire fleet: groups events by topic/severity, highlights repeating messages (auth failures, link flaps, BGP/OSPF resets, script errors), and returns top patterns + latest matching incidents.`,
      inputSchema: AnalyzeLogsSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetProfiles = args.all_routers
          ? manager.registry.list()
          : [manager.registry.resolve(resolveRouterParam(args))];

        const reports = await Promise.all(
          targetProfiles.map(async (profile) => {
            try {
              const proto = manager.resolveProtocol(profile, args.protocol);
              const res = await manager.queryMenu({
                routerId: profile.id,
                menuPath: "log",
                proplist: [".id", "time", "topics", "message"],
                protocol: proto,
              });
              let slice = res.items.slice(-args.tail_per_router);
              if (args.topics && args.topics.length > 0) {
                const wanted = args.topics.map((t) => t.toLowerCase());
                slice = slice.filter((entry) => {
                  const topicsStr = String(entry.topics ?? "").toLowerCase();
                  return wanted.some((w) => topicsStr.includes(w));
                });
              }

              const topicCounts: Record<string, number> = {};
              const patternCounts = new Map<
                string,
                { count: number; topics: string; lastTime: string; sample: string }
              >();

              for (const entry of slice) {
                const topicsStr = String(entry.topics ?? "");
                const msg = String(entry.message ?? "");
                const time = String(entry.time ?? "");
                for (const tok of topicsStr.split(",")) {
                  const trimmed = tok.trim();
                  if (trimmed) {
                    topicCounts[trimmed] = (topicCounts[trimmed] ?? 0) + 1;
                  }
                }
                const normalized = msg
                  .replace(/\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b/g, "<IP>")
                  .replace(/\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b/g, "<MAC>");
                const prev = patternCounts.get(normalized);
                if (prev) {
                  prev.count++;
                  prev.lastTime = time;
                  prev.sample = msg;
                } else {
                  patternCounts.set(normalized, {
                    count: 1,
                    topics: topicsStr,
                    lastTime: time,
                    sample: msg,
                  });
                }
              }

              const topPatterns = Array.from(patternCounts.values())
                .sort((a, b) => b.count - a.count)
                .slice(0, 15);

              const recentCriticalOrError = slice
                .filter((e) => {
                  const t = String(e.topics ?? "").toLowerCase();
                  return (
                    t.includes("error") ||
                    t.includes("critical") ||
                    t.includes("warning")
                  );
                })
                .slice(-15)
                .reverse();

              return {
                router: profile.id,
                protocol: proto,
                inspected_entries: slice.length,
                topic_counts: topicCounts,
                top_patterns: topPatterns,
                recent_warnings_and_errors: recentCriticalOrError,
              };
            } catch (err) {
              return {
                router: profile.id,
                error: err instanceof Error ? err.message : String(err),
              };
            }
          })
        );

        return buildSingleResult({
          title: args.all_routers
            ? "Fleet Log Analysis & Triage"
            : `Log Analysis: ${targetProfiles[0]?.id ?? "unknown"}`,
          router: args.all_routers ? "fleet" : (targetProfiles[0]?.id ?? "unknown"),
          protocol: "gateway",
          data: reports,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageLoggingSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum(["rules", "actions"])
        .describe("'rules' (/system/logging) or 'actions' (/system/logging/action)"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional(),
      params: AnyParamsRecordSchema.describe(
        "e.g. for rules: { topics: 'wireguard,debug', action: 'memory' }; for actions: { name: 'syslog1', target: 'remote', remote: '10.0.0.10' }"
      ),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_logging",
    {
      title: "Configure RouterOS Logging Rules & Remote Syslog",
      description: `List and configure /system/logging rules (topics, prefix, action) and /system/logging/action targets (memory lines, disk, remote syslog).`,
      inputSchema: ManageLoggingSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const menuPath =
          args.target === "rules" ? "system/logging" : "system/logging/action";
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath,
          titlePrefix: `Logging (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const CompareRoutersSchema = z
    .object({
      primary_router: z
        .string()
        .min(1)
        .describe("Primary / Master router ID"),
      secondary_router: z
        .string()
        .min(1)
        .describe("Secondary / Backup router ID"),
      sections: z
        .array(
          z.enum([
            "system",
            "vrrp",
            "interfaces",
            "ip_addresses",
            "routes",
            "firewall_filter",
            "firewall_nat",
            "address_lists",
            "dhcp",
            "dns_static",
            "wireguard",
            "scripts",
            "scheduler",
          ])
        )
        .default([
          "system",
          "vrrp",
          "ip_addresses",
          "routes",
          "firewall_filter",
          "firewall_nat",
          "address_lists",
          "dhcp",
          "dns_static",
          "scripts",
        ])
        .describe("Config areas to compare for HA / VRRP cluster drift"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_compare_routers",
    {
      title: "Compare Two Routers for HA / VRRP Cluster Drift",
      description: `Compare two MikroTik routers side-by-side to design, validate, or audit an HA / VRRP cluster and configuration synchronization.

Queries both routers in parallel and checks:
  - RouterOS version parity (critical for VRRP sync-connection-tracking)
  - VRRP instances, VRIDs, priorities, group-authority, sync-connection-tracking, remote-address, and connection-tracking enabled state
  - Drift in IP addresses, routes, firewall filter/NAT/address-lists, DHCP servers/leases, static DNS, WireGuard, scripts, and schedulers`,
      inputSchema: CompareRoutersSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const p1 = manager.registry.resolve(args.primary_router);
        const p2 = manager.registry.resolve(args.secondary_router);
        const proto1 = manager.resolveProtocol(p1, args.protocol);
        const proto2 = manager.resolveProtocol(p2, args.protocol);

        const diffSet = (
          a: Record<string, unknown>[] | { unavailable: string },
          b: Record<string, unknown>[] | { unavailable: string },
          keyFn: (item: Record<string, unknown>) => string,
          fingerprintFn?: (item: Record<string, unknown>) => string,
          compareOrder = false
        ) => {
          if (!Array.isArray(a) || !Array.isArray(b)) {
            return { primary: a, secondary: b };
          }
          const canonical = (item: Record<string, unknown>) => {
            if (fingerprintFn) return fingerprintFn(item);
            const sortedKeys = Object.keys(item)
              .filter((k) => k !== ".id")
              .sort();
            return JSON.stringify(
              sortedKeys.map((k) => [k, item[k] ?? ""])
            );
          };
          const groupByKey = (items: Record<string, unknown>[]) => {
            const groups = new Map<string, string[]>();
            for (const item of items) {
              const key = keyFn(item);
              const fingerprints = groups.get(key) ?? [];
              fingerprints.push(canonical(item));
              groups.set(key, fingerprints);
            }
            return groups;
          };
          const mapA = groupByKey(a);
          const mapB = groupByKey(b);
          const onlyInPrimary: string[] = [];
          const onlyInSecondary: string[] = [];
          const differingFields: string[] = [];
          const appendKeys = (target: string[], key: string, count: number) => {
            for (let i = 0; i < count && target.length < 30; i++) {
              target.push(key);
            }
          };
          for (const key of new Set([...mapA.keys(), ...mapB.keys()])) {
            const fingerprintsA = mapA.get(key) ?? [];
            const fingerprintsB = mapB.get(key) ?? [];
            const remainingB = new Map<string, number>();
            for (const fingerprint of fingerprintsB) {
              remainingB.set(fingerprint, (remainingB.get(fingerprint) ?? 0) + 1);
            }
            // Cancel exact matches first so collisions are independent of input order.
            let unmatchedA = 0;
            let unmatchedB = fingerprintsB.length;
            for (const fingerprint of fingerprintsA) {
              const count = remainingB.get(fingerprint) ?? 0;
              if (count > 0) {
                remainingB.set(fingerprint, count - 1);
                unmatchedB--;
              } else {
                unmatchedA++;
              }
            }
            // Pair remaining records as field drift; excess copies exist on one side only.
            const differingCount = Math.min(unmatchedA, unmatchedB);
            appendKeys(differingFields, key, differingCount);
            appendKeys(onlyInPrimary, key, unmatchedA - differingCount);
            appendKeys(onlyInSecondary, key, unmatchedB - differingCount);
          }
          return {
            primary_count: a.length,
            secondary_count: b.length,
            only_in_primary: onlyInPrimary,
            only_in_secondary: onlyInSecondary,
            differing_fields: differingFields,
            // Firewall rule order is separate from multiset membership and field drift.
            ...(compareOrder ? {
              order_match: a.length === b.length && a.every((item, i) => canonical(item) === canonical(b[i])),
            } : {}),
          };
        };

        const report: Record<string, unknown> = {
          primary_router: p1.id,
          secondary_router: p2.id,
          checks: {},
        };
        const checks = report.checks as Record<string, unknown>;

        const tasks: Promise<void>[] = [];

        if (args.sections.includes("system")) {
          tasks.push(
            (async () => {
              const [r1, r2, p1Pkg, p2Pkg] = await Promise.all([
                safeSectionQuery(manager, p1.id, "system/resource", ["version", "board-name", "architecture-name"], proto1),
                safeSectionQuery(manager, p2.id, "system/resource", ["version", "board-name", "architecture-name"], proto2),
                safeSectionQuery(manager, p1.id, "system/package", ["name", "version", "disabled"], proto1),
                safeSectionQuery(manager, p2.id, "system/package", ["name", "version", "disabled"], proto2),
              ]);
              const v1 = Array.isArray(r1) ? r1[0]?.version : undefined;
              const v2 = Array.isArray(r2) ? r2[0]?.version : undefined;
              checks.system = {
                primary: Array.isArray(r1) ? r1[0] : r1,
                secondary: Array.isArray(r2) ? r2[0] : r2,
                version_match: v1 !== undefined && v1 === v2,
                packages_diff: diffSet(p1Pkg, p2Pkg, (x) => `${x.name}:${x.version}`),
              };
            })()
          );
        }

        if (args.sections.includes("vrrp")) {
          tasks.push(
            (async () => {
              const [v1, v2, ct1, ct2] = await Promise.all([
                safeSectionQuery(
                  manager,
                  p1.id,
                  "interface/vrrp",
                  ["name", "interface", "vrid", "priority", "version", "v3-checksum-as-v2", "group-authority", "sync-connection-tracking", "connection-tracking-mode", "connection-tracking-port", "remote-address", "preemption-mode", "on-master", "on-backup", "running", "disabled"],
                  proto1
                ),
                safeSectionQuery(
                  manager,
                  p2.id,
                  "interface/vrrp",
                  ["name", "interface", "vrid", "priority", "version", "v3-checksum-as-v2", "group-authority", "sync-connection-tracking", "connection-tracking-mode", "connection-tracking-port", "remote-address", "preemption-mode", "on-master", "on-backup", "running", "disabled"],
                  proto2
                ),
                safeSectionQuery(manager, p1.id, "ip/firewall/connection/tracking", ["enabled", "active-ipv4"], proto1),
                safeSectionQuery(manager, p2.id, "ip/firewall/connection/tracking", ["enabled", "active-ipv4"], proto2),
              ]);
              checks.vrrp = {
                primary_vrrp: v1,
                secondary_vrrp: v2,
                primary_connection_tracking: Array.isArray(ct1) ? ct1[0] : ct1,
                secondary_connection_tracking: Array.isArray(ct2) ? ct2[0] : ct2,
              };
            })()
          );
        }

        const simpleMenuChecks: Array<{
          section: string;
          menu: string;
          proplist: string[];
          keyFn: (x: Record<string, unknown>) => string;
        }> = [
          {
            section: "interfaces",
            menu: "interface",
            proplist: ["name", "type", "mtu", "disabled"],
            keyFn: (x) => `${x.name} (${x.type})`,
          },
          {
            section: "ip_addresses",
            menu: "ip/address",
            proplist: ["address", "interface", "disabled"],
            keyFn: (x) => `${x.address} @ ${x.interface}`,
          },
          {
            section: "routes",
            menu: "ip/route",
            proplist: ["dst-address", "gateway", "routing-table", "distance", "disabled"],
            keyFn: (x) => `${x["routing-table"] ?? "main"}:${x["dst-address"]}->${x.gateway}`,
          },
          {
            section: "firewall_filter",
            menu: "ip/firewall/filter",
            proplist: ["chain", "action", "protocol", "dst-port", "src-address", "dst-address", "in-interface-list", "out-interface-list", "disabled", "comment"],
            keyFn: (x) => `${x.chain}|${x.action}|${x.protocol ?? ""}|${x["dst-port"] ?? ""}|${x.comment ?? ""}`,
          },
          {
            section: "firewall_nat",
            menu: "ip/firewall/nat",
            proplist: ["chain", "action", "out-interface-list", "dst-port", "to-addresses", "to-ports", "disabled", "comment"],
            keyFn: (x) => `${x.chain}|${x.action}|${x["dst-port"] ?? ""}|${x["to-addresses"] ?? ""}|${x.comment ?? ""}`,
          },
          {
            section: "address_lists",
            menu: "ip/firewall/address-list",
            proplist: ["list", "address", "disabled"],
            keyFn: (x) => `${x.list}:${x.address}`,
          },
          {
            section: "dhcp",
            menu: "ip/dhcp-server",
            proplist: ["name", "interface", "address-pool", "disabled"],
            keyFn: (x) => `${x.name}@${x.interface}:${x["address-pool"]}`,
          },
          {
            section: "dns_static",
            menu: "ip/dns/static",
            proplist: ["name", "address", "type", "disabled"],
            keyFn: (x) => `${x.name}->${x.address ?? ""}`,
          },
          {
            section: "wireguard",
            menu: "interface/wireguard",
            proplist: ["name", "listen-port", "disabled"],
            keyFn: (x) => `${x.name}:${x["listen-port"]}`,
          },
          {
            section: "scripts",
            menu: "system/script",
            proplist: ["name", "policy", "source"],
            keyFn: (x) =>
              `${x.name} (sha256:${crypto
                .createHash("sha256")
                .update(String(x.source ?? ""), "utf8")
                .digest("hex")
                .slice(0, 12)})`,
          },
          {
            section: "scheduler",
            menu: "system/scheduler",
            proplist: ["name", "interval", "on-event", "disabled"],
            keyFn: (x) => `${x.name}@${x.interval}:${x["on-event"]}`,
          },
        ];

        for (const item of simpleMenuChecks) {
          if (!args.sections.includes(item.section as typeof args.sections[number])) {
            continue;
          }
          tasks.push(
            (async () => {
              const [a, b] = await Promise.all([
                safeSectionQuery(manager, p1.id, item.menu, item.proplist, proto1),
                safeSectionQuery(manager, p2.id, item.menu, item.proplist, proto2),
              ]);
              checks[item.section] = diffSet(
                a,
                b,
                item.keyFn,
                undefined,
                item.section === "firewall_filter" || item.section === "firewall_nat"
              );
            })()
          );
        }

        await Promise.all(tasks);

        return buildSingleResult({
          title: `Cluster Comparison: ${p1.id} vs ${p2.id}`,
          router: `${p1.id} <-> ${p2.id}`,
          protocol: "gateway",
          data: report,
          responseFormat: args.response_format,
        });
      })
  );

  const FleetExecuteSchema = z
    .object({
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Explicit list of target router IDs (optional when 'per_router_scripts', 'tag', or 'all_routers=true' is used)"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Target all routers carrying this tag"),
      all_routers: z
        .boolean()
        .default(false)
        .describe("Explicit opt-in to run across ALL configured routers when 'routers', 'tag', and 'per_router_scripts' are omitted"),
      script: z
        .string()
        .min(1)
        .max(32768)
        .optional()
        .describe("Shared RouterOS script (supports template placeholders: {{router.id}}, {{router.host}}, {{router.tags}}, {{vars.<key>}})"),
      per_router_scripts: z
        .record(z.string().min(1).max(64), z.string().min(1).max(32768))
        .optional()
        .describe("Optional map { routerId: script } for coordinated asymmetric parallel configuration (e.g. WireGuard peers, BGP, VRRP master/backup)"),
      per_router_vars: z
        .record(
          z.string().min(1).max(64),
          z.record(z.string().min(1), z.union([z.string(), z.number(), z.boolean()]))
        )
        .optional()
        .describe("Optional template variables per router { routerId: { key: value } } substituted into {{vars.key}} before validation"),
      canary_router: z
        .string()
        .min(1)
        .max(64)
        .optional()
        .describe("Canary rollout: execute and verify on this router FIRST; abort remaining routers if the canary fails"),
      snapshot_before: z
        .boolean()
        .default(false)
        .describe("Capture local .rsc config snapshots of all target routers before applying changes (Config Time-Machine)"),
      verify_after: z
        .boolean()
        .default(false)
        .describe("Run a post-flight /system/identity reachability check on each router after script execution"),
      verify_ping: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Optional IP/hostname to /ping (count=2) from each router after execution to verify connectivity"),
      validate_first: z
        .boolean()
        .default(true)
        .describe("Pre-flight syntax-check scripts on ALL target routers via /console/inspect request=highlight (and /import verbose=yes dry-run for .rsc) before mutating ANY router (default: true)"),
      script_format: z
        .enum(["auto", "inline", "rsc"])
        .default("auto")
        .describe("Script format for pre-flight validation ('auto', 'inline', or 'rsc')"),
      import_dry_run: z
        .boolean()
        .optional()
        .describe("Explicitly enable or disable /import verbose=yes dry-run validation before fleet execution"),
      dry_run: z
        .boolean()
        .default(false)
        .describe("Run only pre-flight /console/inspect syntax validation across all target routers without executing changes"),
      safe_mode: z
        .boolean()
        .default(true)
        .describe("Wrap each router's script in RouterOS 7.18+ :onerror + /safe-mode/take on-error=unroll ... /safe-mode/release (default: true)"),
      execution_mode: z
        .enum(["parallel", "sequential"])
        .default("parallel")
        .describe("'parallel' (default, concurrent across different routers with per-router mutation locks) or 'sequential' (one by one)"),
      stop_on_error: z
        .boolean()
        .default(false)
        .describe("In 'sequential' mode, skip remaining routers after the first failure"),
      as_string: z
        .boolean()
        .default(true)
        .describe("Capture stdout string synchronously on /execute (default: true)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_fleet_execute",
    {
      title: "Parallel Multi-Router Script Execution (Canary, Templates, Snapshots & Pre-Flight)",
      description: `Execute RouterOS configuration scripts across 2 or more MikroTik routers in parallel (or sequentially) with template variables, canary rollout, pre-change snapshots, pre-flight syntax validation, post-flight checks, and per-router Safe Mode rollback.

Supports:
  - Identical or templated rollout via 'script' + 'per_router_vars' ({{router.id}}, {{router.host}}, {{vars.key}})
  - Coordinated asymmetric setup via 'per_router_scripts' (WireGuard/BGP/VRRP peers)
  - Canary rollout ('canary_router') — executes & verifies on 1 router first before touching the rest
  - Pre-change snapshots ('snapshot_before=true') into /app/data/snapshots
  - Post-flight checks ('verify_after=true', 'verify_ping="1.1.1.1"')`,
      inputSchema: FleetExecuteSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        if (!args.script && (!args.per_router_scripts || Object.keys(args.per_router_scripts).length === 0)) {
          throw new Error("Provide 'script' and/or 'per_router_scripts'.");
        }

        let targetIds: string[];
        if (args.routers && args.routers.length > 0) {
          targetIds = Array.from(new Set(args.routers));
        } else if (args.per_router_scripts && Object.keys(args.per_router_scripts).length > 0 && !args.tag && !args.all_routers) {
          targetIds = Object.keys(args.per_router_scripts);
        } else if (args.tag) {
          targetIds = manager.registry
            .list()
            .filter((p) => p.tags.includes(args.tag!))
            .map((p) => p.id);
        } else if (args.all_routers) {
          targetIds = manager.registry.list().map((p) => p.id);
        } else {
          throw new Error(
            "Explicit target selection required: specify 'routers', 'per_router_scripts', 'tag', or 'all_routers=true'."
          );
        }

        if (targetIds.length === 0) {
          throw new Error("No target routers matched the provided selection.");
        }

        // Verify ALL target routers exist and have scripts BEFORE touching any device
        const missingRouters = targetIds.filter((id) => !manager.registry.has(id));
        if (missingRouters.length > 0) {
          const available = manager.registry.list().map((p) => p.id).join(", ");
          throw new Error(
            `Unknown target router(s): ${missingRouters.join(", ")}. Available: ${available || "none"}`
          );
        }

        if (args.canary_router && !targetIds.includes(args.canary_router)) {
          throw new Error(
            `canary_router '${args.canary_router}' must be included in the target routers (${targetIds.join(", ")}).`
          );
        }

        const renderTemplate = (
          rawScript: string,
          profile: ReturnType<typeof manager.registry.resolve>,
          vars?: Record<string, string | number | boolean>
        ): string => {
          return rawScript.replace(
            /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g,
            (_match, key: string) => {
              if (key === "router.id") return profile.id;
              if (key === "router.host") return profile.host;
              if (key === "router.tags") return profile.tags.join(",");
              if (key.startsWith("vars.")) {
                const varKey = key.slice(5);
                if (vars && Object.prototype.hasOwnProperty.call(vars, varKey)) {
                  return String(vars[varKey]);
                }
                throw new Error(
                  `Unresolved template variable '{{${key}}}' for router '${profile.id}'. Provide it in 'per_router_vars.${profile.id}.${varKey}'.`
                );
              }
              return _match;
            }
          );
        };

        if (args.as_string === false && (args.safe_mode || Boolean(args.canary_router))) {
          throw new Error(
            "as_string=false (fire-and-forget async /execute) cannot be combined with safe_mode=true or canary_router because RouterOS returns immediately before script completion or rollback."
          );
        }

        const plan = targetIds.map((id) => {
          const rawScript = args.per_router_scripts?.[id] ?? args.script;
          if (!rawScript) {
            throw new Error(
              `No script specified for router '${id}' (not in 'per_router_scripts' and no shared 'script' fallback).`
            );
          }
          const profile = manager.registry.resolve(id);
          const script = renderTemplate(rawScript, profile, args.per_router_vars?.[id]);
          if (options?.denyPowerActions && !args.dry_run && POWER_CMD_RE.test(script)) {
            throw new Error(
              `Access denied: rendered script for router '${id}' contains reboot/shutdown/reset-configuration blocked by gateway policy (MCP_DENY_POWER_ACTIONS=true).`
            );
          }
          const finalScript = args.safe_mode
            ? wrapScriptWithSafeMode(script, {
                verifyAfter: args.verify_after,
                verifyPing: args.verify_ping,
              })
            : script;
          return {
            profile,
            script,
            finalScript,
          };
        });

        const totalSteps =
          plan.length * (args.validate_first || args.dry_run ? 1 : 0) +
          (args.snapshot_before && !args.dry_run ? plan.length : 0) +
          (args.dry_run ? 0 : plan.length);
        let progressCount = 0;

        // Phase 1: Parallel pre-flight validation across all targets
        const validationResults: Array<{
          router: string;
          valid: boolean;
          status: "valid" | "invalid" | "unknown";
          detected_format: "inline" | "rsc";
          errors: unknown[];
          safe_mode_estimate?: unknown;
          error?: string;
        }> = [];

        if (args.validate_first || args.dry_run) {
          await progress.report(progressCount, totalSteps, "Phase 1: Validating syntax across targets...");
          const checks = await Promise.all(
            plan.map(async ({ profile, script, finalScript }) => {
              try {
                const report = await validateRouterOsScript(manager, {
                  routerId: profile.id,
                  script: finalScript,
                  rawScript: script,
                  format: args.script_format,
                  importDryRun: args.import_dry_run,
                  protocol: args.protocol,
                });
                progressCount++;
                await progress.report(progressCount, totalSteps, `Validated ${profile.id} (${report.status})`);
                return {
                  router: profile.id,
                  valid: report.valid,
                  status: report.status,
                  detected_format: report.detectedFormat,
                  errors: report.highlight.issues,
                  safe_mode_estimate: report.safeModeEstimate,
                  ...(report.importDryRun ? { import_dry_run: report.importDryRun } : {}),
                  ...(report.reason ? { error: report.reason } : {}),
                };
              } catch (err) {
                progressCount++;
                await progress.report(progressCount, totalSteps, `Validation error on ${profile.id}`);
                return {
                  router: profile.id,
                  valid: false,
                  status: "unknown" as const,
                  detected_format: "inline" as const,
                  errors: [],
                  error: err instanceof Error ? err.message : String(err),
                };
              }
            })
          );
          validationResults.push(...checks);

          const allValid = validationResults.every((v) => v.valid && v.status === "valid");
          if (args.dry_run) {
            return buildSingleResult({
              title: `Fleet Dry-Run Validation (${validationResults.filter((v) => v.valid).length}/${validationResults.length} valid)`,
              router: "fleet",
              protocol: "gateway",
              data: {
                dry_run: true,
                validation_passed: allValid,
                total: validationResults.length,
                validation: validationResults,
              },
              responseFormat: args.response_format,
            });
          }

          if (!allValid) {
            const failedList = validationResults
              .filter((v) => !v.valid || v.status !== "valid")
              .map(
                (v) =>
                  `${v.router} [${v.status}]: ${v.error ?? JSON.stringify(v.errors)}`
              )
              .join("; ");
            return toolErrorResult(
              `Pre-flight validation failed — aborted fleet execution with ZERO routers modified. Details: ${failedList}`
            );
          }
        }

        // Phase 1.5: Optional pre-change snapshots (fails closed if any snapshot is truncated or incomplete)
        const preSnapshots: Record<string, string> = {};
        if (args.snapshot_before) {
          await progress.report(progressCount, totalSteps, "Capturing pre-change config snapshots...");
          const snapResults = await Promise.all(
            plan.map(async ({ profile }) => {
              const exported = await exportFullRouterConfig(manager, {
                routerId: profile.id,
                protocol: args.protocol,
              });
              const meta = manager.snapshotStore.saveSnapshot({
                routerId: profile.id,
                rsc: exported.rsc,
                label: "pre-fleet-execute",
                truncated: exported.truncated,
                incomplete: exported.incomplete,
                menuErrors: exported.menuErrors,
              });
              progressCount++;
              await progress.report(progressCount, totalSteps, `Snapshotted ${profile.id}`);
              return {
                id: profile.id,
                snapshotId: meta.id,
                truncated: exported.truncated,
                incomplete: exported.incomplete,
                menuErrors: exported.menuErrors,
              };
            })
          );
          for (const s of snapResults) {
            preSnapshots[s.id] = s.snapshotId;
          }
          const badSnapshots = snapResults.filter((s) => s.truncated || s.incomplete);
          if (badSnapshots.length > 0) {
            const details = badSnapshots
              .map((s) => {
                const reasons: string[] = [];
                if (s.truncated) reasons.push("truncated");
                if (s.menuErrors.length > 0) reasons.push(s.menuErrors.join(", "));
                if (reasons.length === 0) reasons.push("empty/incomplete");
                return `${s.id} (snapshot ${s.snapshotId}: ${reasons.join("; ")})`;
              })
              .join("; ");
            return toolErrorResult(
              `Pre-change snapshot verification failed (incomplete or truncated export) — aborted fleet execution with ZERO routers modified. Details: ${details}`
            );
          }
        }

        // Phase 2: Execute per target router (parallel across routers, serialized per router)
        const runSingleTarget = async (item: {
          profile: ReturnType<typeof manager.registry.resolve>;
          script: string;
          finalScript: string;
        }): Promise<Record<string, unknown>> => {
          const { profile, script } = item;
          const startedAt = Date.now();
          return manager.withRouterLock(profile.id, async () => {
            await manager.auditLogger.ensureRouterAuditLogging(manager, profile.id);
            let status: "ok" | "error" = "ok";
            let commitStatus: SafeModeCommitStatus = args.safe_mode ? "unknown" : "not_applicable";
            let errorText: string | undefined;
            try {
              const execRes = await executeScriptWithManagedSafeMode(manager, {
                routerId: profile.id,
                script,
                safeMode: args.safe_mode,
                asString: args.as_string,
                verifyAfter: args.verify_after,
                verifyPing: args.verify_ping,
                protocol: args.protocol,
                timeoutMs: 65000,
              });
              commitStatus = execRes.commitStatus;

              if (!execRes.ok) {
                status = "error";
                errorText = execRes.error ?? "Execution failed";
                progressCount++;
                await progress.report(progressCount, totalSteps, `Failed on ${profile.id} (${commitStatus})`);
                return {
                  router: profile.id,
                  protocol: execRes.protocol,
                  status: "error",
                  commit_status: commitStatus,
                  durationMs: Date.now() - startedAt,
                  safe_mode: args.safe_mode,
                  safe_mode_estimate: execRes.safeModeEstimate,
                  ...(preSnapshots[profile.id] ? { pre_snapshot_id: preSnapshots[profile.id] } : {}),
                  ...(execRes.output !== undefined ? { output: execRes.output } : {}),
                  error: errorText,
                };
              }

              progressCount++;
              await progress.report(progressCount, totalSteps, `Applied on ${profile.id}`);

              return {
                router: profile.id,
                protocol: execRes.protocol,
                status: "ok",
                commit_status: commitStatus,
                durationMs: Date.now() - startedAt,
                safe_mode: args.safe_mode,
                safe_mode_estimate: execRes.safeModeEstimate,
                ...(preSnapshots[profile.id] ? { pre_snapshot_id: preSnapshots[profile.id] } : {}),
                ...(execRes.verification ? { verification: execRes.verification } : {}),
                output: execRes.output,
              };
            } catch (err) {
              status = "error";
              errorText = err instanceof Error ? err.message : String(err);
              progressCount++;
              await progress.report(progressCount, totalSteps, `Failed on ${profile.id}`);
              return {
                router: profile.id,
                status: "error",
                commit_status: commitStatus,
                durationMs: Date.now() - startedAt,
                safe_mode: args.safe_mode,
                ...(preSnapshots[profile.id] ? { pre_snapshot_id: preSnapshots[profile.id] } : {}),
                error: errorText,
              };
            } finally {
              const entry = manager.auditLogger.record({
                ts: new Date().toISOString(),
                router: profile.id,
                protocol: args.protocol,
                tool: "mikrotik_fleet_execute",
                action: `fleet_execute:${args.execution_mode}`,
                target: args.safe_mode ? `safe_mode:${commitStatus}` : "inline",
                mutating: true,
                status,
                durationMs: Date.now() - startedAt,
                args: { router: profile.id, script, safe_mode: args.safe_mode },
                ...(errorText ? { error: errorText } : {}),
              });
              await manager.auditLogger.emitRouterMarker(manager, {
                routerId: profile.id,
                tool: entry.tool,
                action: entry.action,
                target: entry.target,
                status,
                error: entry.error,
              });
            }
          });
        };

        const executionResults: Record<string, unknown>[] = [];
        let remainingPlan = plan;
        let canaryAborted = false;

        let canaryOutcome: Record<string, unknown> | undefined;

        // Canary Phase (optional): execute & verify canary_router first
        if (args.canary_router) {
          const canaryItem = plan.find((p) => p.profile.id === args.canary_router)!;
          remainingPlan = plan.filter((p) => p.profile.id !== args.canary_router);
          await progress.report(progressCount, totalSteps, `Canary: executing on ${canaryItem.profile.id}...`);
          const canaryRes = await runSingleTarget(canaryItem);
          canaryRes.canary = true;
          canaryOutcome = {
            router: args.canary_router,
            status: canaryRes.status,
            commit_status: canaryRes.commit_status ?? (args.safe_mode ? "unknown" : "not_applicable"),
            ...(canaryRes.error ? { error: canaryRes.error } : {}),
          };
          executionResults.push(canaryRes);
          if (canaryRes.status !== "ok") {
            canaryAborted = true;
            for (const item of remainingPlan) {
              executionResults.push({
                router: item.profile.id,
                status: "skipped",
                commit_status: "not_applicable",
                reason: `Skipped because canary_router '${args.canary_router}' failed (canary commit_status=${String(canaryOutcome.commit_status)})`,
              });
            }
          }
        }

        if (!canaryAborted && remainingPlan.length > 0) {
          if (args.execution_mode === "parallel") {
            const settled = await Promise.all(
              remainingPlan.map((item) => runSingleTarget(item))
            );
            executionResults.push(...settled);
          } else {
            let stopped = false;
            for (const item of remainingPlan) {
              if (stopped) {
                executionResults.push({
                  router: item.profile.id,
                  status: "skipped",
                  reason: "Skipped due to stop_on_error after prior router failure",
                });
                continue;
              }
              const res = await runSingleTarget(item);
              executionResults.push(res);
              if (args.stop_on_error && res.status === "error") {
                stopped = true;
              }
            }
          }
        }

        const succeeded = executionResults.filter((r) => r.status === "ok").length;
        const failed = executionResults.filter((r) => r.status === "error").length;
        const skipped = executionResults.filter((r) => r.status === "skipped").length;

        return buildSingleResult({
          title: `Fleet Execution (${succeeded}/${plan.length} succeeded${failed ? `, ${failed} failed` : ""}${skipped ? `, ${skipped} skipped` : ""}${canaryAborted ? " — canary aborted" : ""})`,
          router: "fleet",
          protocol: "gateway",
          data: {
            execution_mode: args.execution_mode,
            safe_mode: args.safe_mode,
            validated_before_run: args.validate_first,
            ...(args.canary_router
              ? {
                  canary_router: args.canary_router,
                  canary_aborted: canaryAborted,
                  ...(canaryOutcome ? { canary_outcome: canaryOutcome } : {}),
                }
              : {}),
            ...(args.snapshot_before ? { pre_snapshots: preSnapshots } : {}),
            total: plan.length,
            succeeded,
            failed,
            skipped,
            results: executionResults,
          },
          responseFormat: args.response_format,
        });
      })
  );
}
