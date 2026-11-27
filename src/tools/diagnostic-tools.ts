import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  AnyParamsRecordSchema,
  PaginationShape,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  resolveRouterParam,
  buildPaginatedResult,
  buildSingleResult,
  createProgressReporter,
  runToolSafely,
} from "./helpers.js";

export function registerDiagnosticTools(
  server: McpServer,
  manager: RouterManager
): void {
  const PingSchema = z
    .object({
      ...RouterParamShape,
      address: z
        .string()
        .min(1)
        .describe("Destination IPv4/IPv6 address or hostname to ping"),
      count: z
        .number()
        .int()
        .min(1)
        .max(30)
        .default(4)
        .describe("Number of ICMP echo requests (1-30, default 4)"),
      interval: z
        .string()
        .optional()
        .describe("Interval between pings (e.g. '200ms', '1s')"),
      size: z.number().int().min(28).max(65500).optional(),
      src_address: z.string().optional(),
      interface: z.string().optional(),
      routing_table: z.string().optional(),
      vrf: z.string().optional(),
      do_not_fragment: z.boolean().optional(),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_ping",
    {
      title: "Run Ping from MikroTik Router",
      description: `Execute /ping directly from a MikroTik router toward a target IP/hostname with optional source address, interface, VRF/routing-table, packet size, and DF flag.`,
      inputSchema: PingSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const params: Record<string, unknown> = {
          address: args.address,
          count: args.count,
        };
        if (args.interval) params.interval = args.interval;
        if (args.size !== undefined) params.size = args.size;
        if (args.src_address) params["src-address"] = args.src_address;
        if (args.interface) params.interface = args.interface;
        if (args.routing_table) params["routing-table"] = args.routing_table;
        if (args.vrf) params.vrf = args.vrf;
        if (args.do_not_fragment) params["do-not-fragment"] = "";

        const estimatedMs = Math.max(15000, args.count * 2000);
        const profile = manager.registry.resolve(resolveRouterParam(args));
        // Avoid RouterOS REST 60s hard ceiling on long pings when Binary API is available
        const effectiveProto =
          args.protocol === "auto" && estimatedMs > 55000 && profile.api.enabled
            ? "api"
            : args.protocol;

        const res = await manager.runCommand({
          routerId: resolveRouterParam(args),
          commandPath: "ping",
          params,
          protocol: effectiveProto,
          timeoutMs: estimatedMs,
        });

        const rows = Array.isArray(res.data)
          ? (res.data as Record<string, unknown>[])
          : [res.data as Record<string, unknown>];

        return buildPaginatedResult({
          title: `Ping ${args.address}`,
          router: res.routerId,
          protocol: res.protocol,
          menu: "ping",
          allItems: rows,
          limit: 50,
          offset: 0,
          responseFormat: args.response_format,
        });
      })
  );

  const TracerouteSchema = z
    .object({
      ...RouterParamShape,
      address: z.string().min(1).describe("Target IP or hostname"),
      count: z.number().int().min(1).max(10).default(3),
      max_hops: z.number().int().min(1).max(64).default(30),
      src_address: z.string().optional(),
      interface: z.string().optional(),
      routing_table: z.string().optional(),
      vrf: z.string().optional(),
      use_dns: z.boolean().default(false),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_traceroute",
    {
      title: "Run Traceroute from MikroTik Router",
      description: `Execute /tool/traceroute from a MikroTik router toward a destination address.`,
      inputSchema: TracerouteSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const params: Record<string, unknown> = {
          address: args.address,
          count: args.count,
          "max-hops": args.max_hops,
          "use-dns": args.use_dns ? "yes" : "no",
        };
        if (args.src_address) params["src-address"] = args.src_address;
        if (args.interface) params.interface = args.interface;
        if (args.routing_table) params["routing-table"] = args.routing_table;
        if (args.vrf) params.vrf = args.vrf;

        const profile = manager.registry.resolve(resolveRouterParam(args));
        // Prefer Binary API for multi-round or deep traceroutes that may approach REST's 60s cap
        const effectiveProto =
          args.protocol === "auto" &&
          args.count * args.max_hops > 90 &&
          profile.api.enabled
            ? "api"
            : args.protocol;

        const res = await manager.runCommand({
          routerId: resolveRouterParam(args),
          commandPath: "tool/traceroute",
          params,
          protocol: effectiveProto,
          timeoutMs: 55000,
        });

        const rows = Array.isArray(res.data)
          ? (res.data as Record<string, unknown>[])
          : [res.data as Record<string, unknown>];

        return buildPaginatedResult({
          title: `Traceroute ${args.address}`,
          router: res.routerId,
          protocol: res.protocol,
          menu: "tool/traceroute",
          allItems: rows,
          limit: 64,
          offset: 0,
          responseFormat: args.response_format,
        });
      })
  );

  const MonitorTrafficSchema = z
    .object({
      ...RouterParamShape,
      interface: z
        .string()
        .min(1)
        .describe("Comma-separated interface name(s), e.g. 'ether1' or 'ether1,bridge'"),
      samples: z
        .number()
        .int()
        .min(1)
        .max(20)
        .default(3)
        .describe("Number of 1-second traffic samples to capture before sending /cancel (default 3, max 20)"),
      duration_sec: z
        .number()
        .int()
        .min(1)
        .max(25)
        .default(5)
        .describe("Maximum capture duration in seconds before cancelling (default 5; Binary API only)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_monitor_traffic",
    {
      title: "Real-Time Interface Traffic Monitor (REST once / Binary API Stream)",
      description: `Capture live RX/TX bps and pps statistics via /interface/monitor-traffic.

- On Binary API (8728/8729): streams 'samples' per-second snapshots up to 'duration_sec' before sending /cancel.
- On REST API (80/443): executes a single /interface/monitor-traffic once=true sample.`,
      inputSchema: MonitorTrafficSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetRouter = resolveRouterParam(args);
        const profile = manager.registry.resolve(targetRouter);
        const proto = manager.resolveProtocol(profile, args.protocol);

        if (proto === "rest") {
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: "interface/monitor-traffic",
            params: { interface: args.interface, once: "" },
            protocol: "rest",
            timeoutMs: 15000,
          });
          const items = Array.isArray(res.data)
            ? (res.data as Record<string, unknown>[])
            : res.data && typeof res.data === "object"
              ? [res.data as Record<string, unknown>]
              : [];
          return buildPaginatedResult({
            title: `Live Traffic Monitor Once (${args.interface})`,
            router: profile.id,
            protocol: "rest",
            menu: "interface/monitor-traffic",
            allItems: items,
            limit: args.samples,
            offset: 0,
            responseFormat: args.response_format,
          });
        }

        const res = await manager.streamBinary(profile.id, {
          command: "/interface/monitor-traffic",
          params: { interface: args.interface },
          durationMs: args.duration_sec * 1000,
          maxItems: args.samples,
        });

        return buildPaginatedResult({
          title: `Live Traffic Monitor (${args.interface})`,
          router: res.routerId,
          protocol: "api",
          menu: "interface/monitor-traffic",
          allItems: res.items,
          limit: args.samples,
          offset: 0,
          responseFormat: args.response_format,
        });
      })
  );

  const TorchSchema = z
    .object({
      ...RouterParamShape,
      interface: z
        .string()
        .min(1)
        .describe("Interface to inspect with Torch (e.g. 'ether1', 'bridge')"),
      duration_sec: z
        .number()
        .int()
        .min(1)
        .max(15)
        .default(3)
        .describe("Capture duration in seconds before sending /cancel (1-15, default 3)"),
      max_items: z
        .number()
        .int()
        .min(1)
        .max(200)
        .default(50)
        .describe("Maximum flow records to collect (default 50, max 200)"),
      src_address: z.string().optional(),
      dst_address: z.string().optional(),
      protocol_filter: z.string().optional().describe("e.g. 'tcp', 'udp', 'icmp'"),
      port: z.string().optional(),
      ip_protocol: z.string().optional(),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_torch",
    {
      title: "Run Real-Time Torch Flow Inspector (Binary API)",
      description: `Inspect live top traffic flows on an interface using /tool/torch over RouterOS Binary API, automatically sending /cancel after duration_sec or max_items.

WARNING: While /tool/torch is running, RouterOS temporarily disables IPv4 FastTrack packet processing for inspected traffic, which shifts packets to the CPU and can increase CPU utilization on high-throughput links.`,
      inputSchema: TorchSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const params: Record<string, string | number | boolean | undefined> = {
          interface: args.interface,
          "src-address": args.src_address ?? "0.0.0.0/0",
          "dst-address": args.dst_address ?? "0.0.0.0/0",
        };
        if (args.port) params.port = args.port;
        if (args.protocol_filter) params.protocol = args.protocol_filter;
        if (args.ip_protocol) params["ip-protocol"] = args.ip_protocol;

        const res = await manager.streamBinary(resolveRouterParam(args), {
          command: "/tool/torch",
          params,
          durationMs: args.duration_sec * 1000,
          maxItems: args.max_items,
        });

        return buildPaginatedResult({
          title: `Torch Capture (${args.interface})`,
          router: res.routerId,
          protocol: "api",
          menu: "tool/torch",
          allItems: res.items,
          limit: args.max_items,
          offset: 0,
          responseFormat: args.response_format,
        });
      })
  );

  const DiagnosticsSchema = z
    .object({
      ...RouterParamShape,
      tool: z
        .enum([
          "neighbors",
          "netwatch_list",
          "netwatch_add",
          "netwatch_set",
          "netwatch_remove",
          "netwatch_enable",
          "netwatch_disable",
          "dns_lookup",
          "ip_scan",
          "mac_scan",
          "cable_test",
          "sfp_ddm",
          "poe_status",
          "poe_set",
          "cpu_profile",
          "top_connections",
          "switch_info",
          "stp_status",
          "lacp_status",
        ])
        .describe("Diagnostic operation"),
      target: z
        .string()
        .optional()
        .describe("Hostname (dns_lookup), interface (ip_scan/mac_scan/cable_test/sfp_ddm/poe_*), bridge name (stp_status), bonding interface (lacp_status), CIDR/range, or netwatch .id"),
      params: AnyParamsRecordSchema.describe(
        "Additional tool-specific parameters (e.g. server for dns_lookup, address-range for ip_scan, duration_sec for cpu_profile, top_n/family for top_connections, poe-out for poe_set)"
      ),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_diagnostics",
    {
      title: "Network, Hardware & Performance Diagnostics",
      description: `Run RouterOS diagnostics: LLDP/CDP/MNDP neighbor discovery (/ip/neighbor), Netwatch probes (/tool/netwatch), DNS lookup, IP/MAC scan, Ethernet cable-test, SFP optical DDM & link telemetry ('sfp_ddm'), PoE-out monitoring & control ('poe_status', 'poe_set'), real-time CPU profiler ('cpu_profile' via Binary API /tool/profile), aggregated top firewall connections ('top_connections'), switch/L3HW offloading info ('switch_info'), bridge STP root & port roles ('stp_status'), and LACP bonding partner status ('lacp_status').`,
      inputSchema: DiagnosticsSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        switch (args.tool) {
          case "neighbors": {
            const res = await manager.queryMenu({
              routerId: resolveRouterParam(args),
              menuPath: "ip/neighbor",
              protocol: args.protocol,
            });
            return buildPaginatedResult({
              title: "Discovered Neighbors (MNDP/LLDP/CDP)",
              router: res.routerId,
              protocol: res.protocol,
              menu: "ip/neighbor",
              allItems: res.items,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_list": {
            const res = await manager.queryMenu({
              routerId: resolveRouterParam(args),
              menuPath: "tool/netwatch",
              protocol: args.protocol,
            });
            return buildPaginatedResult({
              title: "Netwatch Probes",
              router: res.routerId,
              protocol: res.protocol,
              menu: "tool/netwatch",
              allItems: res.items,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_add": {
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/netwatch/add",
              params: {
                ...(args.target ? { host: args.target } : {}),
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: "Added Netwatch Probe",
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_set": {
            if (!args.target) throw new Error("'target' (.id) is required for netwatch_set.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/netwatch/set",
              params: {
                numbers: args.target,
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Updated Netwatch Probe ${args.target}`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_remove": {
            if (!args.target) throw new Error("'target' (.id) is required for netwatch_remove.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/netwatch/remove",
              params: { numbers: args.target },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Removed Netwatch Probe ${args.target}`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_enable": {
            if (!args.target) throw new Error("'target' (.id) is required for netwatch_enable.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/netwatch/enable",
              params: { numbers: args.target },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Enabled Netwatch Probe ${args.target}`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "netwatch_disable": {
            if (!args.target) throw new Error("'target' (.id) is required for netwatch_disable.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/netwatch/disable",
              params: { numbers: args.target },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Disabled Netwatch Probe ${args.target}`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "dns_lookup": {
            if (!args.target) throw new Error("'target' (hostname) is required for dns_lookup.");
            const host = args.target.trim();
            if (!/^[a-zA-Z0-9._-]+$/.test(host)) {
              throw new Error(
                `Invalid hostname '${host}': only [a-zA-Z0-9._-] characters are permitted.`
              );
            }
            const rawServer =
              args.params?.server !== undefined
                ? String(args.params.server).trim()
                : undefined;
            if (rawServer && !/^[a-zA-Z0-9.:_-]+$/.test(rawServer)) {
              throw new Error(`Invalid DNS server parameter '${rawServer}'.`);
            }
            // RouterOS 7 resolves names cleanly via built-in [:resolve] inside /execute as-string
            const resolveExpr = rawServer
              ? `:put [:resolve "${host}" server=${rawServer}]`
              : `:put [:resolve "${host}"]`;
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "execute",
              params: {
                script: resolveExpr,
                "as-string": "",
              },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `DNS Lookup: ${host}`,
              router: res.routerId,
              protocol: res.protocol,
              data: {
                query: host,
                ...(rawServer ? { server: rawServer } : {}),
                result: res.data,
              },
              responseFormat: args.response_format,
            });
          }
          case "ip_scan": {
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/ip-scan",
              params: {
                duration: "3s",
                ...(args.target ? { interface: args.target } : {}),
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
              timeoutMs: 25000,
            });
            const rows = Array.isArray(res.data)
              ? (res.data as Record<string, unknown>[])
              : [res.data as Record<string, unknown>];
            return buildPaginatedResult({
              title: "IP Scan Results",
              router: res.routerId,
              protocol: res.protocol,
              menu: "tool/ip-scan",
              allItems: rows,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "mac_scan": {
            if (!args.target) throw new Error("'target' (interface) is required for mac_scan.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "tool/mac-scan",
              params: {
                interface: args.target,
                duration: "3s",
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
              timeoutMs: 25000,
            });
            const rows = Array.isArray(res.data)
              ? (res.data as Record<string, unknown>[])
              : [res.data as Record<string, unknown>];
            return buildPaginatedResult({
              title: `MAC Scan (${args.target})`,
              router: res.routerId,
              protocol: res.protocol,
              menu: "tool/mac-scan",
              allItems: rows,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "cable_test": {
            if (!args.target) throw new Error("'target' (ethernet interface) is required for cable_test.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "interface/ethernet/cable-test",
              params: {
                numbers: args.target,
                once: "",
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Cable Test (${args.target})`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "sfp_ddm": {
            const routerId = resolveRouterParam(args);
            let numbers = args.target?.trim();
            if (!numbers) {
              const ethRes = await manager.queryMenu({
                routerId,
                menuPath: "interface/ethernet",
                proplist: [".id", "name", "disabled"],
                protocol: args.protocol,
              });
              numbers = ethRes.items
                .filter((i) => String(i.disabled ?? "false") !== "true")
                .map((i) => String(i.name ?? i[".id"] ?? ""))
                .filter(Boolean)
                .join(",");
            }
            if (!numbers) {
              throw new Error("No active Ethernet/SFP interfaces found to monitor.");
            }
            const res = await manager.runCommand({
              routerId,
              commandPath: "interface/ethernet/monitor",
              params: { numbers, once: "" },
              protocol: args.protocol,
            });
            const rows = Array.isArray(res.data)
              ? (res.data as Record<string, unknown>[])
              : [res.data as Record<string, unknown>];
            const warnings: string[] = [];
            for (const row of rows) {
              const ifName = String(row.name ?? "port");
              const temp = Number(row["sfp-temperature"]);
              if (Number.isFinite(temp) && temp >= 70) {
                warnings.push(`${ifName}: High SFP temperature (${temp}°C)`);
              }
              const rxPower = Number(row["sfp-rx-power"]);
              if (Number.isFinite(rxPower) && rxPower < -20) {
                warnings.push(`${ifName}: Weak SFP Rx optical power (${rxPower} dBm)`);
              }
              if (String(row["sfp-rx-loss"] ?? "") === "true") {
                warnings.push(`${ifName}: SFP Rx Loss of Signal (LOS)`);
              }
            }
            return buildSingleResult({
              title: `Ethernet & SFP DDM Telemetry (${args.target ?? "all active"})`,
              router: res.routerId,
              protocol: res.protocol,
              data: {
                interfaces: rows,
                ...(warnings.length > 0 ? { warnings } : {}),
              },
              responseFormat: args.response_format,
            });
          }
          case "poe_status": {
            const routerId = resolveRouterParam(args);
            const poeList = await manager.queryMenu({
              routerId,
              menuPath: "interface/ethernet/poe",
              protocol: args.protocol,
            });
            const targetNames =
              args.target?.trim() ||
              poeList.items
                .map((i) => String(i.name ?? i[".id"] ?? ""))
                .filter(Boolean)
                .join(",");
            let liveMonitor: unknown = [];
            if (targetNames) {
              try {
                const mon = await manager.runCommand({
                  routerId: poeList.routerId,
                  commandPath: "interface/ethernet/poe/monitor",
                  params: { numbers: targetNames, once: "" },
                  protocol: poeList.protocol,
                });
                liveMonitor = mon.data;
              } catch {
                liveMonitor = { unavailable: "PoE monitor not supported on this board" };
              }
            }
            return buildSingleResult({
              title: `PoE-Out Status (${args.target ?? "all"})`,
              router: poeList.routerId,
              protocol: poeList.protocol,
              data: {
                config: poeList.items,
                live_monitor: liveMonitor,
              },
              responseFormat: args.response_format,
            });
          }
          case "poe_set": {
            if (!args.target) throw new Error("'target' (ethernet interface) is required for poe_set.");
            const res = await manager.runCommand({
              routerId: resolveRouterParam(args),
              commandPath: "interface/ethernet/poe/set",
              params: {
                numbers: args.target,
                ...(args.params ?? {}),
              },
              protocol: args.protocol,
            });
            return buildSingleResult({
              title: `Updated PoE Settings (${args.target})`,
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "cpu_profile": {
            const durationSec = Math.max(
              1,
              Math.min(10, Number(args.params?.duration_sec ?? 3))
            );
            await progress.report(0, durationSec, `Profiling CPU for ${durationSec}s...`);
            const streamParams: Record<string, string | number | boolean | undefined> = {};
            if (args.params?.cpu !== undefined) {
              streamParams.cpu = String(args.params.cpu);
            }
            const res = await manager.streamBinary(resolveRouterParam(args), {
              command: "/tool/profile",
              params: streamParams,
              durationMs: durationSec * 1000,
              maxItems: 400,
            });
            await progress.report(durationSec, durationSec, "Aggregating CPU profile...");

            const byProcess = new Map<
              string,
              { samples: number; sumUsage: number; maxUsage: number }
            >();
            for (const row of res.items) {
              const proc = String(row.name ?? "unknown");
              const usage = Number.parseFloat(String(row.usage ?? "0").replace("%", ""));
              if (!Number.isFinite(usage)) continue;
              const prev = byProcess.get(proc) ?? { samples: 0, sumUsage: 0, maxUsage: 0 };
              prev.samples++;
              prev.sumUsage += usage;
              if (usage > prev.maxUsage) prev.maxUsage = usage;
              byProcess.set(proc, prev);
            }

            const ranked = Array.from(byProcess.entries())
              .map(([name, stat]) => ({
                name,
                avg_cpu_pct: Number((stat.sumUsage / stat.samples).toFixed(2)),
                max_cpu_pct: Number(stat.maxUsage.toFixed(2)),
                samples: stat.samples,
              }))
              .sort((a, b) => b.avg_cpu_pct - a.avg_cpu_pct);

            return buildSingleResult({
              title: `CPU Profiler (${durationSec}s, ${res.items.length} samples)`,
              router: res.routerId,
              protocol: "api",
              data: {
                duration_sec: durationSec,
                total_samples: res.items.length,
                top_consumers: ranked.slice(0, 25),
              },
              responseFormat: args.response_format,
            });
          }
          case "top_connections": {
            const family =
              String(args.params?.family ?? "ip").toLowerCase() === "ipv6"
                ? "ipv6"
                : "ip";
            const topN = Math.max(
              5,
              Math.min(50, Number(args.params?.top_n ?? 15))
            );
            const res = await manager.queryMenu({
              routerId: resolveRouterParam(args),
              menuPath: `${family}/firewall/connection`,
              proplist: [
                "protocol",
                "src-address",
                "dst-address",
                "orig-bytes",
                "repl-bytes",
                "orig-packets",
                "repl-packets",
                "connection-mark",
                "fasttrack",
              ],
              protocol: args.protocol,
            });

            const stripPort = (addr: string): string => {
              if (!addr) return "unknown";
              if (addr.startsWith("[")) {
                const close = addr.indexOf("]");
                return close > 0 ? addr.slice(1, close) : addr;
              }
              const parts = addr.split(":");
              return parts.length === 2 ? parts[0] : addr;
            };
            const extractPort = (addr: string): string => {
              if (!addr) return "-";
              if (addr.startsWith("[")) {
                const close = addr.indexOf("]:");
                return close > 0 ? addr.slice(close + 2) : "-";
              }
              const parts = addr.split(":");
              return parts.length === 2 ? parts[1] : "-";
            };

            const bySrc = new Map<string, { connections: number; bytes: number }>();
            const byService = new Map<string, { connections: number; bytes: number }>();
            const flows: Array<{
              protocol: string;
              src: string;
              dst: string;
              total_bytes: number;
              fasttrack: boolean;
            }> = [];

            let totalBytes = 0;
            let fasttrackCount = 0;

            for (const c of res.items) {
              const proto = String(c.protocol ?? "unknown");
              const srcRaw = String(c["src-address"] ?? "");
              const dstRaw = String(c["dst-address"] ?? "");
              const ob = Number(c["orig-bytes"] ?? 0);
              const rb = Number(c["repl-bytes"] ?? 0);
              const bytes = (Number.isFinite(ob) ? ob : 0) + (Number.isFinite(rb) ? rb : 0);
              const ft = String(c.fasttrack ?? "false") === "true";
              totalBytes += bytes;
              if (ft) fasttrackCount++;

              const srcIp = stripPort(srcRaw);
              const sEntry = bySrc.get(srcIp) ?? { connections: 0, bytes: 0 };
              sEntry.connections++;
              sEntry.bytes += bytes;
              bySrc.set(srcIp, sEntry);

              const dstPort = extractPort(dstRaw);
              const svcKey = `${proto}/${dstPort}`;
              const svcEntry = byService.get(svcKey) ?? { connections: 0, bytes: 0 };
              svcEntry.connections++;
              svcEntry.bytes += bytes;
              byService.set(svcKey, svcEntry);

              flows.push({
                protocol: proto,
                src: srcRaw,
                dst: dstRaw,
                total_bytes: bytes,
                fasttrack: ft,
              });
            }

            const topFlows = flows
              .sort((a, b) => b.total_bytes - a.total_bytes)
              .slice(0, topN);
            const topSourcesByBytes = Array.from(bySrc.entries())
              .map(([src_ip, stat]) => ({ src_ip, ...stat }))
              .sort((a, b) => b.bytes - a.bytes)
              .slice(0, topN);
            const topSourcesByCount = Array.from(bySrc.entries())
              .map(([src_ip, stat]) => ({ src_ip, ...stat }))
              .sort((a, b) => b.connections - a.connections)
              .slice(0, topN);
            const topServices = Array.from(byService.entries())
              .map(([service, stat]) => ({ service, ...stat }))
              .sort((a, b) => b.bytes - a.bytes)
              .slice(0, topN);

            return buildSingleResult({
              title: `Top Firewall Connections (${family.toUpperCase()}, ${res.items.length} active)`,
              router: res.routerId,
              protocol: res.protocol,
              data: {
                family,
                total_connections: res.items.length,
                fasttrack_connections: fasttrackCount,
                total_bytes: totalBytes,
                top_flows_by_bytes: topFlows,
                top_sources_by_bytes: topSourcesByBytes,
                top_sources_by_conn_count: topSourcesByCount,
                top_services: topServices,
              },
              responseFormat: args.response_format,
            });
          }
          case "switch_info": {
            const routerId = resolveRouterParam(args);
            const [chips, ports] = await Promise.all([
              manager.queryMenu({
                routerId,
                menuPath: "interface/ethernet/switch",
                protocol: args.protocol,
              }),
              manager.queryMenu({
                routerId,
                menuPath: "interface/ethernet/switch/port",
                proplist: [".id", "name", "switch", "l3-hw-offloading", "vlan-mode", "default-vlan-id"],
                protocol: args.protocol,
              }),
            ]);
            return buildSingleResult({
              title: "Switch Chips & L3HW Offloading",
              router: chips.routerId,
              protocol: chips.protocol,
              data: {
                switches: chips.items,
                ports: ports.items,
              },
              responseFormat: args.response_format,
            });
          }
          case "stp_status": {
            const routerId = resolveRouterParam(args);
            const [bridgesRes, portsRes] = await Promise.all([
              manager.queryMenu({
                routerId,
                menuPath: "interface/bridge",
                filterParams: args.target ? { name: args.target } : undefined,
                protocol: args.protocol,
                readOnly: true,
              }),
              manager.queryMenu({
                routerId,
                menuPath: "interface/bridge/port",
                filterParams: args.target ? { bridge: args.target } : undefined,
                protocol: args.protocol,
                readOnly: true,
              }),
            ]);

            const bridgeMonitors = await Promise.all(
              bridgesRes.items.map(async (b) => {
                const bridgeName = String(b.name ?? b[".id"] ?? "bridge");
                try {
                  const mon = await manager.runCommand({
                    routerId: bridgesRes.routerId,
                    commandPath: "interface/bridge/monitor",
                    params: { numbers: bridgeName, once: "" },
                    protocol: bridgesRes.protocol,
                    timeoutMs: 15000,
                  });
                  const row = Array.isArray(mon.data)
                    ? (mon.data[0] as Record<string, unknown> | undefined) ?? {}
                    : (mon.data as Record<string, unknown> | undefined) ?? {};
                  return { bridge: bridgeName, config: b, monitor: row };
                } catch (err) {
                  return {
                    bridge: bridgeName,
                    config: b,
                    monitor_error: err instanceof Error ? err.message : String(err),
                  };
                }
              })
            );

            const portIds = portsRes.items
              .map((p) => String(p.interface ?? p[".id"] ?? ""))
              .filter(Boolean);
            let portMonitorMap = new Map<string, Record<string, unknown>>();
            let portMonitorError: string | undefined;

            if (portIds.length > 0) {
              try {
                const pm = await manager.runCommand({
                  routerId: portsRes.routerId,
                  commandPath: "interface/bridge/port/monitor",
                  params: { numbers: portIds.join(","), once: "" },
                  protocol: bridgesRes.protocol,
                  timeoutMs: 15000,
                });
                const pmRows = Array.isArray(pm.data)
                  ? (pm.data as Record<string, unknown>[])
                  : pm.data && typeof pm.data === "object"
                    ? [pm.data as Record<string, unknown>]
                    : [];
                for (let idx = 0; idx < pmRows.length; idx++) {
                  const row = pmRows[idx];
                  const key = String(row.interface ?? row[".id"] ?? portIds[idx] ?? idx);
                  portMonitorMap.set(key, row);
                }
              } catch (err) {
                portMonitorError = err instanceof Error ? err.message : String(err);
              }
            }

            const portDetails = portsRes.items.map((p) => {
              const iface = String(p.interface ?? "");
              const mon = portMonitorMap.get(iface) ?? portMonitorMap.get(String(p[".id"] ?? ""));
              return {
                ...p,
                ...(mon ? { stp_monitor: mon } : {}),
              };
            });

            return buildSingleResult({
              title: `STP Bridge & Port Roles (${bridgesRes.items.length} bridge(s), ${portsRes.items.length} port(s))`,
              router: bridgesRes.routerId,
              protocol: bridgesRes.protocol,
              data: {
                bridges: bridgeMonitors,
                ports: portDetails,
                ...(portMonitorError ? { port_monitor_error: portMonitorError } : {}),
              },
              responseFormat: args.response_format,
            });
          }
          case "lacp_status": {
            const routerId = resolveRouterParam(args);
            const bondsRes = await manager.queryMenu({
              routerId,
              menuPath: "interface/bonding",
              filterParams: args.target ? { name: args.target } : undefined,
              protocol: args.protocol,
              readOnly: true,
            });

            const decodeLacpFlags = (rawFlags: unknown): Record<string, boolean> | undefined => {
              if (typeof rawFlags !== "string" || !rawFlags.trim()) return undefined;
              const s = rawFlags.toUpperCase();
              return {
                active: s.includes("A"),
                short_timeout: s.includes("T"),
                aggregatable: s.includes("G"),
                in_sync: s.includes("S"),
                collecting: s.includes("C"),
                distributing: s.includes("D"),
                defaulted: s.includes("F"),
                expired: s.includes("E"),
              };
            };

            const bondDetails = await Promise.all(
              bondsRes.items.map(async (bond) => {
                const bondName = String(bond.name ?? bond[".id"] ?? "bonding");
                try {
                  const mon = await manager.runCommand({
                    routerId: bondsRes.routerId,
                    commandPath: "interface/bonding/monitor-slaves",
                    params: { bond: bondName, once: "" },
                    protocol: bondsRes.protocol,
                    timeoutMs: 15000,
                  });
                  const rows = Array.isArray(mon.data)
                    ? (mon.data as Record<string, unknown>[])
                    : mon.data && typeof mon.data === "object"
                      ? [mon.data as Record<string, unknown>]
                      : [];
                  const slaves = rows.map((row) => ({
                    ...row,
                    ...(row["partner-flags"] || row.flags
                      ? { decoded_flags: decodeLacpFlags(row["partner-flags"] ?? row.flags) }
                      : {}),
                  }));
                  return {
                    bond: bondName,
                    mode: bond.mode,
                    running: bond.running,
                    lacp_rate: bond["lacp-rate"],
                    config: bond,
                    slaves,
                  };
                } catch (err) {
                  return {
                    bond: bondName,
                    mode: bond.mode,
                    running: bond.running,
                    config: bond,
                    monitor_error: err instanceof Error ? err.message : String(err),
                  };
                }
              })
            );

            return buildSingleResult({
              title: `LACP / Bonding Status (${bondDetails.length} bond(s))`,
              router: bondsRes.routerId,
              protocol: bondsRes.protocol,
              data: {
                bonds: bondDetails,
              },
              responseFormat: args.response_format,
            });
          }
        }
      })
  );
}
