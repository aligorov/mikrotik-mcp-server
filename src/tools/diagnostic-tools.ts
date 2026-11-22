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
        .describe("Maximum capture duration in seconds before cancelling (default 5)"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_monitor_traffic",
    {
      title: "Real-Time Interface Traffic Monitor (Binary API)",
      description: `Capture live per-second RX/TX bps and pps statistics via Binary API /interface/monitor-traffic with automatic /cancel after 'samples' or 'duration_sec'. Requires Binary API (8728/8729) enabled.`,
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
        const res = await manager.streamBinary(resolveRouterParam(args), {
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
      description: `Inspect live top traffic flows on an interface using /tool/torch over RouterOS Binary API, automatically sending /cancel after duration_sec or max_items.`,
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
        ])
        .describe("Diagnostic operation"),
      target: z
        .string()
        .optional()
        .describe("Hostname (dns_lookup), interface (ip_scan/mac_scan/cable_test), CIDR/range, or netwatch .id"),
      params: AnyParamsRecordSchema.describe(
        "Additional tool-specific parameters (e.g. server for dns_lookup, address-range for ip_scan, host/type for netwatch_add)"
      ),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_diagnostics",
    {
      title: "Network Discovery & Diagnostics",
      description: `Run RouterOS diagnostics: LLDP/CDP/MNDP neighbor discovery (/ip/neighbor), Netwatch probes (/tool/netwatch), DNS lookup, IP/MAC scan, and Ethernet cable-test.`,
      inputSchema: DiagnosticsSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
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
        }
      })
  );
}
