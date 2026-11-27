import net from "node:net";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  AnyParamsRecordSchema,
  FilterRecordSchema,
  OrderByParamSchema,
  PaginationShape,
  ProplistParamSchema,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  resolveRouterParam,
  buildPaginatedResult,
  buildSingleResult,
  executeCrudAction,
  runToolSafely,
} from "./helpers.js";

interface ParsedCidr {
  family: 4 | 6;
  value: bigint;
  prefixLen: number;
}

function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let out = 0n;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

function ipv6ToBigInt(rawIp: string): bigint | null {
  const ip = rawIp.split("%")[0];
  if (!net.isIPv6(ip)) return null;
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const parsePart = (s: string): bigint[] =>
    s
      ? s.split(":").flatMap((g) => {
          if (g.includes(".")) {
            const v4 = ipv4ToBigInt(g);
            if (v4 === null) throw new Error("bad v4");
            return [(v4 >> 16n) & 0xffffn, v4 & 0xffffn];
          }
          return [BigInt(Number.parseInt(g, 16))];
        })
      : [];
  try {
    const left = parsePart(halves[0] ?? "");
    const right = halves.length === 2 ? parsePart(halves[1] ?? "") : [];
    const fill = halves.length === 2 ? Math.max(0, 8 - left.length - right.length) : 0;
    const groups = [...left, ...Array<bigint>(fill).fill(0n), ...right];
    if (groups.length !== 8) return null;
    let out = 0n;
    for (const g of groups) {
      if (g < 0n || g > 0xffffn) return null;
      out = (out << 16n) | g;
    }
    return out;
  } catch {
    return null;
  }
}

export function parseIpOrCidr(raw: string): ParsedCidr | null {
  const clean = raw.trim();
  const slashIdx = clean.indexOf("/");
  const addr = (slashIdx >= 0 ? clean.slice(0, slashIdx) : clean).trim();
  const ipFamily = net.isIP(addr);
  if (ipFamily !== 4 && ipFamily !== 6) return null;
  const maxBits = ipFamily === 4 ? 32 : 128;
  let prefixLen = maxBits;
  if (slashIdx >= 0) {
    const lenStr = clean.slice(slashIdx + 1).trim();
    if (!/^\d+$/.test(lenStr)) return null;
    prefixLen = Number.parseInt(lenStr, 10);
    if (prefixLen < 0 || prefixLen > maxBits) return null;
  }
  const value = ipFamily === 4 ? ipv4ToBigInt(addr) : ipv6ToBigInt(addr);
  if (value === null) return null;
  return { family: ipFamily, value, prefixLen };
}

function cidrMatchesQuery(
  routeDstRaw: string,
  query: ParsedCidr
): { matches: boolean; exact: boolean; isMoreSpecificSubroute: boolean; prefixLen: number } {
  const routeCidr = parseIpOrCidr(routeDstRaw);
  if (!routeCidr || routeCidr.family !== query.family) {
    return { matches: false, exact: false, isMoreSpecificSubroute: false, prefixLen: -1 };
  }
  const maxBits = query.family === 4 ? 32 : 128;
  const minPrefix = Math.min(routeCidr.prefixLen, query.prefixLen);
  const shift = BigInt(maxBits - minPrefix);
  const sameNetwork = (routeCidr.value >> shift) === (query.value >> shift);
  if (!sameNetwork) {
    return { matches: false, exact: false, isMoreSpecificSubroute: false, prefixLen: routeCidr.prefixLen };
  }
  const exact = routeCidr.prefixLen === query.prefixLen && routeCidr.value === query.value;
  // Query matches either a covering route (route prefix <= query prefix) or a sub-route inside query CIDR
  const isSubroute = routeCidr.prefixLen > query.prefixLen;
  return {
    matches: true,
    exact,
    isMoreSpecificSubroute: isSubroute,
    prefixLen: routeCidr.prefixLen,
  };
}

function isRosTrue(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

export interface RouteDiagnosticSummary {
  total_examined: number;
  matched_count: number;
  active_routes: Record<string, unknown>[];
  ecmp_groups: Array<{
    dst_address: string;
    routing_table: string;
    next_hop_count: number;
    immediate_gws: string[];
    gateways: string[];
  }>;
  filtered_routes: Record<string, unknown>[];
  unreachable_routes: Record<string, unknown>[];
  candidate_inactive_routes: Record<string, unknown>[];
  actual_next_hops: Array<{
    dst_address: string;
    routing_table: string;
    vrf_interface?: string;
    immediate_gw: string;
    gateway?: string;
    belongs_to?: string;
    distance?: unknown;
    ecmp: boolean;
  }>;
}

/**
 * Filter and classify `/routing/route` rows by prefix (CIDR / longest-prefix match),
 * routing table / VRF, active vs filtered vs unreachable state, and ECMP next hops.
 */
export function analyzeRoutingRoutes(
  rows: Record<string, unknown>[],
  opts: {
    prefix?: string;
    routingTable?: string;
    vrfInterface?: string;
    includeFiltered?: boolean;
    includeInactive?: boolean;
  }
): RouteDiagnosticSummary {
  const queryCidr = opts.prefix ? parseIpOrCidr(opts.prefix) : null;
  if (opts.prefix && !queryCidr) {
    throw new Error(`Invalid IP/CIDR prefix '${opts.prefix}'.`);
  }

  let matched = rows.filter((r) => {
    if (opts.routingTable) {
      const rt = String(r["routing-table"] ?? "");
      if (rt !== opts.routingTable && String(r["vrf-interface"] ?? "") !== opts.routingTable) {
        return false;
      }
    }
    if (opts.vrfInterface) {
      if (String(r["vrf-interface"] ?? "") !== opts.vrfInterface) {
        return false;
      }
    }
    if (queryCidr) {
      const dst = String(r["dst-address"] ?? "");
      return cidrMatchesQuery(dst, queryCidr).matches;
    }
    return true;
  });

  // Sort most-specific prefix first, then active first, then lowest distance
  matched = [...matched].sort((a, b) => {
    const ca = parseIpOrCidr(String(a["dst-address"] ?? ""));
    const cb = parseIpOrCidr(String(b["dst-address"] ?? ""));
    const pa = ca ? ca.prefixLen : -1;
    const pb = cb ? cb.prefixLen : -1;
    if (pb !== pa) return pb - pa;
    const aa = isRosTrue(a.active) ? 1 : 0;
    const ab = isRosTrue(b.active) ? 1 : 0;
    if (ab !== aa) return ab - aa;
    return Number(a.distance ?? 999) - Number(b.distance ?? 999);
  });

  const activeRoutes: Record<string, unknown>[] = [];
  const filteredRoutes: Record<string, unknown>[] = [];
  const unreachableRoutes: Record<string, unknown>[] = [];
  const candidateInactiveRoutes: Record<string, unknown>[] = [];

  for (const r of matched) {
    const active = isRosTrue(r.active);
    const filtered =
      isRosTrue(r.filtered) || String(r.contribution ?? "").toLowerCase() === "filtered";
    const unreachable =
      isRosTrue(r.unreachable) ||
      (!active &&
        !filtered &&
        !isRosTrue(r.disabled) &&
        !isRosTrue(r.blackhole) &&
        !r["immediate-gw"]);

    if (active) {
      activeRoutes.push(r);
    } else if (filtered) {
      if (opts.includeFiltered !== false) filteredRoutes.push(r);
    } else if (unreachable) {
      if (opts.includeInactive !== false) unreachableRoutes.push(r);
    } else if (opts.includeInactive !== false) {
      candidateInactiveRoutes.push(r);
    }
  }

  // Group ECMP active routes or routes whose immediate-gw lists multiple gateways
  const ecmpMap = new Map<
    string,
    { dst_address: string; routing_table: string; immediate_gws: Set<string>; gateways: Set<string>; rows: number }
  >();
  for (const r of activeRoutes) {
    const dst = String(r["dst-address"] ?? "");
    const rt = String(r["routing-table"] ?? "main");
    const key = `${rt}|${dst}`;
    const entry = ecmpMap.get(key) ?? {
      dst_address: dst,
      routing_table: rt,
      immediate_gws: new Set<string>(),
      gateways: new Set<string>(),
      rows: 0,
    };
    entry.rows++;
    const imm = String(r["immediate-gw"] ?? "").trim();
    if (imm) {
      for (const hop of imm.split(",").map((s) => s.trim()).filter(Boolean)) {
        entry.immediate_gws.add(hop);
      }
    }
    const gw = String(r.gateway ?? "").trim();
    if (gw) {
      for (const g of gw.split(",").map((s) => s.trim()).filter(Boolean)) {
        entry.gateways.add(g);
      }
    }
    ecmpMap.set(key, entry);
  }

  const ecmpKeys = new Set<string>();
  const ecmpGroups = Array.from(ecmpMap.entries())
    .filter(([, e]) => e.rows > 1 || e.immediate_gws.size > 1)
    .map(([key, e]) => {
      ecmpKeys.add(key);
      return {
        dst_address: e.dst_address,
        routing_table: e.routing_table,
        next_hop_count: Math.max(e.rows, e.immediate_gws.size),
        immediate_gws: Array.from(e.immediate_gws),
        gateways: Array.from(e.gateways),
      };
    });

  const actualNextHops = activeRoutes.map((r) => {
    const dst = String(r["dst-address"] ?? "");
    const rt = String(r["routing-table"] ?? "main");
    return {
      dst_address: dst,
      routing_table: rt,
      ...(r["vrf-interface"] ? { vrf_interface: String(r["vrf-interface"]) } : {}),
      immediate_gw: String(r["immediate-gw"] ?? ""),
      ...(r.gateway ? { gateway: String(r.gateway) } : {}),
      ...(r["belongs-to"] ? { belongs_to: String(r["belongs-to"]) } : {}),
      ...(r.distance !== undefined ? { distance: r.distance } : {}),
      ecmp: isRosTrue(r.ecmp) || ecmpKeys.has(`${rt}|${dst}`),
    };
  });

  return {
    total_examined: rows.length,
    matched_count: matched.length,
    active_routes: activeRoutes,
    ecmp_groups: ecmpGroups,
    filtered_routes: filteredRoutes,
    unreachable_routes: unreachableRoutes,
    candidate_inactive_routes: candidateInactiveRoutes,
    actual_next_hops: actualNextHops,
  };
}

export function registerNetworkTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ListInterfacesSchema = z
    .object({
      ...RouterParamShape,
      kind: z
        .enum([
          "all",
          "ethernet",
          "bridge",
          "vlan",
          "bonding",
          "veth",
          "wireguard",
          "vrrp",
          "lte",
          "pppoe-client",
          "list",
          "list-member",
        ])
        .default("all")
        .describe("Interface subtype to query"),
      stats: z
        .boolean()
        .default(false)
        .describe("Include packet/driver statistics where supported"),
      running_only: z
        .boolean()
        .optional()
        .describe("Filter only running=true interfaces"),
      type_filter: z
        .string()
        .optional()
        .describe("Filter by interface type (when kind='all'), e.g. 'ether', 'vlan', 'bridge'"),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_list_interfaces",
    {
      title: "List MikroTik Network Interfaces",
      description: `List interfaces and status across /interface or a specific subtype (ethernet, bridge, vlan, veth, wireguard, lte, pppoe-client, interface lists). Supports stats, running_only filter, .proplist, and ROS 7.24+ order_by.`,
      inputSchema: ListInterfacesSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const menuMap: Record<string, string> = {
          all: "interface",
          ethernet: "interface/ethernet",
          bridge: "interface/bridge",
          vlan: "interface/vlan",
          bonding: "interface/bonding",
          veth: "interface/veth",
          wireguard: "interface/wireguard",
          vrrp: "interface/vrrp",
          lte: "interface/lte",
          "pppoe-client": "interface/pppoe-client",
          list: "interface/list",
          "list-member": "interface/list/member",
        };
        const menuPath = menuMap[args.kind];
        const filterParams: Record<string, string | boolean | undefined> = {};
        if (args.running_only) filterParams.running = true;
        if (args.kind === "all" && args.type_filter) {
          filterParams.type = args.type_filter;
        }

        const res = await manager.queryMenu({
          routerId: resolveRouterParam(args),
          menuPath,
          proplist: args.proplist,
          filterParams,
          orderBy: args.order_by,
          extraPrintArgs: args.stats ? { stats: "" } : undefined,
          protocol: args.protocol,
        });

        return buildPaginatedResult({
          title: `Interfaces (/${menuPath})`,
          router: res.routerId,
          protocol: res.protocol,
          menu: menuPath,
          allItems: res.items,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageInterfaceSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "interface",
          "ethernet",
          "vlan",
          "bridge",
          "bridge_port",
          "bridge_vlan",
          "bonding",
          "veth",
          "vrrp",
          "list",
          "list_member",
          "pppoe_client",
        ])
        .describe("Interface resource menu"),
      action: z
        .enum([
          "list",
          "add",
          "set",
          "remove",
          "enable",
          "disable",
          "reset_counters",
        ])
        .describe("Operation to perform"),
      id: z
        .string()
        .optional()
        .describe("Item .id (e.g. '*1') or interface name (e.g. 'ether1')"),
      params: AnyParamsRecordSchema.describe(
        "Interface properties for add/set (e.g. { name: 'vlan10', 'vlan-id': 10, interface: 'bridge' })"
      ),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_interface",
    {
      title: "Manage Interfaces, Bridges & VLANs",
      description: `Create, modify, enable, disable, remove, or reset counters on interfaces, VLANs, bridges, bridge ports/VLANs, bonding, VETH containers interfaces, PPPoE clients, and interface lists.`,
      inputSchema: ManageInterfaceSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const menuMap: Record<string, string> = {
          interface: "interface",
          ethernet: "interface/ethernet",
          vlan: "interface/vlan",
          bridge: "interface/bridge",
          bridge_port: "interface/bridge/port",
          bridge_vlan: "interface/bridge/vlan",
          bonding: "interface/bonding",
          veth: "interface/veth",
          vrrp: "interface/vrrp",
          list: "interface/list",
          list_member: "interface/list/member",
          pppoe_client: "interface/pppoe-client",
        };
        const menuPath = menuMap[args.target];

        if (args.action === "reset_counters") {
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: `${menuPath}/reset-counters`,
            params: args.id ? { numbers: args.id } : {},
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Reset Counters /${menuPath}`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath,
          titlePrefix: `Manage ${args.target}`,
          action: args.action,
          id: args.id,
          params: args.params,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageIpSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "ip_address",
          "ipv6_address",
          "arp",
          "ipv6_neighbor",
          "ip_pool",
          "ipv6_pool",
          "vrf",
        ])
        .describe("IP addressing/ARP/VRF menu"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Parameters for add/set (e.g. { address: '192.168.10.1/24', interface: 'bridge' })"
      ),
      filter: FilterRecordSchema.describe("Exact key=value filters for list"),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_ip",
    {
      title: "Manage IP/IPv6 Addresses, ARP, Pools & VRFs",
      description: `List, add, update, enable, disable, or delete IPv4/IPv6 addresses, ARP entries, IPv6 neighbors, IP/IPv6 pools, and VRFs (/ip/vrf).`,
      inputSchema: ManageIpSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const menuMap: Record<string, string> = {
          ip_address: "ip/address",
          ipv6_address: "ipv6/address",
          arp: "ip/arp",
          ipv6_neighbor: "ipv6/neighbor",
          ip_pool: "ip/pool",
          ipv6_pool: "ipv6/pool",
          vrf: "ip/vrf",
        };
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: menuMap[args.target],
          titlePrefix: `Manage ${args.target}`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageRoutingSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "routing_route",
          "ip_route",
          "ipv6_route",
          "routing_table",
          "routing_rule",
          "bgp_connection",
          "bgp_session",
          "bgp_template",
          "ospf_instance",
          "ospf_area",
          "ospf_interface_template",
          "ospf_neighbor",
          "bfd_session",
          "routing_filter_rule",
        ])
        .describe("RouterOS 7 routing subsystem menu ('routing_route' is the unified read-only RIB view /routing/route)"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe("Route/routing parameters for add/set"),
      filter: FilterRecordSchema.describe(
        "Exact key=value filters for list (e.g. { 'routing-table': 'main', active: true })"
      ),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_routing",
    {
      title: "Manage RouterOS 7 Routing, BGP, OSPF & BFD",
      description: `Inspect and configure RouterOS 7.24+ IPv4/IPv6 routes, routing tables, policy routing rules, BGP connections/sessions/templates, OSPF instances/areas/interface-templates/neighbors, BFD sessions, and routing filter rules.`,
      inputSchema: ManageRoutingSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        if (args.target === "routing_route" && args.action !== "list") {
          throw new Error(
            "/routing/route is the unified read-only RIB view and only supports action='list'. To configure static routes, target 'ip_route' or 'ipv6_route'."
          );
        }
        const menuMap: Record<string, string> = {
          routing_route: "routing/route",
          ip_route: "ip/route",
          ipv6_route: "ipv6/route",
          routing_table: "routing/table",
          routing_rule: "routing/rule",
          bgp_connection: "routing/bgp/connection",
          bgp_session: "routing/bgp/session",
          bgp_template: "routing/bgp/template",
          ospf_instance: "routing/ospf/instance",
          ospf_area: "routing/ospf/area",
          ospf_interface_template: "routing/ospf/interface-template",
          ospf_neighbor: "routing/ospf/neighbor",
          bfd_session: "routing/bfd/session",
          routing_filter_rule: "routing/filter/rule",
        };
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: menuMap[args.target],
          titlePrefix: `Routing (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const DiagnoseRouteSchema = z
    .object({
      ...RouterParamShape,
      prefix: z
        .string()
        .min(1)
        .optional()
        .describe("IPv4/IPv6 CIDR prefix or target host IP (e.g. '10.20.0.0/16', '8.8.8.8', '2001:db8::1')"),
      routing_table: z
        .string()
        .min(1)
        .optional()
        .describe("Filter by RouterOS routing table / VRF table (e.g. 'main', 'vrf-blue')"),
      vrf_interface: z
        .string()
        .min(1)
        .optional()
        .describe("Optional filter by VRF interface name (vrf-interface)"),
      afi: z
        .enum(["all", "ip", "ip6"])
        .default("all")
        .describe("Address family filter ('all', 'ip', or 'ip6')"),
      include_filtered: z
        .boolean()
        .default(true)
        .describe("Include routes rejected/filtered by routing filters (default: true)"),
      include_inactive: z
        .boolean()
        .default(true)
        .describe("Include unreachable and non-active candidate routes (default: true)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_diagnose_route",
    {
      title: "Diagnose RouterOS 7 Routing Table / Prefix / VRF (/routing/route)",
      description: `Read RouterOS 7.24+ unified /routing/route table by prefix (exact + longest-prefix CIDR match) and VRF/routing-table.

Shows active routes, actual resolved next hops (immediate-gw), ECMP multipath groups, filtered routes, unreachable routes, and inactive candidates.`,
      inputSchema: DiagnoseRouteSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const filterParams: Record<string, string> = {};
        if (args.afi !== "all") {
          filterParams.afi = args.afi;
        }
        const res = await manager.queryMenu({
          routerId: resolveRouterParam(args),
          menuPath: "routing/route",
          proplist: [
            ".id",
            "dst-address",
            "gateway",
            "immediate-gw",
            "routing-table",
            "vrf-interface",
            "afi",
            "belongs-to",
            "contribution",
            "distance",
            "scope",
            "target-scope",
            "active",
            "filtered",
            "unreachable",
            "disabled",
            "static",
            "connect",
            "bgp",
            "ospf",
            "ecmp",
            "blackhole",
            "hw-offloaded",
          ],
          filterParams: Object.keys(filterParams).length > 0 ? filterParams : undefined,
          protocol: args.protocol,
          readOnly: true,
        });

        const summary = analyzeRoutingRoutes(res.items, {
          prefix: args.prefix,
          routingTable: args.routing_table,
          vrfInterface: args.vrf_interface,
          includeFiltered: args.include_filtered,
          includeInactive: args.include_inactive,
        });

        return buildSingleResult({
          title: `Route Diagnostics${args.prefix ? ` (${args.prefix})` : ""}${args.routing_table ? ` [${args.routing_table}]` : ""}`,
          router: res.routerId,
          protocol: res.protocol,
          data: {
            query: {
              prefix: args.prefix ?? null,
              routing_table: args.routing_table ?? null,
              vrf_interface: args.vrf_interface ?? null,
              afi: args.afi,
            },
            ...summary,
          },
          responseFormat: args.response_format,
        });
      })
  );

  const ManageDhcpDnsSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "dhcp_server",
          "dhcp_lease",
          "dhcp_network",
          "dhcp_client",
          "dhcp_relay",
          "dns_settings",
          "dns_static",
          "dns_cache",
          "dns_adlist",
        ])
        .describe("DHCP or DNS resource"),
      action: z
        .enum([
          "list",
          "add",
          "set",
          "remove",
          "enable",
          "disable",
          "flush_dns_cache",
          "make_static_lease",
        ])
        .describe("Action to execute"),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema,
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_dhcp_dns",
    {
      title: "Manage DHCP Server/Client & DNS (incl. ROS 7 Adlist)",
      description: `Manage DHCP servers, leases (including make_static_lease), networks, DHCP clients, DHCP relays, DNS settings (/ip/dns), static records, DNS cache (+ flush), and RouterOS 7 DNS adlists (/ip/dns/adlist).`,
      inputSchema: ManageDhcpDnsSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        if (args.action === "flush_dns_cache") {
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: "ip/dns/cache/flush",
            params: {},
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: "Flushed DNS Cache",
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "make_static_lease") {
          if (!args.id) {
            throw new Error("'id' (.id of dynamic lease) is required for make_static_lease.");
          }
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: "ip/dhcp-server/lease/make-static",
            params: { numbers: args.id },
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Converted Lease ${args.id} to Static`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          dhcp_server: { menu: "ip/dhcp-server" },
          dhcp_lease: { menu: "ip/dhcp-server/lease" },
          dhcp_network: { menu: "ip/dhcp-server/network" },
          dhcp_client: { menu: "ip/dhcp-client" },
          dhcp_relay: { menu: "ip/dhcp-relay" },
          dns_settings: { menu: "ip/dns", singleton: true },
          dns_static: { menu: "ip/dns/static" },
          dns_cache: { menu: "ip/dns/cache" },
          dns_adlist: { menu: "ip/dns/adlist" },
        };
        const meta = menuMap[args.target];

        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `DHCP/DNS (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageQueuesSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum(["queue_type", "queue_tree", "queue_simple", "queue_interface"])
        .describe(
          "Queue subsystem menu: 'queue_type' (/queue/type - cake/pcq/fq-codel/red/pfifo), 'queue_tree' (/queue/tree - HTB parent/limit/priority), 'queue_simple' (/queue/simple - target/max-limit), 'queue_interface' (/queue/interface)"
        ),
      action: z
        .enum(["list", "add", "set", "remove", "enable", "disable"])
        .describe("CRUD action to perform"),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Queue parameters (for queue_type: kind, cake-*, pcq-*, etc.; for tree/simple: name, parent, max-limit, limit-at, queue, packet-mark, priority)"
      ),
      filter: FilterRecordSchema.describe("Exact key=value filters for list"),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_queues",
    {
      title: "Manage RouterOS 7 Queues, CAKE, PCQ & HTB Trees",
      description: `Inspect and configure RouterOS 7.24+ Quality of Service (QoS):
  - Queue Types (/queue/type): kind=cake (flowmode, diffserv, nat, ack-filter), pcq, fq-codel, red, pfifo.
  - Queue Trees (/queue/tree): hierarchical HTB token bucket shaping on interfaces or global.
  - Simple Queues (/queue/simple): per-target bandwidth limits and burst.
  - Interface Queues (/queue/interface): assign queue types directly to hardware interfaces.`,
      inputSchema: ManageQueuesSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetRouter = resolveRouterParam(args);
        const menuMap: Record<string, string> = {
          queue_type: "queue/type",
          queue_tree: "queue/tree",
          queue_simple: "queue/simple",
          queue_interface: "queue/interface",
        };

        return executeCrudAction(manager, {
          routerId: targetRouter,
          menuPath: menuMap[args.target],
          titlePrefix: `Manage ${args.target}`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );
}
