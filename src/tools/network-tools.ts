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
        .describe("RouterOS 7 routing subsystem menu"),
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
        const menuMap: Record<string, string> = {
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
