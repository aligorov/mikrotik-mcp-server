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
  buildSingleResult,
  executeCrudAction,
  runToolSafely,
} from "./helpers.js";

export function registerVpnAndWifiTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ManageWireguardSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum(["interface", "peers"])
        .describe("WireGuard menu: 'interface' (/interface/wireguard) or 'peers' (/interface/wireguard/peers)"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional().describe("Interface name / .id or peer .id"),
      params: AnyParamsRecordSchema.describe(
        "WireGuard parameters (listen-port, mtu, private-key, interface, public-key, allowed-address, endpoint-address, endpoint-port, persistent-keepalive, etc.)"
      ),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_wireguard",
    {
      title: "Manage WireGuard Interfaces & Peers",
      description: `List, create, configure, enable/disable, or remove WireGuard interfaces (/interface/wireguard) and peers (/interface/wireguard/peers).`,
      inputSchema: ManageWireguardSchema,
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
          args.target === "interface"
            ? "interface/wireguard"
            : "interface/wireguard/peers";
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath,
          titlePrefix: `WireGuard (${args.target})`,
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

  const ManageWifiSchema = z
    .object({
      ...RouterParamShape,
      driver: z
        .enum(["wifi", "wireless"])
        .default("wifi")
        .describe("ROS 7 modern 'wifi' (/interface/wifi, Wi-Fi 5/6/7 & CAPsMAN) or legacy 'wireless' (/interface/wireless)"),
      submenu: z
        .enum([
          "root",
          "registration-table",
          "security",
          "configuration",
          "channel",
          "datapath",
          "provisioning",
          "capsman",
          "radio",
        ])
        .default("root")
        .describe("Wi-Fi submenu ('root' = /interface/wifi or /interface/wireless)"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional(),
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
    "mikrotik_manage_wifi",
    {
      title: "Manage RouterOS 7 Wi-Fi & CAPsMAN",
      description: `Inspect and configure modern RouterOS 7 /interface/wifi (Wi-Fi 5/6/7, security, channel, configuration, datapath, provisioning, CAPsMAN, registration-table, radio) or legacy /interface/wireless.`,
      inputSchema: ManageWifiSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const base =
          args.driver === "wifi" ? "interface/wifi" : "interface/wireless";
        const menuPath =
          args.submenu === "root" ? base : `${base}/${args.submenu}`;
        const singleton = args.driver === "wifi" && args.submenu === "capsman";

        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath,
          singleton,
          titlePrefix: `Wi-Fi /${menuPath}`,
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

  const ManagePppIpsecSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "ppp_secret",
          "ppp_profile",
          "ppp_active",
          "l2tp_server",
          "ovpn_server",
          "sstp_server",
          "ipsec_peer",
          "ipsec_identity",
          "ipsec_policy",
          "ipsec_active_peers",
          "ipsec_profile",
          "ipsec_proposal",
        ])
        .describe("PPP or IPsec resource"),
      action: z.enum(["list", "add", "set", "remove", "enable", "disable"]),
      id: z.string().optional(),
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
    "mikrotik_manage_ppp_ipsec",
    {
      title: "Manage PPP & IPsec VPNs",
      description: `Inspect and configure PPP secrets/profiles/active sessions, L2TP/OVPN/SSTP servers, and IPsec peers/identities/policies/profiles/proposals/active-peers.`,
      inputSchema: ManagePppIpsecSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          ppp_secret: { menu: "ppp/secret" },
          ppp_profile: { menu: "ppp/profile" },
          ppp_active: { menu: "ppp/active" },
          l2tp_server: { menu: "interface/l2tp-server/server", singleton: true },
          ovpn_server: { menu: "interface/ovpn-server/server", singleton: true },
          sstp_server: { menu: "interface/sstp-server/server", singleton: true },
          ipsec_peer: { menu: "ip/ipsec/peer" },
          ipsec_identity: { menu: "ip/ipsec/identity" },
          ipsec_policy: { menu: "ip/ipsec/policy" },
          ipsec_active_peers: { menu: "ip/ipsec/active-peers" },
          ipsec_profile: { menu: "ip/ipsec/profile" },
          ipsec_proposal: { menu: "ip/ipsec/proposal" },
        };
        const meta = menuMap[args.target];
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `VPN (${args.target})`,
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

  const ManageCloudZeroTierSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "cloud",
          "bth_users",
          "zerotier",
          "zerotier_interface",
          "zerotier_controller",
          "zerotier_controller_member",
        ])
        .describe(
          "Subsystems: 'cloud' (/ip/cloud DDNS & Back-to-Home), 'bth_users' (/ip/cloud/back-to-home-users), 'zerotier' (/zerotier instance), 'zerotier_interface' (/zerotier/interface), 'zerotier_controller' (/zerotier/controller), 'zerotier_controller_member' (/zerotier/controller/member)"
        ),
      action: z
        .enum([
          "list",
          "add",
          "set",
          "remove",
          "enable",
          "disable",
          "force_update",
        ])
        .default("list")
        .describe("CRUD action, or 'force_update' on target='cloud' (/ip/cloud/force-update)"),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Properties for add/set (e.g. ddns-enabled, back-to-home-vpn, network, instance, allow-default, allow-managed, authorized)"
      ),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_cloud_and_zerotier",
    {
      title: "Manage MikroTik IP Cloud, Back-to-Home (BTH) & ZeroTier",
      description: `Inspect and configure RouterOS 7.24+ IP Cloud DDNS / Back-to-Home VPN (/ip/cloud, /ip/cloud/back-to-home-users, force-update) and ZeroTier SD-WAN overlays (/zerotier, /zerotier/interface, /zerotier/controller, /zerotier/controller/member).`,
      inputSchema: ManageCloudZeroTierSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        if (args.action === "force_update") {
          if (args.target !== "cloud") {
            throw new Error("action='force_update' is only supported for target='cloud'.");
          }
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: "ip/cloud/force-update",
            params: {},
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: "IP Cloud Force Update",
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          cloud: { menu: "ip/cloud", singleton: true },
          bth_users: { menu: "ip/cloud/back-to-home-users" },
          zerotier: { menu: "zerotier" },
          zerotier_interface: { menu: "zerotier/interface" },
          zerotier_controller: { menu: "zerotier/controller" },
          zerotier_controller_member: { menu: "zerotier/controller/member" },
        };
        const meta = menuMap[args.target];
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `Cloud/ZeroTier (${args.target})`,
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
