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

export function registerFirewallTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ManageFirewallSchema = z
    .object({
      ...RouterParamShape,
      family: z
        .enum(["ip", "ipv6"])
        .default("ip")
        .describe("IP family: 'ip' (IPv4) or 'ipv6'"),
      table: z
        .enum([
          "filter",
          "nat",
          "mangle",
          "raw",
          "address-list",
          "connection",
          "connection-tracking",
        ])
        .describe("Firewall table / list (use 'connection-tracking' with action 'list' or 'set' to enable VRRP HA connection tracking sync)"),
      action: z
        .enum([
          "list",
          "add",
          "set",
          "remove",
          "enable",
          "disable",
          "move",
          "reset_counters",
        ])
        .describe("Firewall action"),
      id: z
        .string()
        .optional()
        .describe("Rule .id (e.g. '*1A') for set/remove/enable/disable/move/reset_counters"),
      destination: z
        .string()
        .optional()
        .describe("Target .id before which to move the rule (when action='move')"),
      params: AnyParamsRecordSchema.describe(
        "Rule attributes (chain, action, src-address, dst-port, protocol, comment, place-before, etc.)"
      ),
      filter: FilterRecordSchema.describe(
        "Exact key=value filters when listing (e.g. { chain: 'forward', disabled: false })"
      ),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_firewall",
    {
      title: "Manage MikroTik Firewall & NAT Rules",
      description: `Full management of IPv4/IPv6 firewall filter, NAT, mangle, raw, address-list, and connection tracking tables.

Supports listing (with .proplist, exact filters, and ROS 7.24+ order_by), adding rules (including 'place-before'),
modifying, enabling/disabling, reordering ('move' with 'destination'), resetting rule counters, and removing entries.`,
      inputSchema: ManageFirewallSchema,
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
          args.table === "connection-tracking"
            ? `${args.family}/firewall/connection/tracking`
            : `${args.family}/firewall/${args.table}`;
        const singleton = args.table === "connection-tracking";

        if (args.action === "move") {
          if (!args.id) throw new Error("'id' is required for action='move'.");
          const moveParams: Record<string, unknown> = { numbers: args.id };
          if (args.destination !== undefined) {
            moveParams.destination = args.destination;
          }
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: `${menuPath}/move`,
            params: moveParams,
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Moved /${menuPath} (${args.id})`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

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
          singleton,
          titlePrefix: `Firewall /${menuPath}`,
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
