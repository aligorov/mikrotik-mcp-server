import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  AnyParamsRecordSchema,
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

export function registerContainerAndAppTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ManageContainersAppsSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "app",
          "app_settings",
          "container",
          "container_config",
          "container_envs",
          "container_mounts",
          "disk",
        ])
        .describe("ROS 7.24+ container/app/disk menu"),
      action: z
        .enum([
          "list",
          "add",
          "set",
          "remove",
          "start",
          "stop",
          "update",
          "cleanup",
          "enable",
          "disable",
        ])
        .default("list")
        .describe("Action: 'start'/'stop' for /container; 'enable'/'disable'/'update'/'cleanup' for /app"),
      id: z.string().optional().describe("Container/app/disk/env/mount .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Parameters for add/set (e.g. remote-image, interface, root-dir, envlist, network-outgoing-access)"
      ),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_containers_and_apps",
    {
      title: "Manage RouterOS 7.24+ Apps (/app), Containers & Disks",
      description: `Inspect and manage RouterOS 7.24+ containerized Apps (/app, /app/settings: add/set/enable/disable/update/cleanup/remove), OCI Containers (/container, /container/config, /container/envs, /container/mounts: add/set/start/stop/remove), and storage disks (/disk).`,
      inputSchema: ManageContainersAppsSchema,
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
          app: { menu: "app" },
          app_settings: { menu: "app/settings", singleton: true },
          container: { menu: "container" },
          container_config: { menu: "container/config", singleton: true },
          container_envs: { menu: "container/envs" },
          container_mounts: { menu: "container/mounts" },
          disk: { menu: "disk" },
        };
        const meta = menuMap[args.target];

        if (
          args.action === "start" ||
          args.action === "stop" ||
          args.action === "update" ||
          args.action === "cleanup"
        ) {
          if (
            (args.action === "start" || args.action === "stop") &&
            args.target !== "container"
          ) {
            throw new Error(`action='${args.action}' is only supported for target='container'.`);
          }
          if (
            (args.action === "update" || args.action === "cleanup") &&
            args.target !== "app"
          ) {
            throw new Error(`action='${args.action}' is only supported for target='app'.`);
          }
          if (!args.id) {
            throw new Error(`'id' is required for action='${args.action}'.`);
          }
          const res = await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: `${meta.menu}/${args.action}`,
            params: { numbers: args.id },
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `${args.action.toUpperCase()} /${meta.menu} (${args.id})`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `Containers/Apps (${args.target})`,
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
}
