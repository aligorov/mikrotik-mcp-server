import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  MCP_AUDIT_ACTION_NAME,
  escapePosixRegex,
  parseRouterDiskLogLines,
} from "../logging/mcp-audit.js";
import { findRouterFileMeta, readRouterFileChunk } from "./generic-tools.js";
import {
  AnyParamsRecordSchema,
  MAX_RESPONSE_BYTES,
  OrderByParamSchema,
  PaginationShape,
  ProplistParamSchema,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  resolveRouterParam,
  buildPaginatedResult,
  buildSingleResult,
  buildUrlPathWithId,
  executeCrudAction,
  runToolSafely,
  toolErrorResult,
  toolTextResult,
  utf8Bytes,
} from "./helpers.js";

export function registerSystemTools(
  server: McpServer,
  manager: RouterManager
): void {
  const SystemInfoSchema = z
    .object({
      ...RouterParamShape,
      sections: z
        .array(
          z.enum([
            "resource",
            "identity",
            "routerboard",
            "license",
            "clock",
            "health",
            "packages",
            "updates",
            "ntp",
            "device_mode",
          ])
        )
        .max(20)
        .default(["resource", "identity", "routerboard", "clock", "health"])
        .describe("System sections to gather in one call"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_system_info",
    {
      title: "Get MikroTik System Overview",
      description: `Fetch comprehensive RouterOS 7.24+ system state in one call: resource (CPU/RAM/uptime/version), identity, routerboard, license, clock, hardware health sensors, installed packages, updates, NTP, and device-mode.`,
      inputSchema: SystemInfoSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const sectionMap: Record<string, string> = {
          resource: "system/resource",
          identity: "system/identity",
          routerboard: "system/routerboard",
          license: "system/license",
          clock: "system/clock",
          health: "system/health",
          packages: "system/package",
          updates: "system/package/update",
          ntp: "system/ntp/client",
          device_mode: "system/device-mode",
        };

        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);
        const out: Record<string, unknown> = {};

        for (const sec of args.sections) {
          const menu = sectionMap[sec];
          try {
            const res = await manager.queryMenu({
              routerId: profile.id,
              menuPath: menu,
              protocol: proto,
            });
            out[sec] =
              sec === "health" || sec === "packages"
                ? res.items
                : (res.items[0] ?? res.items);
          } catch (err) {
            out[sec] = {
              unavailable: true,
              reason: err instanceof Error ? err.message : String(err),
            };
          }
        }

        return buildSingleResult({
          title: `System Info: ${profile.id}`,
          router: profile.id,
          protocol: proto,
          data: out,
          responseFormat: args.response_format,
        });
      })
  );

  const GetLogsSchema = z
    .object({
      ...RouterParamShape,
      source: z
        .enum(["router_log", "mcp_disk_log", "gateway_audit"])
        .default("router_log")
        .describe(
          "Log source: 'router_log' (RouterOS /log), 'mcp_disk_log' (dedicated mcpdisk file on router), or 'gateway_audit' (container JSONL audit log)"
        ),
      mcp_only: z
        .boolean()
        .default(false)
        .describe("Filter to MCP-initiated actions/changes only (excludes noisy login/logout entries)"),
      topics_contains: z
        .string()
        .optional()
        .describe("Case-insensitive substring match against log topics (e.g. 'firewall', 'bgp', 'ssh', 'error')"),
      message_contains: z
        .string()
        .optional()
        .describe("Case-insensitive substring match against log message text"),
      tail: z
        .boolean()
        .default(true)
        .describe("Show newest entries first (default true)"),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_get_logs",
    {
      title: "Read MikroTik System Logs",
      description: `Fetch RouterOS /log entries, the dedicated on-router MCP audit file ('source=mcp_disk_log'), or gateway JSONL audit trail ('source=gateway_audit'), with optional MCP-only, topic, and message filtering.`,
      inputSchema: GetLogsSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        if (args.source === "gateway_audit") {
          const targetRouter = resolveRouterParam(args)?.trim() || undefined;
          const entries = manager.auditLogger.query({
            routerId: targetRouter,
            mutationsOnly: args.mcp_only,
            contains: args.message_contains,
            tail: args.tail,
          });
          return buildPaginatedResult({
            title: "MCP Gateway Audit Log",
            router: targetRouter ?? "all",
            protocol: "rest",
            menu: "gateway/audit",
            allItems: entries as unknown as Record<string, unknown>[],
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        if (args.source === "mcp_disk_log") {
          const profile = manager.registry.resolve(resolveRouterParam(args));
          const proto = manager.resolveProtocol(profile, args.protocol);
          const actionsRes = await manager.queryMenu({
            routerId: profile.id,
            menuPath: "system/logging/action",
            proplist: [".id", "name", "disk-file-name"],
            filterParams: { name: MCP_AUDIT_ACTION_NAME },
            protocol: proto,
          });
          const diskPrefix = String(
            actionsRes.items[0]?.["disk-file-name"] ?? "mcpaudit"
          ).trim();
          const logFileName = `${diskPrefix}.0.txt`;
          const found = await findRouterFileMeta(manager, {
            routerId: profile.id,
            fileName: logFileName,
            protocol: proto,
          });

          if (!found.meta) {
            return buildPaginatedResult({
              title: `Dedicated MCP Disk Log (${logFileName})`,
              router: profile.id,
              protocol: proto,
              menu: logFileName,
              allItems: [],
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }

          const rawSize = Number(found.meta.size ?? 0);
          const fileSize = Number.isFinite(rawSize) ? rawSize : 0;
          const tailWindow = 20480;
          const startOffset = fileSize > tailWindow ? fileSize - tailWindow : 0;
          const chunk = await readRouterFileChunk(manager, {
            routerId: profile.id,
            fileName: found.resolvedName,
            offset: startOffset,
            chunkSize: tailWindow,
            protocol: proto,
          });

          let text = chunk.data;
          if (startOffset > 0) {
            const firstNl = text.indexOf("\n");
            if (firstNl !== -1) {
              text = text.slice(firstNl + 1);
            }
          }

          let parsed = parseRouterDiskLogLines(text);
          if (args.topics_contains) {
            const needle = args.topics_contains.toLowerCase();
            parsed = parsed.filter((row) =>
              row.topics.toLowerCase().includes(needle)
            );
          }
          if (args.message_contains) {
            const needle = args.message_contains.toLowerCase();
            parsed = parsed.filter((row) =>
              row.message.toLowerCase().includes(needle)
            );
          }
          if (args.tail) {
            parsed = [...parsed].reverse();
          }

          return buildPaginatedResult({
            title: `Dedicated MCP Disk Log (${found.resolvedName})`,
            router: profile.id,
            protocol: proto,
            menu: found.resolvedName,
            allItems: parsed as unknown as Record<string, unknown>[],
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        const profile = manager.registry.resolve(resolveRouterParam(args));
        const res = await manager.queryMenu({
          routerId: profile.id,
          menuPath: "log",
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
        });

        let items = res.items;
        if (args.mcp_only) {
          const userRx = new RegExp(
            `by [a-z-]+:${escapePosixRegex(profile.username)}(@|/| |$)`,
            "i"
          );
          items = items.filter((item) => {
            const topics = String(item.topics ?? "").toLowerCase();
            const msg = String(item.message ?? "");
            if (topics.includes("account")) return false;
            return msg.includes("[MCP]") || userRx.test(msg);
          });
        }
        if (args.topics_contains) {
          const needle = args.topics_contains.toLowerCase();
          items = items.filter((item) =>
            String(item.topics ?? "")
              .toLowerCase()
              .includes(needle)
          );
        }
        if (args.message_contains) {
          const needle = args.message_contains.toLowerCase();
          items = items.filter((item) =>
            String(item.message ?? "")
              .toLowerCase()
              .includes(needle)
          );
        }
        if (args.tail && !args.order_by) {
          items = [...items].reverse();
        }

        return buildPaginatedResult({
          title: "RouterOS System Logs",
          router: res.routerId,
          protocol: res.protocol,
          menu: "log",
          allItems: items,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageServicesUsersSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "service",
          "webserver",
          "user",
          "user_group",
          "user_active",
          "certificate",
          "identity",
          "clock",
          "ntp_client",
        ])
        .describe("Configuration area to manage"),
      action: z
        .enum(["list", "add", "set", "remove", "enable", "disable"])
        .default("list")
        .describe("Operation to perform"),
      id: z
        .string()
        .optional()
        .describe("Item .id or name (e.g. 'www-ssl', 'api-ssl', 'admin', '*1') for set/remove/enable/disable"),
      params: AnyParamsRecordSchema.describe(
        "Properties to add/set (e.g. for webserver: { 'rest-plain': false, 'rest-secure': true }; for identity: { name: 'gw-1' })"
      ),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_services_and_users",
    {
      title: "Manage RouterOS Services, Webserver, Users & Certificates",
      description: `Inspect and configure RouterOS 7.24+ management services (/ip/service), web server toggles (/ip/service/webserver: rest-plain, rest-secure, webfig-*), users, user groups (policies: api, rest-api, read, write, ...), active sessions, certificates, identity, clock, and NTP.`,
      inputSchema: ManageServicesUsersSchema,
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
          service: { menu: "ip/service" },
          webserver: { menu: "ip/service/webserver", singleton: true },
          user: { menu: "user" },
          user_group: { menu: "user/group" },
          user_active: { menu: "user/active" },
          certificate: { menu: "certificate" },
          identity: { menu: "system/identity", singleton: true },
          clock: { menu: "system/clock", singleton: true },
          ntp_client: { menu: "system/ntp/client", singleton: true },
        };

        const targetMeta = menuMap[args.target];
        return executeCrudAction(manager, {
          routerId: resolveRouterParam(args),
          menuPath: targetMeta.menu,
          singleton: targetMeta.singleton,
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

  const FilesAndLifecycleSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum([
          "list_files",
          "read_file",
          "write_file",
          "delete_file",
          "save_backup",
          "list_scripts",
          "upsert_script",
          "remove_script",
          "list_scheduler",
          "upsert_scheduler",
          "remove_scheduler",
          "check_updates",
          "reboot",
          "shutdown",
        ])
        .describe("File, backup, script, scheduler, update, or power action"),
      name: z
        .string()
        .optional()
        .describe("Filename, backup name, script/scheduler name, or .id"),
      contents: z
        .string()
        .optional()
        .describe("File content for write_file or script source"),
      password: z
        .string()
        .optional()
        .describe("Encryption password for save_backup (required unless allow_unencrypted=true or params.dont-encrypt='yes')"),
      allow_unencrypted: z
        .boolean()
        .default(false)
        .describe("Explicit opt-in to allow an unencrypted .backup file via save_backup without password"),
      offset_bytes: z
        .number()
        .int()
        .min(0)
        .default(0)
        .describe("Byte offset for chunked read_file (works on files >60 KiB)"),
      chunk_size: z
        .number()
        .int()
        .min(256)
        .max(24576)
        .default(20480)
        .describe("Chunk size in bytes for read_file"),
      params: AnyParamsRecordSchema.describe(
        "Additional parameters (e.g. password/dont-encrypt for save_backup, interval/on-event for scheduler)"
      ),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_files_and_backups",
    {
      title: "Manage RouterOS Files, Backups, Scripts, Scheduler & Power",
      description: `List, chunk-read (>60 KiB safe via /file/read), write, or delete files on router storage; save binary backups (/system/backup/save); manage /system/script and /system/scheduler (supports ROS 7.24+ 'days' interval); check RouterOS updates; reboot or shut down.`,
      inputSchema: FilesAndLifecycleSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);

        switch (args.action) {
          case "list_files": {
            const res = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "file",
              proplist: [".id", "name", "type", "size", "creation-time"],
              protocol: proto,
            });
            return buildPaginatedResult({
              title: "Router Files",
              router: res.routerId,
              protocol: res.protocol,
              menu: "file",
              allItems: res.items,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "read_file": {
            if (!args.name) throw new Error("'name' is required for read_file.");
            if (args.name.includes("..") || args.name.includes("\0")) {
              throw new Error(`Invalid file name '${args.name}'.`);
            }
            const chunk = await readRouterFileChunk(manager, {
              routerId: profile.id,
              fileName: args.name,
              offset: args.offset_bytes,
              chunkSize: args.chunk_size,
              protocol: proto,
            });
            const rendered =
              args.response_format === "json"
                ? JSON.stringify(chunk, null, 2)
                : [
                    `# File Read: \`${args.name}\``,
                    `- **Router**: \`${chunk.routerId}\` | **Protocol**: \`${chunk.protocol}\``,
                    `- **Bytes**: ${chunk.bytesRead} at offset ${chunk.offset}${chunk.fileSize !== undefined ? ` / ${chunk.fileSize}` : ""}`,
                    ...(chunk.hasMore
                      ? [`- **Next offset**: \`${chunk.nextOffset}\``]
                      : []),
                    "",
                    "```",
                    chunk.data,
                    "```",
                  ].join("\n");
            if (utf8Bytes(rendered) > MAX_RESPONSE_BYTES) {
              return toolErrorResult(
                `Error: File read output (${utf8Bytes(rendered)} bytes) exceeds the ${MAX_RESPONSE_BYTES}-byte limit. Retry with a smaller 'chunk_size'.`
              );
            }
            return toolTextResult(rendered);
          }
          case "write_file": {
            if (!args.name) throw new Error("'name' is required for write_file.");
            if (args.name.includes("..") || args.name.includes("\0")) {
              throw new Error(`Invalid file name '${args.name}'.`);
            }
            const existing = await findRouterFileMeta(manager, {
              routerId: profile.id,
              fileName: args.name,
              protocol: proto,
            });
            const fileContent = args.contents ?? "";
            let data: unknown;
            if (existing.meta?.[".id"]) {
              const fileId = String(existing.meta[".id"]);
              data =
                proto === "rest"
                  ? await manager
                      .getRestClient(profile.id)
                      .client.patch(buildUrlPathWithId("file", fileId), {
                        contents: fileContent,
                      })
                  : (
                      await manager.runCommand({
                        routerId: profile.id,
                        commandPath: "file/set",
                        params: { numbers: fileId, contents: fileContent },
                        protocol: "api",
                      })
                    ).data;
            } else {
              data = (
                await manager.runCommand({
                  routerId: profile.id,
                  commandPath: "file/add",
                  params: { name: args.name, contents: fileContent },
                  protocol: proto,
                })
              ).data;
            }
            return buildSingleResult({
              title: `Wrote File '${args.name}'`,
              router: profile.id,
              protocol: proto,
              data: data || { ok: true, name: args.name },
              responseFormat: args.response_format,
            });
          }
          case "delete_file": {
            if (!args.name) throw new Error("'name' is required for delete_file.");
            if (args.name.includes("..") || args.name.includes("\0")) {
              throw new Error(`Invalid file name '${args.name}'.`);
            }
            const existing = await findRouterFileMeta(manager, {
              routerId: profile.id,
              fileName: args.name,
              protocol: proto,
            });
            const targetId = existing.meta?.[".id"]
              ? String(existing.meta[".id"])
              : args.name;
            const data =
              proto === "rest" && existing.meta?.[".id"]
                ? await manager
                    .getRestClient(profile.id)
                    .client.delete(buildUrlPathWithId("file", targetId))
                : (
                    await manager.runCommand({
                      routerId: profile.id,
                      commandPath: "file/remove",
                      params: { numbers: targetId },
                      protocol: proto,
                    })
                  ).data;
            return buildSingleResult({
              title: `Deleted File '${args.name}'`,
              router: profile.id,
              protocol: proto,
              data: data || { removed: true, name: args.name },
              responseFormat: args.response_format,
            });
          }
          case "save_backup": {
            const params: Record<string, unknown> = { ...(args.params ?? {}) };
            if (args.name) params.name = args.name;
            if (args.password && !params.password) {
              params.password = args.password;
            }
            const explicitNoEncrypt =
              args.allow_unencrypted === true ||
              params["dont-encrypt"] === true ||
              String(params["dont-encrypt"] ?? "").toLowerCase() === "yes" ||
              params["dont-encrypt"] === "";
            const hasPassword =
              typeof params.password === "string" && params.password.length > 0;

            if (!hasPassword && !explicitNoEncrypt) {
              throw new Error(
                "Refusing to create an unencrypted .backup without a password. Provide 'password' (recommended: stores binary router state with encrypted secrets/certs for same-device & same-version restore) or explicitly set allow_unencrypted=true / params['dont-encrypt']='yes'."
              );
            }
            if (!hasPassword && explicitNoEncrypt && params["dont-encrypt"] === undefined) {
              params["dont-encrypt"] = "yes";
            }

            const res = await manager.runCommand({
              routerId: profile.id,
              commandPath: "system/backup/save",
              params,
              protocol: proto,
            });
            return buildSingleResult({
              title: hasPassword ? "Saved Encrypted System Backup" : "Saved Unencrypted System Backup",
              router: res.routerId,
              protocol: res.protocol,
              data: {
                encrypted: hasPassword,
                ...(hasPassword ? {} : { warning: "Backup saved WITHOUT encryption (dont-encrypt=yes); contains plaintext secrets/certificates." }),
                restore_note:
                  "Binary .backup files are intended strictly for disaster recovery on the SAME RouterBOARD/CHR model and RouterOS version. For cross-version migration or configuration comparison, use .rsc exports (mikrotik_export_config / mikrotik_config_snapshots).",
                response: res.data,
              },
              responseFormat: args.response_format,
            });
          }
          case "list_scripts": {
            const res = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "system/script",
              protocol: proto,
            });
            return buildPaginatedResult({
              title: "System Scripts",
              router: res.routerId,
              protocol: res.protocol,
              menu: "system/script",
              allItems: res.items,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "upsert_script": {
            if (!args.name) throw new Error("'name' is required for upsert_script.");
            const existing = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "system/script",
              proplist: [".id", "name"],
              filterParams: { name: args.name },
              protocol: proto,
            });
            const payload = {
              ...(args.params ?? {}),
              name: args.name,
              ...(args.contents !== undefined ? { source: args.contents } : {}),
            };
            const existingId = existing.items[0]?.[".id"]
              ? String(existing.items[0][".id"])
              : undefined;
            return executeCrudAction(manager, {
              routerId: profile.id,
              menuPath: "system/script",
              titlePrefix: `Script '${args.name}'`,
              action: existingId ? "set" : "add",
              id: existingId,
              params: payload,
              protocol: proto,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "remove_script": {
            if (!args.name) throw new Error("'name' is required for remove_script.");
            let targetId = args.name;
            if (!targetId.startsWith("*")) {
              const found = await manager.queryMenu({
                routerId: profile.id,
                menuPath: "system/script",
                proplist: [".id", "name"],
                filterParams: { name: targetId },
                protocol: proto,
              });
              if (found.items[0]?.[".id"]) {
                targetId = String(found.items[0][".id"]);
              }
            }
            return executeCrudAction(manager, {
              routerId: profile.id,
              menuPath: "system/script",
              titlePrefix: `Script '${args.name}'`,
              action: "remove",
              id: targetId,
              protocol: proto,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "list_scheduler": {
            const res = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "system/scheduler",
              protocol: proto,
            });
            return buildPaginatedResult({
              title: "System Scheduler Jobs",
              router: res.routerId,
              protocol: res.protocol,
              menu: "system/scheduler",
              allItems: res.items,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "upsert_scheduler": {
            if (!args.name) throw new Error("'name' is required for upsert_scheduler.");
            const existing = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "system/scheduler",
              proplist: [".id", "name"],
              filterParams: { name: args.name },
              protocol: proto,
            });
            const payload = {
              ...(args.params ?? {}),
              name: args.name,
              ...(args.contents !== undefined ? { "on-event": args.contents } : {}),
            };
            const existingId = existing.items[0]?.[".id"]
              ? String(existing.items[0][".id"])
              : undefined;
            return executeCrudAction(manager, {
              routerId: profile.id,
              menuPath: "system/scheduler",
              titlePrefix: `Scheduler '${args.name}'`,
              action: existingId ? "set" : "add",
              id: existingId,
              params: payload,
              protocol: proto,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "remove_scheduler": {
            if (!args.name) throw new Error("'name' is required for remove_scheduler.");
            let targetId = args.name;
            if (!targetId.startsWith("*")) {
              const found = await manager.queryMenu({
                routerId: profile.id,
                menuPath: "system/scheduler",
                proplist: [".id", "name"],
                filterParams: { name: targetId },
                protocol: proto,
              });
              if (found.items[0]?.[".id"]) {
                targetId = String(found.items[0][".id"]);
              }
            }
            return executeCrudAction(manager, {
              routerId: profile.id,
              menuPath: "system/scheduler",
              titlePrefix: `Scheduler '${args.name}'`,
              action: "remove",
              id: targetId,
              protocol: proto,
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }
          case "check_updates": {
            const res = await manager.runCommand({
              routerId: profile.id,
              commandPath: "system/package/update/check-for-updates",
              params: { once: "" },
              protocol: proto,
            });
            return buildSingleResult({
              title: "RouterOS Package Update Check",
              router: res.routerId,
              protocol: res.protocol,
              data: res.data,
              responseFormat: args.response_format,
            });
          }
          case "reboot":
          case "shutdown": {
            const res = await manager.runCommand({
              routerId: profile.id,
              commandPath: `system/${args.action}`,
              params: {},
              protocol: proto,
            });
            return buildSingleResult({
              title: `System ${args.action}`,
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
