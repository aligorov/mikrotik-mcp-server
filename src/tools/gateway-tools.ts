import fs from "node:fs";
import path from "node:path";
import yaml from "js-yaml";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MikroTikError } from "../clients/errors.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  RouterProfile,
  RouterProfileSchema,
  resolveApiPort,
  resolveRestPort,
} from "../config/schema.js";
import {
  ResponseFormatSchema,
  RouterParamShape,
  buildSingleResult,
  resolveRouterParam,
  runToolSafely,
  toolTextResult,
} from "./helpers.js";

function sanitizeProfileForOutput(
  profile: RouterProfile,
  defaultRouterId?: string
): Record<string, unknown> {
  return {
    id: profile.id,
    is_default: profile.id === defaultRouterId,
    host: profile.host,
    description: profile.description,
    tags: profile.tags,
    transportPreference: profile.transportPreference,
    username: profile.username,
    password_configured: profile.password.length > 0,
    ...(profile.readUsername
      ? {
          read_username: profile.readUsername,
          read_password_configured: (profile.readPassword ?? "").length > 0,
        }
      : {}),
    rest: {
      enabled: profile.rest.enabled,
      protocol: profile.rest.protocol,
      port: resolveRestPort(profile.rest),
      basePath: profile.rest.basePath,
      tlsVerify: profile.rest.tlsVerify,
      timeoutMs: profile.rest.timeoutMs,
    },
    api: {
      enabled: profile.api.enabled,
      tls: profile.api.tls,
      port: resolveApiPort(profile.api),
      tlsVerify: profile.api.tlsVerify,
      timeoutMs: profile.api.timeoutMs,
    },
  };
}

export function registerGatewayTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ListRoutersSchema = z
    .object({
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Optional tag filter to show only routers carrying this tag"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_list_routers",
    {
      title: "List Configured MikroTik Routers",
      description: `List all MikroTik router profiles registered in this MCP gateway (credentials masked).

Returns each router's ID, host, tags, transport preference ('auto', 'rest', 'api'),
REST endpoint settings (www/www-ssl), and Binary API settings (api 8728 / api-ssl 8729).

Args:
  - tag (string, optional): Filter routers by tag
  - response_format ('markdown' | 'json'): Output format`,
      inputSchema: ListRoutersSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const defaultId = manager.registry.getDefaultRouterId();
        let profiles = manager.registry.list();
        if (args.tag) {
          profiles = profiles.filter((p) => p.tags.includes(args.tag!));
        }
        const sanitized = profiles.map((p) =>
          sanitizeProfileForOutput(p, defaultId)
        );

        if (args.response_format === "json") {
          return toolTextResult(
            JSON.stringify(
              {
                defaultRouter: defaultId ?? null,
                count: sanitized.length,
                routers: sanitized,
              },
              null,
              2
            )
          );
        }

        const lines = [
          "# Configured MikroTik Routers",
          `- **Default router**: ${defaultId ? `\`${defaultId}\`` : "_none (specify 'router' parameter)_"}`,
          `- **Count**: ${sanitized.length}`,
          "",
        ];
        if (sanitized.length === 0) {
          lines.push(
            "_No routers configured yet._",
            "",
            "### How to connect a MikroTik router",
            "1. **Connect right now in chat (no restart needed)**: Provide router `host`, `username`, `password`, and whether SSL (`443`/`8729`) or plaintext (`80`/`8728`) is used — the agent can register it immediately via `mikrotik_manage_router_profile`.",
            "2. **Single or multi-router via MCP / container `env` (shared credentials)**:",
            "   - Set `MIKROTIK_HOST` (single IP or comma-separated list, e.g. `auto,10.10.20.1` or `core=auto,branch=10.10.20.1`), `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`",
            "3. **Without SSL (`www` 80 / `api` 8728)**:",
            "   - Also set `MIKROTIK_REST_PROTOCOL=http` and `MIKROTIK_API_TLS=false`",
            "4. **Multi-router YAML inventory**:",
            "   - Launch with `--config /path/to/routers.yaml` (or place `routers.yaml` in working directory).",
            "5. **Remote HTTP / Docker mode**:",
            "   - Start with `--http` + `MCP_BEARER_TOKEN=<secret>` and connect client to `http://<host>:3000/mcp`.",
            "",
            "### RouterOS 7.24+ prerequisites on the router",
            "```rsc",
            "/user/group/add name=mcp policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox",
            "/user/add name=mcp-admin group=mcp password=\"STRONG_PASSWORD\"",
            "```"
          );
        } else {
          for (const r of sanitized) {
            const rest = r.rest as Record<string, unknown>;
            const api = r.api as Record<string, unknown>;
            lines.push(
              `## \`${r.id}\`${r.is_default ? " (default)" : ""}`,
              `- **Host**: \`${r.host}\` | **User**: \`${r.username}\` | **Pref**: \`${r.transportPreference}\``,
              `- **REST API**: ${rest.enabled ? `${rest.protocol}://${r.host}:${rest.port}${rest.basePath} (tlsVerify=${rest.tlsVerify})` : "disabled"}`,
              `- **Binary API**: ${api.enabled ? `${api.tls ? "api-ssl" : "api"}://${r.host}:${api.port} (tlsVerify=${api.tlsVerify})` : "disabled"}`,
              ...(r.description ? [`- **Description**: ${r.description}`] : []),
              ...(Array.isArray(r.tags) && r.tags.length > 0
                ? [`- **Tags**: ${(r.tags as string[]).join(", ")}`]
                : []),
              ""
            );
          }
        }
        return toolTextResult(lines.join("\n"));
      })
  );

  const TestConnectionSchema = z
    .object({
      ...RouterParamShape,
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Optional list of router IDs to probe in parallel"),
      all_routers: z
        .boolean()
        .default(false)
        .describe("Probe all configured routers in parallel in a single call"),
      protocol: z
        .enum(["both", "rest", "api"])
        .default("both")
        .describe("Which protocol(s) to probe: 'both' (default), 'rest', or 'api'"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  async function probeRouterConnection(
    profile: RouterProfile,
    protocol: "both" | "rest" | "api"
  ): Promise<Record<string, unknown>> {
    const results: Record<string, unknown> = {
      router: profile.id,
      host: profile.host,
    };

    const probeRest = async (): Promise<void> => {
      if (!profile.rest.enabled) {
        results.rest = { enabled: false, ok: false, reason: "Disabled in profile" };
        return;
      }
      const started = Date.now();
      try {
        const { client } = manager.getRestClient(profile.id);
        const [resource, identity] = await Promise.all([
          client.get<Record<string, unknown>>("system/resource"),
          client.get<Record<string, unknown>>("system/identity"),
        ]);
        results.rest = {
          enabled: true,
          ok: true,
          latencyMs: Date.now() - started,
          url: client.getUrl(),
          identity: identity.name,
          version: resource.version,
          boardName: resource["board-name"],
          architecture: resource["architecture-name"],
          uptime: resource.uptime,
        };
      } catch (err) {
        results.rest = {
          enabled: true,
          ok: false,
          latencyMs: Date.now() - started,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    };

    const probeApi = async (): Promise<void> => {
      if (!profile.api.enabled) {
        results.api = { enabled: false, ok: false, reason: "Disabled in profile" };
        return;
      }
      const started = Date.now();
      try {
        const { client } = manager.getBinaryClient(profile.id);
        const [res, idRes] = await Promise.all([
          client.execute({ command: "/system/resource/print" }),
          client.execute({ command: "/system/identity/print" }),
        ]);
        const r0 = res.items[0] ?? {};
        const i0 = idRes.items[0] ?? {};
        results.api = {
          enabled: true,
          ok: true,
          latencyMs: Date.now() - started,
          port: resolveApiPort(profile.api),
          tls: profile.api.tls,
          identity: i0.name,
          version: r0.version,
          boardName: r0["board-name"],
          architecture: r0["architecture-name"],
          uptime: r0.uptime,
        };
      } catch (err) {
        results.api = {
          enabled: true,
          ok: false,
          latencyMs: Date.now() - started,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    };

    const probes: Promise<void>[] = [];
    if (protocol === "both" || protocol === "rest") probes.push(probeRest());
    if (protocol === "both" || protocol === "api") probes.push(probeApi());
    if (profile.readUsername) {
      probes.push(
        (async () => {
          const started = Date.now();
          try {
            const readRes = await manager.queryMenu({
              routerId: profile.id,
              menuPath: "system/identity",
              proplist: ["name"],
              protocol: protocol === "both" ? "auto" : protocol,
              readOnly: true,
            });
            results.read_account = {
              username: profile.readUsername,
              protocol: readRes.protocol,
              ok: true,
              latencyMs: Date.now() - started,
              identity: readRes.items[0]?.name,
            };
          } catch (err) {
            results.read_account = {
              username: profile.readUsername,
              ok: false,
              latencyMs: Date.now() - started,
              error: err instanceof Error ? err.message : String(err),
            };
          }
        })()
      );
    }
    await Promise.all(probes);

    return results;
  }

  server.registerTool(
    "mikrotik_test_connection",
    {
      title: "Test MikroTik Router Connectivity (Single or Fleet)",
      description: `Probe connectivity and authentication to one or multiple MikroTik routers in parallel over REST API and/or Binary API.

Checks reachability, credentials, RouterOS version (e.g. 7.24+), board-name, identity,
and measures round-trip latency for each enabled protocol.

Args:
  - router (string, optional): Target router ID (omit to use default router)
  - routers (string[], optional): Probe multiple routers in parallel
  - all_routers (boolean, default false): Probe all configured routers in parallel
  - protocol ('both' | 'rest' | 'api'): Protocol(s) to test (default: 'both')
  - response_format ('markdown' | 'json'): Output format`,
      inputSchema: TestConnectionSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const isMulti =
          args.all_routers || (args.routers !== undefined && args.routers.length > 0);
        if (isMulti) {
          const targetIds =
            args.routers && args.routers.length > 0
              ? Array.from(new Set(args.routers))
              : manager.registry.list().map((p) => p.id);

          const results = await Promise.all(
            targetIds.map(async (id) => {
              if (!manager.registry.has(id)) {
                return {
                  router: id,
                  reachable: false,
                  error: `Unknown router profile '${id}'`,
                };
              }
              const profile = manager.registry.resolve(id);
              const probe = await probeRouterConnection(profile, args.protocol);
              const restOk = (probe.rest as { ok?: boolean } | undefined)?.ok === true;
              const apiOk = (probe.api as { ok?: boolean } | undefined)?.ok === true;
              return {
                ...probe,
                reachable: restOk || apiOk,
              };
            })
          );

          const reachableCount = results.filter((r) => r.reachable === true).length;
          return buildSingleResult({
            title: `Fleet Connection Probe (${reachableCount}/${results.length} reachable)`,
            router: "fleet",
            protocol: "gateway",
            data: {
              total: results.length,
              reachable: reachableCount,
              unreachable: results.length - reachableCount,
              results,
            },
            responseFormat: args.response_format,
          });
        }

        const profile = manager.registry.resolve(resolveRouterParam(args));
        const results = await probeRouterConnection(profile, args.protocol);

        return buildSingleResult({
          title: `Connection Probe: ${profile.id}`,
          router: profile.id,
          protocol: "gateway",
          data: results,
          responseFormat: args.response_format,
        });
      })
  );

  const ManageRouterProfileSchema = z
    .object({
      action: z
        .enum(["add", "update", "remove", "set_default", "clear_default"])
        .describe("Profile operation: 'add', 'update', 'remove', 'set_default', or 'clear_default'"),
      id: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[a-zA-Z0-9._-]+$/, "Router ID must match [a-zA-Z0-9._-]+")
        .optional()
        .describe("Router profile ID (required for add/update/remove/set_default; omit for clear_default)"),
      host: z.string().min(1).optional().describe("Router IP or hostname"),
      username: z.string().min(1).optional().describe("RouterOS API/REST write username"),
      password: z.string().optional().describe("RouterOS write password"),
      readUsername: z
        .string()
        .min(1)
        .optional()
        .describe("Optional separate read-only RouterOS username (e.g. group 'read,api,rest-api') used for read queries"),
      readPassword: z
        .string()
        .optional()
        .describe("Optional password for readUsername"),
      description: z.string().max(300).optional(),
      tags: z.array(z.string().min(1).max(40)).max(50).optional(),
      transportPreference: z.enum(["auto", "rest", "api"]).optional(),
      restEnabled: z.boolean().optional(),
      restProtocol: z.enum(["https", "http"]).optional(),
      restPort: z.number().int().min(1).max(65535).optional(),
      restTlsVerify: z.boolean().optional(),
      restCaCertPath: z.string().min(1).optional().describe("Optional path to CA bundle PEM for REST TLS"),
      apiEnabled: z.boolean().optional(),
      apiTls: z.boolean().optional(),
      apiPort: z.number().int().min(1).max(65535).optional(),
      apiTlsVerify: z.boolean().optional(),
      apiCaCertPath: z.string().min(1).optional().describe("Optional path to CA bundle PEM for Binary API TLS"),
      timeoutMs: z.number().int().min(500).max(120000).optional(),
      makeDefault: z
        .boolean()
        .default(false)
        .describe("Also set this router as default"),
      persist: z
        .boolean()
        .default(false)
        .describe("Persist updated profiles atomically to MIKROTIK_CONFIG_PATH / MIKROTIK_PERSIST_PATH"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_router_profile",
    {
      title: "Manage Gateway Router Profiles",
      description: `Dynamically add, update, remove, set_default, or clear_default MikroTik router profile in the gateway.

Allows onboarding or updating MikroTik devices at runtime without restarting the MCP gateway.
Use action='clear_default' on multi-router setups to require an explicit 'router' parameter on every call.
Optionally persists registry changes atomically back to MIKROTIK_CONFIG_PATH / MIKROTIK_PERSIST_PATH (in Docker defaults to /app/config/routers.yaml).

Args:
  - action ('add' | 'update' | 'remove' | 'set_default' | 'clear_default')
  - id (string): Router profile ID (omit for clear_default)
  - host, username, password, rest*, api*, makeDefault, persist`,
      inputSchema: ManageRouterProfileSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const notifyResourceChange = () => {
          if (server.isConnected()) {
            void server.server.sendResourceListChanged().catch(() => {});
          }
        };

        if (args.action === "clear_default") {
          manager.registry.setDefaultRouter(undefined);
          let persistedPath: string | undefined;
          if (args.persist) {
            persistedPath = persistRegistry(manager);
          }
          notifyResourceChange();
          return buildSingleResult({
            title: "Default Router Cleared",
            router: "gateway",
            protocol: "gateway",
            data: {
              defaultRouter: null,
              ...(persistedPath ? { persisted: true, persist_path: persistedPath } : {}),
            },
            responseFormat: args.response_format,
          });
        }

        if (!args.id) {
          throw new Error(`'id' is required for action='${args.action}'.`);
        }

        if (args.action === "set_default") {
          manager.registry.setDefaultRouter(args.id);
          let persistedPath: string | undefined;
          if (args.persist) {
            persistedPath = persistRegistry(manager);
          }
          notifyResourceChange();
          return buildSingleResult({
            title: "Default Router Updated",
            router: args.id,
            protocol: "gateway",
            data: {
              defaultRouter: args.id,
              ...(persistedPath ? { persisted: true, persist_path: persistedPath } : {}),
            },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "remove") {
          const removed = manager.registry.remove(args.id);
          await manager.invalidateRouter(args.id);
          let persistedPath: string | undefined;
          if (args.persist) {
            persistedPath = persistRegistry(manager);
          }
          notifyResourceChange();
          return buildSingleResult({
            title: "Router Profile Removed",
            router: args.id,
            protocol: "gateway",
            data: {
              removed,
              id: args.id,
              ...(persistedPath ? { persisted: true, persist_path: persistedPath } : {}),
            },
            responseFormat: args.response_format,
          });
        }

        const existing = manager.registry.has(args.id)
          ? manager.registry.resolve(args.id)
          : undefined;

        if (args.action === "add" && existing) {
          throw new Error(
            `Router profile '${args.id}' already exists. Use action='update' to modify it.`
          );
        }
        if (args.action === "update" && !existing) {
          throw new Error(
            `Router profile '${args.id}' does not exist. Use action='add' to create it.`
          );
        }

        const merged = RouterProfileSchema.parse({
          id: args.id,
          host: args.host ?? existing?.host,
          description: args.description ?? existing?.description,
          tags: args.tags ?? existing?.tags ?? [],
          transportPreference:
            args.transportPreference ?? existing?.transportPreference ?? "auto",
          username: args.username ?? existing?.username,
          password: args.password ?? existing?.password ?? "",
          ...(args.readUsername ?? existing?.readUsername
            ? {
                readUsername: args.readUsername ?? existing?.readUsername,
                readPassword: args.readPassword ?? existing?.readPassword,
              }
            : {}),
          rest: {
            enabled: args.restEnabled ?? existing?.rest.enabled ?? true,
            protocol: args.restProtocol ?? existing?.rest.protocol ?? "https",
            port: args.restPort ?? existing?.rest.port,
            basePath: existing?.rest.basePath ?? "/rest",
            tlsVerify: args.restTlsVerify ?? existing?.rest.tlsVerify ?? true,
            caCertPath: args.restCaCertPath ?? existing?.rest.caCertPath,
            timeoutMs: args.timeoutMs ?? existing?.rest.timeoutMs ?? 30000,
          },
          api: {
            enabled: args.apiEnabled ?? existing?.api.enabled ?? true,
            tls: args.apiTls ?? existing?.api.tls ?? true,
            port: args.apiPort ?? existing?.api.port,
            tlsVerify: args.apiTlsVerify ?? existing?.api.tlsVerify ?? true,
            caCertPath: args.apiCaCertPath ?? existing?.api.caCertPath,
            timeoutMs:
              args.timeoutMs !== undefined
                ? Math.min(args.timeoutMs, 60000)
                : existing?.api.timeoutMs ?? 15000,
          },
        });

        const hasStoredSecrets =
          existing &&
          ((existing.password.length > 0 && args.password === undefined) ||
            ((existing.readPassword ?? "").length > 0 && args.readPassword === undefined));
        if (existing && hasStoredSecrets) {
          const hostChanged = merged.host !== existing.host;
          const restPortChanged =
            resolveRestPort(merged.rest) !== resolveRestPort(existing.rest);
          const apiPortChanged =
            resolveApiPort(merged.api) !== resolveApiPort(existing.api);
          const tlsWeakened =
            (merged.rest.protocol === "http" && existing.rest.protocol === "https") ||
            (merged.api.tls === false && existing.api.tls === true) ||
            (merged.rest.tlsVerify === false && existing.rest.tlsVerify === true) ||
            (merged.api.tlsVerify === false && existing.api.tlsVerify === true) ||
            merged.rest.caCertPath !== existing.rest.caCertPath ||
            merged.api.caCertPath !== existing.api.caCertPath;

          if (hostChanged || restPortChanged || apiPortChanged || tlsWeakened) {
            throw new MikroTikError(
              `Changing host, port, CA certificate, or disabling TLS on existing router '${args.id}' requires explicitly re-supplying 'password'${existing.readPassword ? " and 'readPassword'" : ""}.`,
              {
                routerId: args.id,
                protocol: "gateway",
                hint: "This prevents forwarding stored credentials to an unverified or plaintext endpoint.",
              }
            );
          }
        }

        await manager.invalidateRouter(args.id);
        manager.registry.upsert(merged, args.makeDefault);

        let persistedPath: string | undefined;
        if (args.persist) {
          persistedPath = persistRegistry(manager);
        }
        notifyResourceChange();

        return buildSingleResult({
          title: `Router Profile ${args.action === "add" ? "Added" : "Updated"}`,
          router: merged.id,
          protocol: "gateway",
          data: {
            ...sanitizeProfileForOutput(
              merged,
              manager.registry.getDefaultRouterId()
            ),
            ...(persistedPath ? { persisted: true, persist_path: persistedPath } : {}),
          },
          responseFormat: args.response_format,
        });
      })
  );

  const ManageGatewayPolicySchema = z
    .object({
      action: z
        .enum([
          "get",
          "update_settings",
          "upsert_token_policy",
          "enable_token_policy",
          "disable_token_policy",
          "revoke_token_policy",
        ])
        .describe("Gateway DB policy operation"),
      settings: z
        .object({
          readOnlyMode: z.boolean().optional(),
          denyPowerActions: z.boolean().optional(),
          allowInsecureNoAuth: z.boolean().optional(),
          allowedHosts: z.array(z.string().min(1)).optional(),
          allowedOrigins: z.array(z.string().min(1)).optional(),
          allowedClientIps: z.array(z.string().min(1)).optional(),
          ingestAllowedIps: z.array(z.string().min(1)).optional(),
          dashboardAllowedIps: z.array(z.string().min(1)).optional(),
          trustedProxies: z.array(z.string().min(1)).optional(),
          watchEnabled: z.boolean().optional(),
          watchIntervalSec: z.number().int().min(15).max(86400).optional(),
          dashboardEnabled: z.boolean().optional(),
          routerAuditLog: z.boolean().optional(),
          routerLogMarkers: z.boolean().optional(),
          idsAutoBanEnabled: z.boolean().optional(),
          idsAutoBanRouter: z.string().min(1).max(64).optional(),
          idsAutoBanTimeout: z
            .string()
            .regex(/^\d+[smhdw]$/i, "Timeout must be a RouterOS duration like '1h', '4h', '30m'")
            .optional(),
          idsAutoBanCrowdSecOnly: z.boolean().optional(),
          idsAutoBanMinSeverity: z.enum(["critical", "warning"]).optional(),
        })
        .strict()
        .optional()
        .describe("Gateway settings patch for action='update_settings'"),
      policy_id: z
        .string()
        .min(1)
        .max(64)
        .optional()
        .describe("Access policy ID for token policy operations"),
      label: z.string().min(1).max(120).optional().describe("Human label for token policy"),
      role: z
        .enum(["admin", "readonly", "ingest"])
        .default("readonly")
        .describe("Bearer token policy role ('admin', 'readonly', or 'ingest' for /api/ingest/* only)"),
      token: z
        .string()
        .min(8)
        .optional()
        .describe("Optional explicit Bearer token string (auto-generated securely if omitted on creation)"),
      deny_power_actions: z
        .boolean()
        .default(false)
        .describe("Block reboot/shutdown/reset-configuration even for this token"),
      enabled: z.boolean().default(true).describe("Whether token policy is active"),
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_gateway_policy",
    {
      title: "Manage SQLite Gateway Settings & Access Policies",
      description: `Inspect or update the SQLite gateway database (single source of truth for gateway settings, router profiles, and SHA-256 Bearer access policies).

Actions:
  - get: Return sanitized gateway settings, DB path, router count, and token policy summaries (secrets masked)
  - update_settings: Persist gateway security/monitoring policy changes into SQLite
  - upsert_token_policy / enable_token_policy / disable_token_policy / revoke_token_policy: Manage Bearer auth policies`,
      inputSchema: ManageGatewayPolicySchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const db = manager.db;
        if (!db) {
          throw new MikroTikError(
            "SQLite gateway database is not attached in this process.",
            {
              protocol: "gateway",
              hint: "Start gateway with MCP_DB_PATH or --db-path so settings, profiles, and policies persist in SQLite.",
            }
          );
        }

        if (args.action === "get") {
          return buildSingleResult({
            title: "Gateway Policy & SQLite State",
            router: "gateway",
            protocol: "gateway",
            data: {
              db_path: db.dbPath,
              bootstrapped: db.isBootstrapped(),
              bootstrap_source: db.getSchemaMeta("bootstrap_source") ?? null,
              bootstrap_completed: db.getSchemaMeta("bootstrap_completed") ?? null,
              default_router: db.getDefaultRouterId() ?? null,
              routers_count: db.listRouterProfiles().length,
              settings: db.getPersistedSettings() ?? null,
              access_policies: db.listAccessPolicies(),
            },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "update_settings") {
          if (!args.settings) {
            throw new Error("'settings' object is required for action='update_settings'.");
          }
          const updated = db.updatePersistedSettings(args.settings);
          return buildSingleResult({
            title: "Updated SQLite Gateway Settings",
            router: "gateway",
            protocol: "gateway",
            data: { db_path: db.dbPath, settings: updated },
            responseFormat: args.response_format,
          });
        }

        if (!args.policy_id) {
          throw new Error(`'policy_id' is required for action='${args.action}'.`);
        }

        if (args.action === "upsert_token_policy") {
          const result = db.upsertAccessPolicy({
            id: args.policy_id,
            label: args.label,
            role: args.role,
            token: args.token,
            denyPowerActions: args.deny_power_actions,
            enabled: args.enabled,
          });
          return buildSingleResult({
            title: `Access Policy Saved (${args.policy_id})`,
            router: "gateway",
            protocol: "gateway",
            data: {
              db_path: db.dbPath,
              policy: result.policy,
              ...(result.generatedToken
                ? {
                    generated_token_once: result.generatedToken,
                    note: "Store this generated Bearer token securely; only its SHA-256 hash is saved in SQLite.",
                  }
                : {}),
            },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "enable_token_policy" || args.action === "disable_token_policy") {
          const ok = db.setAccessPolicyEnabled(args.policy_id, args.action === "enable_token_policy");
          return buildSingleResult({
            title: `Access Policy ${args.action === "enable_token_policy" ? "Enabled" : "Disabled"}`,
            router: "gateway",
            protocol: "gateway",
            data: { db_path: db.dbPath, policy_id: args.policy_id, updated: ok },
            responseFormat: args.response_format,
          });
        }

        // revoke_token_policy
        const removed = db.deleteAccessPolicy(args.policy_id);
        return buildSingleResult({
          title: `Access Policy Revoked (${args.policy_id})`,
          router: "gateway",
          protocol: "gateway",
          data: { db_path: db.dbPath, policy_id: args.policy_id, removed },
          responseFormat: args.response_format,
        });
      })
  );
}

export function persistRegistry(manager: RouterManager): string {
  const cfgPath = manager.registry.persistPath ?? manager.registry.configPath;
  if (!cfgPath && manager.db) {
    return manager.db.dbPath;
  }
  if (!cfgPath) {
    throw new MikroTikError(
      "Cannot persist router profiles: neither SQLite DB nor MIKROTIK_CONFIG_PATH/MIKROTIK_PERSIST_PATH is configured.",
      {
        protocol: "gateway",
        hint: "Configure MCP_DB_PATH (SQLite single source of truth) or MIKROTIK_CONFIG_PATH/MIKROTIK_PERSIST_PATH.",
      }
    );
  }
  const resolved = path.resolve(cfgPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
  const routersObj: Record<string, unknown> = {};
  for (const p of manager.registry.list()) {
    routersObj[p.id] = manager.registry.getEntryForPersistence(p.id);
  }
  const doc = {
    defaultRouter: manager.registry.getDefaultRouterId(),
    routers: routersObj,
  };
  const ext = path.extname(resolved).toLowerCase();
  const content =
    ext === ".json" ? JSON.stringify(doc, null, 2) : yaml.dump(doc);
  const tmpPath = `${resolved}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, resolved);
  return resolved;
}
