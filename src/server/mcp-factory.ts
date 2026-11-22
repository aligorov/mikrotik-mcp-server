import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { RouterManager } from "../clients/router-manager.js";
import { classifyToolExecution } from "../logging/mcp-audit.js";
import { registerGatewayTools } from "../tools/gateway-tools.js";
import { registerGenericTools } from "../tools/generic-tools.js";
import { registerSystemTools } from "../tools/system-tools.js";
import { registerNetworkTools } from "../tools/network-tools.js";
import { registerFirewallTools } from "../tools/firewall-tools.js";
import { registerVpnAndWifiTools } from "../tools/vpn-wifi-tools.js";
import { registerContainerAndAppTools } from "../tools/container-app-tools.js";
import { registerDiagnosticTools } from "../tools/diagnostic-tools.js";
import { registerArchitectTools } from "../tools/architect-tools.js";
import { registerMikrotikResources } from "../resources/mikrotik-resources.js";
import { registerMikrotikPrompts } from "../prompts/mikrotik-prompts.js";

export const SERVER_NAME = "mikrotik-mcp-gateway";

function resolveServerVersion(): string {
  const fromEnv = process.env.MIKROTIK_MCP_VERSION?.trim();
  if (fromEnv) return fromEnv;
  try {
    const pkgUrl = new URL("../../package.json", import.meta.url);
    const parsed = JSON.parse(fs.readFileSync(pkgUrl, "utf8")) as {
      version?: unknown;
    };
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      return parsed.version.trim();
    }
  } catch {
    // Fallback when running as a standalone bundle without package.json nearby
  }
  return "1.3.0";
}

export const SERVER_VERSION = resolveServerVersion();

function extractResultErrorText(result: CallToolResult | undefined): string | undefined {
  if (!result?.isError) return undefined;
  const first = result.content?.[0];
  if (first && first.type === "text") {
    return first.text;
  }
  return "Tool returned error";
}

interface ToolLifecycle {
  // Return a completion callback; it runs after the actual tool and its audit finish.
  onToolStart?: () => () => void;
}

function installAuditToolWrapper(server: McpServer, manager: RouterManager, lifecycle: ToolLifecycle): void {
  const originalRegisterTool = server.registerTool.bind(server) as (
    name: string,
    config: unknown,
    cb: (...args: unknown[]) => Promise<CallToolResult>
  ) => unknown;

  server.registerTool = ((
    name: string,
    config: unknown,
    cb: (...args: unknown[]) => Promise<CallToolResult>
  ) => {
    const wrappedCb = async (...cbArgs: unknown[]): Promise<CallToolResult> => {
      const startedAt = Date.now();
      const rawArgs =
        cbArgs.length >= 2 && cbArgs[0] && typeof cbArgs[0] === "object"
          ? (cbArgs[0] as Record<string, unknown>)
          : undefined;
      const cls = classifyToolExecution(name, rawArgs);

      let resolvedRouter = cls.routerId;
      if (!cls.multiRouter && !resolvedRouter) {
        try {
          resolvedRouter = manager.registry.getDefaultRouterId();
        } catch {
          // Ignore when no default router is set
        }
      }

      const executeTool = async (): Promise<CallToolResult> => {
        if (!cls.skipRouterProvisioning && resolvedRouter && manager.registry.has(resolvedRouter)) {
          if (cls.mutating) {
            await manager.auditLogger.ensureRouterAuditLogging(manager, resolvedRouter);
          } else {
            void manager.auditLogger.ensureRouterAuditLogging(manager, resolvedRouter);
          }
        }

        let status: "ok" | "error" = "ok";
        let errorText: string | undefined;

        try {
          const result = await cb(...cbArgs);
          if (result?.isError) {
            status = "error";
            errorText = extractResultErrorText(result);
          }
          return result;
        } catch (err) {
          status = "error";
          errorText = err instanceof Error ? err.message : String(err);
          throw err;
        } finally {
          const durationMs = Date.now() - startedAt;
          // The logger needs raw protected values to scrub echoed errors before
          // truncation; only its sanitized return value may reach router markers.
          const auditEntry = manager.auditLogger.record({
            ts: new Date().toISOString(),
            router: resolvedRouter,
            protocol:
              typeof rawArgs?.protocol === "string" ? rawArgs.protocol : undefined,
            tool: name,
            action: cls.action,
            target: cls.target,
            mutating: cls.mutating,
            status,
            durationMs,
            args: rawArgs,
            ...(errorText ? { error: errorText } : {}),
          });

          if (
            name === "mikrotik_manage_router_profile" &&
            status === "ok" &&
            (cls.action === "add" || cls.action === "update") &&
            resolvedRouter &&
            manager.registry.has(resolvedRouter)
          ) {
            void manager.auditLogger.ensureRouterAuditLogging(manager, resolvedRouter);
          }

          if (
            cls.mutating &&
            !cls.skipRouterMarker &&
            resolvedRouter &&
            manager.registry.has(resolvedRouter)
          ) {
            await manager.auditLogger.emitRouterMarker(manager, {
              routerId: resolvedRouter,
              tool: auditEntry.tool,
              action: auditEntry.action,
              target: auditEntry.target,
              status,
              error: auditEntry.error,
            });
          }
        }
      };

      const shouldLockRouter =
        cls.mutating &&
        !cls.multiRouter &&
        !cls.skipRouterLock &&
        Boolean(resolvedRouter) &&
        manager.registry.has(resolvedRouter!);

      return shouldLockRouter
        ? manager.withRouterLock(resolvedRouter!, executeTool)
        : executeTool();
    };

    return originalRegisterTool(name, config, async (...args: unknown[]) => {
      const finished = lifecycle.onToolStart?.();
      try {
        return await wrappedCb(...args);
      } finally {
        finished?.();
      }
    });
  }) as typeof server.registerTool;
}

function buildServerInstructions(manager: RouterManager): string {
  const profiles = manager.registry.list();
  if (profiles.length === 0) {
    return [
      "MikroTik RouterOS 7.24+ MCP Gateway is connected, but 0 routers are configured.",
      "Proactively offer the user these connection options:",
      "1. Connect right now in chat: ask for router host/IP, username, password, and whether SSL (www-ssl 443 / api-ssl 8729) or plaintext (www 80 / api 8728) is enabled, then register via `mikrotik_manage_router_profile`.",
      "2. Single router via MCP config `env`: set MIKROTIK_HOST, MIKROTIK_USERNAME, MIKROTIK_PASSWORD (add MIKROTIK_REST_PROTOCOL=http and MIKROTIK_API_TLS=false if SSL is disabled).",
      "3. Multi-router inventory via YAML: pass `--config /path/to/routers.yaml`.",
      "Call `mikrotik_list_routers` anytime to show full setup instructions and RouterOS commands.",
    ].join("\n");
  }

  const defaultId = manager.registry.getDefaultRouterId();
  const routerIds = profiles.map((p) => p.id).join(", ");
  return [
    `MikroTik RouterOS 7.24+ MCP Gateway (${profiles.length} router(s): ${routerIds}${defaultId ? `; default: ${defaultId}` : "; no default — pass explicit 'router' parameter"}).`,
    profiles.length >= 2
      ? "Multi-router fleet active: use `mikrotik_test_connection` (with `all_routers=true`), `mikrotik_fleet_overview`, `mikrotik_compare_routers`, and `mikrotik_fleet_execute` for parallel multi-router validation and configuration."
      : "Call `mikrotik_test_connection` or `mikrotik_router_snapshot` before making changes, and validate scripts with `mikrotik_validate_script`.",
  ].join("\n");
}

/**
 * Create a fully-configured McpServer bound to the shared RouterManager.
 * Each HTTP session (or stdio process) creates its own McpServer instance per MCP SDK v1 contract.
 */
export function createMikrotikMcpServer(manager: RouterManager, lifecycle: ToolLifecycle = {}): McpServer {
  const server = new McpServer(
    {
      name: SERVER_NAME,
      version: SERVER_VERSION,
    },
    {
      capabilities: {
        logging: {},
      },
      instructions: buildServerInstructions(manager),
    }
  );

  installAuditToolWrapper(server, manager, lifecycle);

  registerGatewayTools(server, manager);
  registerArchitectTools(server, manager);
  registerGenericTools(server, manager);
  registerSystemTools(server, manager);
  registerNetworkTools(server, manager);
  registerFirewallTools(server, manager);
  registerVpnAndWifiTools(server, manager);
  registerContainerAndAppTools(server, manager);
  registerDiagnosticTools(server, manager);

  registerMikrotikResources(server, manager);
  registerMikrotikPrompts(server);

  return server;
}
