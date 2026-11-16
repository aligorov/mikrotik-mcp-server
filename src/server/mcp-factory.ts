import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  classifyToolExecution,
  sanitizeAuditValue,
} from "../logging/mcp-audit.js";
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

export const SERVER_NAME = "mikrotik-mcp-server";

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
  return "1.1.0";
}

export const SERVER_VERSION = resolveServerVersion();

function extractResultErrorText(result: CallToolResult | undefined): string | undefined {
  if (!result?.isError) return undefined;
  const first = result.content?.[0];
  if (first && first.type === "text") {
    return first.text.slice(0, 200);
  }
  return "Tool returned error";
}

function installAuditToolWrapper(server: McpServer, manager: RouterManager): void {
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
      if (!resolvedRouter) {
        try {
          resolvedRouter = manager.registry.getDefaultRouterId();
        } catch {
          // Ignore when no default router is set
        }
      }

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
        errorText = err instanceof Error ? err.message.slice(0, 200) : String(err).slice(0, 200);
        throw err;
      } finally {
        const durationMs = Date.now() - startedAt;
        const sanitizedArgs = rawArgs
          ? (sanitizeAuditValue(rawArgs) as Record<string, unknown>)
          : undefined;
        manager.auditLogger.record({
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
          args: sanitizedArgs,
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
            tool: name,
            action: cls.action,
            target: cls.target,
            status,
            error: errorText,
          });
        }
      }
    };

    return originalRegisterTool(name, config, wrappedCb);
  }) as typeof server.registerTool;
}

/**
 * Create a fully-configured McpServer bound to the shared RouterManager.
 * Each HTTP session (or stdio process) creates its own McpServer instance per MCP SDK v1 contract.
 */
export function createMikrotikMcpServer(manager: RouterManager): McpServer {
  const server = new McpServer(
    {
      name: SERVER_NAME,
      version: SERVER_VERSION,
    },
    {
      capabilities: {
        logging: {},
      },
    }
  );

  installAuditToolWrapper(server, manager);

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
