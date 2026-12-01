import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  classifyToolExecution,
  isPowerActionInvocation,
} from "../logging/mcp-audit.js";
import { registerGatewayTools } from "../tools/gateway-tools.js";
import { registerGenericTools } from "../tools/generic-tools.js";
import { registerSystemTools } from "../tools/system-tools.js";
import { registerNetworkTools } from "../tools/network-tools.js";
import { registerFirewallTools } from "../tools/firewall-tools.js";
import { registerVpnAndWifiTools } from "../tools/vpn-wifi-tools.js";
import { registerContainerAndAppTools } from "../tools/container-app-tools.js";
import { registerDiagnosticTools } from "../tools/diagnostic-tools.js";
import { registerPkiAaaTelemetryTools } from "../tools/pki-aaa-telemetry-tools.js";
import { registerL2Ipv6SnifferTools } from "../tools/l2-ipv6-sniffer-tools.js";
import { registerIdsRemediationTools } from "../tools/ids-remediation-tools.js";
import { registerArchitectTools } from "../tools/architect-tools.js";
import { registerSecurityAuditTools } from "../tools/security-audit-tools.js";
import { registerDiscoveryTools } from "../tools/discovery-tools.js";
import { registerSnapshotTools } from "../tools/snapshot-tools.js";
import { registerFleetTools } from "../tools/fleet-tools.js";
import { registerTopologyTools } from "../tools/topology-tools.js";
import { registerMonitoringTools } from "../tools/monitoring-tools.js";
import { registerMikrotikResources } from "../resources/mikrotik-resources.js";
import { registerMikrotikPrompts } from "../prompts/mikrotik-prompts.js";
import { toolErrorResult } from "../tools/helpers.js";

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
  return "2.1.1";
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

export interface ToolLifecycle {
  // Return a completion callback; it runs after the actual tool and its audit finish.
  onToolStart?: () => () => void;
  accessMode?: "admin" | "readonly";
  denyPowerActions?: boolean;
}

const READONLY_SECRET_FIELD_RE =
  /^(?:password|secret|private[-_]?key|pre[-_]?shared[-_]?key|wpa2?[-_]pre[-_]shared[-_]key|passphrase|export[-_]passphrase|eab[-_]hmac[-_]key|auth[-_]?key|tcp[-_]md5[-_]key|authentication[-_]password|encryption[-_]password|key[-_]passphrase|(?:trap[-_])?community|ipsec[-_]secret|pin)$/i;

function scrubReadOnlyObject(
  node: unknown,
  depth = 0,
  extraSecretFieldRe?: RegExp
): unknown {
  if (!node || typeof node !== "object" || depth > 12) return node;
  if (Array.isArray(node)) {
    return node.map((item) => scrubReadOnlyObject(item, depth + 1, extraSecretFieldRe));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const trimmedKey = k.trim();
    if (
      typeof v === "string" &&
      v.length > 0 &&
      (READONLY_SECRET_FIELD_RE.test(trimmedKey) ||
        Boolean(extraSecretFieldRe?.test(trimmedKey)))
    ) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = scrubReadOnlyObject(v, depth + 1, extraSecretFieldRe);
    }
  }
  return out;
}

function redactReadOnlyToolResult(
  result: CallToolResult,
  extraSecretFieldRe?: RegExp
): CallToolResult {
  if (result.isError) return result;
  const content = result.content.map((block) => {
    if (block.type !== "text" || typeof block.text !== "string") return block;
    const trimmed = block.text.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(block.text) as unknown;
        const scrubbed = scrubReadOnlyObject(parsed, 0, extraSecretFieldRe);
        return { ...block, text: JSON.stringify(scrubbed, null, 2) };
      } catch {
        // Fall through to line-level Markdown redaction
      }
    }
    const scrubbedMd = block.text.replace(
      /^(\s*-\s+\*\*([^*]+)\*\*:\s*`)([^`]+)(`)/gm,
      (full, prefix: string, key: string, _val: string, suffix: string) => {
        const trimmedKey = key.trim();
        return READONLY_SECRET_FIELD_RE.test(trimmedKey) ||
          Boolean(extraSecretFieldRe?.test(trimmedKey))
          ? `${prefix}[REDACTED]${suffix}`
          : full;
      }
    );
    return { ...block, text: scrubbedMd };
  });
  const structuredContent = result.structuredContent
    ? (scrubReadOnlyObject(result.structuredContent, 0, extraSecretFieldRe) as Record<
        string,
        unknown
      >)
    : undefined;
  return structuredContent
    ? { ...result, content, structuredContent }
    : { ...result, content };
}

function checkReadOnlySnapshotGuard(
  manager: RouterManager,
  resolvedRouter: string | undefined,
  rawArgs: Record<string, unknown> | undefined
): string | undefined {
  const action = String(rawArgs?.action ?? "list");
  if (action !== "read" && action !== "diff") return undefined;
  if (Boolean(rawArgs?.show_sensitive)) {
    return "Access denied: 'show_sensitive=true' requires admin scope.";
  }
  if (!resolvedRouter || !manager.registry.has(resolvedRouter)) {
    return undefined;
  }
  const idsToCheck: string[] = [];
  if (action === "read") {
    idsToCheck.push(
      typeof rawArgs?.snapshot_id === "string" ? rawArgs.snapshot_id : "latest"
    );
  } else {
    idsToCheck.push(
      typeof rawArgs?.from_snapshot === "string" ? rawArgs.from_snapshot : "latest"
    );
    if (typeof rawArgs?.to_snapshot === "string" && rawArgs.to_snapshot !== "live") {
      idsToCheck.push(rawArgs.to_snapshot);
    }
  }
  for (const snapId of idsToCheck) {
    try {
      const meta = manager.snapshotStore.resolveSnapshotId(resolvedRouter, snapId);
      if (meta.showSensitive) {
        return `Access denied: snapshot '${meta.id}' contains sensitive secrets (showSensitive=true) and requires admin scope.`;
      }
    } catch {
      // Let tool report standard not-found error
    }
  }
  return undefined;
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
        cbArgs.length >= 1 && cbArgs[0] && typeof cbArgs[0] === "object"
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

      // Gateway Policy Gate: Read-Only session / DB policy enforcement
      if (manager.getEffectiveAccessMode(lifecycle.accessMode ?? "admin") === "readonly") {
        const snapGuardErr =
          name === "mikrotik_config_snapshots"
            ? checkReadOnlySnapshotGuard(manager, resolvedRouter, rawArgs)
            : undefined;
        if (cls.mutating || snapGuardErr) {
          const denyMsg =
            snapGuardErr ??
            "Access denied: this MCP session is read-only (MCP_READONLY_MODE or read-only Bearer token). " +
              `Tool '${name}' (action='${cls.action}') requires admin scope.`;
          manager.auditLogger.record({
            ts: new Date().toISOString(),
            router: resolvedRouter,
            protocol: typeof rawArgs?.protocol === "string" ? rawArgs.protocol : undefined,
            tool: name,
            action: cls.action,
            target: cls.target,
            mutating: true,
            status: "error",
            durationMs: Date.now() - startedAt,
            args: rawArgs,
            error: denyMsg,
          });
          return toolErrorResult(denyMsg);
        }
      }

      // Gateway Policy Gate: Power action (reboot/shutdown) protection
      if (
        manager.getEffectiveDenyPowerActions(Boolean(lifecycle.denyPowerActions)) &&
        isPowerActionInvocation(name, rawArgs)
      ) {
        const denyMsg =
          "Access denied: router reboot/shutdown power actions are blocked by gateway policy (MCP_DENY_POWER_ACTIONS=true).";
        manager.auditLogger.record({
          ts: new Date().toISOString(),
          router: resolvedRouter,
          protocol: typeof rawArgs?.protocol === "string" ? rawArgs.protocol : undefined,
          tool: name,
          action: cls.action,
          target: cls.target,
          mutating: true,
          status: "error",
          durationMs: Date.now() - startedAt,
          args: rawArgs,
          error: denyMsg,
        });
        return toolErrorResult(denyMsg);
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
          const rawResult = await cb(...cbArgs);
          const isReadOnlySession =
            manager.getEffectiveAccessMode(lifecycle.accessMode ?? "admin") === "readonly";
          const extraScrubRe =
            (name === "mikrotik_manage_telemetry_export" &&
              String(rawArgs?.target ?? "") === "snmp_community") ||
            String(rawArgs?.path ?? "").includes("snmp/community") ||
            String(rawArgs?.command ?? "").includes("snmp/community") ||
            String(rawArgs?.menu_path ?? "").includes("snmp/community")
              ? /^name$/i
              : undefined;
          const result = isReadOnlySession
            ? redactReadOnlyToolResult(rawResult, extraScrubRe)
            : rawResult;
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

function buildServerInstructions(
  manager: RouterManager,
  accessMode: "admin" | "readonly" = "admin"
): string {
  const modeBanner =
    accessMode === "readonly"
      ? " [READ-ONLY SESSION: only inspection, audits, topology, and non-mutating diagnostics are allowed]"
      : "";
  const profiles = manager.registry.list();
  if (profiles.length === 0) {
    return [
      `MikroTik RouterOS 7.24+ MCP Gateway v${SERVER_VERSION} is connected, but 0 routers are configured.${modeBanner}`,
      "Proactively offer the user these connection options:",
      "1. Connect right now in chat: ask for router host/IP, username, password, and whether SSL (www-ssl 443 / api-ssl 8729) or plaintext (www 80 / api 8728) is enabled, then register via `mikrotik_manage_router_profile`.",
      "2. Single or multi-router via MCP config `env`: set MIKROTIK_HOST (e.g. `core=auto[ha],branch=10.10.20.1[branch]`), MIKROTIK_USERNAME, MIKROTIK_PASSWORD.",
      "3. Multi-router inventory via YAML: pass `--config /path/to/routers.yaml`.",
      "Call `mikrotik_list_routers` anytime to show full setup instructions and RouterOS commands.",
    ].join("\n");
  }

  const defaultId = manager.registry.getDefaultRouterId();
  const routerIds = profiles.map((p) => p.id).join(", ");
  return [
    `MikroTik RouterOS 7.24+ MCP Gateway v${SERVER_VERSION} (${profiles.length} router(s): ${routerIds}${defaultId ? `; default: ${defaultId}` : "; no default — pass explicit 'router' parameter"}).${modeBanner}`,
    profiles.length >= 2
      ? "Multi-router fleet active: use `mikrotik_security_audit`, `mikrotik_topology_map`, `mikrotik_fleet_overview`, `mikrotik_fleet_diff`, `mikrotik_fleet_updates`, `mikrotik_config_snapshots`, `mikrotik_fleet_incidents`, and `mikrotik_fleet_execute` (with canary/templates/pre-snapshots/safe_mode)."
      : "Use `mikrotik_security_audit`, `mikrotik_router_snapshot`, `mikrotik_config_snapshots`, and `mikrotik_discover_routers` before making changes, and validate scripts via `mikrotik_validate_script`.",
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
      instructions: buildServerInstructions(manager, lifecycle.accessMode ?? "admin"),
    }
  );

  installAuditToolWrapper(server, manager, lifecycle);

  registerGatewayTools(server, manager);
  registerGenericTools(server, manager, { denyPowerActions: lifecycle.denyPowerActions });
  registerArchitectTools(server, manager, { denyPowerActions: lifecycle.denyPowerActions });
  registerSecurityAuditTools(server, manager);
  registerDiscoveryTools(server, manager);
  registerSnapshotTools(server, manager);
  registerFleetTools(server, manager);
  registerTopologyTools(server, manager);
  registerMonitoringTools(server, manager);
  registerSystemTools(server, manager);
  registerNetworkTools(server, manager);
  registerFirewallTools(server, manager);
  registerVpnAndWifiTools(server, manager);
  registerContainerAndAppTools(server, manager);
  registerDiagnosticTools(server, manager);
  registerPkiAaaTelemetryTools(server, manager);
  registerL2Ipv6SnifferTools(server, manager);
  registerIdsRemediationTools(server, manager);

  registerMikrotikResources(server, manager);
  registerMikrotikPrompts(server);

  return server;
}
