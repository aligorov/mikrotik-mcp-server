#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadGatewayRuntimeConfig, RouterRegistry } from "./config/loader.js";
import { RouterManager } from "./clients/router-manager.js";
import { createMikrotikMcpServer, SERVER_VERSION } from "./server/mcp-factory.js";
import { startHttpGateway } from "./server/http-gateway.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.error(`MikroTik RouterOS 7.24+ MCP Gateway (mikrotik-mcp-gateway) v${SERVER_VERSION}

Usage:
  npx -y mikrotik-mcp-gateway [options]
  mikrotik-mcp-gateway [options]

Transports:
  --stdio                 Run in stdio mode (default, for Claude Desktop, Cursor, Codex)
  --http                  Run in Streamable HTTP mode (for remote MCP hosts / Docker)

HTTP options:
  --host <ip>             Bind host (default: 127.0.0.1)
  --port <port>           Listen port (default: 3000)
  --path <path>           MCP endpoint path (default: /mcp)

Router options:
  --config <path>         Path to routers YAML configuration file

Environment variables:
  MIKROTIK_HOST           Router IP or hostname (e.g. 192.168.88.1)
  MIKROTIK_USERNAME       API username (default: admin)
  MIKROTIK_PASSWORD       API password
  MCP_TRANSPORT           "stdio" or "http" (default: stdio)
  MCP_BEARER_TOKEN        Required in HTTP mode (unless MCP_ALLOW_INSECURE_NO_AUTH=true)

Info:
  -h, --help              Show this help message
  -v, --version           Show version
`);
    process.exit(0);
  }

  if (args.includes("--version") || args.includes("-v")) {
    console.error(`mikrotik-mcp-gateway v${SERVER_VERSION}`);
    process.exit(0);
  }

  const runtime = loadGatewayRuntimeConfig(args);
  const registry = RouterRegistry.fromEnvironment(runtime);
  const manager = new RouterManager(registry, {
    auditLogPath: runtime.auditLogPath,
    routerAuditLog: Boolean(runtime.routerAuditLog),
    routerLogMarkers: Boolean(runtime.routerLogMarkers),
  });
  manager.warmAuditLogging();

  let shuttingDown = false;
  if (runtime.transport === "stdio") {
    const server = createMikrotikMcpServer(manager, {
      accessMode: runtime.readOnlyMode ? "readonly" : "admin",
      denyPowerActions: runtime.denyPowerActions,
    });
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error(
      `[mikrotik-mcp-gateway] Running in stdio mode (${registry.list().length} router(s) configured)`
    );

    const shutdown = async (exitCode = 0) => {
      if (shuttingDown) return;
      shuttingDown = true;
      await server.close().catch(() => {});
      await manager.closeAll().catch(() => {});
      process.exit(exitCode);
    };
    process.on("SIGINT", () => void shutdown(0));
    process.on("SIGTERM", () => void shutdown(0));
    process.on("unhandledRejection", (reason) => {
      console.error("[mikrotik-mcp-gateway] Unhandled promise rejection:", reason);
    });
    process.on("uncaughtException", (err) => {
      console.error("[mikrotik-mcp-gateway] Uncaught exception:", err);
      void shutdown(1);
    });
    return;
  }

  const gateway = await startHttpGateway(runtime, manager);
  const addr = gateway.server.address();
  const actualPort =
    addr && typeof addr === "object" ? addr.port : runtime.httpPort;
  console.error(
    `[mikrotik-mcp-gateway] Streamable HTTP gateway listening on http://${runtime.httpHost}:${actualPort}${runtime.httpPath} ` +
      `(auth=${runtime.bearerTokens.length > 0 ? "bearer" : "DISABLED"}, routers=${registry.list().length})`
  );

  const shutdown = async (exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error("[mikrotik-mcp-gateway] Shutting down...");
    await gateway.close().catch(() => {});
    await manager.closeAll().catch(() => {});
    process.exit(exitCode);
  };
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));
  process.on("unhandledRejection", (reason) => {
    console.error("[mikrotik-mcp-gateway] Unhandled promise rejection:", reason);
  });
  process.on("uncaughtException", (err) => {
    console.error("[mikrotik-mcp-gateway] Uncaught exception:", err);
    void shutdown(1);
  });
}

main().catch((err) => {
  console.error(
    `[mikrotik-mcp-gateway] Fatal startup error: ${err instanceof Error ? err.message : String(err)}`
  );
  process.exit(1);
});
