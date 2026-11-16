#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadGatewayRuntimeConfig, RouterRegistry } from "./config/loader.js";
import { RouterManager } from "./clients/router-manager.js";
import { createMikrotikMcpServer } from "./server/mcp-factory.js";
import { startHttpGateway } from "./server/http-gateway.js";

async function main(): Promise<void> {
  const runtime = loadGatewayRuntimeConfig(process.argv.slice(2));
  const registry = RouterRegistry.fromEnvironment(runtime);
  const manager = new RouterManager(registry, {
    auditLogPath: runtime.auditLogPath,
    routerAuditLog: Boolean(runtime.routerAuditLog),
    routerLogMarkers: Boolean(runtime.routerLogMarkers),
  });
  manager.warmAuditLogging();

  let shuttingDown = false;
  if (runtime.transport === "stdio") {
    const server = createMikrotikMcpServer(manager);
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error(
      `[mikrotik-mcp-server] Running in stdio mode (${registry.list().length} router(s) configured)`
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
      console.error("[mikrotik-mcp-server] Unhandled promise rejection:", reason);
    });
    process.on("uncaughtException", (err) => {
      console.error("[mikrotik-mcp-server] Uncaught exception:", err);
      void shutdown(1);
    });
    return;
  }

  const gateway = await startHttpGateway(runtime, manager);
  const addr = gateway.server.address();
  const actualPort =
    addr && typeof addr === "object" ? addr.port : runtime.httpPort;
  console.error(
    `[mikrotik-mcp-server] Streamable HTTP gateway listening on http://${runtime.httpHost}:${actualPort}${runtime.httpPath} ` +
      `(auth=${runtime.bearerTokens.length > 0 ? "bearer" : "DISABLED"}, routers=${registry.list().length})`
  );

  const shutdown = async (exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error("[mikrotik-mcp-server] Shutting down...");
    await gateway.close().catch(() => {});
    await manager.closeAll().catch(() => {});
    process.exit(exitCode);
  };
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));
  process.on("unhandledRejection", (reason) => {
    console.error("[mikrotik-mcp-server] Unhandled promise rejection:", reason);
  });
  process.on("uncaughtException", (err) => {
    console.error("[mikrotik-mcp-server] Uncaught exception:", err);
    void shutdown(1);
  });
}

main().catch((err) => {
  console.error(
    `[mikrotik-mcp-server] Fatal startup error: ${err instanceof Error ? err.message : String(err)}`
  );
  process.exit(1);
});
