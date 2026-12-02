#!/usr/bin/env node
import os from "node:os";
import path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  initializeGatewayFromDatabase,
  loadGatewayRuntimeConfig,
} from "./config/loader.js";
import { GatewayDatabase } from "./storage/gateway-db.js";
import { RouterManager } from "./clients/router-manager.js";
import { createMikrotikMcpServer, SERVER_VERSION } from "./server/mcp-factory.js";
import { startHttpGateway } from "./server/http-gateway.js";
import type { GatewayRuntimeConfig } from "./config/schema.js";

function resolveGatewayDbPath(runtime: GatewayRuntimeConfig): string {
  if (runtime.dbPath) return runtime.dbPath;
  if (runtime.auditLogPath) {
    return path.join(path.dirname(runtime.auditLogPath), "gateway.db");
  }
  if (runtime.snapshotDir) {
    return path.join(path.dirname(runtime.snapshotDir), "gateway.db");
  }
  if (runtime.persistPath) {
    return path.join(path.dirname(path.resolve(runtime.persistPath)), "gateway.db");
  }
  return path.join(os.homedir(), ".mikrotik-mcp", "gateway.db");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.error(`MikroTik RouterOS 7.24+ MCP Gateway (mikrotik-mcp-gateway) v${SERVER_VERSION}

Usage:
  npx -y mikrotik-mcp-gateway [options]
  mikrotik-mcp-gateway [options]

Transports:
  --stdio                           Run in stdio mode (default, for Claude Desktop, Cursor, Codex)
  --http                            Run in Streamable HTTP mode (for remote MCP hosts / Docker)

HTTP & Security options:
  --host <ip>                       Bind host (default: 127.0.0.1)
  --port <port>                     Listen port (default: 3000)
  --path <path>                     MCP endpoint path (default: /mcp)
  --read-only                       Enforce read-only mode across all sessions
  --dashboard-allowed-ips <cidrs>   Comma-separated IP/CIDR allowlist for /dashboard
  --allowed-client-ips <cidrs>      Comma-separated IP/CIDR allowlist for gateway
  --trusted-proxies <cidrs>         Trusted reverse-proxy IP/CIDRs allowed to supply X-Forwarded-For

Router & Storage options:
  --config <path>                   Path to routers YAML/JSON configuration file (initial seed if DB empty)
  --db-path <path>                  SQLite gateway state DB path (single source of truth for settings/profiles/policies)
  --audit-log <path>                Path to JSONL MCP audit log
  --snapshot-dir <path>             Directory for local .rsc configuration snapshots

Environment variables:
  MIKROTIK_HOST                     Router IP/host or comma-separated list (e.g. 192.168.88.1)
  MIKROTIK_USERNAME                 API username (default: admin)
  MIKROTIK_PASSWORD                 API password
  MCP_TRANSPORT                     "stdio" or "http" (default: stdio)
  MCP_BEARER_TOKEN                  Admin Bearer token(s) (or MCP_BEARER_TOKENS / MCP_READONLY_TOKENS)
  MCP_READONLY_MODE                 Set "true" to block all mutating operations
  MCP_DENY_POWER_ACTIONS            Set "true" to block reboot/shutdown/reset-configuration
  MCP_SNAPSHOT_DIR                  Local snapshot directory (default: ./.mikrotik-snapshots)
  MCP_WATCH_ENABLED                 Set "true" to enable background FleetWatcher sweeps
  MCP_WATCH_INTERVAL_SEC            Background watcher interval in seconds (default: 60)
  MCP_ALERT_WEBHOOK_URL             Optional HTTP(S) webhook URL for incident alerts
  MCP_DASHBOARD_ALLOWED_IPS         IP/CIDR allowlist for Web Dashboard
  MCP_ALLOWED_CLIENT_IPS            IP/CIDR allowlist for entire HTTP gateway
  MCP_TRUSTED_PROXIES               Trusted reverse-proxy IP/CIDRs for X-Forwarded-For

Info:
  -h, --help                        Show this help message
  -v, --version                     Show version
`);
    process.exit(0);
  }

  if (args.includes("--version") || args.includes("-v")) {
    console.error(`mikrotik-mcp-gateway v${SERVER_VERSION}`);
    process.exit(0);
  }

  const initialRuntime = loadGatewayRuntimeConfig(args);
  const dbPath = resolveGatewayDbPath(initialRuntime);

  if (args.includes("--container-ready")) {
    try {
      const db = new GatewayDatabase(dbPath);
      try {
        if (!db.isBootstrapped()) {
          process.exitCode = 1;
        }
      } finally {
        db.close();
      }
    } catch {
      process.exitCode = 1;
    }
    return;
  }

  if (args.includes("--container-port")) {
    try {
      const db = new GatewayDatabase(dbPath);
      try {
        const port = db.getPersistedSettings()?.httpPort ?? initialRuntime.httpPort ?? 3000;
        process.stdout.write(`${port}\n`);
      } finally {
        db.close();
      }
    } catch {
      process.stdout.write(`${initialRuntime.httpPort ?? 3000}\n`);
    }
    return;
  }

  const isContainerRun = args.includes("--container-run");
  const initialized = initializeGatewayFromDatabase(initialRuntime, dbPath, {
    applyStoredTransportPaths: isContainerRun,
  });

  if (args.includes("--container-import")) {
    initialized.db.close();
    return;
  }

  const runtime = initialized.runtime;
  if (isContainerRun && runtime.timezone) {
    process.env.TZ = runtime.timezone;
  }
  const registry = initialized.registry;
  const manager = new RouterManager(registry, {
    db: initialized.db,
    incidentsDbPath: runtime.incidentsDbPath,
    auditLogPath: runtime.auditLogPath,
    routerAuditLog: Boolean(runtime.routerAuditLog),
    routerLogMarkers: Boolean(runtime.routerLogMarkers),
    snapshotDir: runtime.snapshotDir,
    watcher: {
      enabled: Boolean(runtime.watchEnabled),
      intervalSec: runtime.watchIntervalSec,
      webhookUrl: runtime.alertWebhookUrl,
      webhookSecret: runtime.alertWebhookSecret,
      allowPrivateWebhooks: runtime.allowPrivateWebhooks,
    },
    autoBan: {
      enabled: runtime.idsAutoBanEnabled,
      routerId: runtime.idsAutoBanRouter,
      timeout: runtime.idsAutoBanTimeout,
      crowdSecOnly: runtime.idsAutoBanCrowdSecOnly,
      minSeverity: runtime.idsAutoBanMinSeverity,
    },
  });
  console.error(
    `[mikrotik-mcp-gateway] SQLite single source of truth: ${initialized.db.dbPath} (${initialized.bootstrappedNow ? "migrated initial config" : "restored state from DB"})`
  );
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
  const authActive =
    Boolean(manager.db?.hasAnyAccessPolicy()) ||
    runtime.bearerTokens.length > 0 ||
    (runtime.readOnlyTokens ?? []).length > 0 ||
    (runtime.ingestTokens ?? []).length > 0;
  console.error(
    `[mikrotik-mcp-gateway] Streamable HTTP gateway listening on http://${runtime.httpHost}:${actualPort}${runtime.httpPath} ` +
      `(auth=${authActive ? "bearer" : "DISABLED"}, routers=${registry.list().length})`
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
