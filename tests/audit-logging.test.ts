import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { RouterOsRestClient, orderRouterOsBodyKeys } from "../src/clients/rest-client.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { RouterRegistry } from "../src/config/loader.js";
import { GatewayRuntimeConfig, RouterProfileSchema } from "../src/config/schema.js";
import {
  McpAuditLogger,
  buildRouterMcpLoggingRules,
  classifyToolExecution,
  parseRouterDiskLogLines,
  sanitizeAuditValue,
  selectAuditDiskTarget,
} from "../src/logging/mcp-audit.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { SERVER_VERSION } from "../src/server/mcp-factory.js";

describe("MCP Audit Logging & RouterOS Logging Provisioning", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!().catch(() => {});
    }
  });

  it("orders RouterOS discriminator keys first and sends Content-Type: application/json on bodyless POST", async () => {
    const ordered = orderRouterOsBodyKeys({
      "disk-file-count": 5,
      name: "mcpdisk",
      target: "disk",
    }) as Record<string, unknown>;
    assert.deepEqual(Object.keys(ordered), ["target", "disk-file-count", "name"]);

    const seen: Array<{ method: string; url: string; contentType?: string; rawBody: string }> = [];
    const srv = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        seen.push({
          method: req.method ?? "",
          url: req.url ?? "",
          contentType: req.headers["content-type"],
          rawBody,
        });
        // Enforce sequential RouterOS key order on PUT /rest/system/logging/action
        if (req.url === "/rest/system/logging/action" && req.method === "PUT") {
          const firstKeyMatch = /^\s*\{\s*"([^"]+)"/.exec(rawBody);
          if (firstKeyMatch?.[1] !== "target") {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: 400, detail: 'unknown parameter "disk-file-count"' }));
            return;
          }
        }
        if (req.method === "POST" && !req.headers["content-type"]?.includes("application/json")) {
          res.statusCode = 415;
          res.end(JSON.stringify({ error: 415, message: "Unsupported Media Type" }));
          return;
        }
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => srv.close(() => r())));

    const client = new RouterOsRestClient(
      RouterProfileSchema.parse({
        id: "key-order",
        host: "127.0.0.1",
        username: "mcp",
        password: "pw",
        rest: { enabled: true, protocol: "http", port },
      })
    );

    await client.put("system/logging/action", {
      "disk-file-count": 5,
      "disk-file-name": "file--volume/mcpaudit",
      name: "mcpdisk",
      target: "disk",
    });
    await client.request({ method: "POST", path: "log/print" });

    assert.equal(seen.length, 2);
    assert.ok(seen[0].rawBody.startsWith('{"target":"disk"'));
    assert.equal(seen[1].contentType, "application/json");
    assert.equal(seen[1].rawBody, "{}");
  });

  it("redacts secrets, rotates audit JSONL, selects safe storage, and classifies tools", () => {
    const sanitized = sanitizeAuditValue({
      router: "r1",
      password: "super-secret-password",
      params: { "private-key": "abc", token: "xyz", comment: "safe" },
    }) as Record<string, unknown>;
    assert.equal(sanitized.password, "[REDACTED]");
    assert.equal((sanitized.params as Record<string, unknown>)["private-key"], "[REDACTED]");
    assert.equal((sanitized.params as Record<string, unknown>).token, "[REDACTED]");
    assert.equal((sanitized.params as Record<string, unknown>).comment, "safe");

    assert.equal(
      selectAuditDiskTarget(
        [
          { type: "tmpfs", "mount-point": "ContainerTemp", fs: "tmpfs", mounted: "true", disabled: "false" },
          { type: "iscsi", interface: "network", "mount-point": "iscsi2-part1", fs: "ext4", mounted: "true", disabled: "false", free: "100000000" },
          { type: "file", interface: "none", "mount-point": "file--volume", fs: "ext4", mounted: "true", disabled: "false", free: "300000000" },
        ],
        []
      ).filePrefix,
      "file--volume/mcpaudit"
    );
    assert.equal(
      selectAuditDiskTarget([], [{ name: "flash", type: "directory" }]).filePrefix,
      "flash/mcpaudit"
    );
    assert.equal(selectAuditDiskTarget([], []).filePrefix, "mcpaudit");

    const rules = buildRouterMcpLoggingRules("mcp.bot+1");
    assert.equal(rules.length, 3);
    assert.equal(rules[0].topics, "info,!account");
    assert.ok(rules[0].regex.includes("mcp\\.bot\\+1"));

    const parsedLines = parseRouterDiskLogLines(
      "Nov/16/2026 22:24:51 script,info [MCP] test marker\n" +
        "2026-11-16 22:24:52 system,info filter rule added by api:mcp@::\n"
    );
    assert.equal(parsedLines.length, 2);
    assert.equal(parsedLines[0].topics, "script,info");
    assert.equal(parsedLines[1].time, "2026-11-16 22:24:52");

    assert.equal(
      classifyToolExecution("mikrotik_manage_firewall", { action: "list" }).mutating,
      false
    );
    assert.equal(
      classifyToolExecution("mikrotik_manage_firewall", { action: "add" }).mutating,
      true
    );
    assert.equal(
      classifyToolExecution("mikrotik_rest_request", { method: "POST", path: "ip/address/print" }).mutating,
      false
    );
    assert.equal(
      classifyToolExecution("mikrotik_rest_request", { method: "PUT", path: "ip/address" }).mutating,
      true
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-audit-test-"));
    cleanups.push(async () => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });
    const logPath = path.join(tmpDir, "mcp-audit.jsonl");
    const logger = new McpAuditLogger({
      auditLogPath: logPath,
      routerAuditLog: false,
      routerLogMarkers: false,
    });
    logger.record({
      ts: "2026-11-16T22:00:00.000Z",
      router: "r1",
      tool: "mikrotik_get_logs",
      action: "get_logs",
      mutating: false,
      status: "ok",
      durationMs: 12,
    });
    logger.record({
      ts: "2026-11-16T22:00:01.000Z",
      router: "r1",
      tool: "mikrotik_manage_firewall",
      action: "add",
      mutating: true,
      status: "ok",
      durationMs: 25,
    });

    assert.equal(logger.query({}).length, 2);
    assert.equal(logger.query({ mutationsOnly: true }).length, 1);
    assert.equal(logger.query({ mutationsOnly: true })[0].tool, "mikrotik_manage_firewall");
  });

  it("auto-provisions RouterOS mcpdisk log, emits [MCP] markers, writes JSONL, and reads via mikrotik_get_logs", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-e2e-audit-"));
    cleanups.push(async () => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });
    const auditPath = path.join(tmpDir, "mcp-audit.jsonl");

    const loggingActions: Array<Record<string, unknown>> = [
      { ".id": "*0", name: "memory", target: "memory" },
    ];
    const loggingRules: Array<Record<string, unknown>> = [];
    const firewallRules: Array<Record<string, unknown>> = [];
    const routerLogs: Array<Record<string, unknown>> = [
      { ".id": "*1", time: "2026-11-16 22:00:00", topics: "system,info,account", message: "user mcp logged in via rest-api" },
      { ".id": "*2", time: "2026-11-16 22:00:01", topics: "dhcp,info", message: "assigned 192.168.1.50" },
    ];
    let mcpDiskContent = "";
    let nextRuleId = 10;

    const restServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : undefined;
        const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
        const menu = parsedUrl.pathname.replace(/^\/rest\/?/, "");
        res.setHeader("Content-Type", "application/json");

        if (menu === "disk") {
          res.end(
            JSON.stringify([
              {
                ".id": "*D1",
                name: "file--volume",
                type: "file",
                interface: "none",
                fs: "ext4",
                mounted: "true",
                "mount-point": "file--volume",
                "mount-read-only": "false",
                disabled: "false",
                free: "300000000",
              },
            ])
          );
          return;
        }
        if (menu === "system/logging/action" && req.method === "GET") {
          const filterName = parsedUrl.searchParams.get("name");
          res.end(
            JSON.stringify(
              filterName
                ? loggingActions.filter((a) => a.name === filterName)
                : loggingActions
            )
          );
          return;
        }
        if (menu === "system/logging/action" && req.method === "PUT") {
          const firstKey = /^\s*\{\s*"([^"]+)"/.exec(raw)?.[1];
          if (firstKey !== "target") {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: 400, detail: 'unknown parameter "disk-file-count"' }));
            return;
          }
          const created = { ".id": "*A10", ...body };
          loggingActions.push(created);
          res.statusCode = 201;
          res.end(JSON.stringify(created));
          return;
        }
        if (menu === "system/logging" && req.method === "GET") {
          res.end(JSON.stringify(loggingRules));
          return;
        }
        if (menu === "system/logging" && req.method === "PUT") {
          const created = { ".id": `*R${nextRuleId++}`, disabled: "false", ...body };
          loggingRules.push(created);
          res.statusCode = 201;
          res.end(JSON.stringify(created));
          return;
        }
        if (menu === "ip/firewall/filter" && req.method === "PUT") {
          const item = { ".id": `*FW${firewallRules.length + 1}`, ...body };
          firewallRules.push(item);
          const line = `Nov/16/2026 22:30:01 system,info filter rule added by api:mcp@:: (${item[".id"]})`;
          mcpDiskContent += `${line}\n`;
          routerLogs.push({ ".id": `*L${routerLogs.length + 1}`, time: "2026-11-16 22:30:01", topics: "system,info", message: line });
          res.statusCode = 201;
          res.end(JSON.stringify(item));
          return;
        }
        if (menu === "log/info" && req.method === "POST") {
          const msg = String(body?.message ?? "");
          mcpDiskContent += `Nov/16/2026 22:30:02 script,info ${msg}\n`;
          routerLogs.push({ ".id": `*L${routerLogs.length + 1}`, time: "2026-11-16 22:30:02", topics: "script,info", message: msg });
          res.end(JSON.stringify([]));
          return;
        }
        if (menu === "log" && req.method === "GET") {
          res.end(JSON.stringify(routerLogs));
          return;
        }
        if (menu === "file" && req.method === "GET") {
          const filterName = parsedUrl.searchParams.get("name");
          const files =
            mcpDiskContent.length > 0
              ? [
                  {
                    ".id": "*F1",
                    name: "file--volume/mcpaudit.0.txt",
                    type: ".txt file",
                    size: String(Buffer.byteLength(mcpDiskContent, "utf8")),
                  },
                ]
              : [];
          res.end(JSON.stringify(filterName ? files.filter((f) => f.name === filterName) : files));
          return;
        }
        if (menu === "file/read" && req.method === "POST") {
          const off = Number(body?.offset ?? 0);
          const sz = Number(body?.["chunk-size"] ?? 20480);
          const data = Buffer.from(mcpDiskContent, "utf8").subarray(off, off + sz).toString("utf8");
          res.end(JSON.stringify([{ data }]));
          return;
        }
        if (menu === "execute" && req.method === "POST") {
          res.end(JSON.stringify({ ret: "syntax error (line 1 column 10)" }));
          return;
        }
        res.end(JSON.stringify([]));
      });
    });

    await new Promise<void>((r) => restServer.listen(0, "127.0.0.1", r));
    const restPort = (restServer.address() as net.AddressInfo).port;
    cleanups.push(
      () =>
        new Promise<void>((r) => {
          restServer.closeAllConnections?.();
          restServer.close(() => r());
        })
    );

    const registry = new RouterRegistry(
      [
        RouterProfileSchema.parse({
          id: "r1",
          host: "127.0.0.1",
          username: "mcp",
          password: "secret",
          rest: { enabled: true, protocol: "http", port: restPort },
          api: { enabled: false },
        }),
      ],
      "r1"
    );
    const manager = new RouterManager(registry, {
      auditLogPath: auditPath,
      routerAuditLog: true,
      routerLogMarkers: true,
    });
    cleanups.push(() => manager.closeAll());

    const runtime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: ["test-token"],
      allowInsecureNoAuth: false,
      allowedHosts: [],
      allowedOrigins: [],
      auditLogPath: auditPath,
      routerAuditLog: true,
      routerLogMarkers: true,
    };

    const gateway = await startHttpGateway(runtime, manager);
    cleanups.push(() => gateway.close());
    const gwPort = (gateway.server.address() as net.AddressInfo).port;

    const client = new Client({ name: "audit-e2e-client", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gwPort}/mcp`), {
        requestInit: { headers: { Authorization: "Bearer test-token" } },
      })
    );
    cleanups.push(() => client.close());

    // Execute two firewall mutations -> provisions mcpdisk once, emits markers
    await client.callTool({
      name: "mikrotik_manage_firewall",
      arguments: {
        router: "r1",
        table: "filter",
        action: "add",
        params: { chain: "input", action: "accept", comment: "mcp-test-1" },
        response_format: "json",
      },
    });
    await client.callTool({
      name: "mikrotik_manage_firewall",
      arguments: {
        router: "r1",
        table: "filter",
        action: "add",
        params: { chain: "input", action: "accept", comment: "mcp-test-2" },
        response_format: "json",
      },
    });

    assert.equal(loggingActions.filter((a) => a.name === "mcpdisk").length, 1);
    assert.equal(loggingActions.find((a) => a.name === "mcpdisk")?.["disk-file-name"], "file--volume/mcpaudit");
    assert.equal(loggingRules.length, 3);

    // Execute script syntax error -> must fail with isError=true
    const badScript = await client.callTool({
      name: "mikrotik_execute_script",
      arguments: { router: "r1", script: ':put "$bad"', response_format: "json" },
    });
    assert.equal(badScript.isError, true);

    // Read dedicated mcpdisk log via mikrotik_get_logs(source="mcp_disk_log")
    const diskLogsRes = await client.callTool({
      name: "mikrotik_get_logs",
      arguments: { router: "r1", source: "mcp_disk_log", response_format: "json" },
    });
    const diskLogsJson = JSON.parse((diskLogsRes.content[0] as { text: string }).text);
    assert.ok(diskLogsJson.items.some((i: Record<string, string>) => i.message.includes("[MCP] tool=mikrotik_manage_firewall")));
    assert.ok(diskLogsJson.items.some((i: Record<string, string>) => i.message.includes("filter rule added by api:mcp@::")));

    // Read router_log with mcp_only=true -> excludes account login & dhcp noise
    const mcpOnlyRouterLogs = await client.callTool({
      name: "mikrotik_get_logs",
      arguments: { router: "r1", source: "router_log", mcp_only: true, response_format: "json" },
    });
    const mcpOnlyJson = JSON.parse((mcpOnlyRouterLogs.content[0] as { text: string }).text);
    assert.ok(mcpOnlyJson.items.length >= 2);
    assert.ok(mcpOnlyJson.items.every((i: Record<string, string>) => !i.topics.includes("account") && !i.topics.includes("dhcp")));

    // Read gateway JSONL audit log via mikrotik_get_logs(source="gateway_audit")
    const gwAuditRes = await client.callTool({
      name: "mikrotik_get_logs",
      arguments: { router: "r1", source: "gateway_audit", mcp_only: true, response_format: "json" },
    });
    const gwAuditJson = JSON.parse((gwAuditRes.content[0] as { text: string }).text);
    assert.ok(gwAuditJson.items.some((i: Record<string, unknown>) => i.tool === "mikrotik_manage_firewall" && i.status === "ok"));
    assert.ok(gwAuditJson.items.some((i: Record<string, unknown>) => i.tool === "mikrotik_execute_script" && i.status === "error"));
    assert.ok(fs.existsSync(auditPath));

    const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf8")) as { version: string };
    assert.equal(SERVER_VERSION, pkg.version);
    const health = await fetch(`http://127.0.0.1:${gwPort}/healthz`).then((r) => r.json() as Promise<{ version: string }>);
    assert.equal(health.version, pkg.version);
  });
});
