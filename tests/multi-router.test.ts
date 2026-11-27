import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadGatewayRuntimeConfig, RouterRegistry } from "../src/config/loader.js";
import { RouterProfileSchema } from "../src/config/schema.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { createMikrotikMcpServer } from "../src/server/mcp-factory.js";
import { classifyToolExecution, sanitizeAuditValue } from "../src/logging/mcp-audit.js";

function startMockRestRouter(opts: {
  identity: string;
  inspectErrors?: Record<string, unknown>[];
  failExecute?: boolean;
  executeDelayMs?: number;
  onRequest?: (method: string, url: string, body: unknown) => void;
}) {
  const executedScripts: string[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body: Record<string, unknown> = {};
      if (raw) {
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      const url = req.url ?? "/";
      opts.onRequest?.(req.method ?? "GET", url, body);

      const respond = (status: number, payload: unknown) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(payload));
      };

      if (url.startsWith("/rest/system/identity")) {
        return respond(200, { name: opts.identity });
      }
      if (url.startsWith("/rest/system/resource")) {
        return respond(200, {
          version: "7.25.1",
          "board-name": "RB5009UG+S+",
          "architecture-name": "arm64",
          uptime: "1d00:00:00",
        });
      }
      if (url.startsWith("/rest/log/info") || url.startsWith("/rest/log/warning")) {
        return respond(200, {});
      }
      if (url.startsWith("/rest/log")) {
        return respond(200, []);
      }
      if (url.startsWith("/rest/console/inspect")) {
        if (opts.inspectErrors && opts.inspectErrors.length > 0) {
          const inp = String(body.input ?? "");
          const highlight = Array.from({ length: Math.max(1, inp.length) }, () => "error").join(",");
          return respond(200, [{ type: "highlight", highlight }]);
        }
        const inp = String(body.input ?? "");
        const highlight = Array.from({ length: Math.max(1, inp.length) }, () => "dir").join(",");
        return respond(200, [{ type: "highlight", highlight }]);
      }
      if (url.startsWith("/rest/execute")) {
        const script = String(body.script ?? "");
        const finish = () => {
          if (opts.failExecute) {
            return respond(400, { message: "bad command", detail: "script failed on router" });
          }
          executedScripts.push(script);
          return respond(200, { ret: `ok:${opts.identity}` });
        };
        if (opts.executeDelayMs) {
          setTimeout(finish, opts.executeDelayMs);
        } else {
          finish();
        }
        return;
      }
      return respond(200, []);
    });
  });

  return { server, executedScripts };
}

describe("Multi-Router Parallel Configuration, Env List, Locks & Audit", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!().catch(() => {});
    }
  });

  it("parses comma-separated MIKROTIK_HOST and MIKROTIK_HOSTS with named entries, per-host scheme/port, and safe no-default", () => {
    const saved: Record<string, string | undefined> = {
      MIKROTIK_HOST: process.env.MIKROTIK_HOST,
      MIKROTIK_HOSTS: process.env.MIKROTIK_HOSTS,
      MIKROTIK_USERNAME: process.env.MIKROTIK_USERNAME,
      MIKROTIK_PASSWORD: process.env.MIKROTIK_PASSWORD,
      MIKROTIK_REST_PROTOCOL: process.env.MIKROTIK_REST_PROTOCOL,
      MIKROTIK_REST_PORT: process.env.MIKROTIK_REST_PORT,
      MIKROTIK_API_TLS: process.env.MIKROTIK_API_TLS,
      MIKROTIK_API_PORT: process.env.MIKROTIK_API_PORT,
      MIKROTIK_DEFAULT_ROUTER: process.env.MIKROTIK_DEFAULT_ROUTER,
    };

    try {
      process.env.MIKROTIK_HOST = "core=172.18.0.1,10.10.20.1,office=https://192.168.88.1:8443";
      process.env.MIKROTIK_HOSTS = "branch=http://10.20.30.1:8080";
      process.env.MIKROTIK_USERNAME = "mcp";
      process.env.MIKROTIK_PASSWORD = "shared-password";
      process.env.MIKROTIK_REST_PROTOCOL = "http";
      process.env.MIKROTIK_REST_PORT = "80";
      process.env.MIKROTIK_API_TLS = "false";
      process.env.MIKROTIK_API_PORT = "8728";
      delete process.env.MIKROTIK_DEFAULT_ROUTER;

      const runtime = loadGatewayRuntimeConfig(["--stdio"]);
      const registry = RouterRegistry.fromEnvironment(runtime);
      const ids = registry.list().map((p) => p.id);

      assert.deepEqual(ids, ["core", "10.10.20.1", "office", "branch"]);
      // Multi-router setup without explicit MIKROTIK_DEFAULT_ROUTER must NOT pick an implicit default
      assert.equal(registry.getDefaultRouterId(), undefined);
      assert.throws(() => registry.resolve(), /Multiple routers configured/);

      assert.equal(registry.resolve("core").host, "172.18.0.1");
      assert.equal(registry.resolve("core").rest.protocol, "http");
      assert.equal(registry.resolve("core").rest.port, 80);
      assert.equal(registry.resolve("core").username, "mcp");
      assert.equal(registry.resolve("core").password, "shared-password");

      assert.equal(registry.resolve("10.10.20.1").host, "10.10.20.1");
      assert.equal(registry.resolve("office").host, "192.168.88.1");
      assert.equal(registry.resolve("office").rest.protocol, "https");
      assert.equal(registry.resolve("office").rest.port, 8443);

      assert.equal(registry.resolve("branch").host, "10.20.30.1");
      assert.equal(registry.resolve("branch").rest.protocol, "http");
      assert.equal(registry.resolve("branch").rest.port, 8080);
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it("serializes same-router mutations FIFO while allowing cross-router mutations in parallel", async () => {
    const manager = new RouterManager(new RouterRegistry());
    const events: string[] = [];

    const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
    await Promise.all([
      manager.withRouterLock("r1", async () => {
        events.push("r1-1:start");
        await delay(50);
        events.push("r1-1:end");
      }),
      manager.withRouterLock("r1", async () => {
        events.push("r1-2:start");
        await delay(10);
        events.push("r1-2:end");
      }),
      manager.withRouterLock("r2", async () => {
        events.push("r2-1:start");
        await delay(10);
        events.push("r2-1:end");
      }),
    ]);

    // r1-2 must NOT start until r1-1 finishes
    assert.ok(events.indexOf("r1-1:end") < events.indexOf("r1-2:start"), `Expected FIFO on r1, got: ${events.join(", ")}`);
    // r2-1 must start and finish while r1-1 is still running (parallel across routers)
    assert.ok(events.indexOf("r2-1:end") < events.indexOf("r1-1:end"), `Expected r2 parallel with r1, got: ${events.join(", ")}`);
  });

  it("supports fleet test_connection, fleet_overview fail-fast, fleet_execute parallel/asymmetric/validation, safe_mode REST guard, and atomic persist", async () => {
    const r1Mock = startMockRestRouter({ identity: "core-gw", executeDelayMs: 30 });
    const r2Mock = startMockRestRouter({ identity: "branch-1", executeDelayMs: 30 });
    let r2InspectErrors: Record<string, unknown>[] = [];
    const r2Controlled = startMockRestRouter({
      identity: "branch-2",
      get inspectErrors() {
        return r2InspectErrors;
      },
    });
    const deadHits: string[] = [];
    const deadServer = http.createServer((req, res) => {
      deadHits.push(req.url ?? "");
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: "router offline" }));
    });

    await Promise.all([
      new Promise<void>((r) => r1Mock.server.listen(0, "127.0.0.1", r)),
      new Promise<void>((r) => r2Mock.server.listen(0, "127.0.0.1", r)),
      new Promise<void>((r) => r2Controlled.server.listen(0, "127.0.0.1", r)),
      new Promise<void>((r) => deadServer.listen(0, "127.0.0.1", r)),
    ]);
    cleanups.push(async () => {
      await Promise.all([
        new Promise<void>((r) => r1Mock.server.close(() => r())),
        new Promise<void>((r) => r2Mock.server.close(() => r())),
        new Promise<void>((r) => r2Controlled.server.close(() => r())),
        new Promise<void>((r) => deadServer.close(() => r())),
      ]);
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-multi-test-"));
    cleanups.push(async () => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const persistFile = path.join(tmpDir, "routers.yaml");

    const mkProfile = (id: string, port: number) =>
      RouterProfileSchema.parse({
        id,
        host: "127.0.0.1",
        username: "mcp",
        password: "secret",
        rest: { enabled: true, protocol: "http", port, tlsVerify: false, timeoutMs: 5000 },
        api: { enabled: false },
      });

    const registry = new RouterRegistry(
      [
        mkProfile("r1", (r1Mock.server.address() as net.AddressInfo).port),
        mkProfile("r2", (r2Mock.server.address() as net.AddressInfo).port),
        mkProfile("r3", (r2Controlled.server.address() as net.AddressInfo).port),
        mkProfile("dead", (deadServer.address() as net.AddressInfo).port),
      ],
      undefined,
      undefined,
      {},
      persistFile
    );

    const manager = new RouterManager(registry, {
      auditLogPath: path.join(tmpDir, "audit.jsonl"),
      routerAuditLog: false,
      routerLogMarkers: false,
    });
    cleanups.push(() => manager.closeAll());

    const server = createMikrotikMcpServer(manager);
    const client = new Client({ name: "multi-test", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    // 1. Fleet test_connection
    const probeRes = await client.callTool({
      name: "mikrotik_test_connection",
      arguments: { routers: ["r1", "r2", "missing"], protocol: "rest", response_format: "json" },
    });
    assert.equal(probeRes.isError, undefined);
    const probeJson = JSON.parse((probeRes.content as Array<{ text: string }>)[0].text);
    assert.equal(probeJson.data.reachable, 2);
    assert.equal(probeJson.data.unreachable, 1);

    // 2. Fleet overview fail-fast on dead router + pagination
    deadHits.length = 0;
    const overviewRes = await client.callTool({
      name: "mikrotik_fleet_overview",
      arguments: { routers: ["r1", "dead"], include_interconnects: true, limit: 10, offset: 0, response_format: "json" },
    });
    const overviewJson = JSON.parse((overviewRes.content as Array<{ text: string }>)[0].text);
    const deadEntry = overviewJson.items.find((x: { id: string }) => x.id === "dead");
    assert.equal(deadEntry.reachable, false);
    // Dead router must fail-fast after identity+resource without hitting ip/address, wireguard, bgp, ospf, or log
    assert.ok(deadHits.every((u) => u.includes("system/identity") || u.includes("system/resource")), `Unexpected queries on dead router: ${deadHits.join(", ")}`);

    // 3. Asymmetric parallel fleet_execute using per_router_scripts
    const execRes = await client.callTool({
      name: "mikrotik_fleet_execute",
      arguments: {
        per_router_scripts: {
          r1: "/ip/dns/set servers=1.1.1.1",
          r2: "/ip/dns/set servers=8.8.8.8",
        },
        safe_mode: true,
        response_format: "json",
      },
    });
    assert.equal(execRes.isError, undefined);
    const execJson = JSON.parse((execRes.content as Array<{ text: string }>)[0].text);
    assert.equal(execJson.data.succeeded, 2);
    assert.equal(r1Mock.executedScripts.length, 1);
    assert.equal(r2Mock.executedScripts.length, 1);
    assert.ok(r1Mock.executedScripts[0].includes("1.1.1.1"));
    assert.ok(r2Mock.executedScripts[0].includes("8.8.8.8"));
    assert.ok(r1Mock.executedScripts[0].includes("/safe-mode/take on-error=unroll"));

    // 4. Pre-flight validation aborts ALL routers if ONE fails syntax validation
    r2InspectErrors = [{ show: "syntax error", from: 0, to: 5 }];
    const abortRes = await client.callTool({
      name: "mikrotik_fleet_execute",
      arguments: {
        routers: ["r1", "r3"],
        script: "/bad/cmd",
        validate_first: true,
      },
    });
    assert.equal(abortRes.isError, true);
    assert.equal(r1Mock.executedScripts.length, 1, "r1 must NOT execute when r3 fails pre-flight validation");
    assert.equal(r2Controlled.executedScripts.length, 0);

    // 5. Dry-run returns structured validation without mutating
    r2InspectErrors = [];
    const dryRes = await client.callTool({
      name: "mikrotik_fleet_execute",
      arguments: {
        routers: ["r1", "r3"],
        script: "/system/identity/print",
        dry_run: true,
        response_format: "json",
      },
    });
    assert.equal(dryRes.isError, undefined);
    const dryJson = JSON.parse((dryRes.content as Array<{ text: string }>)[0].text);
    assert.equal(dryJson.data.dry_run, true);
    assert.equal(dryJson.data.validation_passed, true);
    assert.equal(r1Mock.executedScripts.length, 1);

    // 6. mikrotik_safe_mode refuses stateless REST for 'take'
    const smRes = await client.callTool({
      name: "mikrotik_safe_mode",
      arguments: { router_id: "r1", action: "take", protocol: "rest" },
    });
    assert.equal(smRes.isError, true);
    assert.match((smRes.content as Array<{ text: string }>)[0].text, /stateless REST API/);

    // 7. router_id alias works on tools that previously rejected it (e.g., mikrotik_system_info)
    const sysRes = await client.callTool({
      name: "mikrotik_system_info",
      arguments: { router_id: "r1", sections: ["identity", "resource"], response_format: "json" },
    });
    assert.equal(sysRes.isError, undefined);

    // 7b. sequential execution with stop_on_error skips remaining routers after failure
    const seqRes = await client.callTool({
      name: "mikrotik_fleet_execute",
      arguments: {
        routers: ["dead", "r1"],
        script: "/system/identity/print",
        validate_first: false,
        execution_mode: "sequential",
        stop_on_error: true,
        response_format: "json",
      },
    });
    assert.equal(seqRes.isError, undefined);
    const seqJson = JSON.parse((seqRes.content as Array<{ text: string }>)[0].text);
    assert.equal(seqJson.data.failed, 1);
    assert.equal(seqJson.data.skipped, 1);
    assert.equal(r1Mock.executedScripts.length, 1);

    // 8. set_default + clear_default + atomic persist to persistPath
    const setDefRes = await client.callTool({
      name: "mikrotik_manage_router_profile",
      arguments: { action: "set_default", id: "r1", persist: true, response_format: "json" },
    });
    assert.equal(setDefRes.isError, undefined);
    assert.ok(fs.existsSync(persistFile));
    assert.equal(manager.registry.getDefaultRouterId(), "r1");

    const clearDefRes = await client.callTool({
      name: "mikrotik_manage_router_profile",
      arguments: { action: "clear_default", persist: true, response_format: "json" },
    });
    assert.equal(clearDefRes.isError, undefined);
    assert.equal(manager.registry.getDefaultRouterId(), undefined);
  });

  it("audit classifier handles router_id/routerId aliases, netwatch mutations, safe_mode status, and redacts per_router_scripts", () => {
    const cAlias = classifyToolExecution("mikrotik_execute_script", { router_id: "branch-1", script: "/put hi" });
    assert.equal(cAlias.routerId, "branch-1");
    assert.equal(cAlias.mutating, true);

    const cCamel = classifyToolExecution("mikrotik_manage_queues", { routerId: "branch-2", action: "add" });
    assert.equal(cCamel.routerId, "branch-2");

    assert.equal(classifyToolExecution("mikrotik_diagnostics", { router: "r1", tool: "netwatch_set" }).mutating, true);
    assert.equal(classifyToolExecution("mikrotik_diagnostics", { router: "r1", tool: "netwatch_enable" }).mutating, true);
    assert.equal(classifyToolExecution("mikrotik_diagnostics", { router: "r1", tool: "netwatch_disable" }).mutating, true);
    assert.equal(classifyToolExecution("mikrotik_diagnostics", { router: "r1", tool: "netwatch_list" }).mutating, false);

    assert.equal(classifyToolExecution("mikrotik_safe_mode", { router: "r1", action: "status" }).mutating, false);
    assert.equal(classifyToolExecution("mikrotik_safe_mode", { router: "r1", action: "take" }).mutating, true);

    const fleetCls = classifyToolExecution("mikrotik_fleet_execute", { routers: ["r1", "r2"], script: "/put 1" });
    assert.equal(fleetCls.multiRouter, true);
    assert.equal(fleetCls.routerId, "fleet");
    assert.equal(fleetCls.mutating, true);

    const sanitized = sanitizeAuditValue({
      per_router_scripts: { r1: "/user/add name=x password=supersecret" },
    }) as Record<string, unknown>;
    assert.equal(sanitized.per_router_scripts, "[REDACTED]");
  });
});
