import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { RouterManager } from "../src/clients/router-manager.js";
import {
  SentenceStreamParser,
  encodeSentence,
} from "../src/clients/binary-protocol.js";
import { RouterProfileSchema } from "../src/config/schema.js";
import {
  RouterRegistry,
  initializeGatewayFromDatabase,
  loadGatewayRuntimeConfig,
} from "../src/config/loader.js";
import { FleetWatcher } from "../src/monitoring/fleet-watcher.js";
import { createMikrotikMcpServer } from "../src/server/mcp-factory.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import {
  analyzeFirmwareChangelog,
  clearChangelogAnalyzerCaches,
  compareRouterOsVersions,
  parseRouterOsChangelog,
} from "../src/tools/changelog-analyzer.js";
import { validateRouterOsScript } from "../src/tools/script-validator.js";

type RegisteredToolMap = Record<
  string,
  {
    description?: string;
    handler: (
      args: Record<string, unknown>,
      extra?: Record<string, unknown>
    ) => Promise<{ isError?: boolean; content: Array<{ type: string; text: string }> }>;
  }
>;

function getRegisteredTools(server: ReturnType<typeof createMikrotikMcpServer>): RegisteredToolMap {
  return (server as unknown as { _registeredTools: RegisteredToolMap })._registeredTools;
}

describe("MCP MikroTik v2.0.4 -> v2.0.5 Audit Fixes, Diagnostics, Changelog & SQLite SSOT", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    clearChangelogAnalyzerCaches();
    while (cleanups.length > 0) {
      await cleanups.pop()!().catch(() => {});
    }
  });

  it("P0 Script Validation: uses request=highlight, runs import verbose=yes dry-run for .rsc, and fails closed on empty/unknown", async () => {
    const inspectRequests: string[] = [];
    const importCalls: Array<Record<string, unknown>> = [];
    const executedCommands: string[] = [];
    let highlightMode: "valid" | "error" | "obsolete" | "empty" = "valid";
    let importResult: "valid" | "error" | "empty" = "valid";
    const files = new Map<string, string>();

    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const url = (req.url ?? "/").split("?")[0];
        const send = (status: number, data: unknown) => {
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(data));
        };

        if (url === "/rest/console/inspect") {
          inspectRequests.push(String(body.request ?? ""));
          const input = String(body.input ?? "");
          if (highlightMode === "empty") {
            return send(200, []);
          }
          if (highlightMode === "error") {
            const hl = Array.from({ length: Math.max(5, input.length) }, (_, i) =>
              i >= 5 && i < 12 ? "error" : "dir"
            ).join(",");
            return send(200, [{ type: "highlight", highlight: hl }]);
          }
          if (highlightMode === "obsolete") {
            const hl = Array.from({ length: Math.max(5, input.length) }, (_, i) =>
              i < 4 ? "syntax-obsolete" : "dir"
            ).join(",");
            return send(200, [{ type: "highlight", highlight: hl }]);
          }
          const hl = Array.from({ length: Math.max(1, input.length) }, () => "dir").join(",");
          return send(200, [{ type: "highlight", highlight: hl }]);
        }

        if (url === "/rest/file/add") {
          files.set(String(body.name ?? ""), String(body.contents ?? ""));
          return send(201, { ".id": "*F1", name: body.name });
        }
        if (url === "/rest/file" || url === "/rest/file/print") {
          return send(
            200,
            Array.from(files.keys()).map((name, idx) => ({ ".id": `*F${idx + 1}`, name }))
          );
        }
        if (url === "/rest/file/remove") {
          return send(200, {});
        }
        if (url === "/rest/import") {
          importCalls.push(body);
          if (importResult === "valid") {
            return send(200, { ret: "#line 1\nNo syntax errors found in the import file" });
          }
          if (importResult === "error") {
            return send(200, { ret: "syntax error (line 2 column 5)" });
          }
          return send(200, { ret: "" });
        }
        if (url === "/rest/execute") {
          executedCommands.push(String(body.script ?? ""));
          return send(200, { ret: "ok" });
        }
        if (url.startsWith("/rest/log")) {
          return send(200, []);
        }
        return send(200, {});
      });
    });

    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r));
    const port = (mockServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise((r) => mockServer.close(() => r())));

    const profile = RouterProfileSchema.parse({
      id: "r1",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: true, protocol: "http", port, tlsVerify: false, timeoutMs: 2000 },
      api: { enabled: false },
    });
    const manager = new RouterManager(new RouterRegistry([profile], "r1"));
    cleanups.push(() => manager.closeAll());

    // 1. Valid highlight passes
    const validReport = await validateRouterOsScript(manager, {
      routerId: "r1",
      script: '/ip/address/print',
    });
    assert.equal(validReport.valid, true);
    assert.equal(validReport.status, "valid");
    assert.ok(inspectRequests.every((r) => r === "highlight"), "Must use request=highlight instead of request=error");

    // 2. Highlight error fails
    highlightMode = "error";
    const errReport = await validateRouterOsScript(manager, {
      routerId: "r1",
      script: "/ip/address/add badparam=1",
    });
    assert.equal(errReport.valid, false);
    assert.equal(errReport.status, "invalid");
    assert.equal(errReport.highlight.issues[0].style, "error");

    // 3. Highlight syntax-obsolete fails
    highlightMode = "obsolete";
    const obsReport = await validateRouterOsScript(manager, {
      routerId: "r1",
      script: "/old cmd",
    });
    assert.equal(obsReport.valid, false);
    assert.equal(obsReport.status, "invalid");

    // 4. Empty highlight response fails closed as unknown AND stops fleet_execute
    highlightMode = "empty";
    const unknownReport = await validateRouterOsScript(manager, {
      routerId: "r1",
      script: "/ip/address/print",
    });
    assert.equal(unknownReport.valid, false);
    assert.equal(unknownReport.status, "unknown");

    const tools = getRegisteredTools(createMikrotikMcpServer(manager, { accessMode: "admin" }));
    const abortedUnknown = await tools["mikrotik_fleet_execute"].handler({
      routers: ["r1"],
      script: "/ip/dns/set servers=1.1.1.1",
      validate_first: true,
    });
    assert.equal(abortedUnknown.isError, true);
    assert.match(abortedUnknown.content[0].text, /unknown/i);
    assert.equal(executedCommands.length, 0, "Must abort execution when validation outcome is unknown");

    // 5. .rsc script triggers /import verbose=yes dry-run and fails closed if import outcome unknown
    highlightMode = "valid";
    importResult = "valid";
    const rscText = "# 2026-11-27 10:00:00 by RouterOS 7.25.2\n/ip address\nadd address=10.0.0.1/24 interface=ether1";
    const rscOk = await validateRouterOsScript(manager, { routerId: "r1", script: rscText });
    assert.equal(rscOk.detectedFormat, "rsc");
    assert.equal(rscOk.valid, true);
    assert.equal(importCalls[0]?.verbose, "yes");
    assert.equal(importCalls[0]?.["dry-run"], "");

    importResult = "empty";
    const abortedRscUnknown = await tools["mikrotik_fleet_execute"].handler({
      routers: ["r1"],
      script: rscText,
      validate_first: true,
    });
    assert.equal(abortedRscUnknown.isError, true);
    assert.equal(executedCommands.length, 0, "Unknown .rsc import result must abort fleet execution");

    // 6. >100 mutation estimate emits Safe Mode 100-change warning
    const bigScript = Array.from({ length: 105 }, (_, i) => `/ip/address/add address=10.0.${i}.1/24 interface=ether1`).join("\n");
    const bigReport = await validateRouterOsScript(manager, {
      routerId: "r1",
      script: bigScript,
      format: "inline",
      importDryRun: false,
    });
    assert.equal(bigReport.safeModeEstimate.exceedsLimit, true);
    assert.equal(bigReport.safeModeEstimate.safeModeLimit, 100);
    assert.match(bigReport.safeModeEstimate.warning ?? "", /100/);
  });

  it("P0 Canary & Safe Mode: verifies verify_after/verify_ping BEFORE release on Binary API and reports rolled_back / committed / unknown", async () => {
    const apiOrder: string[] = [];
    let pingReplies = 0;

    const apiServer = net.createServer((socket) => {
      const parser = new SentenceStreamParser();
      socket.on("data", (chunk) => {
        for (const s of parser.push(chunk)) {
          const cmd = s.words[0];
          const tagWord = s.words.find((w) => w.startsWith(".tag="));
          const tagSuffix = tagWord ? [tagWord] : [];
          if (cmd === "/login") {
            socket.write(encodeSentence(["!done", ...tagSuffix]));
            continue;
          }
          apiOrder.push(cmd);
          if (cmd === "/console/inspect") {
            const inpWord = s.words.find((w) => w.startsWith("=input=")) ?? "=input=x";
            const len = Math.max(1, inpWord.slice(7).length);
            const hl = Array.from({ length: len }, () => "dir").join(",");
            socket.write(encodeSentence(["!re", `=highlight=${hl}`, "=type=highlight", ...tagSuffix]));
            socket.write(encodeSentence(["!done", ...tagSuffix]));
          } else if (cmd === "/safe-mode/take" || cmd === "/safe-mode/unroll" || cmd === "/safe-mode/release") {
            socket.write(encodeSentence(["!done", ...tagSuffix]));
          } else if (cmd === "/execute") {
            socket.write(encodeSentence(["!done", "=ret=applied", ...tagSuffix]));
          } else if (cmd === "/system/identity/print") {
            socket.write(encodeSentence(["!re", "=name=canary", ...tagSuffix]));
            socket.write(encodeSentence(["!done", ...tagSuffix]));
          } else if (cmd === "/ping") {
            if (pingReplies > 0) {
              socket.write(encodeSentence(["!re", "=received=2", "=time=1ms", ...tagSuffix]));
            } else {
              socket.write(encodeSentence(["!re", "=received=0", "=status=timeout", ...tagSuffix]));
            }
            socket.write(encodeSentence(["!done", ...tagSuffix]));
          } else {
            socket.write(encodeSentence(["!done", ...tagSuffix]));
          }
        }
      });
    });
    await new Promise<void>((r) => apiServer.listen(0, "127.0.0.1", r));
    const apiPort = (apiServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise((r) => apiServer.close(() => r())));

    // Secondary HTTP router that should NEVER be executed when canary fails
    let followerValidateHits = 0;
    let followerExecuteHits = 0;
    const followerServer = http.createServer((req, res) => {
      const url = (req.url ?? "/").split("?")[0];
      if (url === "/rest/console/inspect") followerValidateHits++;
      if (url === "/rest/execute") followerExecuteHits++;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([{ type: "highlight", highlight: "dir,dir,dir" }]));
    });
    await new Promise<void>((r) => followerServer.listen(0, "127.0.0.1", r));
    const restPort = (followerServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise((r) => followerServer.close(() => r())));

    const canaryProfile = RouterProfileSchema.parse({
      id: "canary",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: false },
      api: { enabled: true, tls: false, port: apiPort, timeoutMs: 2000 },
    });
    const followerProfile = RouterProfileSchema.parse({
      id: "follower",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: true, protocol: "http", port: restPort, timeoutMs: 2000 },
      api: { enabled: false },
    });
    const manager = new RouterManager(new RouterRegistry([canaryProfile, followerProfile], "canary"));
    cleanups.push(() => manager.closeAll());
    const tools = getRegisteredTools(createMikrotikMcpServer(manager, { accessMode: "admin" }));

    // 1. Failing verify_ping BEFORE release triggers /safe-mode/unroll (never /safe-mode/release!) & stops follower
    const resFail = await tools["mikrotik_fleet_execute"].handler({
      routers: ["canary", "follower"],
      script: "/ip/dns/set servers=9.9.9.9",
      canary_router: "canary",
      validate_first: true,
      execution_mode: "parallel",
      as_string: true,
      safe_mode: true,
      verify_after: true,
      verify_ping: "1.1.1.1",
      response_format: "json",
    });
    const jsonFail = JSON.parse(resFail.content[0].text);
    assert.equal(jsonFail.data.canary_aborted, true);
    assert.equal(jsonFail.data.canary_outcome.commit_status, "rolled_back");
    assert.ok(apiOrder.includes("/safe-mode/take"));
    assert.ok(apiOrder.includes("/safe-mode/unroll"));
    assert.ok(!apiOrder.includes("/safe-mode/release"), "Must NEVER release Safe Mode if verify_ping fails");
    const takeIdx = apiOrder.indexOf("/safe-mode/take");
    const pingIdx = apiOrder.indexOf("/ping");
    const unrollIdx = apiOrder.indexOf("/safe-mode/unroll");
    assert.ok(takeIdx < pingIdx && pingIdx < unrollIdx);
    const followerRes = jsonFail.data.results.find((r: { router: string }) => r.router === "follower");
    assert.equal(followerRes.status, "skipped");
    assert.equal(followerValidateHits, 1, "Follower should be validated during Phase 1");
    assert.equal(followerExecuteHits, 0, "Follower must NEVER execute when canary fails");

    // 2. Passing verify_after & verify_ping commits via /safe-mode/release AFTER checks -> committed
    apiOrder.length = 0;
    pingReplies = 2;
    const resPass = await tools["mikrotik_fleet_execute"].handler({
      routers: ["canary"],
      script: "/ip/dns/set servers=1.1.1.1",
      canary_router: "canary",
      validate_first: true,
      execution_mode: "parallel",
      as_string: true,
      safe_mode: true,
      verify_after: true,
      verify_ping: "1.1.1.1",
      response_format: "json",
    });
    const jsonPass = JSON.parse(resPass.content[0].text);
    assert.equal(jsonPass.data.canary_outcome.commit_status, "committed");
    assert.ok(apiOrder.indexOf("/ping") < apiOrder.indexOf("/safe-mode/release"), "Checks MUST precede /safe-mode/release");

    // 3. REST timeout during execute reports commit_status='unknown' (never falsely rolled_back)
    const restTimeoutServer = http.createServer((req, res) => {
      const url = (req.url ?? "/").split("?")[0];
      if (url === "/rest/console/inspect") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([{ type: "highlight", highlight: "dir,dir,dir,dir,dir" }]));
        return;
      }
      if (url === "/rest/execute") {
        // Never respond -> force client timeout
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([]));
    });
    await new Promise<void>((r) => restTimeoutServer.listen(0, "127.0.0.1", r));
    const toPort = (restTimeoutServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => {
      restTimeoutServer.closeAllConnections?.();
      restTimeoutServer.close(() => r());
    }));

    const restTimeoutProfile = RouterProfileSchema.parse({
      id: "to-router",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: true, protocol: "http", port: toPort, timeoutMs: 500 },
      api: { enabled: false },
    });
    const toMgr = new RouterManager(new RouterRegistry([restTimeoutProfile], "to-router"));
    cleanups.push(() => toMgr.closeAll());
    const toTools = getRegisteredTools(createMikrotikMcpServer(toMgr, { accessMode: "admin" }));
    const { executeScriptWithManagedSafeMode } = await import("../src/tools/generic-tools.js");
    const timeoutOutcome = await executeScriptWithManagedSafeMode(toMgr, {
      routerId: "to-router",
      script: ":delay 10s",
      safeMode: true,
      timeoutMs: 500,
    });
    assert.equal(timeoutOutcome.ok, false);
    assert.equal(timeoutOutcome.commitStatus, "unknown");
    assert.ok(toTools["mikrotik_execute_script"]);
  });

  it("P1 VRRP & Incidents: tracks master/backup with running=true on both, separates failure/unknown, and preserves incidents when log poll fails", async () => {
    let phase = 1;
    const manager = new RouterManager(
      new RouterRegistry([
        RouterProfileSchema.parse({
          id: "vrrp1",
          host: "127.0.0.1",
          username: "admin",
          password: "pw",
          rest: { enabled: true, protocol: "http", port: 80 },
          api: { enabled: false },
        }),
      ])
    );

    const mockQuery = async (opts: { menuPath: string }) => {
      if (opts.menuPath === "system/resource") {
        return {
          routerId: "vrrp1",
          protocol: "rest" as const,
          items: [{ "cpu-load": "10", "free-memory": "500", "total-memory": "1000", "free-hdd-space": "500", "total-hdd-space": "1000" }],
        };
      }
      if (opts.menuPath === "interface/vrrp") {
        if (phase === 1) {
          return {
            routerId: "vrrp1",
            protocol: "rest" as const,
            items: [{ name: "vrrp-lan", vrid: "10", running: "true", master: "true", backup: "false", failure: "false", invalid: "false", disabled: "false" }],
          };
        }
        if (phase === 2) {
          // Both master & backup states carry running="true"! Must still detect MASTER -> BACKUP transition
          return {
            routerId: "vrrp1",
            protocol: "rest" as const,
            items: [{ name: "vrrp-lan", vrid: "10", running: "true", master: "false", backup: "true", failure: "false", invalid: "false", disabled: "false" }],
          };
        }
        if (phase === 3) {
          return {
            routerId: "vrrp1",
            protocol: "rest" as const,
            items: [{ name: "vrrp-lan", vrid: "10", running: "false", master: "false", backup: "false", failure: "true", invalid: "false", disabled: "false" }],
          };
        }
        return {
          routerId: "vrrp1",
          protocol: "rest" as const,
          items: [{ name: "vrrp-lan", vrid: "10", running: "true", master: "false", backup: "false", failure: "false", invalid: "false", disabled: "false" }],
        };
      }
      if (opts.menuPath === "log") {
        if (phase === 1) {
          return {
            routerId: "vrrp1",
            protocol: "rest" as const,
            items: Array.from({ length: 6 }, () => ({ topics: "system,error", message: "login failure for user admin from 1.2.3.4" })),
          };
        }
        if (phase === 2) {
          throw new Error("Simulated /log REST 500 error");
        }
        return { routerId: "vrrp1", protocol: "rest" as const, items: [] };
      }
      return { routerId: "vrrp1", protocol: "rest" as const, items: [] };
    };
    manager.queryMenu = mockQuery as typeof manager.queryMenu;

    const watcher = new FleetWatcher(manager, { enabled: false, intervalSec: 60 });
    // Phase 1: vrrp MASTER + 6 login failures -> open security:bruteforce incident
    await watcher.runCheckNow();
    let incidents = watcher.listIncidents({ status: "open" });
    assert.ok(incidents.some((i) => i.dedupKey === "vrrp1:security:bruteforce"));

    // Phase 2: running=true still true on backup! Failover MASTER -> BACKUP MUST fire; log read failure MUST preserve open bruteforce incident!
    phase = 2;
    await watcher.runCheckNow();
    incidents = watcher.listIncidents({ status: "open" });
    const transition = incidents.find((i) => i.dedupKey === "vrrp1:vrrp:transition:vrrp-lan");
    assert.ok(transition, "Must detect MASTER -> BACKUP even when running=true in both roles");
    assert.match(transition.title, /-> BACKUP/);
    assert.ok(
      incidents.some((i) => i.dedupKey === "vrrp1:security:bruteforce"),
      "Log read failure (null) MUST preserve open security:bruteforce incident instead of auto-resolving it"
    );

    // Phase 3: failure=true -> creates FAILURE incident; logs now empty -> bruteforce resolves cleanly
    phase = 3;
    await watcher.runCheckNow();
    incidents = watcher.listIncidents({ status: "open" });
    assert.ok(incidents.some((i) => i.dedupKey === "vrrp1:vrrp:fault:vrrp-lan"));
    assert.ok(!incidents.some((i) => i.dedupKey === "vrrp1:security:bruteforce"));

    // Phase 4: ambiguous flags -> UNKNOWN incident
    phase = 4;
    await watcher.runCheckNow();
    incidents = watcher.listIncidents({ status: "open" });
    assert.ok(incidents.some((i) => i.dedupKey === "vrrp1:vrrp:unknown:vrrp-lan"));
  });

  it("P1 Permissions, Read-Account Rejection by RouterOS, and Write-Timeout State Reconciliation", async () => {
    const authUsersSeen: string[] = [];
    let putCount = 0;
    const addresses = new Map<string, Record<string, unknown>>();
    let stallNextPut = false;

    const mockServer = http.createServer((req, res) => {
      const authHeader = String(req.headers.authorization ?? "");
      const decoded = authHeader.startsWith("Basic ")
        ? Buffer.from(authHeader.slice(6), "base64").toString("utf8")
        : ":";
      const username = decoded.split(":")[0];
      authUsersSeen.push(username);

      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const url = (req.url ?? "/").split("?")[0];

        // Simulate RouterOS rejecting mutating methods from read-only user group (read,api,rest-api without write)
        const isMutating =
          req.method === "PUT" ||
          req.method === "PATCH" ||
          req.method === "DELETE" ||
          (req.method === "POST" && !url.endsWith("/print") && url !== "/rest/console/inspect");
        if (username === "mcp-reader" && isMutating) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: 403, message: "Forbidden", detail: "not enough permissions" }));
          return;
        }

        if (url === "/rest/ip/address" && req.method === "PUT") {
          putCount++;
          addresses.set("*A1", { ".id": "*A1", address: body.address, interface: body.interface, comment: body.comment });
          if (stallNextPut) {
            // Router committed the change but response stalls beyond client timeout
            return;
          }
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(JSON.stringify(addresses.get("*A1")));
          return;
        }

        if (url === "/rest/ip/address" && req.method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(Array.from(addresses.values())));
          return;
        }

        if (url === "/rest/log") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify([]));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ name: "r-perm" }));
      });
    });

    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r));
    const port = (mockServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => {
      mockServer.closeAllConnections?.();
      mockServer.close(() => r());
    }));

    // 1. Separated readUsername vs write username + write-timeout reconciliation
    const splitProfile = RouterProfileSchema.parse({
      id: "split-r",
      host: "127.0.0.1",
      username: "mcp-writer",
      password: "w-pw",
      readUsername: "mcp-reader",
      readPassword: "r-pw",
      rest: { enabled: true, protocol: "http", port, timeoutMs: 500 },
      api: { enabled: false },
    });

    // 2. Profile configured ONLY with read-only RouterOS user -> router itself rejects PUT with 403
    const readOnlyAccountProfile = RouterProfileSchema.parse({
      id: "ro-router-acct",
      host: "127.0.0.1",
      username: "mcp-reader",
      password: "r-pw",
      rest: { enabled: true, protocol: "http", port, timeoutMs: 1000 },
      api: { enabled: false },
    });

    const manager = new RouterManager(new RouterRegistry([splitProfile, readOnlyAccountProfile], "split-r"));
    cleanups.push(() => manager.closeAll());
    const tools = getRegisteredTools(createMikrotikMcpServer(manager, { accessMode: "admin" }));

    // Reads route via readUsername (`mcp-reader`)
    await manager.queryMenu({ routerId: "split-r", menuPath: "system/identity", protocol: "rest" });
    assert.equal(authUsersSeen[authUsersSeen.length - 1], "mcp-reader");

    // Read-only RouterOS account receives direct 403 refusal from RouterOS on write
    const roDeny = await tools["mikrotik_manage_ip"].handler({
      router: "ro-router-acct",
      target: "ip_address",
      action: "add",
      limit: 50,
      offset: 0,
      response_format: "json",
      params: { address: "10.0.0.1/24", interface: "ether1" },
    });
    assert.equal(roDeny.isError, true);
    assert.match(roDeny.content[0].text, /403|Forbidden|not enough permissions/i);

    // Mutating write via splitProfile times out after RouterOS applied it -> gateway reconciles state instead of blindly retrying!
    stallNextPut = true;
    const timeoutWriteRes = await tools["mikrotik_manage_ip"].handler({
      router: "split-r",
      target: "ip_address",
      action: "add",
      limit: 50,
      offset: 0,
      response_format: "json",
      params: { address: "10.99.0.1/24", interface: "ether2", comment: "recon-test" },
    });
    assert.equal(timeoutWriteRes.isError, true);
    assert.equal(putCount, 1, "Must NEVER auto-retry non-idempotent PUT after timeout");
    assert.match(
      timeoutWriteRes.content[0].text,
      /already exists in \/ip\/address|applied_despite_timeout/i,
      "Must reconcile router state and report that change already committed"
    );
  });

  it("P1 Snapshots & Backup: aborts fleet_execute on incomplete/truncated snapshot and requires save_backup password unless opted out", async () => {
    let exportText = '# 2026-11-27 by RouterOS 7.25.2\n#error exporting "/routing/bgp"\n/ip address add address=1.2.3.4/24';
    let executeCalled = false;

    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const url = (req.url ?? "/").split("?")[0];
        const send = (status: number, data: unknown) => {
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(data));
        };
        if (url === "/rest/console/inspect") {
          const hl = Array.from({ length: Math.max(1, String(body.input ?? "").length) }, () => "dir").join(",");
          return send(200, [{ type: "highlight", highlight: hl }]);
        }
        if (url === "/rest/export") return send(200, {});
        if (url === "/rest/file" || url === "/rest/file/print") {
          return send(200, [{ ".id": "*F1", name: body.name ?? "snap.rsc", size: String(Buffer.byteLength(exportText)) }]);
        }
        if (url === "/rest/file/read") {
          return send(200, [{ data: exportText }]);
        }
        if (url === "/rest/file/remove") return send(200, {});
        if (url === "/rest/execute") {
          executeCalled = true;
          return send(200, { ret: "ok" });
        }
        if (url === "/rest/system/backup/save") {
          return send(200, { ok: true, receivedParams: body });
        }
        return send(200, []);
      });
    });

    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r));
    const port = (mockServer.address() as net.AddressInfo).port;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ros-snap-test-"));
    cleanups.push(async () => {
      await new Promise<void>((r) => mockServer.close(() => r()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const profile = RouterProfileSchema.parse({
      id: "snap-r",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: true, protocol: "http", port, timeoutMs: 2000 },
      api: { enabled: false },
    });
    const manager = new RouterManager(new RouterRegistry([profile], "snap-r"), { snapshotDir: tmpDir });
    cleanups.push(() => manager.closeAll());
    const tools = getRegisteredTools(createMikrotikMcpServer(manager, { accessMode: "admin" }));

    // Incomplete snapshot (contains `#error exporting`) must abort fleet_execute BEFORE executing anything
    const abortSnap = await tools["mikrotik_fleet_execute"].handler({
      routers: ["snap-r"],
      script: "/ip/dns/set servers=1.1.1.1",
      snapshot_before: true,
      validate_first: true,
      as_string: true,
      safe_mode: true,
    });
    assert.equal(abortSnap.isError, true);
    assert.match(abortSnap.content[0].text, /incomplete or truncated/i);
    assert.equal(executeCalled, false);

    // save_backup refuses missing password unless allow_unencrypted=true
    const backupRefused = await tools["mikrotik_manage_files_and_backups"].handler({
      router: "snap-r",
      action: "save_backup",
      name: "daily",
    });
    assert.equal(backupRefused.isError, true);
    assert.match(backupRefused.content[0].text, /unencrypted .backup without a password/i);

    const backupEncrypted = await tools["mikrotik_manage_files_and_backups"].handler({
      router: "snap-r",
      action: "save_backup",
      name: "daily",
      password: "strong-backup-pass",
      response_format: "json",
    });
    assert.notEqual(backupEncrypted.isError, true);
    const encJson = JSON.parse(backupEncrypted.content[0].text);
    assert.equal(encJson.data.encrypted, true);
    assert.match(encJson.data.restore_note, /SAME/i);
  });

  it("Diagnostics: /routing/route prefix/VRF/ECMP/filtered/unreachable, STP/LACP, REST monitor-traffic once & Torch FastTrack warning", async () => {
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const url = (req.url ?? "/").split("?")[0];
        calls.push({ url, body });
        const send = (data: unknown) => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(data));
        };

        if (url === "/rest/routing/route" || url === "/rest/routing/route/print") {
          return send([
            { ".id": "*1", "dst-address": "10.20.0.0/16", gateway: "192.0.2.1,192.0.2.2", "immediate-gw": "192.0.2.1%ether1,192.0.2.2%ether2", "routing-table": "vrf-blue", "vrf-interface": "vrf-blue", active: "true", ecmp: "true", distance: "110" },
            { ".id": "*2", "dst-address": "10.20.5.0/24", gateway: "192.0.2.99", "immediate-gw": "", "routing-table": "vrf-blue", active: "false", filtered: "true", distance: "20" },
            { ".id": "*3", "dst-address": "10.20.9.0/24", gateway: "198.51.100.9", "immediate-gw": "", "routing-table": "vrf-blue", active: "false", unreachable: "true", distance: "1" },
            { ".id": "*4", "dst-address": "172.16.0.0/16", gateway: "192.0.2.5", "immediate-gw": "192.0.2.5%ether1", "routing-table": "main", active: "true", distance: "1" },
          ]);
        }
        if (url === "/rest/interface/bridge") return send([{ ".id": "*B1", name: "bridge1", "protocol-mode": "rstp" }]);
        if (url === "/rest/interface/bridge/monitor") {
          return send([{ "root-bridge": "false", "root-bridge-id": "0x8000.00:11:22:33:44:55", "bridge-id": "0x8000.AA:BB:CC:DD:EE:FF", "root-port": "ether1" }]);
        }
        if (url === "/rest/interface/bridge/port") return send([{ ".id": "*P1", bridge: "bridge1", interface: "ether1" }]);
        if (url === "/rest/interface/bridge/port/monitor") {
          return send([{ interface: "ether1", role: "root-port", state: "forwarding" }]);
        }
        if (url === "/rest/interface/bonding") return send([{ ".id": "*BO1", name: "bond-uplink", mode: "802.3ad", slaves: "ether7,ether8", running: "true" }]);
        if (url === "/rest/interface/bonding/monitor-slaves") {
          return send([{ port: "ether7", "partner-sys-id": "00:11:22:33:44:55", "partner-flags": "ATGSC", selected: "true" }]);
        }
        if (url === "/rest/interface/monitor-traffic") {
          return send([{ name: "ether1", "rx-bits-per-second": "1024000", "tx-bits-per-second": "512000" }]);
        }
        return send([]);
      });
    });
    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r));
    const port = (mockServer.address() as net.AddressInfo).port;
    cleanups.push(() => new Promise((r) => mockServer.close(() => r())));

    const profile = RouterProfileSchema.parse({
      id: "diag-r",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      rest: { enabled: true, protocol: "http", port, timeoutMs: 2000 },
      api: { enabled: false },
    });
    const manager = new RouterManager(new RouterRegistry([profile], "diag-r"));
    cleanups.push(() => manager.closeAll());
    const tools = getRegisteredTools(createMikrotikMcpServer(manager, { accessMode: "admin" }));

    // 1. Route diagnostics across VRF & CIDR prefix
    const routeRes = await tools["mikrotik_diagnose_route"].handler({
      router: "diag-r",
      prefix: "10.20.0.0/16",
      routing_table: "vrf-blue",
      response_format: "json",
    });
    const rJson = JSON.parse(routeRes.content[0].text);
    assert.equal(rJson.data.active_routes.length, 1);
    assert.equal(rJson.data.filtered_routes.length, 1);
    assert.equal(rJson.data.unreachable_routes.length, 1);
    assert.equal(rJson.data.ecmp_groups.length, 1);
    assert.deepEqual(rJson.data.ecmp_groups[0].immediate_gws, ["192.0.2.1%ether1", "192.0.2.2%ether2"]);

    // 2. STP & LACP diagnostics (verifying bonding uses `bond=...` + `once=""`)
    const stpRes = await tools["mikrotik_diagnostics"].handler({
      router: "diag-r",
      tool: "stp_status",
      response_format: "json",
    });
    const stpJson = JSON.parse(stpRes.content[0].text);
    assert.equal(stpJson.data.bridges[0].monitor["root-port"], "ether1");
    assert.equal(stpJson.data.ports[0].stp_monitor.role, "root-port");

    const lacpRes = await tools["mikrotik_diagnostics"].handler({
      router: "diag-r",
      tool: "lacp_status",
      response_format: "json",
    });
    const lacpJson = JSON.parse(lacpRes.content[0].text);
    assert.equal(lacpJson.data.bonds[0].slaves[0]["partner-sys-id"], "00:11:22:33:44:55");
    assert.equal(lacpJson.data.bonds[0].slaves[0].decoded_flags.in_sync, true);
    const bondCall = calls.find((c) => c.url === "/rest/interface/bonding/monitor-slaves");
    assert.equal(bondCall?.body.bond, "bond-uplink");
    assert.equal(bondCall?.body.once, "");

    // 3. REST monitor-traffic once + Torch FastTrack description check
    const monRes = await tools["mikrotik_monitor_traffic"].handler({
      router: "diag-r",
      interface: "ether1",
      samples: 1,
      duration_sec: 1,
      protocol: "rest",
      response_format: "json",
    });
    const monJson = JSON.parse(monRes.content[0].text);
    assert.equal(monJson.items[0]["rx-bits-per-second"], "1024000");
    assert.match(tools["mikrotik_torch"].description ?? "", /IPv4 FastTrack/i);
  });

  it("Changelog Analyzer: parses official RouterOS changelogs and classifies fixed vs pending bugs/CVEs", async () => {
    assert.equal(compareRouterOsVersions("7.25.2", "7.26beta8"), -1);
    assert.equal(compareRouterOsVersions("7.25.1", "7.25.2"), -1);
    assert.equal(compareRouterOsVersions("7.26rc1", "7.26"), -1);

    const sampleChangelog = [
      "What's new in 7.26beta8 (2026-Nov-26 11:00):",
      "*) bridge - fixed RSTP BPDU timer handling;",
      "*) www - fixed REST access issue (CVE-2026-99362);",
      "",
      "What's new in 7.25.2 (2026-Nov-24 10:00):",
      "*) route - fixed VRF-Lite route leak;",
      "*) rb5009 - improved SFP+ link stability (CVE-2026-63887);",
      "",
      "What's new in 7.25 (2026-Nov-01 09:00):",
      "*) rest - removed inactive REST API session;",
    ].join("\n");

    const sections = parseRouterOsChangelog(sampleChangelog);
    assert.equal(sections.length, 3);
    assert.deepEqual(sections[0].entries[1].cves, ["CVE-2026-99362"]);

    const report = await analyzeFirmwareChangelog({
      installedVersion: "7.25.2",
      channel: "stable",
      targetVersion: "7.26beta8",
      currentFirmware: "7.21",
      upgradeFirmware: "7.25.2",
      fetcher: { changelogTextOverride: sampleChangelog },
    });

    assert.deepEqual(report.fixed_cves, ["CVE-2026-63887"]);
    assert.deepEqual(report.pending_cves, ["CVE-2026-99362"]);
    assert.equal(report.fixed_in_current_firmware.map((s) => s.version).join(","), "7.25.2,7.25");
    assert.equal(report.unfixed_on_current_firmware.map((s) => s.version).join(","), "7.26beta8");
    assert.equal(report.summary.routerboot_upgrade_needed, true);
  });

  it("SQLite Single Source of Truth: seeds once from ENV, persists updates, and restores profiles/policies after restart WITHOUT ENV", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ros-sqlite-ssot-"));
    const dbPath = path.join(tmpDir, "gateway.db");
    const savedEnv = {
      MIKROTIK_HOST: process.env.MIKROTIK_HOST,
      MIKROTIK_USERNAME: process.env.MIKROTIK_USERNAME,
      MIKROTIK_PASSWORD: process.env.MIKROTIK_PASSWORD,
      MCP_BEARER_TOKEN: process.env.MCP_BEARER_TOKEN,
      MCP_READONLY_TOKENS: process.env.MCP_READONLY_TOKENS,
      MCP_DENY_POWER_ACTIONS: process.env.MCP_DENY_POWER_ACTIONS,
      MCP_ALLOWED_HOSTS: process.env.MCP_ALLOWED_HOSTS,
    };

    cleanups.push(async () => {
      for (const [k, v] of Object.entries(savedEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // Boot 1: Seed from ENV
    process.env.MIKROTIK_HOST = "core=http://198.51.100.10:80";
    process.env.MIKROTIK_USERNAME = "writer";
    process.env.MIKROTIK_PASSWORD = "writer-secret";
    process.env.MCP_BEARER_TOKEN = "adm-token-ssot";
    process.env.MCP_READONLY_TOKENS = "ro-token-ssot";
    process.env.MCP_DENY_POWER_ACTIONS = "true";
    process.env.MCP_ALLOWED_HOSTS = "*";

    const boot1Runtime = loadGatewayRuntimeConfig(["--http", "--host", "127.0.0.1", "--port", "0", "--db-path", dbPath]);
    const boot1 = initializeGatewayFromDatabase(boot1Runtime, dbPath);
    assert.equal(boot1.bootstrappedNow, true);
    assert.equal(boot1.registry.list().length, 1);

    // Mutate DB state via runtime tools/API during Boot 1 (add branch router + rotate/add token policy)
    boot1.registry.upsert(
      RouterProfileSchema.parse({
        id: "branch",
        host: "198.51.100.20",
        username: "admin",
        password: "branch-pw",
      })
    );
    boot1.db.upsertAccessPolicy({
      id: "ops-ro",
      label: "Ops RO",
      role: "readonly",
      token: "ops-ro-secret",
    });
    boot1.db.close();

    // Boot 2: Clear ALL MIKROTIK_* and MCP_BEARER_* ENV vars -> restart MUST restore solely from SQLite DB
    delete process.env.MIKROTIK_HOST;
    delete process.env.MIKROTIK_USERNAME;
    delete process.env.MIKROTIK_PASSWORD;
    delete process.env.MCP_BEARER_TOKEN;
    delete process.env.MCP_READONLY_TOKENS;
    delete process.env.MCP_DENY_POWER_ACTIONS;

    const boot2Runtime = loadGatewayRuntimeConfig(["--http", "--host", "127.0.0.1", "--port", "0", "--db-path", dbPath]);
    const boot2 = initializeGatewayFromDatabase(boot2Runtime, dbPath);
    assert.equal(boot2.bootstrappedNow, false, "Boot 2 must NOT re-bootstrap");
    assert.deepEqual(
      boot2.registry.list().map((r) => r.id).sort(),
      ["branch", "core"],
      "Restart without ENV must restore both seeded 'core' and dynamically added 'branch' profiles from SQLite"
    );
    assert.equal(boot2.runtime.denyPowerActions, true);

    const mgr2 = new RouterManager(boot2.registry, { db: boot2.db });
    const gw2 = await startHttpGateway(boot2.runtime, mgr2);
    cleanups.push(async () => {
      await gw2.close();
      await mgr2.closeAll();
    });

    const port = (gw2.server.address() as net.AddressInfo).port;
    const initHeaders = (tok: string) => ({
      Authorization: `Bearer ${tok}`,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    });
    const badAuth = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: initHeaders("invalid-token"),
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(badAuth.status, 401);

    const okAdmin = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: initHeaders("adm-token-ssot"),
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(okAdmin.status, 200, "Admin token seeded on Boot 1 must authenticate HTTP requests on Boot 2 without ENV");
    await okAdmin.text();

    const okDynamicRo = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: initHeaders("ops-ro-secret"),
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
    });
    assert.equal(okDynamicRo.status, 200, "Access policy persisted in Boot 1 SQLite must work on Boot 2");
    await okDynamicRo.text();
  });
});
