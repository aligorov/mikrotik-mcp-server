import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { GatewayRuntimeConfig, RouterProfileSchema } from "../src/config/schema.js";
import { RouterRegistry } from "../src/config/loader.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { SentenceStreamParser, encodeSentence } from "../src/clients/binary-protocol.js";

interface MockRouterState {
  id: string;
  identity: string;
  version: string;
  vrrpPriority: string;
  conntrackEnabled: string;
  restRequests: Array<{ method: string; path: string; body?: unknown }>;
  apiCommands: string[];
  exportContent: string;
  files: Map<string, string>;
}

async function createMockMikroTikRouter(state: MockRouterState): Promise<{
  restPort: number;
  apiPort: number;
  close: () => Promise<void>;
}> {
  const fileIds = new Map<string, string>();
  let nextFileId = 1;
  const ensureFileId = (name: string): string => {
    let id = fileIds.get(name);
    if (!id) {
      id = `*F${nextFileId++}`;
      fileIds.set(name, id);
    }
    return id;
  };
  const findFileNameByIdOrName = (idOrName: string): string | undefined => {
    for (const [name, id] of fileIds.entries()) {
      if (id === idOrName || name === idOrName) return name;
    }
    return state.files.has(idOrName) ? idOrName : undefined;
  };

  const restServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? JSON.parse(raw) : undefined;
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const reqUrl = parsedUrl.pathname;
      state.restRequests.push({ method: req.method ?? "", path: reqUrl, body });

      res.setHeader("Content-Type", "application/json");
      const menu = reqUrl.replace(/^\/rest\/?/, "");

      if (menu === "system/identity" || menu === "system/identity/print") {
        const obj = { name: state.identity };
        res.end(JSON.stringify(req.method === "POST" ? [obj] : obj));
        return;
      }
      if (menu === "system/resource" || menu === "system/resource/print") {
        const obj = {
          version: state.version,
          "board-name": "RB5009UG+S+",
          "architecture-name": "arm64",
          uptime: "5d12:00:00",
        };
        res.end(JSON.stringify(req.method === "POST" ? [obj] : obj));
        return;
      }
      if (menu === "system/package" || menu === "system/package/print") {
        res.end(JSON.stringify([{ name: "routeros", version: state.version, disabled: "false" }]));
        return;
      }
      if (menu === "interface/vrrp" || menu === "interface/vrrp/print") {
        res.end(
          JSON.stringify([
            {
              ".id": "*1",
              name: "vrrp1",
              interface: "ether1",
              vrid: "10",
              priority: state.vrrpPriority,
              "group-authority": "self",
              "sync-connection-tracking": "true",
              "remote-address": state.id === "r1" ? "10.255.0.2" : "10.255.0.1",
              "preemption-mode": "false",
              running: state.id === "r1" ? "true" : "false",
              disabled: "false",
            },
          ])
        );
        return;
      }
      if (menu === "ip/firewall/connection/tracking/print" || menu === "ip/firewall/connection/tracking") {
        const obj = { enabled: state.conntrackEnabled, "active-ipv4": "42" };
        res.end(JSON.stringify(req.method === "POST" ? [obj] : obj));
        return;
      }
      if (menu === "ip/firewall/connection/tracking/set") {
        if (body?.enabled !== undefined) state.conntrackEnabled = String(body.enabled);
        res.end(JSON.stringify({}));
        return;
      }
      if (menu === "console/inspect") {
        res.end(JSON.stringify([]));
        return;
      }
      if (menu === "export" && req.method === "POST") {
        const fname = String(body?.file ?? "export.rsc");
        state.files.set(fname, state.exportContent);
        ensureFileId(fname);
        res.end(JSON.stringify([]));
        return;
      }
      if (menu === "file" || menu === "file/print") {
        const filterName =
          parsedUrl.searchParams.get("name") ??
          (typeof body?.name === "string" ? body.name : null);
        const list = Array.from(state.files.entries())
          .map(([name, data]) => ({
            ".id": ensureFileId(name),
            name,
            size: String(Buffer.byteLength(data, "utf8")),
            type: "script",
          }))
          .filter((entry) => (filterName !== null ? entry.name === filterName : true));
        res.end(JSON.stringify(list));
        return;
      }
      if (menu === "file/add" && req.method === "POST") {
        const fname = String(body?.name ?? "");
        if (state.files.has(fname)) {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: 400, message: "Bad Request", detail: "file already exists" }));
          return;
        }
        const id = ensureFileId(fname);
        state.files.set(fname, String(body?.contents ?? ""));
        res.statusCode = 201;
        res.end(JSON.stringify({ ".id": id, name: fname }));
        return;
      }
      if (menu.startsWith("file/") && req.method === "PATCH") {
        const targetId = decodeURIComponent(menu.slice("file/".length));
        const fname = findFileNameByIdOrName(targetId);
        if (!fname) {
          res.statusCode = 404;
          res.end(JSON.stringify({ error: 404, message: "Not Found" }));
          return;
        }
        state.files.set(fname, String(body?.contents ?? ""));
        res.end(JSON.stringify({ ".id": ensureFileId(fname), name: fname }));
        return;
      }
      if (menu.startsWith("file/") && req.method === "DELETE") {
        const targetId = decodeURIComponent(menu.slice("file/".length));
        const fname = findFileNameByIdOrName(targetId);
        if (!fname) {
          res.statusCode = 404;
          res.end(JSON.stringify({ error: 404, message: "Not Found" }));
          return;
        }
        state.files.delete(fname);
        fileIds.delete(fname);
        res.end(JSON.stringify({}));
        return;
      }
      if (menu === "file/read" && req.method === "POST") {
        const fname = String(body?.file ?? "");
        const offset = Number.parseInt(String(body?.offset ?? "0"), 10);
        const chunkSize = Number.parseInt(String(body?.["chunk-size"] ?? "20480"), 10);
        const full = Buffer.from(state.files.get(fname) ?? "", "utf8");
        const slice = full.subarray(offset, offset + chunkSize).toString("utf8");
        res.end(JSON.stringify([{ data: slice }]));
        return;
      }
      if (menu === "file/remove" && req.method === "POST") {
        const target = body?.numbers !== undefined ? String(body.numbers) : undefined;
        if (target) {
          const fname = findFileNameByIdOrName(target);
          if (fname) {
            state.files.delete(fname);
            fileIds.delete(fname);
          }
        } else {
          state.files.clear();
          fileIds.clear();
        }
        res.end(JSON.stringify([]));
        return;
      }
      if (menu === "execute" && req.method === "POST") {
        const script = String(body?.script ?? "");
        const resolved = script.includes(":resolve") ? "93.184.216.34\r\n" : "executed\r\n";
        res.end(JSON.stringify({ ret: resolved }));
        return;
      }
      if (menu === "system/script" || menu === "system/script/print") {
        const filterName = parsedUrl.searchParams.get("name");
        const scripts = [
          {
            ".id": "*S1",
            name: "sync-vrrp",
            source: state.id === "r1" ? ':log info "vrrp"' : ':log info "bckp"',
          },
        ];
        res.end(
          JSON.stringify(
            filterName !== null ? scripts.filter((s) => s.name === filterName) : scripts
          )
        );
        return;
      }
      if (menu.startsWith("system/script/") && (req.method === "PATCH" || req.method === "DELETE")) {
        res.end(JSON.stringify({ ".id": "*S1", name: body?.name ?? "sync-vrrp" }));
        return;
      }
      if (menu === "ip/firewall/filter" || menu === "ip/firewall/filter/print") {
        res.end(
          JSON.stringify([
            {
              ".id": "*FW1",
              chain: "input",
              action: "accept",
              protocol: "tcp",
              "dst-port": "443",
              disabled: state.id === "r1" ? "false" : "true",
              comment: "allow-rest",
            },
          ])
        );
        return;
      }
      if (menu === "system/script/run" && req.method === "POST") {
        res.end(JSON.stringify({ ret: "" }));
        return;
      }
      if (menu === "app/update" && req.method === "POST") {
        res.end(JSON.stringify([{ updated: body?.numbers ?? "caddy" }]));
        return;
      }
      if (menu.endsWith("/print") || req.method === "GET") {
        res.end(JSON.stringify([]));
        return;
      }
      res.end(JSON.stringify({}));
    });
  });

  const apiServer = net.createServer((socket) => {
    const parser = new SentenceStreamParser();
    const timers: NodeJS.Timeout[] = [];
    socket.on("error", () => timers.forEach(clearInterval));
    socket.on("close", () => timers.forEach(clearInterval));

    socket.on("data", (chunk) => {
      for (const s of parser.push(chunk)) {
        const cmd = s.words[0];
        state.apiCommands.push(cmd);
        const tagArr = s.tag ? [`.tag=${s.tag}`] : [];

        if (cmd === "/login") {
          socket.write(encodeSentence(["!done", ...tagArr]));
        } else if (cmd === "/system/resource/print") {
          socket.write(
            encodeSentence([
              "!re",
              `=version=${state.version}`,
              "=board-name=RB5009UG+S+",
              "=uptime=5d12:00:00",
              ...tagArr,
            ])
          );
          socket.write(encodeSentence(["!done", ...tagArr]));
        } else if (cmd === "/system/identity/print") {
          socket.write(encodeSentence(["!re", `=name=${state.identity}`, ...tagArr]));
          socket.write(encodeSentence(["!done", ...tagArr]));
        } else if (cmd === "/tool/torch") {
          const streamTag = s.tag;
          let count = 0;
          const t = setInterval(() => {
            if (socket.destroyed) return;
            count++;
            socket.write(
              encodeSentence([
                "!re",
                `=src-address=192.168.88.${count}`,
                `=tx=${count * 12000}`,
                ...(streamTag ? [`.tag=${streamTag}`] : []),
              ])
            );
          }, 15);
          timers.push(t);
        } else if (cmd === "/log/listen") {
          const streamTag = s.tag;
          let idx = 0;
          const t = setInterval(() => {
            if (socket.destroyed) return;
            idx++;
            const topics = idx === 1 ? "system,info" : "vrrp,info";
            socket.write(
              encodeSentence([
                "!re",
                "=.id=*L" + idx,
                "=time=20:45:01",
                `=topics=${topics}`,
                `=message=event ${idx}`,
                ...(streamTag ? [`.tag=${streamTag}`] : []),
              ])
            );
          }, 15);
          timers.push(t);
        } else if (cmd === "/cancel") {
          const cancelTarget = s.attributes.tag;
          timers.forEach(clearInterval);
          if (cancelTarget) {
            socket.write(
              encodeSentence(["!trap", "=category=2", "=message=interrupted", `.tag=${cancelTarget}`])
            );
            socket.write(encodeSentence(["!done", `.tag=${cancelTarget}`]));
          }
          socket.write(encodeSentence(["!done", ...tagArr]));
        } else if (cmd === "/quit") {
          socket.end();
        } else {
          socket.write(encodeSentence(["!empty", ...tagArr]));
          socket.write(encodeSentence(["!done", ...tagArr]));
        }
      }
    });
  });

  await new Promise<void>((r) => restServer.listen(0, "127.0.0.1", r));
  await new Promise<void>((r) => apiServer.listen(0, "127.0.0.1", r));

  return {
    restPort: (restServer.address() as net.AddressInfo).port,
    apiPort: (apiServer.address() as net.AddressInfo).port,
    close: async () => {
      restServer.closeAllConnections?.();
      await new Promise<void>((r) => restServer.close(() => r()));
      await new Promise<void>((r) => apiServer.close(() => r()));
    },
  };
}

describe("MCP Gateway Streamable HTTP & stdio End-to-End Tests", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!().catch(() => {});
    }
  });

  it("refuses insecure HTTP startup without Bearer token unless explicitly opted in", async () => {
    const manager = new RouterManager(new RouterRegistry());
    const badRuntime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: [],
      allowInsecureNoAuth: false,
      allowedHosts: [],
      allowedOrigins: [],
    };
    await assert.rejects(() => startHttpGateway(badRuntime, manager), /Bearer auth/);
  });

  it("enforces Bearer auth + Origin checks and executes full MCP tool/resource/prompt workflows over Streamable HTTP", async () => {
    const r1State: MockRouterState = {
      id: "r1",
      identity: "edge-primary",
      version: "7.24.2 (stable)",
      vrrpPriority: "200",
      conntrackEnabled: "auto",
      restRequests: [],
      apiCommands: [],
      exportContent: "# mock export\n" + "/ip/address/add address=192.168.1.2/24 interface=ether1\n".repeat(25),
      files: new Map(),
    };
    const r2State: MockRouterState = {
      id: "r2",
      identity: "edge-backup",
      version: "7.24.2 (stable)",
      vrrpPriority: "100",
      conntrackEnabled: "yes",
      restRequests: [],
      apiCommands: [],
      exportContent: "# backup export\n",
      files: new Map(),
    };

    const mock1 = await createMockMikroTikRouter(r1State);
    const mock2 = await createMockMikroTikRouter(r2State);
    cleanups.push(mock1.close, mock2.close);

    const registry = new RouterRegistry(
      [
        RouterProfileSchema.parse({
          id: "r1",
          host: "127.0.0.1",
          username: "mcp",
          password: "secret",
          tags: ["vrrp", "primary"],
          rest: { enabled: true, protocol: "http", port: mock1.restPort },
          api: { enabled: true, tls: false, port: mock1.apiPort },
        }),
        RouterProfileSchema.parse({
          id: "r2",
          host: "127.0.0.1",
          username: "mcp",
          password: "secret",
          tags: ["vrrp", "backup"],
          rest: { enabled: true, protocol: "http", port: mock2.restPort },
          api: { enabled: true, tls: false, port: mock2.apiPort },
        }),
      ],
      "r1"
    );
    const manager = new RouterManager(registry);
    cleanups.push(() => manager.closeAll());

    const token = "super-secret-gateway-token";
    const runtime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: [token],
      allowedHosts: [],
      allowedOrigins: ["https://trusted.local"],
      allowInsecureNoAuth: false,
    };

    const gateway = await startHttpGateway(runtime, manager);
    cleanups.push(() => gateway.close());

    const port = (gateway.server.address() as net.AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    // /healthz returns minimal status
    const healthResp = await fetch(`${baseUrl}/healthz`);
    assert.equal(healthResp.status, 200);
    const healthJson = (await healthResp.json()) as Record<string, unknown>;
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.routers, undefined); // never leaks internals

    // Auth & Origin checks
    const unauthResp = await fetch(`${baseUrl}/mcp`, { method: "POST" });
    assert.equal(unauthResp.status, 401);

    const badTokenResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer wrong-token", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(badTokenResp.status, 401);

    const badOriginResp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: "https://evil.example",
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    assert.equal(badOriginResp.status, 403);

    // Connect official MCP SDK Client over StreamableHTTPClientTransport
    const client = new Client({ name: "e2e-test-client", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      },
    });
    await client.connect(transport);
    cleanups.push(() => client.close());

    // 1. Discover tools, resources, prompts
    const toolsList = await client.listTools();
    assert.equal(toolsList.tools.length, 35);
    const toolNames = new Set(toolsList.tools.map((t) => t.name));
    assert.ok(toolNames.has("mikrotik_router_snapshot"));
    assert.ok(toolNames.has("mikrotik_compare_routers"));
    assert.ok(toolNames.has("mikrotik_watch_logs"));
    assert.ok(toolNames.has("mikrotik_torch"));
    assert.ok(toolNames.has("mikrotik_manage_containers_and_apps"));

    const resList = await client.listResources();
    assert.equal(resList.resources.length, 4);
    const vrrpDoc = await client.readResource({ uri: "mikrotik://docs/ros7-vrrp-ha-guide" });
    assert.ok(
      vrrpDoc.contents[0] &&
        "text" in vrrpDoc.contents[0] &&
        vrrpDoc.contents[0].text.includes("group-authority=self")
    );

    const promptsList = await client.listPrompts();
    assert.equal(promptsList.prompts.length, 5);

    // 2. Test connectivity over BOTH REST & Binary API
    const connRes = await client.callTool({
      name: "mikrotik_test_connection",
      arguments: { router: "r1", protocol: "both", response_format: "json" },
    });
    const connJson = JSON.parse((connRes.content[0] as { text: string }).text);
    assert.equal(connJson.data.rest.ok, true);
    assert.equal(connJson.data.api.ok, true);
    assert.equal(connJson.data.rest.identity, "edge-primary");

    // 3. Full router architectural snapshot
    const snapRes = await client.callTool({
      name: "mikrotik_router_snapshot",
      arguments: { router: "r1", response_format: "json" },
    });
    const snapJson = JSON.parse((snapRes.content[0] as { text: string }).text);
    assert.equal(snapJson.data.identity.name, "edge-primary");
    assert.ok(Array.isArray(snapJson.data.vpn_wifi_ha.vrrp));
    assert.equal(snapJson.data.vpn_wifi_ha.vrrp[0].vrid, "10");

    // 4. Compare r1 & r2 for VRRP HA cluster parity
    const cmpRes = await client.callTool({
      name: "mikrotik_compare_routers",
      arguments: {
        primary_router: "r1",
        secondary_router: "r2",
        sections: ["system", "vrrp"],
        response_format: "json",
      },
    });
    const cmpJson = JSON.parse((cmpRes.content[0] as { text: string }).text);
    assert.equal(cmpJson.data.checks.system.version_match, true);
    assert.equal(cmpJson.data.checks.vrrp.primary_vrrp[0].name, "vrrp1");
    assert.equal(cmpJson.data.checks.vrrp.primary_connection_tracking.enabled, "auto");
    assert.equal(cmpJson.data.checks.vrrp.secondary_connection_tracking.enabled, "yes");

    // 5. Singleton update: enable connection-tracking=yes on r1
    const ctSetRes = await client.callTool({
      name: "mikrotik_manage_firewall",
      arguments: {
        router: "r1",
        table: "connection-tracking",
        action: "set",
        params: { enabled: "yes" },
        response_format: "json",
      },
    });
    assert.notEqual(ctSetRes.isError, true);
    assert.equal(r1State.conntrackEnabled, "yes");

    // 6. Validate script syntax
    const valRes = await client.callTool({
      name: "mikrotik_validate_script",
      arguments: {
        router: "r1",
        script: ":onerror e in={/ip/address/print} do={:log error $e}",
        response_format: "json",
      },
    });
    const valJson = JSON.parse((valRes.content[0] as { text: string }).text);
    assert.equal(valJson.data.valid, true);

    // 7. Chunked config export (> 512 bytes via /export + /file/read + /file/remove)
    const expRes = await client.callTool({
      name: "mikrotik_export_config",
      arguments: { router: "r1", max_bytes: 512, response_format: "json" },
    });
    const expJson = JSON.parse((expRes.content[0] as { text: string }).text);
    assert.equal(expJson.has_more, true);
    assert.equal(expJson.next_offset, 512);
    assert.equal(r1State.files.size, 0); // cleaned up ephemeral export file

    // 8. ROS 7.24+ /app update
    const appRes = await client.callTool({
      name: "mikrotik_manage_containers_and_apps",
      arguments: { router: "r1", target: "app", action: "update", id: "caddy", response_format: "json" },
    });
    assert.notEqual(appRes.isError, true);
    assert.ok(r1State.restRequests.some((r) => r.path === "/rest/app/update"));

    // 9. Binary API streaming: /tool/torch and /log/listen with /cancel
    const torchRes = await client.callTool({
      name: "mikrotik_torch",
      arguments: {
        router: "r1",
        interface: "ether1",
        duration_sec: 1,
        max_items: 2,
        response_format: "json",
      },
    });
    const torchJson = JSON.parse((torchRes.content[0] as { text: string }).text);
    assert.equal(torchJson.items.length, 2);
    assert.ok(r1State.apiCommands.includes("/tool/torch"));
    assert.ok(r1State.apiCommands.includes("/cancel"));

    const watchRes = await client.callTool({
      name: "mikrotik_watch_logs",
      arguments: {
        router: "r1",
        duration_sec: 1,
        max_items: 3,
        topics_contains: "vrrp",
        response_format: "json",
      },
    });
    const watchJson = JSON.parse((watchRes.content[0] as { text: string }).text);
    assert.ok(watchJson.items.every((item: Record<string, string>) => item.topics.includes("vrrp")));

    // 10. Audit fixes: dns_lookup via /execute [:resolve], saved_script .id resolution, write_file overwrite & delete_file
    const dnsRes = await client.callTool({
      name: "mikrotik_diagnostics",
      arguments: { router: "r1", tool: "dns_lookup", target: "example.com", response_format: "json" },
    });
    assert.notEqual(dnsRes.isError, true);
    const dnsJson = JSON.parse((dnsRes.content[0] as { text: string }).text);
    assert.equal(dnsJson.data.query, "example.com");
    assert.equal(dnsJson.data.result.ret, "93.184.216.34\r\n");
    const dnsReq = r1State.restRequests.find((r) => r.path === "/rest/execute");
    assert.ok(dnsReq);
    assert.deepEqual(dnsReq.body, {
      script: ':put [:resolve "example.com"]',
      "as-string": "",
    });

    const badDnsRes = await client.callTool({
      name: "mikrotik_diagnostics",
      arguments: { router: "r1", tool: "dns_lookup", target: "example.com; :put pwned", response_format: "json" },
    });
    assert.equal(badDnsRes.isError, true);

    const savedScriptRes = await client.callTool({
      name: "mikrotik_execute_script",
      arguments: {
        router: "r1",
        mode: "saved_script",
        script: "sync-vrrp",
        response_format: "json",
      },
    });
    assert.notEqual(savedScriptRes.isError, true);
    const runReq = r1State.restRequests.find((r) => r.path === "/rest/system/script/run");
    assert.ok(runReq);
    assert.deepEqual(runReq.body, { ".id": "*S1" });

    const createFileRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "write_file",
        name: "configs/vrrp-sync.rsc",
        contents: ":log info v1",
        response_format: "json",
      },
    });
    assert.notEqual(createFileRes.isError, true);
    assert.equal(r1State.files.get("configs/vrrp-sync.rsc"), ":log info v1");

    // Overwriting an existing file must PATCH /rest/file/<.id> instead of failing /file/add
    const updateFileRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "write_file",
        name: "configs/vrrp-sync.rsc",
        contents: ":log info v2",
        response_format: "json",
      },
    });
    assert.notEqual(updateFileRes.isError, true);
    assert.equal(r1State.files.get("configs/vrrp-sync.rsc"), ":log info v2");
    assert.ok(r1State.restRequests.some((r) => r.method === "PATCH" && r.path.startsWith("/rest/file/")));

    const deleteFileRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "delete_file",
        name: "configs/vrrp-sync.rsc",
        response_format: "json",
      },
    });
    assert.notEqual(deleteFileRes.isError, true);
    assert.equal(r1State.files.has("configs/vrrp-sync.rsc"), false);
    assert.ok(r1State.restRequests.some((r) => r.method === "DELETE" && r.path.startsWith("/rest/file/")));

    // 11. Security & audit fixes: flash/ overwrite, MAX_RESPONSE_BYTES enforcement, script PATCH/DELETE, profile SSRF guard, deep compare diff
    r1State.files.set("flash/router-local.rsc", "old-flash");
    const flashUpdateRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "write_file",
        name: "router-local.rsc",
        contents: "new-flash",
        response_format: "json",
      },
    });
    assert.notEqual(flashUpdateRes.isError, true);
    assert.equal(r1State.files.get("flash/router-local.rsc"), "new-flash");

    // read_file with huge quote-heavy payload must respect MAX_RESPONSE_BYTES
    r1State.files.set("flash/big.txt", '"'.repeat(24000));
    const bigReadRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "read_file",
        name: "big.txt",
        chunk_size: 24000,
        response_format: "json",
      },
    });
    assert.equal(bigReadRes.isError, true);

    // upsert_script & remove_script use REST PATCH/DELETE via .id
    const upsertScriptRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "upsert_script",
        name: "sync-vrrp",
        contents: ':log info "updated"',
        response_format: "json",
      },
    });
    assert.notEqual(upsertScriptRes.isError, true);
    assert.ok(r1State.restRequests.some((r) => r.method === "PATCH" && r.path === "/rest/system/script/*S1"));

    const removeScriptRes = await client.callTool({
      name: "mikrotik_manage_files_and_backups",
      arguments: {
        router: "r1",
        action: "remove_script",
        name: "sync-vrrp",
        response_format: "json",
      },
    });
    assert.notEqual(removeScriptRes.isError, true);
    assert.ok(r1State.restRequests.some((r) => r.method === "DELETE" && r.path === "/rest/system/script/*S1"));

    // mikrotik_manage_router_profile blocks host swap without explicit password (SSRF cred leak)
    const ssrfAttempt = await client.callTool({
      name: "mikrotik_manage_router_profile",
      arguments: {
        action: "update",
        id: "r1",
        host: "198.51.100.99",
        restProtocol: "http",
      },
    });
    assert.equal(ssrfAttempt.isError, true);

    // Non-credential updates still succeed without re-sending password
    const safeUpdate = await client.callTool({
      name: "mikrotik_manage_router_profile",
      arguments: {
        action: "update",
        id: "r1",
        description: "Updated safely",
      },
    });
    assert.notEqual(safeUpdate.isError, true);

    // mikrotik_compare_routers detects differing_fields (disabled) & same-length differing scripts (sha256)
    const deepCmpRes = await client.callTool({
      name: "mikrotik_compare_routers",
      arguments: {
        primary_router: "r1",
        secondary_router: "r2",
        sections: ["firewall_filter", "scripts"],
        response_format: "json",
      },
    });
    assert.notEqual(deepCmpRes.isError, true);
    const deepCmpJson = JSON.parse((deepCmpRes.content[0] as { text: string }).text);
    assert.equal(deepCmpJson.data.checks.firewall_filter.differing_fields.length, 1);
    assert.equal(deepCmpJson.data.checks.scripts.only_in_primary.length, 1);
    assert.equal(deepCmpJson.data.checks.scripts.only_in_secondary.length, 1);
  });

  it("runs compiled dist/index.js in --stdio mode over StdioClientTransport", async () => {
    const distEntry = path.resolve(process.cwd(), "dist/index.js");
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distEntry, "--stdio"],
      env: {
        PATH: process.env.PATH ?? "",
        MIKROTIK_ROUTERS_JSON: JSON.stringify({
          defaultRouter: "stdio-r1",
          routers: {
            "stdio-r1": {
              host: "198.51.100.1",
              username: "mcp",
              password: "pw",
            },
          },
        }),
      },
    });

    const client = new Client({ name: "stdio-test-client", version: "1.0.0" });
    await client.connect(transport);
    cleanups.push(() => client.close());

    const tools = await client.listTools();
    assert.equal(tools.tools.length, 35);

    const routersRes = await client.callTool({
      name: "mikrotik_list_routers",
      arguments: { response_format: "json" },
    });
    const parsed = JSON.parse((routersRes.content[0] as { text: string }).text);
    assert.equal(parsed.routers[0].id, "stdio-r1");
    assert.equal(parsed.routers[0].password_configured, true);
    assert.equal(parsed.routers[0].password, undefined);
  });
});
