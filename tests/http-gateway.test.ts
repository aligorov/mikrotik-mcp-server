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
        const inp = String(body?.input ?? "");
        const hl = Array.from({ length: Math.max(1, inp.length) }, () => "dir").join(",");
        res.end(JSON.stringify([{ type: "highlight", highlight: hl }]));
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

  it("validates Host on wildcard binds and accepts only configured public names", async () => {
    const manager = new RouterManager(new RouterRegistry());
    cleanups.push(() => manager.closeAll());
    const runtime: GatewayRuntimeConfig = {
      transport: "http", httpHost: "0.0.0.0", httpPort: 0, httpPath: "/mcp",
      bearerTokens: ["test-token"], allowInsecureNoAuth: false,
      allowedHosts: [], allowedOrigins: [],
    };
    const requestHost = (port: number, host: string) => new Promise<number>((resolve, reject) => {
      const req = http.get({ hostname: "127.0.0.1", port, path: "/healthz", headers: { Host: host } }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode!));
      });
      req.on("error", reject);
    });
    const gateway = await startHttpGateway(runtime, manager);
    cleanups.push(gateway.close);
    const port = (gateway.server.address() as net.AddressInfo).port;
    assert.equal(await requestHost(port, `127.0.0.1:${port}`), 200);
    assert.equal(await requestHost(port, "rebind.attacker.invalid"), 403);
    assert.equal(await requestHost(port, "mcp.example.test"), 403);

    const configured = await startHttpGateway({
      ...runtime, allowedHosts: ["https://mcp.example.test:443", "127.0.0.1", "::1"],
    }, manager);
    cleanups.push(configured.close);
    const configuredPort = (configured.server.address() as net.AddressInfo).port;
    assert.equal(await requestHost(configuredPort, "mcp.example.test:3000"), 200);
    assert.equal(await requestHost(configuredPort, "[::1]:3000"), 200);
    assert.equal(await requestHost(configuredPort, "rebind.attacker.invalid"), 403);
  });

  it("retains loopback hosts, supports subdomain wildcards, *, and ignores unexpanded RouterOS placeholders", async () => {
    const manager = new RouterManager(new RouterRegistry());
    cleanups.push(() => manager.closeAll());
    const baseRuntime: GatewayRuntimeConfig = {
      transport: "http", httpHost: "0.0.0.0", httpPort: 0, httpPath: "/mcp",
      bearerTokens: ["test-token"], allowInsecureNoAuth: false,
      allowedHosts: [], allowedOrigins: [],
    };
    const requestHost = (port: number, host: string) => new Promise<number>((resolve, reject) => {
      const req = http.get({ hostname: "127.0.0.1", port, path: "/healthz", headers: { Host: host } }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode!));
      });
      req.on("error", reject);
    });

    // Domain-only config must still allow 127.0.0.1/localhost for container healthcheck, plus *.routingthecloud.com & [accessIP] skipping
    const wildcardSub = await startHttpGateway({
      ...baseRuntime,
      allowedHosts: ["[accessIP]", "*.routingthecloud.com", "mcp.example.test"],
    }, manager);
    cleanups.push(wildcardSub.close);
    const subPort = (wildcardSub.server.address() as net.AddressInfo).port;
    assert.equal(await requestHost(subPort, `127.0.0.1:${subPort}`), 200);
    assert.equal(await requestHost(subPort, `localhost:${subPort}`), 200);
    assert.equal(await requestHost(subPort, "a-mikrotik-mcp.hjy0akcjt33.routingthecloud.com"), 200);
    assert.equal(await requestHost(subPort, "a-mikrotik-mcp.hjy0akcjt33.routingthecloud.com:443"), 200);
    assert.equal(await requestHost(subPort, "mcp.example.test"), 200);
    assert.equal(await requestHost(subPort, "routingthecloud.com"), 403);
    assert.equal(await requestHost(subPort, "evilroutingthecloud.com"), 403);
    assert.equal(await requestHost(subPort, "rebind.attacker.invalid"), 403);

    // Full wildcard "*" works when Bearer auth is enabled, rejects malformed Host headers
    const anyHost = await startHttpGateway({
      ...baseRuntime,
      allowedHosts: ["*"],
    }, manager);
    cleanups.push(anyHost.close);
    const anyPort = (anyHost.server.address() as net.AddressInfo).port;
    assert.equal(await requestHost(anyPort, "192.168.200.2:3000"), 200);
    assert.equal(await requestHost(anyPort, "custom-router.local"), 200);
    assert.equal(await requestHost(anyPort, "localhost/smuggled"), 403);

    // Wildcard "*" must be refused when auth is disabled
    await assert.rejects(
      () => startHttpGateway({
        ...baseRuntime,
        bearerTokens: [],
        allowInsecureNoAuth: true,
        allowedHosts: ["*"],
      }, manager),
      /wildcard MCP_ALLOWED_HOSTS=\*/
    );
  });

  it("binds stateful POST, GET and DELETE to the token that initialized the session", async () => {
    const manager = new RouterManager(new RouterRegistry());
    cleanups.push(() => manager.closeAll());
    const gateway = await startHttpGateway({
      transport: "http", httpHost: "127.0.0.1", httpPort: 0, httpPath: "/mcp",
      bearerTokens: ["owner-token", "other-token"], allowInsecureNoAuth: false,
      allowedHosts: [], allowedOrigins: [],
    }, manager);
    cleanups.push(gateway.close);
    const url = new URL(`http://127.0.0.1:${(gateway.server.address() as net.AddressInfo).port}/mcp`);
    const client = new Client({ name: "session-owner", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(url, {
      requestInit: { headers: { Authorization: "Bearer owner-token" } },
    });
    await client.connect(transport);
    cleanups.push(() => client.close());
    assert.ok(transport.sessionId);
    for (const method of ["POST", "GET", "DELETE"]) {
      const response = await fetch(url, {
        method,
        headers: {
          Authorization: "Bearer other-token",
          "Mcp-Session-Id": transport.sessionId!,
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        ...(method === "POST" ? { body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "ping" }) } : {}),
      });
      assert.equal(response.status, 404, method);
      assert.equal((await response.json() as { error: { message: string } }).error.message, "Session not found");
      assert.equal((await client.listTools()).tools.length, 56);
    }
    const deleted = await fetch(url, {
      method: "DELETE", headers: { Authorization: "Bearer owner-token", "Mcp-Session-Id": transport.sessionId! },
    });
    assert.equal(deleted.status, 200);
    await deleted.text();
  });

  it("caps concurrent stateless tool calls and releases slots after completion", { timeout: 20000 }, async (t) => {
    const previousMode = process.env.MCP_SESSION_MODE;
    const previousJson = process.env.MCP_JSON_RESPONSE;
    process.env.MCP_SESSION_MODE = "stateless";
    process.env.MCP_JSON_RESPONSE = "true";
    const manager = new RouterManager(new RouterRegistry());
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let admitted = 0;
    let full!: () => void;
    const atCapacity = new Promise<void>((resolve) => { full = resolve; });
    t.mock.method(manager, "queryMenu", async () => {
      admitted++;
      if (admitted === 100) full();
      await gate;
      return { routerId: "mock", protocol: "rest", items: [] };
    });
    const pending: Array<Promise<Response>> = [];
    let gateway: Awaited<ReturnType<typeof startHttpGateway>> | undefined;
    try {
      gateway = await startHttpGateway({
        transport: "http", httpHost: "127.0.0.1", httpPort: 0, httpPath: "/mcp",
        bearerTokens: ["test-token"], allowInsecureNoAuth: false,
        allowedHosts: [], allowedOrigins: [],
      }, manager);
      const url = `http://127.0.0.1:${(gateway.server.address() as net.AddressInfo).port}/mcp`;
      const request = (id: number) => fetch(url, {
        method: "POST", headers: {
          Authorization: "Bearer test-token", Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "mikrotik_list_interfaces", arguments: {} } }),
      });
      for (let i = 0; i < 100; i++) pending.push(request(i));
      await atCapacity;
      const rejected = await request(100);
      assert.equal(rejected.status, 503);
      await rejected.text();
      assert.equal(admitted, 100);
      release();
      const responses = await Promise.all(pending);
      for (const response of responses) {
        assert.equal(response.status, 200);
        await response.text();
      }
      const next = await request(101);
      assert.equal(next.status, 200);
      await next.text();
      assert.equal(admitted, 101);
    } finally {
      release();
      await Promise.allSettled(pending);
      await gateway?.close();
      await manager.closeAll();
      if (previousMode === undefined) delete process.env.MCP_SESSION_MODE;
      else process.env.MCP_SESSION_MODE = previousMode;
      if (previousJson === undefined) delete process.env.MCP_JSON_RESPONSE;
      else process.env.MCP_JSON_RESPONSE = previousJson;
    }
  });

  it("retains stateless admission slots until disconnected clients' tools actually finish", { timeout: 20000 }, async (t) => {
    const previousMode = process.env.MCP_SESSION_MODE;
    process.env.MCP_SESSION_MODE = "stateless";
    const manager = new RouterManager(new RouterRegistry());
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let admitted = 0;
    let full!: () => void;
    const atCapacity = new Promise<void>((resolve) => { full = resolve; });
    let disconnected!: () => void;
    const allDisconnected = new Promise<void>((resolve) => { disconnected = resolve; });
    let closedResponses = 0;
    const originalEmit = http.ServerResponse.prototype.emit;
    t.mock.method(http.ServerResponse.prototype, "emit", function (this: http.ServerResponse, event: string, ...args: unknown[]) {
      const result = originalEmit.call(this, event, ...args);
      if (event === "close" && this.req.url === "/mcp" && ++closedResponses === 100) disconnected();
      return result;
    });
    t.mock.method(manager, "queryMenu", async () => {
      if (++admitted === 100) full();
      await gate;
      return { routerId: "mock", protocol: "rest", items: [] };
    });
    const controllers: AbortController[] = [];
    const pending: Array<Promise<Response | undefined>> = [];
    let gateway: Awaited<ReturnType<typeof startHttpGateway>> | undefined;
    try {
      gateway = await startHttpGateway({
        transport: "http", httpHost: "127.0.0.1", httpPort: 0, httpPath: "/mcp",
        bearerTokens: ["test-token"], allowInsecureNoAuth: false, allowedHosts: [], allowedOrigins: [],
      }, manager);
      const url = `http://127.0.0.1:${(gateway.server.address() as net.AddressInfo).port}/mcp`;
      const request = (id: number, signal?: AbortSignal) => fetch(url, {
        method: "POST", signal,
        headers: { Authorization: "Bearer test-token", Accept: "application/json, text/event-stream", "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "mikrotik_list_interfaces", arguments: {} } }),
      });
      for (let i = 0; i < 100; i++) {
        const controller = new AbortController();
        controllers.push(controller);
        pending.push(request(i, controller.signal).catch(() => undefined));
      }
      await atCapacity;
      controllers.forEach((controller) => controller.abort());
      await allDisconnected;
      await new Promise<void>((resolve) => setImmediate(resolve));
      const overflow = await request(100);
      assert.equal(overflow.status, 503);
      await overflow.text();
      assert.equal(admitted, 100);
      release();
      await new Promise<void>((resolve) => setImmediate(resolve));
      const next = await request(101);
      assert.equal(next.status, 200);
      await next.text();
      assert.equal(admitted, 101);
    } finally {
      controllers.forEach((controller) => controller.abort());
      release();
      await Promise.allSettled(pending);
      await gateway?.close();
      await manager.closeAll();
      if (previousMode === undefined) delete process.env.MCP_SESSION_MODE;
      else process.env.MCP_SESSION_MODE = previousMode;
    }
  });

  for (const sessionMode of ["stateless", "stateful"]) {
  it(`closes pending ${sessionMode} JSON responses during shutdown without waiting for a tool`, { timeout: 5000 }, async (t) => {
    const previousMode = process.env.MCP_SESSION_MODE;
    const previousJson = process.env.MCP_JSON_RESPONSE;
    process.env.MCP_SESSION_MODE = sessionMode;
    process.env.MCP_JSON_RESPONSE = "true";
    const manager = new RouterManager(new RouterRegistry());
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let started!: () => void;
    const running = new Promise<void>((resolve) => { started = resolve; });
    t.mock.method(manager, "queryMenu", async () => {
      started();
      await gate;
      return { routerId: "mock", protocol: "rest", items: [] };
    });
    const controller = new AbortController();
    let gateway: Awaited<ReturnType<typeof startHttpGateway>> | undefined;
    let pending: Promise<Response | undefined> | undefined;
    let deadline: NodeJS.Timeout | undefined;
    let owner: Client | undefined;
    let sessionId: string | undefined;
    try {
      gateway = await startHttpGateway({
        transport: "http", httpHost: "127.0.0.1", httpPort: 0, httpPath: "/mcp",
        bearerTokens: ["test-token"], allowInsecureNoAuth: false, allowedHosts: [], allowedOrigins: [],
      }, manager);
      const url = `http://127.0.0.1:${(gateway.server.address() as net.AddressInfo).port}/mcp`;
      if (sessionMode === "stateful") {
        owner = new Client({ name: "shutdown-owner", version: "1.0.0" });
        const transport = new StreamableHTTPClientTransport(new URL(url), {
          requestInit: { headers: { Authorization: "Bearer test-token" } },
        });
        await owner.connect(transport);
        sessionId = transport.sessionId;
        assert.ok(sessionId);
      }
      pending = fetch(url, {
        method: "POST", signal: controller.signal,
        headers: {
          Authorization: "Bearer test-token", Accept: "application/json, text/event-stream", "Content-Type": "application/json",
          ...(sessionId ? { "Mcp-Session-Id": sessionId } : {}),
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "mikrotik_list_interfaces", arguments: {} } }),
      }).catch(() => undefined);
      await running;
      const stopped = await Promise.race([
        gateway.close().then(() => true),
        new Promise<boolean>((resolve) => { deadline = setTimeout(() => resolve(false), 1500); }),
      ]);
      assert.equal(stopped, true, "shutdown must destroy the outstanding HTTP response");
    } finally {
      clearTimeout(deadline);
      controller.abort();
      release();
      await pending;
      await owner?.close();
      await gateway?.close();
      await manager.closeAll();
      if (previousMode === undefined) delete process.env.MCP_SESSION_MODE;
      else process.env.MCP_SESSION_MODE = previousMode;
      if (previousJson === undefined) delete process.env.MCP_JSON_RESPONSE;
      else process.env.MCP_JSON_RESPONSE = previousJson;
    }
  });
  }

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
    assert.equal(toolsList.tools.length, 56);
    const toolNames = new Set(toolsList.tools.map((t) => t.name));
    assert.ok(toolNames.has("mikrotik_router_snapshot"));
    assert.ok(toolNames.has("mikrotik_compare_routers"));
    assert.ok(toolNames.has("mikrotik_watch_logs"));
    assert.ok(toolNames.has("mikrotik_torch"));
    assert.ok(toolNames.has("mikrotik_manage_containers_and_apps"));
    assert.ok(toolNames.has("mikrotik_safe_mode"));
    assert.ok(toolNames.has("mikrotik_manage_queues"));
    assert.ok(toolNames.has("mikrotik_security_audit"));
    assert.ok(toolNames.has("mikrotik_manage_certificates"));
    assert.ok(toolNames.has("mikrotik_manage_aaa_radius"));
    assert.ok(toolNames.has("mikrotik_diagnose_bridge_vlan"));
    assert.ok(toolNames.has("mikrotik_packet_capture"));
    assert.ok(toolNames.has("mikrotik_manage_telemetry_export"));
    assert.ok(toolNames.has("mikrotik_ids_remediate"));
    assert.ok(toolNames.has("mikrotik_manage_ipv6_nd_dhcp"));
    assert.ok(toolNames.has("mikrotik_discover_routers"));
    assert.ok(toolNames.has("mikrotik_config_snapshots"));
    assert.ok(toolNames.has("mikrotik_fleet_diff"));
    assert.ok(toolNames.has("mikrotik_fleet_updates"));
    assert.ok(toolNames.has("mikrotik_topology_map"));
    assert.ok(toolNames.has("mikrotik_fleet_incidents"));
    assert.ok(toolNames.has("mikrotik_manage_cloud_and_zerotier"));

    const resList = await client.listResources();
    assert.equal(resList.resources.length, 10);
    const vrrpDoc = await client.readResource({ uri: "mikrotik://docs/ros7-vrrp-ha-guide" });
    assert.ok(
      vrrpDoc.contents[0] &&
        "text" in vrrpDoc.contents[0] &&
        vrrpDoc.contents[0].text.includes("group-authority=self")
    );

    const promptsList = await client.listPrompts();
    assert.equal(promptsList.prompts.length, 7);

    const firstText = (res: Record<string, unknown>): string =>
      (res.content as Array<{ text: string }>)[0].text;

    // 2. Test connectivity over BOTH REST & Binary API
    const connRes = await client.callTool({
      name: "mikrotik_test_connection",
      arguments: { router: "r1", protocol: "both", response_format: "json" },
    });
    const connJson = JSON.parse(firstText(connRes));
    assert.equal(connJson.data.rest.ok, true);
    assert.equal(connJson.data.api.ok, true);
    assert.equal(connJson.data.rest.identity, "edge-primary");

    // 3. Full router architectural snapshot
    const snapRes = await client.callTool({
      name: "mikrotik_router_snapshot",
      arguments: { router: "r1", response_format: "json" },
    });
    const snapJson = JSON.parse(firstText(snapRes));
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
    const cmpJson = JSON.parse(firstText(cmpRes));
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
    const valJson = JSON.parse(firstText(valRes));
    assert.equal(valJson.data.valid, true);

    // 7. Chunked config export (> 512 bytes via /export + /file/read + /file/remove)
    const expRes = await client.callTool({
      name: "mikrotik_export_config",
      arguments: { router: "r1", max_bytes: 512, response_format: "json" },
    });
    const expJson = JSON.parse(firstText(expRes));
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
    const torchJson = JSON.parse(firstText(torchRes));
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
    const watchJson = JSON.parse(firstText(watchRes));
    assert.ok(watchJson.items.every((item: Record<string, string>) => item.topics.includes("vrrp")));

    // 10. Audit fixes: dns_lookup via /execute [:resolve], saved_script .id resolution, write_file overwrite & delete_file
    const dnsRes = await client.callTool({
      name: "mikrotik_diagnostics",
      arguments: { router: "r1", tool: "dns_lookup", target: "example.com", response_format: "json" },
    });
    assert.notEqual(dnsRes.isError, true);
    const dnsJson = JSON.parse(firstText(dnsRes));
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
    const deepCmpJson = JSON.parse(firstText(deepCmpRes));
    assert.equal(deepCmpJson.data.checks.firewall_filter.differing_fields.length, 1);
    assert.equal(deepCmpJson.data.checks.scripts.only_in_primary.length, 1);
    assert.equal(deepCmpJson.data.checks.scripts.only_in_secondary.length, 1);
  });

  it("runs compiled dist/index.js in --stdio mode over StdioClientTransport", async () => {
    const distEntry = path.resolve(process.cwd(), "dist/index.js");
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [distEntry, "--stdio", "--db-path", ":memory:"],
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
    assert.equal(tools.tools.length, 56);

    const routersRes = await client.callTool({
      name: "mikrotik_list_routers",
      arguments: { response_format: "json" },
    });
    const parsed = JSON.parse(((routersRes.content as Array<{ text: string }>)[0]).text);
    assert.equal(parsed.routers[0].id, "stdio-r1");
    assert.equal(parsed.routers[0].password_configured, true);
    assert.equal(parsed.routers[0].password, undefined);
  });
});
