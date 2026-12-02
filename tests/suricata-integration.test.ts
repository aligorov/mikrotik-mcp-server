import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { RouterRegistry } from "../src/config/loader.js";
import type { GatewayRuntimeConfig } from "../src/config/schema.js";
import { RouterProfileSchema } from "../src/config/schema.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { GatewayDatabase } from "../src/storage/gateway-db.js";
import { IncidentsDatabase, resolveIncidentsDbPath } from "../src/storage/incidents-db.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { classifyToolExecution } from "../src/logging/mcp-audit.js";

interface IdsMockRouterState {
  ops: Array<{ method: string; path: string; body?: unknown }>;
  addressLists: Array<Record<string, unknown>>;
  connections: Array<Record<string, unknown>>;
  rawRules: Array<Record<string, unknown>>;
  filterRules: Array<Record<string, unknown>>;
  l3hw?: boolean;
  failAddressList?: boolean;
  nextId: number;
}

async function createIdsMockRouter(state: IdsMockRouterState): Promise<{
  port: number;
  close: () => Promise<void>;
}> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : undefined;
      const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
      const menu = pathname.replace(/^\/rest\/?/, "");
      state.ops.push({ method: req.method ?? "GET", path: menu, ...(body ? { body } : {}) });
      res.setHeader("Content-Type", "application/json");

      if (menu === "system/identity") {
        res.end(JSON.stringify({ name: "core-mock" }));
        return;
      }
      if (menu === "system/resource") {
        res.end(JSON.stringify({ version: "7.25.2", "board-name": "RB5009UG+S+" }));
        return;
      }
      if (menu === "system/logging" || menu === "system/logging/action") {
        res.end(JSON.stringify([]));
        return;
      }

      if (menu === "ip/firewall/address-list" && req.method === "GET") {
        if (state.failAddressList) {
          res.statusCode = 503;
          res.end(JSON.stringify({ message: "Simulated address-list timeout/error" }));
          return;
        }
        res.end(JSON.stringify(state.addressLists));
        return;
      }
      if (menu === "ip/firewall/address-list/print" && req.method === "POST") {
        if (state.failAddressList) {
          res.statusCode = 503;
          res.end(JSON.stringify({ message: "Simulated address-list print error" }));
          return;
        }
        const q = Array.isArray(body?.[".query"]) ? (body[".query"] as string[]) : [];
        const wantedLists = new Set(
          q.filter((t) => t.startsWith("list=")).map((t) => t.slice("list=".length))
        );
        const filtered =
          wantedLists.size > 0
            ? state.addressLists.filter((e) => wantedLists.has(String(e.list ?? "")))
            : state.addressLists;
        res.end(JSON.stringify(filtered));
        return;
      }
      if (menu === "ip/firewall/address-list" && req.method === "PUT") {
        const entry = {
          ".id": `*AL${state.nextId++}`,
          dynamic: "true",
          disabled: "false",
          ...(body ?? {}),
        };
        state.addressLists.push(entry);
        res.statusCode = 201;
        res.end(JSON.stringify(entry));
        return;
      }
      if (menu.startsWith("ip/firewall/address-list/") && req.method === "PATCH") {
        const id = decodeURIComponent(menu.slice("ip/firewall/address-list/".length));
        const target = state.addressLists.find((e) => String(e[".id"]) === id);
        if (target && body) Object.assign(target, body);
        res.end(JSON.stringify(target ?? {}));
        return;
      }
      if (menu.startsWith("ip/firewall/address-list/") && req.method === "DELETE") {
        const id = decodeURIComponent(menu.slice("ip/firewall/address-list/".length));
        state.addressLists = state.addressLists.filter((e) => String(e[".id"]) !== id);
        res.end(JSON.stringify({}));
        return;
      }

      if (menu === "ipv6/firewall/address-list" && req.method === "GET") {
        if (state.failAddressList) {
          res.statusCode = 503;
          res.end(JSON.stringify({ message: "Simulated IPv6 address-list error" }));
          return;
        }
        res.end(JSON.stringify([]));
        return;
      }
      if (menu === "ipv6/firewall/address-list/print" && req.method === "POST") {
        if (state.failAddressList) {
          res.statusCode = 503;
          res.end(JSON.stringify({ message: "Simulated IPv6 address-list print error" }));
          return;
        }
        res.end(JSON.stringify([]));
        return;
      }

      if (menu === "ip/address" || menu === "ipv6/address") {
        res.end(
          JSON.stringify(
            menu === "ip/address"
              ? [
                  { address: "192.168.1.1/24", network: "192.168.1.0", interface: "bridge", disabled: "false" },
                  { address: "198.51.100.1/24", network: "198.51.100.0", interface: "ether1", disabled: "false" },
                ]
              : []
          )
        );
        return;
      }
      if (menu === "interface/list") {
        res.end(JSON.stringify([{ name: "WAN" }, { name: "LAN" }]));
        return;
      }
      if (menu === "interface/list/member") {
        res.end(
          JSON.stringify([
            { list: "WAN", interface: "ether1", disabled: "false" },
            { list: "LAN", interface: "bridge", disabled: "false" },
          ])
        );
        return;
      }
      if (menu === "interface/wireguard/peers") {
        res.end(
          JSON.stringify([
            { name: "wg-vps", "endpoint-address": "203.0.113.10", disabled: "false" },
          ])
        );
        return;
      }
      if (menu === "routing/bgp/session") {
        res.end(JSON.stringify([{ name: "bgp-1", "remote.address": "198.51.100.254", established: "true" }]));
        return;
      }
      if (menu === "routing/ospf/neighbor") {
        res.end(JSON.stringify([{ address: "10.255.0.2", state: "Full" }]));
        return;
      }
      if (menu === "ip/dns") {
        res.end(
          JSON.stringify({
            servers: "1.1.1.2,8.8.8.8",
            "use-doh-server": "https://security.cloudflare-dns.com/dns-query",
          })
        );
        return;
      }
      if (menu === "ip/dns/forwarders") {
        res.end(JSON.stringify([{ name: "Yandex", "dns-servers": "77.88.8.8", disabled: "false" }]));
        return;
      }
      if (menu === "interface/ethernet/switch") {
        res.end(
          JSON.stringify([
            { name: "switch1", type: "Marvell-88E6393X", "l3-hw-offloading": state.l3hw ? "true" : "false" },
          ])
        );
        return;
      }

      if (menu === "ip/firewall/connection" && req.method === "GET") {
        res.end(JSON.stringify(state.connections));
        return;
      }
      if (menu === "ip/firewall/connection/remove" && req.method === "POST") {
        const nums = String(body?.numbers ?? "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        state.connections = state.connections.filter((c) => !nums.includes(String(c[".id"])));
        res.end(JSON.stringify([]));
        return;
      }

      if (menu === "ip/firewall/raw" && req.method === "GET") {
        res.end(JSON.stringify(state.rawRules));
        return;
      }
      if (menu === "ip/firewall/raw" && req.method === "PUT") {
        const rule = { ".id": `*RAW${state.nextId++}`, ...(body ?? {}) };
        state.rawRules.push(rule);
        res.statusCode = 201;
        res.end(JSON.stringify(rule));
        return;
      }

      if (menu === "ip/firewall/filter" && req.method === "GET") {
        res.end(JSON.stringify(state.filterRules));
        return;
      }
      if (menu === "ip/firewall/filter" && req.method === "PUT") {
        const rule = { ".id": `*FLT${state.nextId++}`, ...(body ?? {}) };
        state.filterRules.push(rule);
        res.statusCode = 201;
        res.end(JSON.stringify(rule));
        return;
      }

      if (menu === "ip/arp") {
        res.end(
          JSON.stringify([
            { address: "192.168.1.50", "mac-address": "AA:BB:CC:DD:EE:50", interface: "bridge" },
          ])
        );
        return;
      }
      if (menu === "ip/dhcp-server/lease") {
        res.end(
          JSON.stringify([
            { address: "192.168.1.50", "mac-address": "AA:BB:CC:DD:EE:50", "host-name": "infected-pc", status: "bound" },
          ])
        );
        return;
      }

      res.end(JSON.stringify([]));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === "object");
  return {
    port: addr.port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Suricata/CrowdSec Integration, Isolated Incidents DB, Alert Ingest & Guarded IDS Remediation", () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it("isolates incidents.db from gateway.db, persists across restarts, and migrates legacy access_policies to support 'ingest' role", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-ids-db-"));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const gwDbPath = path.join(tmpDir, "gateway.db");
    const incDbPath = resolveIncidentsDbPath(gwDbPath);
    assert.equal(incDbPath, path.join(tmpDir, "incidents.db"));

    // Seed a legacy DB whose access_policies CHECK constraint only had ('admin', 'readonly')
    const legacy = new DatabaseSync(gwDbPath);
    legacy.exec(`
      CREATE TABLE access_policies (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'readonly')),
        deny_power_actions INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
    `);
    legacy.close();

    const gwDb = new GatewayDatabase(gwDbPath);
    const savedPolicy = gwDb.upsertAccessPolicy({
      id: "crowdsec-sensor",
      label: "CT111 CrowdSec",
      role: "ingest",
      token: "ingest-secret-token-1234",
      denyPowerActions: true,
    });
    assert.equal(savedPolicy.policy.role, "ingest");
    const verified = gwDb.verifyBearerToken("ingest-secret-token-1234");
    assert.equal(verified?.role, "ingest");
    gwDb.close();

    const incDb = new IncidentsDatabase(incDbPath, { maxIncidents: 3 });
    for (let i = 0; i < 5; i++) {
      incDb.upsert({
        id: `inc-0000000${i}`,
        dedupKey: `nsm:r1:k${i}`,
        ts: `2026-12-01T10:00:0${i}.000Z`,
        lastSeen: `2026-12-01T10:00:0${i}.000Z`,
        router: "r1",
        severity: "warning",
        category: "security",
        source: "suricata",
        sensorId: "CT111",
        sid: 2100498,
        flowId: `999${i}`,
        srcIp: `198.51.100.${10 + i}`,
        dstIp: "192.168.1.10",
        dstPort: 80,
        proto: "TCP",
        remediationState: "suggested",
        title: `Alert #${i}`,
        details: "detail",
        status: i < 2 ? "resolved" : "open",
        occurrences: 1,
      });
    }
    incDb.close();

    // Reopen and confirm maxIncidents=3 evicted the 2 resolved ones first
    const reopened = new IncidentsDatabase(incDbPath, { maxIncidents: 3 });
    const loaded = reopened.loadAll();
    assert.equal(loaded.length, 3);
    assert.ok(loaded.every((c) => c.status === "open"));
    assert.equal(loaded[0].source, "suricata");
    assert.equal(loaded[0].sid, 2100498);
    reopened.close();
  });

  it("enforces ingest token scopes (403 on /mcp & /api/dashboard), deduplicates 600 burst alerts, and persists across restart", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-ingest-"));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const gwDbPath = path.join(tmpDir, "gateway.db");

    const profile = RouterProfileSchema.parse({
      id: "core-router",
      host: "127.0.0.1",
      username: "mcp",
      password: "pw",
    });

    const runtime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: ["admin-token-0001"],
      readOnlyTokens: ["readonly-token-0001"],
      ingestTokens: ["ingest-token-0001"],
      allowInsecureNoAuth: false,
      allowedHosts: [],
      allowedOrigins: [],
      dbPath: gwDbPath,
      dashboardEnabled: true,
      ingestAllowedIps: ["127.0.0.1", "::1"],
    };

    const db = new GatewayDatabase(gwDbPath);
    db.bootstrapAndLoad({
      runtime,
      loadEnvAndFileRegistry: () => ({ profiles: [profile], defaultRouter: "core-router" }),
    });
    const manager = new RouterManager(
      new RouterRegistry([profile], "core-router", undefined, {}, undefined, db),
      { db, auditLogPath: path.join(tmpDir, "audit.jsonl") }
    );
    const gw = await startHttpGateway(runtime, manager);
    const addr = gw.server.address();
    assert(addr && typeof addr === "object");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // 1. Ingest token receives 403 on /mcp and /api/dashboard/*
    const mcpDeny = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: "Bearer ingest-token-0001",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(mcpDeny.status, 403);

    const dashDeny = await fetch(`${baseUrl}/api/dashboard/incidents`, {
      headers: { Authorization: "Bearer ingest-token-0001" },
    });
    assert.equal(dashDeny.status, 403);

    // 2. Read-only token receives 403 on POST /api/ingest/alerts
    const roIngestDeny = await fetch(`${baseUrl}/api/ingest/alerts`, {
      method: "POST",
      headers: {
        Authorization: "Bearer readonly-token-0001",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        event_type: "alert",
        src_ip: "203.0.113.5",
        alert: { signature_id: 2100498, signature: "test", severity: 1 },
      }),
    });
    assert.equal(roIngestDeny.status, 403);

    // 3. CrowdSec notification-http payload accepted (202)
    const csRes = await fetch(`${baseUrl}/api/ingest/alerts`, {
      method: "POST",
      headers: {
        Authorization: "Bearer ingest-token-0001",
        "Content-Type": "application/json",
      },
      body: JSON.stringify([
        {
          scenario: "crowdsecurity/suricata-major-severity",
          message: "198.51.100.77 triggered ET EXPLOIT",
          source: { ip: "198.51.100.77", cn: "ZZ", as_name: "EvilASN" },
          decisions: [{ type: "ban", value: "198.51.100.77", duration: "4h" }],
          events: [
            {
              meta: [
                { key: "suricata_alert_signature_id", value: "2049999" },
                { key: "suricata_rule_severity", value: "1" },
                { key: "flow_id", value: "777888999" },
                { key: "dest_ip", value: "192.168.1.50" },
                { key: "dest_port", value: "443" },
                { key: "proto", value: "TCP" },
                { key: "ja4", value: "t13d1516h2_8daaf6152771_e5627efa2ab1" },
              ],
            },
          ],
        },
      ]),
    });
    assert.equal(csRes.status, 202);
    const csBody = (await csRes.json()) as { created: number; accepted: number };
    assert.equal(csBody.accepted, 1);
    assert.equal(csBody.created, 1);

    // 4. Stress test: 600 POST alerts from EveBox/Suricata collapse into 1 incident without DB contention
    const eveAlert = JSON.stringify({
      event_type: "alert",
      sensor_id: "CT111",
      flow_id: "123456",
      src_ip: "203.0.113.99",
      dest_ip: "192.168.1.25",
      dest_port: 80,
      proto: "TCP",
      alert: { signature_id: 2100498, signature: "GPL ATTACK_RESPONSE", severity: 2 },
    });
    const postBurst = () =>
      fetch(`${baseUrl}/api/ingest/alerts`, {
        method: "POST",
        headers: {
          Authorization: "Bearer ingest-token-0001",
          "Content-Type": "application/json",
        },
        body: eveAlert,
      });

    for (let i = 0; i < 600; i += 20) {
      const batch = await Promise.all(Array.from({ length: 20 }, postBurst));
      for (const r of batch) assert.equal(r.status, 202);
    }

    const listRes = await fetch(`${baseUrl}/api/dashboard/incidents`, {
      headers: { Authorization: "Bearer readonly-token-0001" },
    });
    assert.equal(listRes.status, 200);
    const listData = (await listRes.json()) as {
      incidents: Array<{ occurrences: number; srcIp?: string; source?: string; ja4?: string }>;
    };
    const burstCard = listData.incidents.find((i) => i.srcIp === "203.0.113.99");
    assert.ok(burstCard);
    assert.equal(burstCard.occurrences, 600);
    assert.equal(burstCard.source, "suricata");
    const csCard = listData.incidents.find((i) => i.srcIp === "198.51.100.77");
    assert.equal(csCard?.source, "crowdsec");
    assert.equal(csCard?.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");

    // 5. Close gateway -> restart from same DB path -> incidents restored cleanly!
    await gw.close();
    await manager.closeAll();

    const db2 = new GatewayDatabase(gwDbPath);
    const loaded2 = db2.bootstrapAndLoad({
      runtime,
      loadEnvAndFileRegistry: () => ({ profiles: [], defaultRouter: undefined }),
    });
    const manager2 = new RouterManager(
      new RouterRegistry(loaded2.profiles, loaded2.defaultRouter, undefined, {}, undefined, db2),
      { db: db2 }
    );
    cleanups.push(async () => manager2.closeAll());

    const restored = manager2.fleetWatcher.listIncidents({ status: "all" });
    assert.equal(restored.length, 2);
    assert.equal(restored.find((i) => i.srcIp === "203.0.113.99")?.occurrences, 600);
  });

  it("enforces Topology & UDP anti-spoofing guardrails and executes address-list -> connection/remove order cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-remediate-"));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const state: IdsMockRouterState = {
      ops: [],
      addressLists: [
        { ".id": "*1", list: "My_IP", address: "198.51.100.88", disabled: "false", dynamic: "false" },
        { ".id": "*2", list: "BF_Allowlist", address: "192.168.1.0/24", disabled: "false", dynamic: "false" },
      ],
      connections: [
        {
          ".id": "*C1",
          "src-address": "203.0.113.50:54321",
          "dst-address": "192.168.1.50:443",
          fasttrack: "true",
          "tcp-state": "established",
        },
        {
          ".id": "*C2",
          "src-address": "192.168.1.50:55555",
          "dst-address": "198.51.100.200:4444",
          fasttrack: "true",
          "tcp-state": "established",
        },
      ],
      rawRules: [],
      filterRules: [
        { ".id": "*FT", chain: "forward", action: "fasttrack-connection", "connection-state": "established,related" },
      ],
      l3hw: true,
      nextId: 10,
    };

    const mock = await createIdsMockRouter(state);
    cleanups.push(() => mock.close());

    const profile = RouterProfileSchema.parse({
      id: "core-mock",
      host: "127.0.0.1",
      username: "mcp",
      password: "pw",
      transportPreference: "rest",
      rest: { protocol: "http", port: mock.port, tlsVerify: false },
      api: { enabled: false },
    });

    const db = new GatewayDatabase(path.join(tmpDir, "gateway.db"));
    const runtime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: ["admin-tok-01"],
      readOnlyTokens: ["ro-tok-01"],
      allowInsecureNoAuth: false,
      allowedHosts: [],
      allowedOrigins: [],
      dbPath: path.join(tmpDir, "gateway.db"),
      dashboardEnabled: false,
    };
    db.bootstrapAndLoad({
      runtime,
      loadEnvAndFileRegistry: () => ({ profiles: [profile], defaultRouter: "core-mock" }),
    });
    const manager = new RouterManager(
      new RouterRegistry([profile], "core-mock", undefined, {}, undefined, db),
      { db, auditLogPath: path.join(tmpDir, "audit.jsonl") }
    );
    const { card } = manager.fleetWatcher.recordIncident({
      dedupKey: "nsm:test-ext",
      router: "core-mock",
      severity: "critical",
      category: "security",
      source: "crowdsec",
      srcIp: "203.0.113.50",
      title: "Confirmed attacker",
      details: "Test exploit",
    });

    const gw = await startHttpGateway(runtime, manager);
    cleanups.push(async () => {
      await gw.close();
      await manager.closeAll();
    });
    const addr = gw.server.address();
    assert(addr && typeof addr === "object");

    const client = new Client({ name: "test-admin", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(
      new URL(`http://127.0.0.1:${addr.port}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer admin-tok-01" } } }
    );
    await client.connect(transport);
    cleanups.push(() => client.close());

    // Audit classification check: dry_run=true is read-only, real action is mutating
    assert.equal(
      classifyToolExecution("mikrotik_ids_remediate", { action: "ban_external", dry_run: true }).mutating,
      false
    );
    assert.equal(
      classifyToolExecution("mikrotik_ids_remediate", { action: "ban_external" }).mutating,
      true
    );

    // 1. ReadOnly token gets blocked on real ban
    const roClient = new Client({ name: "test-ro", version: "1.0.0" });
    const roTransport = new StreamableHTTPClientTransport(
      new URL(`http://127.0.0.1:${addr.port}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer ro-tok-01" } } }
    );
    await roClient.connect(roTransport);
    cleanups.push(() => roClient.close());
    const roRes = await roClient.callTool({
      name: "mikrotik_ids_remediate",
      arguments: { action: "ban_external", target_ip: "203.0.113.50" },
    });
    assert.equal(roRes.isError, true);

    // 2. Guardrails refuse protected targets: My_IP, WG peer, BGP peer, OSPF, DNS, LAN for ban_external, stateless UDP, invalid timeout
    for (const [args, expectedFragment] of [
      [{ action: "ban_external", target_ip: "198.51.100.88" }, "My_IP"],
      [{ action: "ban_external", target_ip: "203.0.113.10" }, "WireGuard"],
      [{ action: "ban_external", target_ip: "198.51.100.254" }, "BGP"],
      [{ action: "ban_external", target_ip: "10.255.0.2" }, "OSPF"],
      [{ action: "ban_external", target_ip: "1.1.1.2" }, "DNS/DoH"],
      [{ action: "ban_external", target_ip: "192.168.1.50" }, "quarantine_internal"],
      [{ action: "quarantine_internal", target_ip: "203.0.113.50" }, "Direction guardrail"],
      [{ action: "ban_external", target_ip: "203.0.113.50", proto_hint: "UDP" }, "Anti-spoofing"],
      [{ action: "ban_external", target_ip: "203.0.113.50", timeout: "30d" }, "Invalid timeout"],
    ] as Array<[Record<string, unknown>, string]>) {
      const r = await client.callTool({ name: "mikrotik_ids_remediate", arguments: args });
      assert.equal(r.isError, true, `Expected failure for ${JSON.stringify(args)}`);
      const text = (r.content as Array<{ text: string }>)[0].text;
      assert.ok(
        text.includes(expectedFragment),
        `Expected '${expectedFragment}' in error: ${text}`
      );
    }

    // 3. provision_rules places forward quarantine rule strictly before *FT (fasttrack)
    const provRes = await client.callTool({
      name: "mikrotik_ids_remediate",
      arguments: { action: "provision_rules", response_format: "json" },
    });
    assert.notEqual(provRes.isError, true);
    const qRule = state.filterRules.find((r) => r["src-address-list"] === "Suricata_Quarantine");
    assert.ok(qRule);
    assert.equal(qRule["place-before"], "*FT");
    assert.equal(state.rawRules.filter((r) => r.chain === "mcp-ids-raw").length, 4);

    // 4. Active FastTrack flow ban executes address-list PUT strictly BEFORE connection/remove!
    state.ops.length = 0;
    const banRes = await client.callTool({
      name: "mikrotik_ids_remediate",
      arguments: {
        action: "ban_external",
        target_ip: "203.0.113.50",
        timeout: "4h",
        incident_id: card.id,
        crowdsec_verified: true,
        response_format: "json",
      },
    });
    assert.notEqual(banRes.isError, true);
    const putIdx = state.ops.findIndex(
      (o) => o.method === "PUT" && o.path === "ip/firewall/address-list"
    );
    const killIdx = state.ops.findIndex(
      (o) => o.method === "POST" && o.path === "ip/firewall/connection/remove"
    );
    assert.ok(putIdx >= 0 && killIdx > putIdx, "address-list PUT must happen BEFORE connection/remove");
    assert.equal(state.connections.some((c) => c[".id"] === "*C1"), false);
    const updatedCard = manager.fleetWatcher.getIncident(card.id);
    assert.equal(updatedCard?.remediationState, "quarantined");
    assert.equal(updatedCard?.banList, "Suricata_Drop");

    // 5. Internal LAN quarantine works (even with 192.168.1.0/24 in BF_Allowlist), kills *C2, and emits L3HW warning
    const qRes = await client.callTool({
      name: "mikrotik_ids_remediate",
      arguments: {
        action: "quarantine_internal",
        target_ip: "192.168.1.50",
        timeout: "2h",
        flow_established: true,
        response_format: "json",
      },
    });
    assert.notEqual(qRes.isError, true);
    const qJson = JSON.parse((qRes.content as Array<{ text: string }>)[0].text);
    assert.equal(qJson.data.connections_killed, 1);
    assert.equal(qJson.data.lan_context.dhcp_lease["host-name"], "infected-pc");
    assert.ok(
      qJson.data.warnings.some((w: string) => w.includes("L3HW")),
      "Expected L3HW warning when l3-hw-offloading=true"
    );

    // 6. Unban removes entry cleanly and resolves incident
    const unbanRes = await client.callTool({
      name: "mikrotik_ids_remediate",
      arguments: {
        action: "unban",
        target_ip: "203.0.113.50",
        incident_id: card.id,
        response_format: "json",
      },
    });
    assert.notEqual(unbanRes.isError, true);
    assert.equal(manager.fleetWatcher.getIncident(card.id)?.status, "resolved");
  });

  it("enforces guardrails, RAM TTL upsert, FastTrack kill ordering, and cooldown dedup in live guarded auto-ban", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-autoban-"));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const state: IdsMockRouterState = {
      ops: [],
      addressLists: [
        { ".id": "*1", list: "My_IP", address: "198.51.100.88", disabled: "false", dynamic: "false" },
        { ".id": "*2", list: "BF_Allowlist", address: "192.168.1.0/24", disabled: "false", dynamic: "false" },
      ],
      connections: [
        {
          ".id": "*C9",
          "src-address": "198.51.100.77:51234",
          "dst-address": "192.168.1.50:443",
          fasttrack: "true",
          "tcp-state": "established",
        },
      ],
      rawRules: [],
      filterRules: [],
      nextId: 20,
    };

    const mock = await createIdsMockRouter(state);
    cleanups.push(() => mock.close());

    const profile = RouterProfileSchema.parse({
      id: "core-mock",
      host: "127.0.0.1",
      username: "mcp",
      password: "pw",
      transportPreference: "rest",
      rest: { protocol: "http", port: mock.port, tlsVerify: false },
      api: { enabled: false },
    });

    const db = new GatewayDatabase(path.join(tmpDir, "gateway.db"));
    const runtime: GatewayRuntimeConfig = {
      transport: "http",
      httpHost: "127.0.0.1",
      httpPort: 0,
      httpPath: "/mcp",
      bearerTokens: ["admin-tok-01"],
      ingestTokens: ["ingest-tok-01"],
      allowInsecureNoAuth: false,
      allowedHosts: [],
      allowedOrigins: [],
      dbPath: path.join(tmpDir, "gateway.db"),
      dashboardEnabled: false,
    };
    db.bootstrapAndLoad({
      runtime,
      loadEnvAndFileRegistry: () => ({ profiles: [profile], defaultRouter: "core-mock" }),
    });
    const manager = new RouterManager(
      new RouterRegistry([profile], "core-mock", undefined, {}, undefined, db),
      { db, auditLogPath: path.join(tmpDir, "audit.jsonl") }
    );
    const gw = await startHttpGateway(runtime, manager);
    cleanups.push(async () => {
      await gw.close();
      await manager.closeAll();
    });

    const addr = gw.server.address();
    assert(addr && typeof addr === "object");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const postCrowdSec = (ip: string, flowId = "777888999") =>
      fetch(`${baseUrl}/api/ingest/alerts`, {
        method: "POST",
        headers: {
          Authorization: "Bearer ingest-tok-01",
          "Content-Type": "application/json",
        },
        body: JSON.stringify([
          {
            scenario: "crowdsecurity/suricata-high-medium-severity",
            message: `${ip} triggered confirmed alert`,
            source: { ip },
            decisions: [{ type: "ban", value: ip, duration: "4h" }],
            events: [
              {
                meta: [
                  { key: "suricata_alert_signature_id", value: "2049999" },
                  { key: "suricata_rule_severity", value: "1" },
                  { key: "flow_id", value: flowId },
                  { key: "proto", value: "TCP" },
                ],
              },
            ],
          },
        ]),
      });

    // 1. Disabled by default: zero auto-bans queued
    const offRes = await postCrowdSec("198.51.100.77");
    assert.equal(offRes.status, 202);
    const offJson = (await offRes.json()) as { autoBanQueued: number };
    assert.equal(offJson.autoBanQueued, 0);
    assert.equal(state.addressLists.some((a) => a.list === "Suricata_Drop"), false);

    // 2. Enable live via mikrotik_manage_gateway_policy update_settings
    const client = new Client({ name: "test-autoban-admin", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(
      new URL(`${baseUrl}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer admin-tok-01" } } }
    );
    await client.connect(transport);
    cleanups.push(() => client.close());

    const cfgRes = await client.callTool({
      name: "mikrotik_manage_gateway_policy",
      arguments: {
        action: "update_settings",
        settings: {
          idsAutoBanEnabled: true,
          idsAutoBanRouter: "core-mock",
          idsAutoBanTimeout: "2h",
          idsAutoBanCrowdSecOnly: true,
          idsAutoBanMinSeverity: "critical",
        },
        response_format: "json",
      },
    });
    assert.notEqual(cfgRes.isError, true);

    // 3. Raw Suricata alert skipped when idsAutoBanCrowdSecOnly=true
    const rawSuriRes = await fetch(`${baseUrl}/api/ingest/alerts`, {
      method: "POST",
      headers: {
        Authorization: "Bearer ingest-tok-01",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        event_type: "alert",
        src_ip: "203.0.113.222",
        dest_ip: "192.168.1.50",
        dest_port: 443,
        proto: "TCP",
        alert: { signature_id: 2100499, signature: "Direct Suri Sev1", severity: 1 },
      }),
    });
    assert.equal(rawSuriRes.status, 202);
    assert.equal(((await rawSuriRes.json()) as { autoBanQueued: number }).autoBanQueued, 0);

    // 4. CrowdSec confirmed external attacker triggers guardrail -> PUT Suricata_Drop -> kill *C9 -> incident quarantined
    state.ops.length = 0;
    const banRes = await postCrowdSec("198.51.100.77");
    assert.equal(banRes.status, 202);
    const banJson = (await banRes.json()) as { autoBanQueued: number; incidentIds: string[] };
    assert.equal(banJson.autoBanQueued, 1);

    const attempts = await manager.idsAutoRemediator.flushPending();
    assert.equal(attempts.length, 1);
    assert.equal(attempts[0].action, "banned");
    assert.equal(attempts[0].connectionsKilled, 1);

    const putIdx = state.ops.findIndex(
      (o) => o.method === "PUT" && o.path === "ip/firewall/address-list"
    );
    const killIdx = state.ops.findIndex(
      (o) => o.method === "POST" && o.path === "ip/firewall/connection/remove"
    );
    assert.ok(putIdx >= 0 && killIdx > putIdx);
    const added = state.addressLists.find(
      (a) => a.list === "Suricata_Drop" && a.address === "198.51.100.77"
    );
    assert.equal(added?.timeout, "2h");
    assert.equal(state.connections.some((c) => c[".id"] === "*C9"), false);
    const banCard = manager.fleetWatcher.getIncident(banJson.incidentIds[0]);
    assert.equal(banCard?.remediationState, "quarantined");
    assert.equal(banCard?.banList, "Suricata_Drop");

    // 5. Repeat alert burst for same external attacker hits per-target cooldown without duplicate router writes
    state.ops.length = 0;
    const burstRes = await postCrowdSec("198.51.100.77");
    assert.equal(burstRes.status, 202);
    assert.equal(((await burstRes.json()) as { autoBanQueued: number }).autoBanQueued, 0);
    assert.equal(state.ops.length, 0);

    // 6. Spoofed CrowdSec alert targeting protected My_IP or internal LAN is REJECTED by guardrails with zero mutations
    state.ops.length = 0;
    const myIpRes = await postCrowdSec("198.51.100.88");
    const lanRes = await postCrowdSec("192.168.1.50");
    assert.equal(myIpRes.status, 202);
    assert.equal(lanRes.status, 202);
    const myIpId = ((await myIpRes.json()) as { incidentIds: string[] }).incidentIds[0];
    const lanId = ((await lanRes.json()) as { incidentIds: string[] }).incidentIds[0];

    const rejectedAttempts = await manager.idsAutoRemediator.flushPending();
    assert.equal(rejectedAttempts.length, 2);
    assert.ok(rejectedAttempts.every((a) => a.action === "rejected"));
    assert.equal(
      state.ops.some(
        (o) =>
          o.method === "PUT" ||
          o.method === "PATCH" ||
          (o.method === "POST" && !o.path.endsWith("/print"))
      ),
      false
    );
    assert.equal(manager.fleetWatcher.getIncident(myIpId)?.remediationState, "rejected");
    assert.equal(manager.fleetWatcher.getIncident(lanId)?.remediationState, "rejected");

    // 7. Fail-closed verification: when address-list query errors/times out, BOTH auto-ban and manual ban refuse to bypass guardrails
    state.failAddressList = true;
    state.ops.length = 0;
    const failClosedRes = await postCrowdSec("198.51.100.78");
    assert.equal(failClosedRes.status, 202);
    const failClosedId = ((await failClosedRes.json()) as { incidentIds: string[] }).incidentIds[0];
    const failClosedAttempts = await manager.idsAutoRemediator.flushPending();
    assert.equal(failClosedAttempts.length, 1);
    assert.equal(failClosedAttempts[0].action, "rejected");
    assert.ok(failClosedAttempts[0].reason?.includes("fail-closed"));
    assert.equal(manager.fleetWatcher.getIncident(failClosedId)?.remediationState, "rejected");
    assert.equal(
      state.ops.some(
        (o) =>
          o.method === "PUT" ||
          o.method === "PATCH" ||
          (o.method === "POST" && !o.path.endsWith("/print"))
      ),
      false
    );
  });
});
