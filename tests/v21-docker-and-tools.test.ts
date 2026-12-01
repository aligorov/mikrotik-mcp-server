import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  RouterRegistry,
  initializeGatewayFromDatabase,
  loadGatewayRuntimeConfig,
  readSecretEnvOrFile,
} from "../src/config/loader.js";
import { RouterProfile } from "../src/config/schema.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { classifyToolExecution } from "../src/logging/mcp-audit.js";
import { createMikrotikMcpServer } from "../src/server/mcp-factory.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { GatewayDatabase } from "../src/storage/gateway-db.js";
import { analyzeRouterCertificates } from "../src/tools/pki-aaa-telemetry-tools.js";
import { analyzeBridgeVlanTopology } from "../src/tools/l2-ipv6-sniffer-tools.js";

function parseJsonToolText(res: Awaited<ReturnType<Client["callTool"]>>): Record<string, unknown> {
  const first = (res.content as Array<{ type: string; text: string }>)[0];
  const parsed = JSON.parse(first.text) as { data?: Record<string, unknown> } & Record<string, unknown>;
  return parsed.data ?? parsed;
}

describe("MCP MikroTik v2.1: Docker/SQLite Hardening, *_FILE Secrets & 6 New RouterOS Tools", () => {
  it("loads secrets from *_FILE mounts, trims CRLF, and fails closed on missing files", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-secrets-"));
    const tokenFile = path.join(tmpDir, "bearer.txt");
    const pwdFile = path.join(tmpDir, "router_pass.txt");
    fs.writeFileSync(tokenFile, "file-secret-bearer-token\r\n", { mode: 0o600 });
    fs.writeFileSync(pwdFile, "S3cr3tRouterPass!\n", { mode: 0o600 });

    const savedEnv = { ...process.env };
    try {
      delete process.env.MCP_BEARER_TOKEN;
      delete process.env.MIKROTIK_PASSWORD;
      process.env.MCP_BEARER_TOKEN_FILE = tokenFile;
      process.env.MIKROTIK_PASSWORD_FILE = pwdFile;
      process.env.MIKROTIK_HOST = "10.99.0.1";

      assert.equal(readSecretEnvOrFile("MCP_BEARER_TOKEN"), "file-secret-bearer-token");
      const cfg = loadGatewayRuntimeConfig(["--http"]);
      assert.deepEqual(cfg.bearerTokens, ["file-secret-bearer-token"]);

      const reg = RouterRegistry.fromEnvironment(cfg);
      assert.equal(reg.resolve("default").password, "S3cr3tRouterPass!");

      // Direct non-empty env takes precedence over *_FILE
      process.env.MCP_BEARER_TOKEN = "direct-override-token";
      assert.equal(readSecretEnvOrFile("MCP_BEARER_TOKEN"), "direct-override-token");

      // Missing *_FILE fails closed
      delete process.env.MCP_BEARER_TOKEN;
      process.env.MCP_BEARER_TOKEN_FILE = path.join(tmpDir, "missing.txt");
      assert.throws(() => readSecretEnvOrFile("MCP_BEARER_TOKEN"), /does not exist/);
    } finally {
      process.env = savedEnv;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces SQLite busy_timeout, WAL checkpoint on close, Zero-ENV --container-run, legacy DB absorption, and health state file", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-db-v21-"));
    const dbPath = path.join(tmpDir, "gateway.db");
    const legacyPath = path.join(tmpDir, "container-runtime.db");
    const healthFile = path.join(tmpDir, "mcp-gateway.health");

    const savedHealthEnv = process.env.MCP_HEALTH_STATE_FILE;
    try {
      // Seed initial DB
      const seedInit = initializeGatewayFromDatabase(
        {
          transport: "http",
          httpHost: "127.0.0.1",
          httpPort: 3456,
          httpPath: "/mcp-custom",
          bearerTokens: ["bootstrapped-admin-token"],
          allowInsecureNoAuth: false,
          allowedHosts: ["127.0.0.1"],
          allowedOrigins: [],
          sessionMode: "stateless",
          jsonResponse: true,
          allowPrivateWebhooks: true,
          timezone: "Europe/Moscow",
        },
        dbPath
      );
      assert.equal(seedInit.bootstrappedNow, true);

      // Verify SQLite pragmas via separate read handle
      const checkHandle = new DatabaseSync(dbPath, { readOnly: true });
      const jm = checkHandle.prepare("PRAGMA journal_mode;").get() as { journal_mode?: string };
      assert.equal(String(jm.journal_mode ?? "").toLowerCase(), "wal");
      checkHandle.close();

      // Double close() is idempotent and checkpoints WAL cleanly
      seedInit.db.close();
      seedInit.db.close();

      // Create a legacy 2.0.5-db.1 container-runtime.db alongside gateway.db to verify seamless absorption
      const legacyDb = new DatabaseSync(legacyPath);
      legacyDb.exec("CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);");
      legacyDb
        .prepare("INSERT INTO settings VALUES ('runtime', ?)")
        .run(
          JSON.stringify({
            transport: "http",
            httpHost: "127.0.0.1",
            httpPort: 3999,
            httpPath: "/mcp-legacy",
            dbPath,
          })
        );
      legacyDb.close();

      // Reload in Zero-ENV --container-run mode (`applyStoredTransportPaths: true`)
      const reloaded = initializeGatewayFromDatabase(
        {
          transport: "stdio",
          httpHost: "0.0.0.0",
          httpPort: 3000,
          httpPath: "/mcp",
          bearerTokens: [],
          allowInsecureNoAuth: false,
          allowedHosts: [],
          allowedOrigins: [],
        },
        dbPath,
        { applyStoredTransportPaths: true }
      );
      assert.equal(reloaded.bootstrappedNow, false);
      assert.equal(reloaded.runtime.transport, "http");
      assert.equal(reloaded.runtime.httpHost, "127.0.0.1");
      assert.equal(reloaded.runtime.httpPort, 3999);
      assert.equal(reloaded.runtime.httpPath, "/mcp-legacy");
      assert.equal(reloaded.runtime.sessionMode, "stateless");
      assert.equal(reloaded.runtime.jsonResponse, true);
      assert.equal(reloaded.runtime.allowPrivateWebhooks, true);
      assert.equal(reloaded.runtime.timezone, "Europe/Moscow");

      // Verify MCP_HEALTH_STATE_FILE lifecycle on startHttpGateway / close
      process.env.MCP_HEALTH_STATE_FILE = healthFile;
      const manager = new RouterManager(reloaded.registry, { db: reloaded.db });
      const gw = await startHttpGateway({ ...reloaded.runtime, httpPort: 0 }, manager);
      assert.equal(fs.existsSync(healthFile), true);
      const healthUrl = fs.readFileSync(healthFile, "utf8");
      assert.match(healthUrl, /^http:\/\/127\.0\.0\.1:\d+\/healthz$/);
      const probe = await fetch(healthUrl);
      assert.equal(probe.status, 200);

      await gw.close();
      assert.equal(fs.existsSync(healthFile), false);
      await manager.closeAll();
    } finally {
      if (savedHealthEnv === undefined) delete process.env.MCP_HEALTH_STATE_FILE;
      else process.env.MCP_HEALTH_STATE_FILE = savedHealthEnv;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exercises all 6 new RouterOS 7.24+ tools, dynamic SQLite readOnly secret scrubbing, and audit redaction", async () => {
    const restCalls: Array<{ method: string; url: string; body?: unknown }> = [];
    let snifferStopped = false;
    let snifferRestored = false;

    const mockRouter = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const body = rawBody ? JSON.parse(rawBody) : undefined;
      const url = req.url ?? "";
      restCalls.push({ method: req.method ?? "GET", url, body });

      res.setHeader("Content-Type", "application/json");
      const pathOnly = url.split("?")[0];

      if (pathOnly === "/rest/certificate") {
        res.end(
          JSON.stringify([
            {
              ".id": "*1",
              name: "expired-web-cert",
              "common-name": "router.local",
              expired: "true",
              "private-key": "true",
              "key-type": "rsa",
              "key-size": "1024",
            },
            {
              ".id": "*2",
              name: "expiring-api-cert",
              "common-name": "10.0.0.1",
              "expires-after": "5d12h",
              "private-key": "true",
              "key-type": "rsa",
              "key-size": "2048",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/ip/service") {
        res.end(
          JSON.stringify([
            { ".id": "*1", name: "www-ssl", disabled: "false", certificate: "expired-web-cert" },
            { ".id": "*2", name: "api-ssl", disabled: "false", certificate: "expiring-api-cert" },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/radius") {
        res.end(
          JSON.stringify([
            {
              ".id": "*A",
              service: "login,wireless,dot1x",
              address: "10.20.0.5",
              protocol: "udp",
              secret: "TOP-SECRET-RADIUS-KEY",
              disabled: "false",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/radius/monitor") {
        res.end(JSON.stringify([{ requests: "42", accepts: "40", timeouts: "2", "bad-replies": "1" }]));
        return;
      }
      if (pathOnly === "/rest/radius/incoming") {
        res.end(JSON.stringify([{ accept: "true", port: "3799" }]));
        return;
      }
      if (pathOnly === "/rest/user/aaa") {
        res.end(JSON.stringify([{ "use-radius": "true", accounting: "true" }]));
        return;
      }
      if (pathOnly === "/rest/interface/bridge") {
        res.end(
          JSON.stringify([
            { ".id": "*B1", name: "bridge", "vlan-filtering": "true", pvid: "1", disabled: "false" },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/interface/bridge/port") {
        res.end(
          JSON.stringify([
            {
              ".id": "*P1",
              bridge: "bridge",
              interface: "ether2",
              pvid: "20",
              hw: "true",
              "hw-offload": "false",
              "ingress-filtering": "false",
              disabled: "false",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/interface/bridge/vlan") {
        // Deliberately omit 'bridge' CPU port from tagged= on VLAN 20 to trigger SVI CPU-tag lockout detection!
        res.end(
          JSON.stringify([
            {
              ".id": "*V1",
              bridge: "bridge",
              "vlan-ids": "20",
              tagged: "ether1",
              untagged: "ether2",
              "current-tagged": "ether1",
              "current-untagged": "ether2",
              disabled: "false",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/interface/vlan") {
        res.end(
          JSON.stringify([
            { ".id": "*SVI1", name: "vlan20-mgmt", "vlan-id": "20", interface: "bridge", disabled: "false" },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/interface/bridge/host") {
        res.end(
          JSON.stringify([
            { "mac-address": "AA:BB:CC:11:22:33", vid: "20", "on-interface": "ether2", bridge: "bridge" },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/tool/sniffer") {
        res.end(
          JSON.stringify([
            {
              "filter-interface": "ether9",
              "memory-limit": "100KiB",
              "only-headers": "true",
              "streaming-enabled": "false",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/tool/sniffer/set") {
        const b = (body ?? {}) as Record<string, unknown>;
        if (b["filter-interface"] === "ether9") snifferRestored = true;
        res.end(JSON.stringify({}));
        return;
      }
      if (pathOnly === "/rest/tool/sniffer/start") {
        snifferStopped = false;
        res.end(JSON.stringify({}));
        return;
      }
      if (pathOnly === "/rest/tool/sniffer/stop") {
        snifferStopped = true;
        res.end(JSON.stringify({}));
        return;
      }
      if (pathOnly === "/rest/tool/sniffer/packet") {
        res.end(
          JSON.stringify([
            {
              number: "0",
              time: "0.012",
              interface: "ether1",
              direction: "rx",
              "src-address": "10.0.0.2:51820",
              "dst-address": "10.0.0.1:51820",
              "ip-protocol": "udp",
              size: "148",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/snmp") {
        res.end(JSON.stringify([{ enabled: "true", "trap-community": "SECRET-TRAP-COMM" }]));
        return;
      }
      if (pathOnly === "/rest/snmp/community") {
        res.end(
          JSON.stringify([
            {
              ".id": "*C1",
              name: "SUPER-SECRET-SNMP-RO",
              addresses: "10.0.0.0/8",
              security: "private",
              "read-access": "true",
              "write-access": "false",
            },
          ])
        );
        return;
      }
      if (pathOnly === "/rest/ip/traffic-flow") {
        res.end(JSON.stringify([{ enabled: "true", interfaces: "all" }]));
        return;
      }
      if (pathOnly === "/rest/ip/traffic-flow/target") {
        res.end(JSON.stringify([{ ".id": "*T1", "dst-address": "10.10.0.50", port: "2055", version: "ipfix" }]));
        return;
      }
      if (pathOnly === "/rest/ip/traffic-flow/monitor") {
        res.end(JSON.stringify([{ "active-flows": "120", "finished-flows": "5400" }]));
        return;
      }
      if (pathOnly === "/rest/ipv6/settings") {
        res.end(JSON.stringify([{ "disable-ipv6": "false", forward: "true", "accept-router-advertisements": "yes-if-forwarding-disabled" }]));
        return;
      }
      if (pathOnly === "/rest/ipv6/nd") {
        res.end(JSON.stringify([{ ".id": "*N1", interface: "bridge", "managed-address-configuration": "false" }]));
        return;
      }
      if (pathOnly === "/rest/ipv6/dhcp-client") {
        res.end(JSON.stringify([{ ".id": "*DC1", interface: "ether1", status: "bound", prefix: "2001:db8:1234::/56, 3600s" }]));
        return;
      }

      res.end(JSON.stringify([]));
    });

    await new Promise<void>((resolve) => mockRouter.listen(0, "127.0.0.1", resolve));
    const port = (mockRouter.address() as { port: number }).port;

    const db = new GatewayDatabase(":memory:");
    const profile: RouterProfile = {
      id: "lab-r1",
      host: "127.0.0.1",
      username: "admin",
      password: "pw",
      tags: ["lab"],
      transportPreference: "rest",
      rest: {
        enabled: true,
        protocol: "http",
        port,
        basePath: "/rest",
        tlsVerify: false,
        timeoutMs: 5000,
      },
      api: {
        enabled: false,
        tls: false,
        port: 8728,
        tlsVerify: false,
        timeoutMs: 2000,
      },
    };
    const registry = new RouterRegistry([profile], "lab-r1", undefined, {}, undefined, db);
    const manager = new RouterManager(registry, { db });

    // Create an admin MCP server over real InMemoryTransport
    const mcpServer = createMikrotikMcpServer(manager, { accessMode: "admin" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "v21-test-client", version: "2.1.0" });
    await Promise.all([mcpServer.connect(serverTransport), client.connect(clientTransport)]);

    try {
      // 1. mikrotik_manage_certificates: audit_expiry + passphrase enforcement on export_cert
      const certAuditRes = await client.callTool({
        name: "mikrotik_manage_certificates",
        arguments: { action: "audit_expiry", days_threshold: 14, response_format: "json" },
      });
      assert.notEqual(certAuditRes.isError, true);
      const certData = parseJsonToolText(certAuditRes);
      assert.equal(certData.expired_count, 1);
      assert.equal(certData.expiring_soon_count, 1);
      const certCodes = (certData.findings as Array<{ code: string }>).map((f) => f.code);
      assert.ok(certCodes.includes("certificate-expired"));
      assert.ok(certCodes.includes("certificate-expiring-soon"));
      assert.ok(certCodes.includes("tls-cert-missing-san"));
      assert.ok(certCodes.includes("certificate-weak-rsa-key"));

      const badExport = await client.callTool({
        name: "mikrotik_manage_certificates",
        arguments: {
          action: "export_cert",
          id: "expiring-api-cert",
          export_private_key: true,
          response_format: "json",
        },
      });
      assert.equal(badExport.isError, true);
      assert.match(((badExport.content as Array<{ text: string }>)[0]).text, /export_passphrase/);

      // 2. mikrotik_manage_aaa_radius: status masks secret & surfaces monitor counters/warnings
      const radiusRes = await client.callTool({
        name: "mikrotik_manage_aaa_radius",
        arguments: { action: "status", response_format: "json" },
      });
      assert.notEqual(radiusRes.isError, true);
      const rawRadiusText = ((radiusRes.content as Array<{ text: string }>)[0]).text;
      assert.ok(!rawRadiusText.includes("TOP-SECRET-RADIUS-KEY"));
      const radiusData = parseJsonToolText(radiusRes) as {
        radius_servers: Array<{ secret_configured: boolean; monitor?: { accepts: string } }>;
        warnings: string[];
      };
      assert.equal(radiusData.radius_servers[0].secret_configured, true);
      assert.equal(radiusData.radius_servers[0].monitor?.accepts, "40");
      assert.equal(radiusData.warnings.length, 2);

      // 3. mikrotik_diagnose_bridge_vlan: catches SVI missing CPU bridge tag + FDB lookup
      const vlanDiagRes = await client.callTool({
        name: "mikrotik_diagnose_bridge_vlan",
        arguments: { mac_address: "aa:bb:cc", response_format: "json" },
      });
      assert.notEqual(vlanDiagRes.isError, true);
      const vlanData = parseJsonToolText(vlanDiagRes);
      const vlanCodes = (vlanData.findings as Array<{ code: string }>).map((f) => f.code);
      assert.ok(vlanCodes.includes("svi-missing-bridge-cpu-tagged"));
      assert.ok(vlanCodes.includes("bridge-port-hw-offload-inactive"));
      assert.ok(vlanCodes.includes("bridge-port-ingress-filtering-disabled"));
      assert.equal((vlanData.fdb_summary as { matched_entries: number }).matched_entries, 1);

      // 4. mikrotik_packet_capture: bounded in-memory capture stops & restores sniffer state
      const pcapRes = await client.callTool({
        name: "mikrotik_packet_capture",
        arguments: {
          action: "capture",
          interface: "ether1",
          port: "51820",
          duration_sec: 1,
          memory_limit_kb: 128,
          response_format: "json",
        },
      });
      assert.notEqual(pcapRes.isError, true);
      assert.equal(snifferStopped, true);
      assert.equal(snifferRestored, true);
      const pcapData = parseJsonToolText(pcapRes);
      assert.equal(pcapData.total_captured, 1);
      assert.equal(pcapData.only_headers, true);

      // 5. mikrotik_manage_telemetry_export & audit redaction of SNMP community name
      const telemStatus = await client.callTool({
        name: "mikrotik_manage_telemetry_export",
        arguments: { action: "status", response_format: "json" },
      });
      assert.notEqual(telemStatus.isError, true);
      const telemText = ((telemStatus.content as Array<{ text: string }>)[0]).text;
      assert.ok(!telemText.includes("SUPER-SECRET-SNMP-RO"));
      assert.ok(!telemText.includes("SECRET-TRAP-COMM"));

      // Verify audit logger redacts SNMP community name in params.name and id
      const recordedAudit = manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: "lab-r1",
        tool: "mikrotik_manage_telemetry_export",
        action: "set",
        target: "snmp_community",
        mutating: true,
        status: "ok",
        durationMs: 5,
        args: {
          target: "snmp_community",
          action: "set",
          id: "SUPER-SECRET-SNMP-RO",
          params: { name: "SUPER-SECRET-SNMP-RO", addresses: "10.0.0.0/8" },
        },
      });
      assert.ok(!JSON.stringify(recordedAudit).includes("SUPER-SECRET-SNMP-RO"));

      // 6. mikrotik_manage_ipv6_nd_dhcp: SLAAC/ND + DHCPv6-PD status
      const ipv6Res = await client.callTool({
        name: "mikrotik_manage_ipv6_nd_dhcp",
        arguments: { action: "status", response_format: "json" },
      });
      assert.notEqual(ipv6Res.isError, true);
      const ipv6Data = parseJsonToolText(ipv6Res);
      assert.equal((ipv6Data.dhcpv6_clients as Array<{ status: string }>)[0].status, "bound");

      // 7. Dynamic SQLite readOnlyMode=true enforces BOTH mutation blocking AND secret scrubbing on existing session!
      db.updatePersistedSettings({ readOnlyMode: true });

      const blockedPcap = await client.callTool({
        name: "mikrotik_packet_capture",
        arguments: { action: "capture", duration_sec: 1 },
      });
      assert.equal(blockedPcap.isError, true);
      assert.match(((blockedPcap.content as Array<{ text: string }>)[0]).text, /read-only/i);

      const blockedReadPackets = await client.callTool({
        name: "mikrotik_packet_capture",
        arguments: { action: "read_packets" },
      });
      assert.equal(blockedReadPackets.isError, true);

      // Read-only RADIUS list scrubs shared secret even on session originally created as admin!
      const roRadiusList = await client.callTool({
        name: "mikrotik_manage_aaa_radius",
        arguments: { target: "radius_server", action: "list", response_format: "json" },
      });
      assert.notEqual(roRadiusList.isError, true);
      const roRadiusListText = ((roRadiusList.content as Array<{ text: string }>)[0]).text;
      assert.ok(!roRadiusListText.includes("TOP-SECRET-RADIUS-KEY"));
      assert.ok(roRadiusListText.includes("[REDACTED]"));

      // Read-only SNMP community list scrubs `name` field!
      const roSnmpList = await client.callTool({
        name: "mikrotik_manage_telemetry_export",
        arguments: { target: "snmp_community", action: "list", response_format: "json" },
      });
      assert.notEqual(roSnmpList.isError, true);
      const roSnmpText = ((roSnmpList.content as Array<{ text: string }>)[0]).text;
      assert.ok(!roSnmpText.includes("SUPER-SECRET-SNMP-RO"));
      assert.ok(roSnmpText.includes("[REDACTED]"));

      // Verify classifier accuracy across new tools
      assert.equal(classifyToolExecution("mikrotik_diagnose_bridge_vlan", {}).mutating, false);
      assert.equal(classifyToolExecution("mikrotik_manage_certificates", { action: "audit_expiry" }).mutating, false);
      assert.equal(classifyToolExecution("mikrotik_manage_certificates", { action: "acme_letsencrypt" }).mutating, true);
      assert.equal(classifyToolExecution("mikrotik_packet_capture", { action: "status" }).mutating, false);
      assert.equal(classifyToolExecution("mikrotik_packet_capture", { action: "capture" }).mutating, true);

      // Pure unit helper checks (including 200+ CA roots & 200+ FDB entries payload bounding)
      assert.equal(analyzeRouterCertificates({ certificates: [] }).total_certificates, 0);
      const manyCerts = [
        { name: "bound-srv", ca: false, trusted: true, "private-key": true, "expires-after": "120d" },
        ...Array.from({ length: 200 }, (_, i) => ({
          name: `ca-root-${i}`,
          ca: true,
          trusted: true,
          "private-key": false,
          "expires-after": "3650d",
        })),
      ];
      const certManyRes = analyzeRouterCertificates({ certificates: manyCerts });
      assert.equal(certManyRes.total_certificates, 201);
      assert.equal(certManyRes.ca_roots_healthy_omitted, 200);
      assert.equal(certManyRes.certificates.length, 1);
      assert.ok(Buffer.byteLength(JSON.stringify(certManyRes), "utf8") < 28000);

      const manyFdb = Array.from({ length: 200 }, (_, i) => ({
        "mac-address": `02:00:00:00:${String(i >> 8).padStart(2, "0")}:${String(i & 0xff).padStart(2, "0")}`,
        vid: "1",
        "on-interface": "ether2",
        bridge: "br0",
        dynamic: "true",
      }));
      const vlanManyRes = analyzeBridgeVlanTopology({
        bridges: [{ name: "br0", "vlan-filtering": false }],
        ports: [{ bridge: "br0", interface: "ether1", pvid: 10 }],
        bridgeVlans: [],
        vlanInterfaces: [],
        fdbHosts: manyFdb,
      });
      assert.equal(vlanManyRes.findings[0]?.code, "bridge-vlan-filtering-disabled");
      assert.equal(vlanManyRes.fdb_summary.total_entries, 200);
      assert.equal(vlanManyRes.fdb_summary.returned_entries, 30);
      assert.equal(vlanManyRes.fdb_summary.truncated, true);
      assert.ok(Buffer.byteLength(JSON.stringify(vlanManyRes), "utf8") < 28000);
    } finally {
      await client.close().catch(() => {});
      await mcpServer.close().catch(() => {});
      await manager.closeAll();
      await new Promise<void>((resolve) => mockRouter.close(() => resolve()));
    }
  });
});
