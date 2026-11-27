import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it, type TestContext } from "node:test";
import {
  ConfigSnapshotStore,
  computeUnifiedDiff,
  normalizeRscForDiff,
} from "../src/snapshots/snapshot-store.js";
import { FleetWatcher } from "../src/monitoring/fleet-watcher.js";
import { RouterRegistry, loadGatewayRuntimeConfig } from "../src/config/loader.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { createMikrotikMcpServer } from "../src/server/mcp-factory.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { matchCidr, parseIp } from "../src/server/ip-filter.js";
import { RouterProfile } from "../src/config/schema.js";
import {
  classifyToolExecution,
  isPowerActionInvocation,
  sanitizeAuditValue,
} from "../src/logging/mcp-audit.js";
import { runSecurityAudit } from "../src/tools/security-audit-tools.js";

const TEST_PROFILE: RouterProfile = {
  id: "r1",
  host: "127.0.0.1",
  username: "admin",
  password: "pwd",
  tags: ["core"],
  transportPreference: "auto",
  rest: {
    enabled: true,
    protocol: "http",
    port: 80,
    basePath: "/rest",
    tlsVerify: false,
    timeoutMs: 1000,
  },
  api: {
    enabled: true,
    tls: false,
    port: 8728,
    tlsVerify: false,
    timeoutMs: 1000,
  },
};

type RegisteredToolMap = Record<
  string,
  {
    handler: (
      args: Record<string, unknown>,
      extra?: Record<string, unknown>
    ) => Promise<{ isError?: boolean; content: Array<{ type: string; text: string }> }>;
  }
>;

function getRegisteredTools(server: ReturnType<typeof createMikrotikMcpServer>): RegisteredToolMap {
  return (server as unknown as { _registeredTools: RegisteredToolMap })._registeredTools;
}

describe("MikroTik Gateway v2.0: Snapshots, Watcher, Security & Dashboard", () => {
  it("normalizes RouterOS banner and computes clean unified diff", () => {
    const rscA = `# 2026-11-20 12:00:00 by RouterOS 7.24.1
# software id = ABCD-1234
/interface bridge add name=br-lan
/ip address add address=192.168.88.1/24 interface=br-lan
`;
    const rscB = `# 2026-11-22 18:30:00 by RouterOS 7.25.0
# software id = ABCD-1234
/interface bridge add name=br-lan
/ip address add address=192.168.100.1/24 interface=br-lan
/ip dns set servers=1.1.1.1
`;
    const normA = normalizeRscForDiff(rscA);
    const normB = normalizeRscForDiff(rscB);

    assert.ok(!normA.includes("by RouterOS"));
    assert.ok(!normB.includes("by RouterOS"));

    const diff = computeUnifiedDiff(rscA, rscB, { fromLabel: "snap1", toLabel: "snap2" });
    assert.equal(diff.identical, false);
    assert.ok(diff.addedLines >= 2);
    assert.ok(diff.removedLines >= 1);
    assert.ok(diff.unifiedDiff.includes("-/ip address add address=192.168.88.1/24 interface=br-lan"));
    assert.ok(diff.unifiedDiff.includes("+/ip address add address=192.168.100.1/24 interface=br-lan"));
    assert.ok(diff.unifiedDiff.includes("+/ip dns set servers=1.1.1.1"));
  });

  it("ConfigSnapshotStore persists, lists, hashes and enforces deterministic retention even in the same millisecond (M3)", (t: TestContext) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-snap-test-"));
    try {
      const store = new ConfigSnapshotStore(tmpDir, 3);
      const rscContent = "/interface bridge add name=test-br\n";

      // Freeze Date.prototype.toISOString to force identical createdAt timestamps across rapid saves
      const fixedIso = "2026-11-25T10:00:00.000Z";
      t.mock.method(Date.prototype, "toISOString", () => fixedIso);

      const snap1 = store.saveSnapshot({
        routerId: "r1",
        rsc: rscContent,
        label: "initial",
      });
      assert.equal(snap1.routerId, "r1");
      assert.ok(snap1.id.includes("initial"));
      assert.ok(snap1.sha256);

      const list1 = store.listSnapshots("r1");
      assert.equal(list1.length, 1);
      assert.equal(list1[0].id, snap1.id);

      const readBack = store.readSnapshotFull("r1", snap1.id);
      assert.equal(readBack.rsc, rscContent);

      // Save snapshots exceeding retention (limit=3) within the exact same millisecond
      const snap2 = store.saveSnapshot({ routerId: "r1", rsc: "/ip address add\n", retention: 3 });
      const snap3 = store.saveSnapshot({ routerId: "r1", rsc: "/ip firewall add\n", retention: 3 });
      const snap4 = store.saveSnapshot({ routerId: "r1", rsc: "/ip route add\n", retention: 3 });

      const listAfter = store.listSnapshots("r1");
      assert.equal(listAfter.length, 3, "Retention must prune oldest snapshot to cap at 3");
      assert.deepEqual(
        listAfter.map((s) => s.id),
        [snap4.id, snap3.id, snap2.id],
        "Most recent snapshot must always sort first via monotonic seq"
      );

      // Reloading a fresh store instance must preserve persisted seq ordering
      const reloadedStore = new ConfigSnapshotStore(tmpDir, 3);
      assert.deepEqual(
        reloadedStore.listSnapshots("r1").map((s) => s.id),
        [snap4.id, snap3.id, snap2.id]
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("FleetWatcher creates, deduplicates, auto-resolves incidents and rejects SSRF metadata webhooks (L4)", () => {
    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry);
    const watcher = new FleetWatcher(manager, {
      enabled: false,
      intervalSec: 60,
    });

    const { card: inc1 } = watcher.recordIncident({
      severity: "critical",
      category: "connectivity",
      router: "r1",
      title: "Router offline",
      details: "Connection refused",
      dedupKey: "reachability:r1",
    });
    assert.equal(inc1.status, "open");

    const { card: inc2 } = watcher.recordIncident({
      severity: "critical",
      category: "connectivity",
      router: "r1",
      title: "Router still offline",
      details: "Connection timed out",
      dedupKey: "reachability:r1",
    });
    assert.equal(inc2.id, inc1.id, "Must update existing incident with same dedupKey");
    assert.equal(watcher.listIncidents({ status: "open" }).length, 1);

    assert.equal(watcher.autoResolve("reachability:r1"), true);
    assert.equal(watcher.listIncidents({ status: "open" }).length, 0);

    // Cloud metadata & loopback webhook URLs must be rejected unless MCP_ALLOW_PRIVATE_WEBHOOKS=true
    assert.throws(
      () => watcher.configure({ webhookUrl: "http://169.254.169.254/latest/meta-data/" }),
      /metadata/i
    );
    assert.throws(
      () => watcher.configure({ webhookUrl: "http://127.0.0.1:8080/hook" }),
      /MCP_ALLOW_PRIVATE_WEBHOOKS/
    );
  });

  it("enforces read-only sessions, blocks file-writing /print & probe bypasses, and scrubs returned secrets (H2)", async (t: TestContext) => {
    const tmpSnapDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-ro-snaps-"));
    try {
      const registry = new RouterRegistry([TEST_PROFILE], "r1");
      const manager = new RouterManager(registry, { snapshotDir: tmpSnapDir });

      // Save one regular snapshot and one sensitive snapshot
      const normalSnap = manager.snapshotStore.saveSnapshot({
        routerId: "r1",
        rsc: "/ip address add address=10.0.0.1/24 interface=ether1\n",
        showSensitive: false,
      });
      const sensitiveSnap = manager.snapshotStore.saveSnapshot({
        routerId: "r1",
        rsc: "/interface wireguard add name=wg0 private-key=\"SUPER-SECRET-WG-KEY\"\n",
        showSensitive: true,
      });

      t.mock.method(manager, "queryMenu", async (opts: { menuPath: string }) => {
        if (opts.menuPath === "interface/wireguard") {
          return {
            routerId: "r1",
            protocol: "rest" as const,
            items: [
              {
                ".id": "*1",
                name: "wg0",
                "private-key": "RAW-WG-PRIVATE-KEY",
                "public-key": "PUB-KEY-OK",
              },
            ],
          };
        }
        return { routerId: "r1", protocol: "rest" as const, items: [] };
      });

      const server = createMikrotikMcpServer(manager, {
        accessMode: "readonly",
        denyPowerActions: true,
      });
      const tools = getRegisteredTools(server);

      // 1. Standard mutating CRUD blocked
      const resIp = await tools["mikrotik_manage_ip"].handler({
        action: "set",
        address: "192.168.1.1/24",
      });
      assert.equal(resIp.isError, true);
      assert.match(resIp.content[0].text, /read-only/i);

      // 2. REST /print with file= and Binary API /print with file= or =file= query blocked
      for (const [toolName, callArgs] of [
        [
          "mikrotik_rest_request",
          { router: "r1", method: "POST", path: "ip/address/print", body: { file: "pwned" } },
        ],
        [
          "mikrotik_api_command",
          { router: "r1", command: "/ip/address/print", params: { file: "pwned" } },
        ],
        [
          "mikrotik_api_command",
          { router: "r1", command: "/ip/address/print", queries: ["=file=pwned"] },
        ],
        [
          "mikrotik_discover_routers",
          { router: "r1", probe: true },
        ],
        [
          "mikrotik_manage_files_and_backups",
          { router: "r1", action: "read_file", name: "secret.rsc" },
        ],
        [
          "mikrotik_manage_files_and_backups",
          { router: "r1", action: "check_updates" },
        ],
        [
          "mikrotik_diagnostics",
          { router: "r1", tool: "cable_test", target: "ether1" },
        ],
        [
          "mikrotik_fleet_updates",
          { check_online: true },
        ],
        [
          "mikrotik_fleet_incidents",
          { action: "check_now" },
        ],
      ] as const) {
        const res = await tools[toolName].handler(callArgs as unknown as Record<string, unknown>);
        assert.equal(res.isError, true, `${toolName} should be blocked in read-only mode`);
        assert.match(res.content[0].text, /read-only/i);
      }

      // Pure REST /print without file= remains classified as read-only
      assert.equal(
        classifyToolExecution("mikrotik_rest_request", {
          router: "r1",
          method: "POST",
          path: "ip/address/print",
          body: { ".proplist": "address" },
        }).mutating,
        false
      );

      // 3. Sensitive snapshot read/diff blocked in read-only mode, while non-sensitive snapshot works
      const okSnapRes = await tools["mikrotik_config_snapshots"].handler({
        router: "r1",
        action: "read",
        snapshot_id: normalSnap.id,
        response_format: "json",
      });
      assert.notEqual(okSnapRes.isError, true);

      const blockedSensRead = await tools["mikrotik_config_snapshots"].handler({
        router: "r1",
        action: "read",
        snapshot_id: sensitiveSnap.id,
        response_format: "json",
      });
      assert.equal(blockedSensRead.isError, true);
      assert.match(blockedSensRead.content[0].text, /showSensitive|read-only/i);

      const blockedSensDiff = await tools["mikrotik_config_snapshots"].handler({
        router: "r1",
        action: "diff",
        from_snapshot: normalSnap.id,
        to_snapshot: sensitiveSnap.id,
        response_format: "json",
      });
      assert.equal(blockedSensDiff.isError, true);
      assert.match(blockedSensDiff.content[0].text, /showSensitive/i);

      // 4. Read-only WireGuard list scrubs private-key while preserving public-key
      const wgRes = await tools["mikrotik_manage_wireguard"].handler({
        router: "r1",
        target: "interface",
        action: "list",
        limit: 50,
        offset: 0,
        response_format: "json",
      });
      assert.notEqual(wgRes.isError, true);
      assert.ok(!wgRes.content[0].text.includes("RAW-WG-PRIVATE-KEY"));
      assert.ok(wgRes.content[0].text.includes("PUB-KEY-OK"));
      assert.ok(wgRes.content[0].text.includes("[REDACTED]"));
    } finally {
      fs.rmSync(tmpSnapDir, { recursive: true, force: true });
    }
  });

  it("serves HTML dashboard, enforces RBAC on sensitive/live endpoints, and audits Dashboard mutations (H2, M4)", async () => {
    const tmpSnapDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-dash-snaps-"));
    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry, { snapshotDir: tmpSnapDir });
    const gateway = await startHttpGateway(
      {
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpPath: "/mcp",
        bearerTokens: ["test-admin-token"],
        readOnlyTokens: ["test-ro-token"],
        readOnlyMode: false,
        denyPowerActions: false,
        allowInsecureNoAuth: false,
        allowedHosts: ["127.0.0.1"],
        allowedOrigins: [],
        dashboardEnabled: true,
      },
      manager
    );

    try {
      const addr = gateway.server.address();
      const port = addr && typeof addr === "object" ? addr.port : 3000;
      const base = `http://127.0.0.1:${port}`;

      // 1. Dashboard HTML page (SNMP community string never rendered raw)
      const htmlRes = await fetch(`${base}/dashboard`);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes("MikroTik MCP Gateway"));
      assert.ok(html.includes("<svg class=\"topo\""));
      assert.ok(html.includes("communityConfigured"));

      // 2. Overview JSON API (requires Bearer token)
      const unauth = await fetch(`${base}/api/dashboard/overview`);
      assert.equal(unauth.status, 401);

      const authRes = await fetch(`${base}/api/dashboard/overview`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(authRes.status, 200);
      const overview = (await authRes.json()) as {
        service: string;
        accessMode: string;
        routers: Array<{ id: string }>;
      };
      assert.equal(overview.service, "mikrotik-mcp-gateway");
      assert.equal(overview.accessMode, "admin");
      assert.equal(overview.routers[0].id, "r1");

      // 3. Read-only token checks & storageDir masking
      const roRes = await fetch(`${base}/api/dashboard/overview`, {
        headers: { Authorization: "Bearer test-ro-token" },
      });
      assert.equal(roRes.status, 200);
      const roOverview = (await roRes.json()) as { accessMode: string };
      assert.equal(roOverview.accessMode, "readonly");

      const testSnap = manager.snapshotStore.saveSnapshot({
        routerId: "r1",
        rsc: "/interface bridge add name=br1\n",
        label: "test-snap",
      });
      const secretSnap = manager.snapshotStore.saveSnapshot({
        routerId: "r1",
        rsc: "/ppp secret add name=vpn password=TOP-SECRET\n",
        label: "secret-snap",
        showSensitive: true,
      });

      const roSnapsRes = await fetch(`${base}/api/dashboard/snapshots`, {
        headers: { Authorization: "Bearer test-ro-token" },
      });
      assert.equal(roSnapsRes.status, 200);
      const roSnapsData = (await roSnapsRes.json()) as { storageDir: string };
      assert.equal(roSnapsData.storageDir, "(local-snapshot-store)");

      // Read-only token blocked from viewing/downloading sensitive snapshots, diff?to=live, and sweep
      const roSecretView = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(secretSnap.id)}/view`,
        { headers: { Authorization: "Bearer test-ro-token" } }
      );
      assert.equal(roSecretView.status, 403);

      const roSecretDownload = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(secretSnap.id)}/download`,
        { headers: { Authorization: "Bearer test-ro-token" } }
      );
      assert.equal(roSecretDownload.status, 403);

      const roLiveDiff = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}/diff?to=live`,
        { headers: { Authorization: "Bearer test-ro-token" } }
      );
      assert.equal(roLiveDiff.status, 403);

      const roSweep = await fetch(`${base}/api/dashboard/incidents/sweep`, {
        method: "POST",
        headers: { Authorization: "Bearer test-ro-token" },
      });
      assert.equal(roSweep.status, 403);

      // 4. Admin Snapshots API (List, View, Download, Delete) + Audit Trail verification
      const snapsRes = await fetch(`${base}/api/dashboard/snapshots`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(snapsRes.status, 200);
      const snapsData = (await snapsRes.json()) as { snapshots: Array<{ id: string }> };
      assert.ok(snapsData.snapshots.some((s) => s.id === testSnap.id));

      const viewRes = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}/view`,
        { headers: { Authorization: "Bearer test-admin-token" } }
      );
      assert.equal(viewRes.status, 200);
      const viewData = (await viewRes.json()) as { meta: { id: string }; rsc: string };
      assert.equal(viewData.meta.id, testSnap.id);
      assert.ok(viewData.rsc.includes("name=br1"));

      const downloadRes = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}/download`,
        { headers: { Authorization: "Bearer test-admin-token" } }
      );
      assert.equal(downloadRes.status, 200);
      assert.ok(downloadRes.headers.get("content-disposition")?.includes(".rsc"));
      const rscText = await downloadRes.text();
      assert.ok(rscText.includes("name=br1"));

      const delRes = await fetch(
        `${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}`,
        {
          method: "DELETE",
          headers: { Authorization: "Bearer test-admin-token" },
        }
      );
      assert.equal(delRes.status, 200);
      const delData = (await delRes.json()) as { ok: boolean };
      assert.equal(delData.ok, true);

      const auditEntries = manager.auditLogger.query({});
      assert.ok(
        auditEntries.some(
          (e) =>
            e.tool === "dashboard_snapshots" &&
            e.action === "snapshot:delete" &&
            e.status === "ok"
        ),
        "Dashboard snapshot deletion must be recorded in McpAuditLogger"
      );
    } finally {
      await gateway.close();
      fs.rmSync(tmpSnapDir, { recursive: true, force: true });
    }
  });

  it("enforces IP whitelist safely with trustedProxies, right-to-left XFF parsing, CIDR validation & XSS escaping (H1, M1)", async () => {
    // Unit-level CIDR & IPv4-mapped IPv6 checks
    assert.ok(parseIp("::FFFF:192.168.200.50") !== null);
    assert.equal(matchCidr("::FFFF:192.168.200.50", "192.168.200.0/24"), true);
    assert.equal(matchCidr("192.168.200.50", "192.168.200.0/24abc"), false);
    assert.equal(matchCidr("192.168.200.50", "192.168.200.0/-1"), false);

    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry);
    const gateway = await startHttpGateway(
      {
        transport: "http",
        httpHost: "127.0.0.1",
        httpPort: 0,
        httpPath: "/mcp",
        bearerTokens: ["test-token"],
        readOnlyTokens: [],
        readOnlyMode: false,
        denyPowerActions: false,
        allowInsecureNoAuth: false,
        allowedHosts: ["127.0.0.1"],
        allowedOrigins: [],
        dashboardEnabled: true,
        dashboardAllowedIps: ["192.168.200.0/24", "10.10.10.5"],
        allowedClientIps: [],
        trustedProxies: ["127.0.0.1"],
      },
      manager
    );

    try {
      const addr = gateway.server.address();
      const port = addr && typeof addr === "object" ? addr.port : 3000;
      const base = `http://127.0.0.1:${port}`;

      // 1. Permitted client IP from subnet 192.168.200.0/24 behind trusted local reverse proxy
      const allowedRes = await fetch(`${base}/dashboard`, {
        headers: { "X-Forwarded-For": "192.168.200.50" },
      });
      assert.equal(allowedRes.status, 200);

      // 2. Permitted client IP exact 10.10.10.5
      const allowedApi = await fetch(`${base}/api/dashboard/overview`, {
        headers: {
          Authorization: "Bearer test-token",
          "X-Forwarded-For": "10.10.10.5",
        },
      });
      assert.equal(allowedApi.status, 200);

      // 3. Spoofed X-Forwarded-For: 127.0.0.1 must NOT inherit direct-socket loopback bypass
      const spoofedLoopback = await fetch(`${base}/dashboard`, {
        headers: { "X-Forwarded-For": "127.0.0.1" },
      });
      assert.equal(spoofedLoopback.status, 403);

      // 4. Leftmost XFF spoofing ("192.168.200.50, 203.0.113.195") must evaluate rightmost untrusted hop (203.0.113.195) -> 403
      const spoofedChain = await fetch(`${base}/dashboard`, {
        headers: { "X-Forwarded-For": "192.168.200.50, 203.0.113.195" },
      });
      assert.equal(spoofedChain.status, 403);

      // 5. Blocked client IP + XSS payload in X-Real-IP is HTML-escaped and protected by CSP
      const xssPayload = "<img src=x onerror=alert(1)>";
      const blockedHtml = await fetch(`${base}/dashboard`, {
        headers: { "X-Real-IP": xssPayload },
      });
      assert.equal(blockedHtml.status, 403);
      assert.match(blockedHtml.headers.get("content-security-policy") ?? "", /default-src 'none'/);
      assert.equal(blockedHtml.headers.get("x-content-type-options"), "nosniff");
      const blockedText = await blockedHtml.text();
      assert.ok(!blockedText.includes(xssPayload), "Unescaped HTML payload must never appear in 403 page");
      assert.ok(blockedText.includes("&lt;img src=x onerror=alert(1)&gt;"));

      // 6. Blocked client IP on API endpoint returns JSON error
      const blockedApi = await fetch(`${base}/api/dashboard/overview`, {
        headers: {
          Authorization: "Bearer test-token",
          "X-Forwarded-For": "203.0.113.195",
        },
      });
      assert.equal(blockedApi.status, 403);
      const errJson = (await blockedApi.json()) as { error: string };
      assert.ok(errJson.error.includes("203.0.113.195"));

      // 7. Healthcheck /healthz remains open
      const healthzRes = await fetch(`${base}/healthz`, {
        headers: { "X-Forwarded-For": "203.0.113.195" },
      });
      assert.equal(healthzRes.status, 200);
    } finally {
      await gateway.close();
    }
  });

  it("detects narrow firewall drops, rule order flaws, DNS exposure, default admin, SNMP write & IPv6 gaps in runSecurityAudit (H4)", async (t: TestContext) => {
    const registry = new RouterRegistry([TEST_PROFILE], "r1");
    const manager = new RouterManager(registry);

    // Scenario A: Only narrow 'connection-state=invalid' drop + open DNS + weak defaults + unprotected global IPv6
    t.mock.method(manager, "queryMenu", async (opts: { menuPath: string }) => {
      const map: Record<string, Record<string, unknown>[]> = {
        "system/identity": [{ name: "edge-weak" }],
        "system/resource": [
          {
            version: "7.24.1",
            "board-name": "CCR2004",
            "free-hdd-space": 100 * 1024 * 1024,
            "total-hdd-space": 128 * 1024 * 1024,
          },
        ],
        "ip/service": [{ name: "ssh", port: 22, address: "10.0.0.0/8", disabled: false }],
        "ip/firewall/filter": [
          { chain: "input", action: "drop", "connection-state": "invalid", disabled: false },
          {
            chain: "forward",
            action: "drop",
            "in-interface-list": "LAN",
            "out-interface-list": "WAN",
            protocol: "tcp",
            "dst-port": "445",
            disabled: false,
          },
        ],
        "ip/dns": [{ "allow-remote-requests": true }],
        user: [{ name: "admin", group: "full", address: "", disabled: false }],
        "ip/ssh": [{ "strong-crypto": false }],
        "tool/bandwidth-server": [{ enabled: true, authenticate: false }],
        "ip/smb": [{ enabled: true }],
        snmp: [{ enabled: true }],
        "snmp/community": [{ name: "public", addresses: "0.0.0.0/0", "write-access": true, disabled: false }],
        "ipv6/address": [{ address: "2001:db8::1/64", global: true, disabled: false }],
        "ipv6/firewall/filter": [],
      };
      return {
        routerId: "r1",
        protocol: "rest" as const,
        items: map[opts.menuPath] ?? [],
      };
    });

    const reportA = await runSecurityAudit(manager, { routerIds: ["r1"], minSeverity: "info" });
    const idsA = new Set(reportA.routers[0].findings.map((f) => f.id));
    assert.ok(idsA.has("firewall-no-input-drop"), "Narrow invalid drop must NOT satisfy input WAN drop");
    assert.ok(idsA.has("firewall-no-forward-drop"), "Narrow TCP/445 egress drop must NOT satisfy forward WAN drop");
    assert.ok(idsA.has("dns-open-resolver"), "Open DNS with only invalid drop must flag critical dns-open-resolver");
    assert.ok(idsA.has("user-default-admin-unrestricted"));
    assert.ok(idsA.has("ssh-weak-crypto"));
    assert.ok(idsA.has("service-btest-unauthenticated"));
    assert.ok(idsA.has("service-smb-enabled"));
    assert.ok(idsA.has("snmp-write-enabled"));
    assert.ok(idsA.has("snmp-default-public"));
    assert.ok(idsA.has("ipv6-firewall-missing-drop"));

    // Scenario B: Broad 'accept' placed BEFORE broad WAN 'drop' must trigger firewall-input-accept-before-drop & dns-open-resolver
    t.mock.restoreAll();
    t.mock.method(manager, "queryMenu", async (opts: { menuPath: string }) => {
      const map: Record<string, Record<string, unknown>[]> = {
        "system/identity": [{ name: "edge-misordered" }],
        "system/resource": [{ version: "7.24.1", "free-hdd-space": 100_000_000, "total-hdd-space": 128_000_000 }],
        "ip/firewall/filter": [
          { chain: "input", action: "accept", disabled: false },
          { chain: "input", action: "drop", "in-interface-list": "!LAN", disabled: false },
          {
            chain: "forward",
            action: "drop",
            "connection-state": "new",
            "connection-nat-state": "!dstnat",
            "in-interface-list": "WAN",
            disabled: false,
          },
        ],
        "ip/dns": [{ "allow-remote-requests": true }],
      };
      return { routerId: "r1", protocol: "rest" as const, items: map[opts.menuPath] ?? [] };
    });

    const reportB = await runSecurityAudit(manager, { routerIds: ["r1"], minSeverity: "info" });
    const idsB = new Set(reportB.routers[0].findings.map((f) => f.id));
    assert.ok(idsB.has("firewall-input-accept-before-drop"));
    assert.ok(idsB.has("dns-open-resolver"));
    assert.ok(!idsB.has("firewall-no-forward-drop"));
  });

  it("blocks all power-action bypass vectors, redacts newly added secret keys, and guards async Safe Mode / canary (M2, M5, M6)", async (t: TestContext) => {
    // 1. Direct power-action classifier checks (M2)
    assert.equal(
      isPowerActionInvocation("mikrotik_rest_request", {
        method: "POST",
        path: "execute",
        body: { script: "/sys reboot" },
      }),
      true
    );
    assert.equal(
      isPowerActionInvocation("mikrotik_rest_request", {
        method: "POST",
        path: "system/reset-configuration",
      }),
      true
    );
    assert.equal(
      isPowerActionInvocation("mikrotik_api_command", {
        command: "/execute",
        params: { script: "/system/shutdown" },
      }),
      true
    );
    assert.equal(
      isPowerActionInvocation("mikrotik_fleet_execute", {
        script: "{{vars.maint}}",
        per_router_vars: { r1: { maint: "/system reboot" } },
      }),
      true
    );
    assert.equal(
      isPowerActionInvocation("mikrotik_manage_files_and_backups", {
        action: "upsert_script",
        name: "sneaky",
        contents: "/system/reboot",
      }),
      true
    );
    assert.equal(
      isPowerActionInvocation("mikrotik_manage_files_and_backups", {
        action: "upsert_scheduler",
        name: "sneaky-sched",
        params: { "on-event": "/sys shutdown" },
      }),
      true
    );

    // 2. Saved script containing reboot is blocked at execution time when denyPowerActions=true (M2)
    const registry = new RouterRegistry([TEST_PROFILE], "r1");
    const manager = new RouterManager(registry);
    const inspectedInputs: string[] = [];

    t.mock.method(manager, "queryMenu", async (opts: { menuPath: string }) => {
      if (opts.menuPath === "system/script") {
        return {
          routerId: "r1",
          protocol: "rest" as const,
          items: [{ ".id": "*S9", name: "delayed-reboot", source: ":delay 1s; /system/reboot" }],
        };
      }
      return { routerId: "r1", protocol: "rest" as const, items: [] };
    });
    t.mock.method(manager, "runCommand", async (opts: { commandPath: string; params?: Record<string, unknown> }) => {
      if (opts.commandPath === "console/inspect") {
        const inp = String(opts.params?.input ?? "");
        inspectedInputs.push(inp);
        const hl = Array.from({ length: Math.max(1, inp.length) }, () => "dir").join(",");
        return { routerId: "r1", protocol: "rest" as const, data: [{ type: "highlight", highlight: hl }] };
      }
      return { routerId: "r1", protocol: "rest" as const, data: [] };
    });

    const server = createMikrotikMcpServer(manager, {
      accessMode: "admin",
      denyPowerActions: true,
    });
    const tools = getRegisteredTools(server);

    const savedRes = await tools["mikrotik_execute_script"].handler({
      router: "r1",
      mode: "saved_script",
      script: "delayed-reboot",
    });
    assert.equal(savedRes.isError, true);
    assert.match(savedRes.content[0].text, /MCP_DENY_POWER_ACTIONS/);

    // 3. as_string=false rejected with safe_mode=true or canary_router, and dry_run validates Safe Mode wrapper (M6)
    const asyncSafeRes = await tools["mikrotik_execute_script"].handler({
      router: "r1",
      mode: "inline",
      script: ":put 1",
      safe_mode: true,
      as_string: false,
    });
    assert.equal(asyncSafeRes.isError, true);
    assert.match(asyncSafeRes.content[0].text, /as_string/);

    const asyncCanaryRes = await tools["mikrotik_fleet_execute"].handler({
      routers: ["r1"],
      script: ":put 1",
      canary_router: "r1",
      as_string: false,
    });
    assert.equal(asyncCanaryRes.isError, true);
    assert.match(asyncCanaryRes.content[0].text, /as_string/);

    const dryRunWrapped = await tools["mikrotik_fleet_execute"].handler({
      routers: ["r1"],
      script: '/ip/address/print where interface="ether1"',
      safe_mode: true,
      dry_run: true,
      validate_first: true,
      response_format: "json",
    });
    assert.notEqual(dryRunWrapped.isError, true);
    assert.ok(
      inspectedInputs.some((inp) => inp.includes("/safe-mode/take on-error=unroll")),
      "Phase 1 console/inspect must validate the Safe Mode wrapped script"
    );

    // 4. Audit redaction covers Wi-Fi PSKs, BGP MD5, SNMP community, LTE PIN, webhook_url & per_router_vars (M5)
    const redacted = sanitizeAuditValue({
      "wpa-pre-shared-key": "wifi-secret-1",
      "wpa2-pre-shared-key": "wifi-secret-2",
      "tcp-md5-key": "bgp-md5-secret",
      community: "private-snmp",
      pin: "1234",
      webhook_url: "https://hooks.slack.com/services/T00/B00/SECRET",
      per_router_vars: { r1: { vpn_psk: "tunnel-secret" } },
    }) as Record<string, unknown>;
    const serialized = JSON.stringify(redacted);
    for (const leak of [
      "wifi-secret-1",
      "wifi-secret-2",
      "bgp-md5-secret",
      "private-snmp",
      "1234",
      "hooks.slack.com",
      "tunnel-secret",
    ]) {
      assert.ok(!serialized.includes(leak), `Audit sanitizer leaked: ${leak}`);
    }
  });

  it("uses per-seed credentials during multi-router discovery probing and wires runtime config flags (H2, H3)", async () => {
    // 1.Runtime loader parses MCP_TRUSTED_PROXIES, MCP_SNAPSHOT_DIR, and MCP_WATCH_ENABLED (H3)
    const rt = loadGatewayRuntimeConfig([
      "--trusted-proxies",
      "10.0.0.1,172.16.0.0/12",
      "--snapshot-dir",
      "/tmp/mt-snaps",
      "--watch",
    ]);
    assert.deepEqual(rt.trustedProxies, ["10.0.0.1", "172.16.0.0/12"]);
    assert.equal(rt.snapshotDir, "/tmp/mt-snaps");
    assert.equal(rt.watchEnabled, true);

    // 2. Multi-router discovery probes candidate discovered via seed2 using seed2's Basic Auth credentials, not seed1's
    const seenAuthByServer = new Map<string, string>();
    const createMockRestServer = (
      label: string,
      expectedAuth: string,
      neighbors: Record<string, unknown>[]
    ): Promise<{ server: http.Server; port: number }> =>
      new Promise((resolve) => {
        const srv = http.createServer((req, res) => {
          seenAuthByServer.set(label, req.headers.authorization ?? "");
          if (req.headers.authorization !== expectedAuth) {
            res.writeHead(401, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: 401, message: "Unauthorized" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          if (req.url?.startsWith("/rest/ip/neighbor")) {
            res.end(JSON.stringify(neighbors));
          } else if (req.url?.startsWith("/rest/system/identity")) {
            res.end(JSON.stringify([{ name: label }]));
          } else if (req.url?.startsWith("/rest/system/resource")) {
            res.end(JSON.stringify([{ version: "7.24.1", "board-name": "hAP-ax3" }]));
          } else {
            res.end(JSON.stringify([]));
          }
        });
        srv.listen(0, "127.0.0.1", () => {
          const a = srv.address();
          resolve({ server: srv, port: a && typeof a === "object" ? a.port : 0 });
        });
      });

    const auth1 = `Basic ${Buffer.from("seed1-user:seed1-pass").toString("base64")}`;
    const auth2 = `Basic ${Buffer.from("seed2-user:seed2-pass").toString("base64")}`;
    const s1 = await createMockRestServer("seed1", auth1, []);
    const cand = await createMockRestServer("candidate-on-s2", auth2, []);
    // Note: candidate uses127.0.0.2? On macOS only 127.0.0.1 is up by default, so let's verify candidate port/seed2 credentials
    // by binding candidate on 127.0.0.1 with seed2's port while seed1 has a distinct host string!
    const s2 = await createMockRestServer("seed2", auth2, [
      { address: "127.0.0.1", identity: "cand-mt", platform: "MikroTik", "interface-name": "ether2" },
    ]);

    try {
      const p1: RouterProfile = {
        ...TEST_PROFILE,
        id: "seed1",
        host: "localhost",
        username: "seed1-user",
        password: "seed1-pass",
        rest: { ...TEST_PROFILE.rest, port: s1.port },
        api: { ...TEST_PROFILE.api, enabled: false },
      };
      const p2: RouterProfile = {
        ...TEST_PROFILE,
        id: "seed2",
        host: "[::1]",
        username: "seed2-user",
        password: "seed2-pass",
        rest: { ...TEST_PROFILE.rest, port: cand.port },
        api: { ...TEST_PROFILE.api, enabled: false },
      };
      // Mock queryMenu on seed2 to return 127.0.0.1 neighbor while probe hits cand.port (inherited from seed2!)
      const registry = new RouterRegistry([p1, p2], "seed1");
      const manager = new RouterManager(registry);
      const origQuery = manager.queryMenu.bind(manager);
      manager.queryMenu = async (opts) => {
        if (opts.routerId === "seed2" && opts.menuPath === "ip/neighbor") {
          return {
            routerId: "seed2",
            protocol: "rest",
            items: [{ address: "127.0.0.1", identity: "cand-mt", platform: "MikroTik" }],
          };
        }
        if (opts.routerId === "seed2") {
          return { routerId: "seed2", protocol: "rest", items: [] };
        }
        return origQuery(opts);
      };

      const server = createMikrotikMcpServer(manager, { accessMode: "admin" });
      const tools = getRegisteredTools(server);
      const discRes = await tools["mikrotik_discover_routers"].handler({
        all_routers: true,
        probe: true,
        response_format: "json",
      });
      assert.notEqual(discRes.isError, true);
      assert.equal(
        seenAuthByServer.get("candidate-on-s2"),
        auth2,
        "Candidate discovered via seed2 must be probed with seed2's credentials, not seed1's"
      );
      const parsed = JSON.parse(discRes.content[0].text) as {
        data: { candidates: Array<{ ip: string; probe?: { reachable: boolean } }> };
      };
      assert.equal(parsed.data.candidates[0]?.probe?.reachable, true);
    } finally {
      s1.server.close();
      s2.server.close();
      cand.server.close();
    }
  });
});
