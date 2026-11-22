import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { ConfigSnapshotStore, computeUnifiedDiff, normalizeRscForDiff } from "../src/snapshots/snapshot-store.js";
import { FleetWatcher } from "../src/monitoring/fleet-watcher.js";
import { RouterRegistry } from "../src/config/loader.js";
import { RouterManager } from "../src/clients/router-manager.js";
import { createMikrotikMcpServer } from "../src/server/mcp-factory.js";
import { startHttpGateway } from "../src/server/http-gateway.js";
import { RouterProfile } from "../src/config/schema.js";

const TEST_PROFILE: RouterProfile = {
  id: "r1",
  host: "127.0.0.1",
  username: "admin",
  password: "pwd",
  tags: ["core"],
  transportPreference: "auto",
  rest: { enabled: true, protocol: "http", port: 80, tlsVerify: false, timeoutMs: 1000 },
  api: { enabled: true, tls: false, port: 8728, tlsVerify: false, timeoutMs: 1000 },
};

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

  it("ConfigSnapshotStore persists, lists, hashes and enforces retention", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mikrotik-snap-test-"));
    try {
      const store = new ConfigSnapshotStore(tmpDir, 3);
      const rscContent = "/interface bridge add name=test-br\n";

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

      // Save snapshots exceeding retention (limit=3)
      store.saveSnapshot({ routerId: "r1", rsc: "/ip address add\n", retention: 3 });
      store.saveSnapshot({ routerId: "r1", rsc: "/ip firewall add\n", retention: 3 });
      const snap4 = store.saveSnapshot({ routerId: "r1", rsc: "/ip route add\n", retention: 3 });

      const listAfter = store.listSnapshots("r1");
      assert.equal(listAfter.length, 3, "Retention must prune oldest snapshot to cap at 3");
      assert.equal(listAfter[0].id, snap4.id, "Most recent snapshot must be first");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("FleetWatcher creates, deduplicates and auto-resolves incidents", () => {
    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry);
    const watcher = new FleetWatcher(manager, {
      enabled: true,
      intervalSec: 60,
    });

    const { card: inc1 } = watcher.recordIncident({
      severity: "critical",
      category: "reachability",
      router: "r1",
      title: "Router offline",
      details: "Connection refused",
      dedupKey: "reachability:r1",
    });
    assert.equal(inc1.status, "open");

    // Deduplication check: updating firing incident should not duplicate it
    const { card: inc2 } = watcher.recordIncident({
      severity: "critical",
      category: "reachability",
      router: "r1",
      title: "Router still offline",
      details: "Connection timed out",
      dedupKey: "reachability:r1",
    });
    assert.equal(inc2.id, inc1.id, "Must update existing incident with same dedupKey");

    const firingList = watcher.listIncidents({ status: "open" });
    assert.equal(firingList.length, 1);

    // Resolve incident
    const resolved = watcher.autoResolve("reachability:r1");
    assert.equal(resolved, true);

    const firingAfter = watcher.listIncidents({ status: "open" });
    assert.equal(firingAfter.length, 0);
  });

  it("enforces read-only sessions and blocks mutating tools", async () => {
    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry);
    const server = createMikrotikMcpServer(manager, {
      accessMode: "readonly",
      denyPowerActions: true,
    });

    // Test tool call wrapper directly via registered tool
    const tools = (server as unknown as { _registeredTools: Record<string, { handler: (args: unknown) => Promise<{ isError?: boolean; content: Array<{ text: string }> }> }> })._registeredTools;
    if (tools && tools["mikrotik_manage_ip"]) {
      const res = await tools["mikrotik_manage_ip"].handler({
        action: "set",
        address: "192.168.1.1/24",
      });
      assert.equal(res.isError, true);
      assert.ok(res.content[0].text.includes("read-only"));
    }
  });

  it("serves HTML dashboard and dashboard JSON APIs", async () => {
    const registry = new RouterRegistry([TEST_PROFILE]);
    const manager = new RouterManager(registry);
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

      // 1. Dashboard HTML page
      const htmlRes = await fetch(`${base}/dashboard`);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes("MikroTik MCP Gateway"));
      assert.ok(html.includes("<svg class=\"topo\""));

      // 2. Overview JSON API (requires Bearer token)
      const unauth = await fetch(`${base}/api/dashboard/overview`);
      assert.equal(unauth.status, 401);

      const authRes = await fetch(`${base}/api/dashboard/overview`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(authRes.status, 200);
      const overview = (await authRes.json()) as { service: string; accessMode: string; routers: Array<{ id: string }> };
      assert.equal(overview.service, "mikrotik-mcp-gateway");
      assert.equal(overview.accessMode, "admin");
      assert.equal(overview.routers[0].id, "r1");

      // 3. Read-only token checks
      const roRes = await fetch(`${base}/api/dashboard/overview`, {
        headers: { Authorization: "Bearer test-ro-token" },
      });
      assert.equal(roRes.status, 200);
      const roOverview = (await roRes.json()) as { accessMode: string };
      assert.equal(roOverview.accessMode, "readonly");

      // 4. Snapshots API (List, View, Download, Delete)
      const testSnap = manager.snapshotStore.saveSnapshot({
        routerId: "r1",
        rsc: "/interface bridge add name=br1\n",
        label: "test-snap",
      });

      const snapsRes = await fetch(`${base}/api/dashboard/snapshots`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(snapsRes.status, 200);
      const snapsData = (await snapsRes.json()) as { snapshots: Array<{ id: string }> };
      assert.ok(snapsData.snapshots.some((s) => s.id === testSnap.id));

      const viewRes = await fetch(`${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}/view`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(viewRes.status, 200);
      const viewData = (await viewRes.json()) as { meta: { id: string }; rsc: string };
      assert.equal(viewData.meta.id, testSnap.id);
      assert.ok(viewData.rsc.includes("name=br1"));

      const downloadRes = await fetch(`${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}/download`, {
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(downloadRes.status, 200);
      assert.ok(downloadRes.headers.get("content-disposition")?.includes(".rsc"));
      const rscText = await downloadRes.text();
      assert.ok(rscText.includes("name=br1"));

      const delRes = await fetch(`${base}/api/dashboard/snapshots/r1/${encodeURIComponent(testSnap.id)}`, {
        method: "DELETE",
        headers: { Authorization: "Bearer test-admin-token" },
      });
      assert.equal(delRes.status, 200);
      const delData = (await delRes.json()) as { ok: boolean };
      assert.equal(delData.ok, true);
    } finally {
      await gateway.close();
    }
  });

  it("enforces IP whitelist on Web Dashboard (/dashboard and /api/dashboard/*)", async () => {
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
      },
      manager
    );

    try {
      const addr = gateway.server.address();
      const port = addr && typeof addr === "object" ? addr.port : 3000;
      const base = `http://127.0.0.1:${port}`;

      // 1. Permitted client IP from subnet 192.168.200.0/24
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

      // 3. Blocked client IP: 203.0.113.195
      const blockedHtml = await fetch(`${base}/dashboard`, {
        headers: { "X-Forwarded-For": "203.0.113.195" },
      });
      assert.equal(blockedHtml.status, 403);
      const blockedText = await blockedHtml.text();
      assert.ok(blockedText.includes("403 Forbidden"));
      assert.ok(blockedText.includes("203.0.113.195"));

      // 4. Blocked client IP on API endpoint: returns JSON error
      const blockedApi = await fetch(`${base}/api/dashboard/overview`, {
        headers: {
          Authorization: "Bearer test-token",
          "X-Forwarded-For": "203.0.113.195",
        },
      });
      assert.equal(blockedApi.status, 403);
      const errJson = (await blockedApi.json()) as { error: string };
      assert.ok(errJson.error.includes("203.0.113.195"));

      // 5. Healthcheck /healthz remains open
      const healthzRes = await fetch(`${base}/healthz`, {
        headers: { "X-Forwarded-For": "203.0.113.195" },
      });
      assert.equal(healthzRes.status, 200);
    } finally {
      await gateway.close();
    }
  });
});
