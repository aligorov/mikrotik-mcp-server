import { Express, Request, RequestHandler, Response } from "express";
import { RouterManager } from "../clients/router-manager.js";
import { resolveApiPort, resolveRestPort } from "../config/schema.js";
import { runSecurityAudit } from "../tools/security-audit-tools.js";
import { buildFleetTopology } from "../tools/topology-tools.js";
import { SERVER_NAME, SERVER_VERSION } from "./mcp-factory.js";
import { createIpWhitelistMiddleware } from "./ip-filter.js";

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>MikroTik MCP Gateway — Fleet Dashboard</title>
<style>
  :root {
    --bg: #0b1020; --panel: #121a30; --panel2: #182341; --border: #263458;
    --text: #e6edf7; --muted: #93a4c4; --accent: #4ea1ff; --ok: #22c55e;
    --warn: #f59e0b; --crit: #ef4444; --mono: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; background: var(--panel); border-bottom: 1px solid var(--border); }
  header h1 { margin: 0; font-size: 18px; display: flex; align-items: center; gap: 10px; }
  .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: var(--panel2); border: 1px solid var(--border); color: var(--muted); font-family: var(--mono); }
  .pill.ok { color: #86efac; border-color: #166534; background: #052e16; }
  .pill.warn { color: #fde68a; border-color: #92400e; background: #451a03; }
  .pill.crit { color: #fca5a5; border-color: #991b1b; background: #450a0a; }
  .auth-bar { display: flex; gap: 8px; align-items: center; }
  input[type=password], input[type=text] { background: var(--bg); border: 1px solid var(--border); color: var(--text); padding: 7px 10px; border-radius: 6px; font-family: var(--mono); font-size: 12px; width: 260px; }
  button { background: var(--accent); color: #061224; border: none; padding: 7px 12px; border-radius: 6px; font-weight: 600; font-size: 12px; cursor: pointer; }
  button.secondary { background: var(--panel2); color: var(--text); border: 1px solid var(--border); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  nav { display: flex; gap: 6px; padding: 10px 20px; background: var(--panel); border-bottom: 1px solid var(--border); overflow-x: auto; }
  nav button { background: transparent; color: var(--muted); border: 1px solid transparent; padding: 6px 12px; }
  nav button.active { background: var(--panel2); color: var(--text); border-color: var(--border); }
  main { padding: 18px 20px; max-width: 1360px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .card h3 { margin: 0 0 8px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
  .meta { font-size: 12px; color: var(--muted); font-family: var(--mono); line-height: 1.5; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; background: var(--panel2); }
  pre { background: #070b16; border: 1px solid var(--border); padding: 12px; border-radius: 8px; overflow: auto; font-size: 12px; font-family: var(--mono); color: #cbd5e1; }
  .tab { display: none; }
  .tab.active { display: block; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 10px; flex-wrap: wrap; }
  #errBox { display: none; margin-bottom: 14px; padding: 10px 14px; border-radius: 8px; background: #450a0a; border: 1px solid #991b1b; color: #fecaca; font-size: 13px; }
  .topo-filter { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
  .topo-filter button { background: var(--panel2); color: var(--muted); border: 1px solid var(--border); padding: 5px 12px; font-size: 11px; }
  .topo-filter button.active { background: var(--accent); color: #061224; font-weight: 700; }
  #topoWrapper { width: 100%; overflow-x: auto; background: #070b16; border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; }
  svg.topo { display: block; min-height: 480px; }
</style>
</head>
<body>
<header>
  <h1>MikroTik MCP Gateway <span class="pill" id="verPill">v2</span> <span class="pill" id="scopePill">locked</span></h1>
  <div class="auth-bar">
    <input id="tokenInput" type="password" placeholder="MCP Bearer Token (admin or read-only)" />
    <button id="connectBtn">Connect</button>
    <button id="logoutBtn" class="secondary" style="display:none">Clear</button>
  </div>
</header>
<nav id="tabs">
  <button data-tab="overview" class="active">Fleet Overview</button>
  <button data-tab="audit">Security Audit</button>
  <button data-tab="topology">Topology Map</button>
  <button data-tab="snapshots">Config Snapshots</button>
  <button data-tab="incidents">Incidents</button>
  <button data-tab="logs">MCP Audit Log</button>
</nav>
<main>
  <div id="errBox"></div>

  <section id="tab-overview" class="tab active">
    <div class="toolbar">
      <div class="meta" id="overviewMeta">Enter your Bearer token above and click Connect.</div>
      <button class="secondary" id="refreshOverview">Refresh</button>
    </div>
    <div class="grid" id="routerGrid"></div>
  </section>

  <section id="tab-audit" class="tab">
    <div class="toolbar">
      <div class="meta" id="auditMeta">Run a live parallel security &amp; hardening audit across all routers.</div>
      <button id="runAuditBtn">Run Fleet Security Audit</button>
    </div>
    <div id="auditContainer"></div>
  </section>

  <section id="tab-topology" class="tab">
    <div class="toolbar">
      <div class="meta" id="topoMeta">Live L2 / L3 / VLAN / WAN / VPN network topology map.</div>
      <div style="display:flex;gap:8px">
        <button id="runTopoBtn">Refresh Topology</button>
        <button class="secondary" id="copyMermaidBtn">Copy Mermaid</button>
      </div>
    </div>
    <div class="topo-filter" id="topoFilters">
      <button class="active" data-filter="all">All Elements</button>
      <button data-filter="wan">WAN & VPN</button>
      <button data-filter="core">Router & Bridges</button>
      <button data-filter="devices">Switches, APs & Hosts</button>
      <button data-filter="containers">Containers</button>
    </div>
    <div id="topoWrapper">
      <svg class="topo" id="topoSvg" viewBox="0 0 1100 560"></svg>
    </div>
    <pre id="mermaidPre" style="margin-top:12px">Click "Refresh Topology" to build map...</pre>
  </section>

  <section id="tab-snapshots" class="tab">
    <div class="toolbar">
      <div class="meta" id="snapMeta">Stored local .rsc configuration snapshots (/app/data/snapshots).</div>
      <button class="secondary" id="refreshSnaps">Refresh</button>
    </div>
    <div class="card"><table id="snapTable"><thead><tr><th>Router</th><th>Snapshot ID</th><th>Created</th><th>Size</th><th>Version</th><th>SHA-256</th></tr></thead><tbody></tbody></table></div>
  </section>

  <section id="tab-incidents" class="tab">
    <div class="toolbar">
      <div class="meta" id="incMeta">Proactive watcher incident cards.</div>
      <div style="display:flex;gap:8px">
        <button id="sweepBtn">Run Health Sweep Now</button>
        <button class="secondary" id="refreshInc">Refresh</button>
      </div>
    </div>
    <div class="card"><table id="incTable"><thead><tr><th>Severity</th><th>Status</th><th>Router</th><th>Category</th><th>Title &amp; Details</th><th>Last Seen</th></tr></thead><tbody></tbody></table></div>
  </section>

  <section id="tab-logs" class="tab">
    <div class="toolbar">
      <div class="meta">Recent redacted MCP tool executions.</div>
      <button class="secondary" id="refreshLogs">Refresh</button>
    </div>
    <div class="card"><table id="logTable"><thead><tr><th>Time</th><th>Router</th><th>Tool</th><th>Action</th><th>Mutating</th><th>Status</th><th>ms</th></tr></thead><tbody></tbody></table></div>
  </section>
</main>
<script>
(function () {
  let token = sessionStorage.getItem("mcp_dash_token") || "";
  let lastMermaid = "";
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;" }[c]));

  function showError(msg) {
    const box = $("errBox");
    if (!msg) { box.style.display = "none"; return; }
    box.textContent = msg;
    box.style.display = "block";
  }

  async function api(path, method = "GET") {
    showError("");
    if (!token) throw new Error("Enter Bearer token and click Connect.");
    const res = await fetch(path, { method, headers: { Authorization: "Bearer " + token } });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error("HTTP " + res.status + ": " + txt.slice(0, 200));
    }
    return res.json();
  }

  async function loadOverview() {
    const data = await api("/api/dashboard/overview");
    $("verPill").textContent = "v" + data.version;
    $("scopePill").textContent = data.accessMode;
    $("scopePill").className = "pill " + (data.accessMode === "readonly" ? "warn" : "ok");
    $("overviewMeta").textContent = "Routers: " + data.routers.length + " | Open incidents: " + data.watcher.incidents.open + " | Stored snapshots: " + data.snapshotsCount;
    $("routerGrid").innerHTML = data.routers.map((r) =>
      '<div class="card"><h3><span>' + esc(r.id) + (r.isDefault ? ' <span class="pill ok">default</span>' : "") + '</span><span class="pill">' + esc(r.transportPreference) + '</span></h3>' +
      '<div class="meta">Host: ' + esc(r.host) + '<br/>REST: ' + (r.rest.enabled ? esc(r.rest.protocol + "://" + r.host + ":" + r.rest.port) : "off") +
      '<br/>API: ' + (r.api.enabled ? esc((r.api.tls ? "api-ssl" : "api") + ":" + r.api.port) : "off") +
      (r.tags.length ? '<br/>Tags: ' + esc(r.tags.join(", ")) : "") + '</div></div>'
    ).join("") || '<div class="card"><div class="meta">No routers configured yet.</div></div>';
  }

  async function loadAudit() {
    $("auditMeta").textContent = "Auditing fleet in parallel...";
    const data = await api("/api/dashboard/audit");
    $("auditMeta").textContent = "Audited " + data.routers_reachable + "/" + data.routers_total + " routers — Avg Score: " + data.average_score + "/100";
    let html = "";
    if (data.fleet_findings && data.fleet_findings.length) {
      html += '<div class="card" style="margin-bottom:14px"><h3>Fleet Findings</h3>' +
        data.fleet_findings.map((f) => '<div style="margin:6px 0"><span class="pill warn">' + esc(f.severity) + '</span> <strong>' + esc(f.title) + '</strong> — ' + esc(f.detail) + '</div>').join("") + '</div>';
    }
    html += data.routers.map((r) => {
      const cls = r.score >= 85 ? "ok" : r.score >= 60 ? "warn" : "crit";
      return '<div class="card" style="margin-bottom:14px"><h3><span>' + esc(r.router) + ' (' + esc(r.board || r.host) + ' ' + esc(r.version || "") + ')</span><span class="pill ' + cls + '">Score ' + r.score + '/100</span></h3>' +
        (r.findings.length ? '<table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>' +
          r.findings.map((f) => {
            const sc = (f.severity === "critical" || f.severity === "high") ? "crit" : (f.severity === "medium" ? "warn" : "");
            return '<tr><td><span class="pill ' + sc + '">' + esc(f.severity) + '</span></td><td>' + esc(f.category) + '</td><td><strong>' + esc(f.title) + '</strong><br/><span class="meta">' + esc(f.detail) + '</span></td><td class="meta">' + esc(f.remediation) + '</td></tr>';
          }).join("") + '</tbody></table>' : '<div class="meta">No findings — router passed all checks.</div>') + '</div>';
    }).join("");
    $("auditContainer").innerHTML = html;
  }

  let lastTopoData = null;
  let activeTopoFilter = "all";

  function renderTopologySvg(data, filter) {
    if (!data) return;
    lastTopoData = data;
    if (filter) activeTopoFilter = filter;
    const svg = $("topoSvg");
    const allNodes = data.nodes || [];
    const allEdges = data.edges || [];
    if (!allNodes.length) {
      svg.innerHTML = '<text x="480" y="200" fill="#93a4c4" font-size="14" text-anchor="middle">No topology nodes found</text>';
      return;
    }

    let nodes = allNodes;
    if (activeTopoFilter === "wan") {
      nodes = allNodes.filter((n) => n.group === "wan" || n.group === "router");
    } else if (activeTopoFilter === "core") {
      nodes = allNodes.filter((n) => n.group === "router" || n.group === "bridge" || n.group === "vlan");
    } else if (activeTopoFilter === "devices") {
      nodes = allNodes.filter((n) => n.group === "device" || n.group === "bridge" || n.group === "router");
    } else if (activeTopoFilter === "containers") {
      nodes = allNodes.filter((n) => n.group === "container" || n.group === "bridge");
    }

    const nodeIds = new Set(nodes.map((n) => n.id));
    const edges = allEdges.filter((e) => nodeIds.has(e.from) && nodeIds.has(e.to));

    const tiers = [0, 1, 2, 3, 4];
    const tierNodes = {};
    for (const t of tiers) tierNodes[t] = [];
    for (const n of nodes) {
      const t = typeof n.tier === "number" ? n.tier : (n.group === "wan" ? 0 : n.group === "router" ? 1 : n.group === "bridge" || n.group === "vlan" ? 2 : n.group === "container" ? 4 : 3);
      (tierNodes[t] || (tierNodes[t] = [])).push(n);
    }
    const activeTiers = tiers.filter((t) => tierNodes[t] && tierNodes[t].length > 0);
    const maxInTier = Math.max(1, ...activeTiers.map((t) => tierNodes[t].length));
    const cardW = 180, cardH = 50;
    const W = Math.max(1040, maxInTier * 210 + 60);
    const H = Math.max(380, (activeTiers.length + 1) * 120);
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);

    const pos = {};
    activeTiers.forEach((t, tIdx) => {
      const list = tierNodes[t];
      const y = 60 + tIdx * 115;
      const step = (W - 40) / Math.max(1, list.length);
      list.forEach((n, idx) => {
        const x = 20 + step * (idx + 0.5);
        pos[n.id] = { x, y };
      });
    });

    let parts = [];
    for (const e of edges) {
      const a = pos[e.from], b = pos[e.to];
      if (!a || !b) continue;
      const stroke = !e.healthy ? "#ef4444" : e.kind === "vrrp" ? "#f59e0b" : e.kind === "wireguard" ? "#38bdf8" : e.kind === "wan" ? "#06b6d4" : e.kind === "container" ? "#a855f7" : e.kind === "l2_neighbor" ? "#f59e0b" : "#10b981";
      const dash = e.healthy ? "" : ' stroke-dasharray="6,4"';
      const my = (a.y + b.y) / 2;
      parts.push('<path d="M ' + a.x + ' ' + (a.y + 25) + ' C ' + a.x + ' ' + my + ', ' + b.x + ' ' + my + ', ' + b.x + ' ' + (b.y - 25) + '" fill="none" stroke="' + stroke + '" stroke-width="2"' + dash + ' opacity="0.85"/>');
      if (e.label) {
        const mx = (a.x + b.x) / 2;
        const lw = Math.min(150, Math.max(32, e.label.length * 6.8 + 12));
        parts.push('<rect x="' + (mx - lw / 2) + '" y="' + (my - 9) + '" width="' + lw + '" height="18" rx="4" fill="#0b1020" stroke="#263458" stroke-width="1"/>');
        parts.push('<text x="' + mx + '" y="' + (my + 4) + '" fill="#cbd5e1" font-size="9" text-anchor="middle" font-family="monospace">' + esc(e.label.slice(0, 22)) + '</text>');
      }
    }

    const kindColors = {
      wan: { stroke: "#06b6d4", fill: "#082f49", badge: "WAN / ISP" },
      managed_router: { stroke: "#3b82f6", fill: "#172554", badge: "ROUTER" },
      bridge: { stroke: "#10b981", fill: "#064e3b", badge: "BRIDGE" },
      vlan: { stroke: "#34d399", fill: "#022c22", badge: "VLAN" },
      network_device: { stroke: "#f59e0b", fill: "#451a03", badge: "AP / SWITCH" },
      port: { stroke: "#94a3b8", fill: "#1e293b", badge: "HOST / PORT" },
      container: { stroke: "#a855f7", fill: "#3b0764", badge: "CONTAINER" },
      external_peer: { stroke: "#38bdf8", fill: "#0c4a6e", badge: "VPN PEER" }
    };

    for (const n of nodes) {
      const p = pos[n.id];
      if (!p) continue;
      const conf = kindColors[n.kind] || kindColors.network_device;
      const stroke = !n.reachable ? "#ef4444" : conf.stroke;
      const fill = !n.reachable ? "#450a0a" : conf.fill;
      parts.push('<rect x="' + (p.x - cardW / 2) + '" y="' + (p.y - cardH / 2) + '" width="' + cardW + '" height="' + cardH + '" rx="8" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.5"/>');
      parts.push('<rect x="' + (p.x + cardW / 2 - 58) + '" y="' + (p.y - cardH / 2 + 4) + '" width="54" height="13" rx="3" fill="#0b1020" stroke="' + stroke + '" stroke-width="0.8"/>');
      parts.push('<text x="' + (p.x + cardW / 2 - 31) + '" y="' + (p.y - cardH / 2 + 13) + '" fill="' + stroke + '" font-size="8" font-weight="700" text-anchor="middle" font-family="monospace">' + conf.badge + '</text>');
      parts.push('<text x="' + (p.x - cardW / 2 + 8) + '" y="' + (p.y - 4) + '" fill="#e6edf7" font-size="11" font-weight="600">' + esc((n.label || "").slice(0, 18)) + '</text>');
      const sub = n.detail || n.sub || n.board || n.host || "";
      parts.push('<text x="' + (p.x - cardW / 2 + 8) + '" y="' + (p.y + 14) + '" fill="#93a4c4" font-size="9" font-family="monospace">' + esc(sub.slice(0, 24)) + '</text>');
    }
    svg.innerHTML = parts.join("");
  }

  async function loadTopology() {
    $("topoMeta").textContent = "Building topology across fleet...";
    const data = await api("/api/dashboard/topology");
    lastMermaid = data.mermaid || "";
    $("topoMeta").textContent = "Nodes: " + data.nodes.length + " | Links: " + data.edges.length + " | Issues: " + data.issues.length;
    $("mermaidPre").textContent = lastMermaid + (data.issues.length ? "\\n\\n# Issues:\\n- " + data.issues.join("\\n- ") : "");
    renderTopologySvg(data);
  }

  async function loadSnapshots() {
    const data = await api("/api/dashboard/snapshots");
    $("snapMeta").textContent = "Storage: " + data.storageDir + " (" + data.snapshots.length + " snapshots)";
    $("snapTable").querySelector("tbody").innerHTML = data.snapshots.map((s) =>
      '<tr><td>' + esc(s.routerId) + '</td><td class="meta">' + esc(s.id) + '</td><td class="meta">' + esc(s.createdAt) + '</td><td class="meta">' + esc(s.bytes) + ' B</td><td class="meta">' + esc(s.routerVersion || "-") + '</td><td class="meta">' + esc((s.sha256 || "").slice(0, 12)) + '</td></tr>'
    ).join("") || '<tr><td colspan="6" class="meta">No snapshots captured yet.</td></tr>';
  }

  async function loadIncidents() {
    const data = await api("/api/dashboard/incidents");
    $("incMeta").textContent = "Watcher: " + (data.status.running ? "running (" + data.status.interval_sec + "s)" : "idle (on-demand)") + " | Open: " + data.status.incidents.open;
    $("incTable").querySelector("tbody").innerHTML = data.incidents.map((i) => {
      const sc = i.severity === "critical" ? "crit" : i.severity === "warning" ? "warn" : "ok";
      return '<tr><td><span class="pill ' + sc + '">' + esc(i.severity) + '</span></td><td><span class="pill">' + esc(i.status) + '</span></td><td>' + esc(i.router) + '</td><td>' + esc(i.category) + '</td><td><strong>' + esc(i.title) + '</strong><br/><span class="meta">' + esc(i.details) + '</span></td><td class="meta">' + esc(i.lastSeen) + '</td></tr>';
    }).join("") || '<tr><td colspan="6" class="meta">No incidents recorded.</td></tr>';
  }

  async function loadLogs() {
    const data = await api("/api/dashboard/audit-log");
    $("logTable").querySelector("tbody").innerHTML = data.entries.map((e) =>
      '<tr><td class="meta">' + esc(e.ts) + '</td><td>' + esc(e.router || "-") + '</td><td class="meta">' + esc(e.tool) + '</td><td class="meta">' + esc(e.action) + '</td><td>' + (e.mutating ? '<span class="pill warn">write</span>' : '<span class="pill">read</span>') + '</td><td><span class="pill ' + (e.status === "ok" ? "ok" : "crit") + '">' + esc(e.status) + '</span></td><td class="meta">' + esc(e.durationMs) + '</td></tr>'
    ).join("") || '<tr><td colspan="7" class="meta">No audit entries yet.</td></tr>';
  }

  async function connect() {
    const val = $("tokenInput").value.trim();
    if (val) {
      token = val;
      sessionStorage.setItem("mcp_dash_token", token);
    }
    try {
      await loadOverview();
      $("logoutBtn").style.display = "inline-block";
    } catch (e) { showError(e.message); }
  }

  $("connectBtn").onclick = connect;
  $("logoutBtn").onclick = () => {
    token = "";
    sessionStorage.removeItem("mcp_dash_token");
    $("tokenInput").value = "";
    $("scopePill").textContent = "locked";
    $("scopePill").className = "pill";
    $("logoutBtn").style.display = "none";
  };
  $("refreshOverview").onclick = () => loadOverview().catch((e) => showError(e.message));
  $("runAuditBtn").onclick = () => loadAudit().catch((e) => showError(e.message));
  $("runTopoBtn").onclick = () => loadTopology().catch((e) => showError(e.message));
  $("copyMermaidBtn").onclick = () => { if (lastMermaid && navigator.clipboard) navigator.clipboard.writeText(lastMermaid); };
  document.querySelectorAll("#topoFilters button").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll("#topoFilters button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderTopologySvg(lastTopoData, btn.dataset.filter);
    };
  });
  $("refreshSnaps").onclick = () => loadSnapshots().catch((e) => showError(e.message));
  $("refreshInc").onclick = () => loadIncidents().catch((e) => showError(e.message));
  $("sweepBtn").onclick = () => api("/api/dashboard/incidents/sweep", "POST").then(loadIncidents).catch((e) => showError(e.message));
  $("refreshLogs").onclick = () => loadLogs().catch((e) => showError(e.message));

  document.querySelectorAll("#tabs button").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll("#tabs button").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      $("tab-" + tab).classList.add("active");
      if (!token) return;
      if (tab === "overview") loadOverview().catch((e) => showError(e.message));
      if (tab === "snapshots") loadSnapshots().catch((e) => showError(e.message));
      if (tab === "incidents") loadIncidents().catch((e) => showError(e.message));
      if (tab === "logs") loadLogs().catch((e) => showError(e.message));
    };
  });

  if (token) {
    $("tokenInput").value = token;
    connect();
  }
})();
</script>
</body>
</html>`;

export function mountDashboardRoutes(
  app: Express,
  manager: RouterManager,
  authMiddlewares: RequestHandler[],
  globalReadOnly: boolean,
  allowedIps: string[] = []
): void {
  const ipCheck = createIpWhitelistMiddleware(allowedIps, {
    contextName: "Web Dashboard",
    envVarName: "MCP_DASHBOARD_ALLOWED_IPS",
  });

  app.get("/dashboard", ipCheck, (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'"
    );
    res.status(200).send(DASHBOARD_HTML);
  });

  app.get("/api/dashboard/overview", ipCheck, ...authMiddlewares, (req: Request, res: Response) => {
    const scopes = req.auth?.scopes ?? [];
    const accessMode =
      globalReadOnly || (!scopes.includes("mikrotik:admin") && scopes.includes("mikrotik:read"))
        ? "readonly"
        : "admin";
    const defaultId = manager.registry.getDefaultRouterId() ?? null;
    const routers = manager.registry.list().map((p) => ({
      id: p.id,
      isDefault: p.id === defaultId,
      host: p.host,
      description: p.description,
      tags: p.tags,
      transportPreference: p.transportPreference,
      rest: {
        enabled: p.rest.enabled,
        protocol: p.rest.protocol,
        port: resolveRestPort(p.rest),
      },
      api: {
        enabled: p.api.enabled,
        tls: p.api.tls,
        port: resolveApiPort(p.api),
      },
    }));

    res.status(200).json({
      service: SERVER_NAME,
      version: SERVER_VERSION,
      accessMode,
      defaultRouter: defaultId,
      routers,
      watcher: manager.fleetWatcher.getStatus(),
      snapshotsCount: manager.snapshotStore.listSnapshots().length,
    });
  });

  app.get("/api/dashboard/audit", ipCheck, ...authMiddlewares, async (_req: Request, res: Response) => {
    try {
      const ids = manager.registry.list().map((p) => p.id);
      const report = await runSecurityAudit(manager, { routerIds: ids });
      res.status(200).json(report);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.get("/api/dashboard/topology", ipCheck, ...authMiddlewares, async (_req: Request, res: Response) => {
    try {
      const report = await buildFleetTopology(manager);
      res.status(200).json(report);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.get("/api/dashboard/snapshots", ipCheck, ...authMiddlewares, (_req: Request, res: Response) => {
    res.status(200).json({
      storageDir: manager.snapshotStore.baseDir,
      snapshots: manager.snapshotStore.listSnapshots(),
    });
  });

  app.get("/api/dashboard/incidents", ipCheck, ...authMiddlewares, (_req: Request, res: Response) => {
    res.status(200).json({
      status: manager.fleetWatcher.getStatus(),
      incidents: manager.fleetWatcher.listIncidents({ status: "all" }),
    });
  });

  app.post("/api/dashboard/incidents/sweep", ipCheck, ...authMiddlewares, async (_req: Request, res: Response) => {
    try {
      const summary = await manager.fleetWatcher.runCheckNow();
      res.status(200).json(summary);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.get("/api/dashboard/audit-log", ipCheck, ...authMiddlewares, (_req: Request, res: Response) => {
    const entries = manager.auditLogger.query({ tail: true }).slice(0, 100);
    res.status(200).json({ entries });
  });
}
