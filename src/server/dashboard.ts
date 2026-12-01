import { Express, Request, RequestHandler, Response } from "express";
import { RouterManager } from "../clients/router-manager.js";
import { resolveApiPort, resolveRestPort } from "../config/schema.js";
import { runSecurityAudit } from "../tools/security-audit-tools.js";
import { buildFleetTopology } from "../tools/topology-tools.js";
import { exportFullRouterConfig } from "../tools/generic-tools.js";
import { computeUnifiedDiff } from "../snapshots/snapshot-store.js";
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
  input[type=password], input[type=text], select { background: var(--bg); border: 1px solid var(--border); color: var(--text); padding: 7px 10px; border-radius: 6px; font-family: var(--mono); font-size: 12px; }
  input[type=password], input[type=text] { width: 260px; }
  button { background: var(--accent); color: #061224; border: none; padding: 7px 12px; border-radius: 6px; font-weight: 600; font-size: 12px; cursor: pointer; transition: opacity 0.15s; }
  button:hover { opacity: 0.9; }
  button.secondary { background: var(--panel2); color: var(--text); border: 1px solid var(--border); }
  button.secondary:hover { background: var(--border); }
  button.crit { background: #991b1b; color: #fecaca; }
  button.ok { background: #166534; color: #bbf7d0; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  nav { display: flex; gap: 6px; padding: 10px 20px; background: var(--panel); border-bottom: 1px solid var(--border); overflow-x: auto; }
  nav button { background: transparent; color: var(--muted); border: 1px solid transparent; padding: 6px 12px; }
  nav button.active { background: var(--panel2); color: var(--text); border-color: var(--border); }
  main { padding: 18px 20px; max-width: 1400px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .card h3 { margin: 0 0 8px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
  .meta { font-size: 12px; color: var(--muted); font-family: var(--mono); line-height: 1.5; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; background: var(--panel2); }
  pre { background: #070b16; border: 1px solid var(--border); padding: 12px; border-radius: 8px; overflow: auto; font-size: 12px; font-family: var(--mono); color: #cbd5e1; }
  .tab { display: none; }
  .tab.active { display: block; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 10px; flex-wrap: wrap; }
  #errBox { display: none; margin-bottom: 14px; padding: 10px 14px; border-radius: 8px; background: #450a0a; border: 1px solid #991b1b; color: #fecaca; font-size: 13px; }
  #okBox { display: none; margin-bottom: 14px; padding: 10px 14px; border-radius: 8px; background: #052e16; border: 1px solid #166534; color: #bbf7d0; font-size: 13px; }
  
  /* Topology Map & Canvas Controls */
  .topo-filter { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
  .topo-filter button { background: var(--panel2); color: var(--muted); border: 1px solid var(--border); padding: 5px 12px; font-size: 11px; }
  .topo-filter button.active { background: var(--accent); color: #061224; font-weight: 700; }
  #topoWrapper {
    width: 100%;
    height: 560px;
    background: #070b16;
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 12px;
    position: relative;
    overflow: hidden;
    cursor: grab;
    user-select: none;
  }
  #topoWrapper:active { cursor: grabbing; }
  #topoWrapper.fullscreen {
    position: fixed;
    inset: 0;
    width: 100vw;
    height: 100vh;
    z-index: 999;
    border-radius: 0;
    margin: 0;
  }
  .topo-controls {
    position: absolute;
    top: 12px;
    right: 12px;
    display: flex;
    gap: 6px;
    background: rgba(18, 26, 48, 0.88);
    backdrop-filter: blur(8px);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px;
    z-index: 20;
    box-shadow: 0 4px 14px rgba(0,0,0,0.4);
  }
  .topo-controls button {
    background: var(--panel2);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 5px 9px;
    font-size: 11px;
    border-radius: 5px;
    cursor: pointer;
    line-height: 1;
  }
  .topo-controls button:hover { background: var(--border); color: #fff; }
  .topo-zoom-badge {
    font-size: 11px;
    font-family: var(--mono);
    color: var(--muted);
    display: flex;
    align-items: center;
    padding: 0 6px;
  }
  svg.topo {
    width: 100%;
    height: 100%;
    display: block;
  }
  .node-card { cursor: pointer; transition: transform 0.1s; }
  .node-card:hover { filter: brightness(1.15); }

  /* Modal Overlay */
  .modal-overlay {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(4, 8, 18, 0.82);
    backdrop-filter: blur(5px);
    z-index: 1000;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }
  .modal-overlay.active { display: flex; }
  .modal-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    width: 95%;
    max-width: 1100px;
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 50px rgba(0,0,0,0.65);
    overflow: hidden;
  }
  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 18px;
    background: var(--panel2);
    border-bottom: 1px solid var(--border);
  }
  .modal-header h3 { margin: 0; font-size: 15px; display: flex; align-items: center; gap: 8px; }
  .modal-body {
    padding: 16px 18px;
    overflow-y: auto;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .diff-line { font-family: var(--mono); font-size: 11.5px; line-height: 1.5; white-space: pre-wrap; padding: 2px 6px; }
  .diff-add { background: #052e16; color: #86efac; }
  .diff-del { background: #450a0a; color: #fca5a5; }
  .diff-hunk { color: #38bdf8; font-weight: bold; background: #0c4a6e22; border-top: 1px solid #1e3a8a; border-bottom: 1px solid #1e3a8a; }
  .diff-normal { color: #94a3b8; }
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
  <div id="okBox"></div>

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
      <div class="meta" id="topoMeta">Live L2 / L3 / VLAN / WAN / VPN network topology map. Drag canvas to pan, mouse-wheel to zoom.</div>
      <div style="display:flex;gap:8px">
        <button id="runTopoBtn">Refresh Topology</button>
        <button class="secondary" id="copyMermaidBtn">Copy Mermaid</button>
      </div>
    </div>
    <div class="topo-filter" id="topoFilters">
      <button class="active" data-filter="all">All Elements</button>
      <button data-filter="wan">WAN &amp; VPN</button>
      <button data-filter="core">Router &amp; Bridges</button>
      <button data-filter="devices">Switches, APs &amp; Hosts</button>
      <button data-filter="containers">Containers</button>
    </div>
    <div id="topoWrapper">
      <div class="topo-controls">
        <button id="topoZoomIn" title="Zoom In (+)">➕</button>
        <button id="topoZoomOut" title="Zoom Out (-)">➖</button>
        <button id="topoZoomReset" title="Reset Zoom (100%)">100%</button>
        <button id="topoFit" title="Fit to Screen">⛶ Fit</button>
        <button id="topoToggleTraffic" title="Toggle Bandwidth &amp; SNMP Stats">📊 Stats: ON</button>
        <button id="topoFullscreen" title="Toggle Fullscreen">🖵 Fullscreen</button>
        <span class="topo-zoom-badge" id="zoomBadge">100%</span>
      </div>
      <svg class="topo" id="topoSvg">
        <g id="topoScene"></g>
      </svg>
    </div>
    <pre id="mermaidPre" style="margin-top:12px">Click "Refresh Topology" to build map...</pre>
  </section>

  <section id="tab-snapshots" class="tab">
    <div class="toolbar">
      <div class="meta" id="snapMeta">Stored local .rsc configuration snapshots (/app/data/snapshots).</div>
      <div style="display:flex;gap:8px">
        <button id="takeSnapshotBtn" class="ok">📸 Take Snapshot Now</button>
        <button class="secondary" id="refreshSnaps">Refresh</button>
      </div>
    </div>
    <div class="card">
      <table id="snapTable">
        <thead>
          <tr>
            <th>Router</th>
            <th>Snapshot ID &amp; Label</th>
            <th>Created</th>
            <th>Size</th>
            <th>RouterOS</th>
            <th>SHA-256</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody></tbody>
      </table>
    </div>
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

<!-- Universal Modal Overlay -->
<div id="modalOverlay" class="modal-overlay">
  <div class="modal-box">
    <div class="modal-header">
      <h3 id="modalTitle">Modal</h3>
      <div style="display:flex;gap:8px;align-items:center">
        <button id="modalActionBtn" class="secondary" style="display:none">Action</button>
        <button id="modalCloseBtn" class="secondary" style="font-size:14px;padding:3px 9px">✕</button>
      </div>
    </div>
    <div class="modal-body" id="modalBody"></div>
  </div>
</div>

<script>
(function () {
  let token = sessionStorage.getItem("mcp_dash_token") || "";
  let lastMermaid = "";
  let lastTopoData = null;
  let activeTopoFilter = "all";
  let showStats = true;
  let overviewRouters = [];

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;" }[c]));

  function formatBytes(bytes) {
    const n = Number(bytes);
    if (!n || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / Math.pow(1024, i)).toFixed(1) + " " + units[i];
  }

  function showError(msg) {
    const box = $("errBox");
    if (!msg) { box.style.display = "none"; return; }
    box.textContent = msg;
    box.style.display = "block";
    setTimeout(() => { box.scrollIntoView({ behavior: "smooth", block: "nearest" }); }, 50);
  }

  function showOk(msg) {
    const box = $("okBox");
    if (!msg) { box.style.display = "none"; return; }
    box.textContent = msg;
    box.style.display = "block";
    setTimeout(() => { box.style.display = "none"; }, 5000);
  }

  function openModal(title, bodyHtml, actionBtnConfig) {
    $("modalTitle").innerHTML = title;
    $("modalBody").innerHTML = bodyHtml;
    const actionBtn = $("modalActionBtn");
    if (actionBtnConfig) {
      actionBtn.style.display = "inline-block";
      actionBtn.textContent = actionBtnConfig.text;
      actionBtn.className = actionBtnConfig.className || "secondary";
      actionBtn.onclick = actionBtnConfig.onClick;
    } else {
      actionBtn.style.display = "none";
    }
    $("modalOverlay").classList.add("active");
  }

  function closeModal() {
    $("modalOverlay").classList.remove("active");
    $("modalBody").innerHTML = "";
  }
  $("modalCloseBtn").onclick = closeModal;
  $("modalOverlay").onclick = (e) => { if (e.target === $("modalOverlay")) closeModal(); };

  async function api(path, method = "GET", body = null) {
    showError("");
    if (!token) throw new Error("Enter Bearer token and click Connect.");
    const opts = { method, headers: { Authorization: "Bearer " + token } };
    if (body) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    if (!res.ok) {
      const txt = await res.text();
      throw new Error("HTTP " + res.status + ": " + txt.slice(0, 300));
    }
    return res.json();
  }

  // --- Topology Pan & Zoom Engine ---
  let panX = 40, panY = 30, zoom = 1.0;
  let isDragging = false, dragStartX = 0, dragStartY = 0;

  function updateTransform() {
    const scene = $("topoScene");
    if (scene) {
      scene.setAttribute("transform", "translate(" + panX + ", " + panY + ") scale(" + zoom + ")");
    }
    $("zoomBadge").textContent = Math.round(zoom * 100) + "%";
  }

  const wrapper = $("topoWrapper");
  wrapper.addEventListener("mousedown", (e) => {
    if (e.target.closest(".topo-controls") || e.target.closest(".node-card")) return;
    isDragging = true;
    dragStartX = e.clientX - panX;
    dragStartY = e.clientY - panY;
  });
  window.addEventListener("mousemove", (e) => {
    if (!isDragging) return;
    panX = e.clientX - dragStartX;
    panY = e.clientY - dragStartY;
    updateTransform();
  });
  window.addEventListener("mouseup", () => { isDragging = false; });
  wrapper.addEventListener("wheel", (e) => {
    e.preventDefault();
    const rect = wrapper.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.15 : 0.87;
    const newZoom = Math.max(0.15, Math.min(4.0, zoom * factor));
    panX = mouseX - (mouseX - panX) * (newZoom / zoom);
    panY = mouseY - (mouseY - panY) * (newZoom / zoom);
    zoom = newZoom;
    updateTransform();
  }, { passive: false });

  $("topoZoomIn").onclick = () => { zoom = Math.min(4.0, zoom * 1.25); updateTransform(); };
  $("topoZoomOut").onclick = () => { zoom = Math.max(0.15, zoom * 0.8); updateTransform(); };
  $("topoZoomReset").onclick = () => { zoom = 1.0; panX = 40; panY = 30; updateTransform(); };
  $("topoFit").onclick = () => { fitTopology(); };
  $("topoToggleTraffic").onclick = () => {
    showStats = !showStats;
    $("topoToggleTraffic").textContent = "📊 Stats: " + (showStats ? "ON" : "OFF");
    renderTopologySvg(lastTopoData, activeTopoFilter);
  };
  $("topoFullscreen").onclick = () => {
    wrapper.classList.toggle("fullscreen");
    const isFs = wrapper.classList.contains("fullscreen");
    $("topoFullscreen").textContent = isFs ? "✕ Exit" : "🖵 Fullscreen";
    setTimeout(fitTopology, 50);
  };

  function fitTopology() {
    if (!lastTopoData || !lastTopoData.nodes || !lastTopoData.nodes.length) return;
    const scene = $("topoScene");
    try {
      const bbox = scene.getBBox();
      if (bbox.width > 0 && bbox.height > 0) {
        const wrapW = wrapper.clientWidth - 40;
        const wrapH = wrapper.clientHeight - 40;
        zoom = Math.max(0.2, Math.min(1.8, Math.min(wrapW / bbox.width, wrapH / bbox.height)));
        panX = (wrapper.clientWidth - bbox.width * zoom) / 2 - bbox.x * zoom;
        panY = (wrapper.clientHeight - bbox.height * zoom) / 2 - bbox.y * zoom;
        updateTransform();
      }
    } catch {
      zoom = 1.0; panX = 40; panY = 30; updateTransform();
    }
  }

  function renderTopologySvg(data, filter) {
    if (!data) return;
    lastTopoData = data;
    if (filter) activeTopoFilter = filter;
    const scene = $("topoScene");
    const allNodes = data.nodes || [];
    const allEdges = data.edges || [];
    if (!allNodes.length) {
      scene.innerHTML = '<text x="300" y="150" fill="#93a4c4" font-size="14" text-anchor="middle">No topology nodes found</text>';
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
    const cardW = 230, cardH = 56;
    const W = Math.max(1100, maxInTier * 270 + 80);

    const pos = {};
    activeTiers.forEach((t, tIdx) => {
      const list = tierNodes[t];
      const y = 60 + tIdx * 140;
      const step = (W - 80) / Math.max(1, list.length);
      list.forEach((n, idx) => {
        const x = 50 + step * (idx + 0.5);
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
      parts.push('<path d="M ' + a.x + ' ' + (a.y + cardH / 2) + ' C ' + a.x + ' ' + my + ', ' + b.x + ' ' + my + ', ' + b.x + ' ' + (b.y - cardH / 2) + '" fill="none" stroke="' + stroke + '" stroke-width="2"' + dash + ' opacity="0.85"/>');
      if (e.label) {
        const mx = (a.x + b.x) / 2;
        let lbl = e.label;
        if (!showStats && e.traffic) {
          lbl = lbl.replace(/\\s*\\([0-9.]+ [KMGT]?B[^)]*\\)/i, "");
        }
        const lw = Math.min(220, Math.max(36, lbl.length * 6.5 + 16));
        parts.push('<rect x="' + (mx - lw / 2) + '" y="' + (my - 10) + '" width="' + lw + '" height="20" rx="4" fill="#0b1020" stroke="#263458" stroke-width="1"/>');
        parts.push('<text x="' + mx + '" y="' + (my + 4) + '" fill="#cbd5e1" font-size="9" text-anchor="middle" font-family="monospace">' + esc(lbl.slice(0, 32)) + '</text>');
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
      const badgeText = n.snmp && n.snmp.enabled ? "SNMP ACTIVE" : conf.badge;

      parts.push('<g class="node-card" data-node-id="' + esc(n.id) + '">');
      parts.push('<rect x="' + (p.x - cardW / 2) + '" y="' + (p.y - cardH / 2) + '" width="' + cardW + '" height="' + cardH + '" rx="8" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.5"/>');
      
      const bW = Math.min(85, Math.max(54, badgeText.length * 6 + 10));
      parts.push('<rect x="' + (p.x + cardW / 2 - bW - 4) + '" y="' + (p.y - cardH / 2 + 4) + '" width="' + bW + '" height="14" rx="3" fill="#0b1020" stroke="' + stroke + '" stroke-width="0.8"/>');
      parts.push('<text x="' + (p.x + cardW / 2 - bW / 2 - 4) + '" y="' + (p.y - cardH / 2 + 14) + '" fill="' + stroke + '" font-size="8" font-weight="700" text-anchor="middle" font-family="monospace">' + badgeText + '</text>');
      
      parts.push('<text x="' + (p.x - cardW / 2 + 10) + '" y="' + (p.y - 6) + '" fill="#e6edf7" font-size="11.5" font-weight="600">' + esc((n.label || "").slice(0, 24)) + '</text>');
      const sub = n.detail || n.sub || n.board || n.host || "";
      parts.push('<text x="' + (p.x - cardW / 2 + 10) + '" y="' + (p.y + 14) + '" fill="#93a4c4" font-size="9.5" font-family="monospace">' + esc(sub.slice(0, 30)) + '</text>');
      parts.push('</g>');
    }

    scene.innerHTML = parts.join("");
    updateTransform();

    // Attach click inspection to nodes
    scene.querySelectorAll(".node-card").forEach((elem) => {
      elem.onclick = (e) => {
        e.stopPropagation();
        const nid = elem.getAttribute("data-node-id");
        const node = allNodes.find((n) => n.id === nid);
        if (node) showNodeDetailModal(node);
      };
    });
  }

  function showNodeDetailModal(node) {
    const rows = [
      ["Node ID", esc(node.id)],
      ["Label", esc(node.label)],
      ["Kind", '<span class="pill">' + esc(node.kind) + '</span>'],
      ["Group", esc(node.group || "-")],
      ["Status", node.reachable ? '<span class="pill ok">Online / Reachable</span>' : '<span class="pill crit">Offline / Unreachable</span>'],
      ["Host / IP", esc(node.host || "-")],
      ["Board / Hardware", esc(node.board || "-")],
      ["RouterOS Version", esc(node.version || "-")],
      ["Subnets", (node.subnets && node.subnets.length) ? esc(node.subnets.join(", ")) : "-"],
      ["Details", esc(node.detail || "-")],
    ];
    if (node.snmp) {
      rows.push(["SNMP Status", node.snmp.enabled ? '<span class="pill ok">Enabled</span>' : '<span class="pill warn">Disabled</span>']);
      if (node.snmp.communityConfigured) rows.push(["SNMP Community", '<span class="meta">Configured (redacted)</span>']);
      if (node.snmp.version) rows.push(["SNMP Trap Version", esc(node.snmp.version)]);
      if (node.snmp.engineId) rows.push(["SNMP Engine ID", esc(node.snmp.engineId)]);
    }
    if (node.traffic) {
      rows.push(["Traffic Volume", esc(node.traffic.rxFormatted + " Rx / " + node.traffic.txFormatted + " Tx")]);
    }
    const html = '<table><tbody>' + rows.map(([k, v]) => '<tr><th style="width:180px">' + k + '</th><td>' + v + '</td></tr>').join("") + '</tbody></table>';
    openModal("Node Details: " + esc(node.label), html);
  }

  // --- Snapshot Actions ---
  window.viewSnapshot = async function (routerId, snapshotId) {
    try {
      openModal("Loading Snapshot...", '<div class="meta">Fetching snapshot data...</div>');
      const res = await api("/api/dashboard/snapshots/" + encodeURIComponent(routerId) + "/" + encodeURIComponent(snapshotId) + "/view");
      const rsc = res.rsc || "";
      const lines = rsc.split("\\n");
      const html = '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px">' +
        '<input type="text" id="rscSearch" placeholder="Filter configuration lines..." style="flex:1" />' +
        '<span class="meta" id="lineCount">' + lines.length + ' lines (' + formatBytes(res.meta.bytes) + ')</span>' +
        '</div>' +
        '<pre id="rscPre" style="max-height:65vh;overflow:auto;margin:0;font-size:11px;line-height:1.4">' +
        lines.map((l, idx) => '<span style="color:#64748b;display:inline-block;width:40px;user-select:none">' + (idx + 1) + '</span> ' + esc(l)).join("\\n") +
        '</pre>';
      openModal("Snapshot: " + esc(snapshotId) + " (" + esc(routerId) + ")", html, {
        text: "📋 Copy RSC",
        onClick: () => {
          navigator.clipboard.writeText(rsc);
          showOk("Copied snapshot configuration to clipboard!");
        }
      });
      $("rscSearch").oninput = (e) => {
        const q = e.target.value.toLowerCase();
        const filtered = lines.map((l, idx) => ({ l, idx: idx + 1 })).filter((x) => !q || x.l.toLowerCase().includes(q));
        $("lineCount").textContent = filtered.length + "/" + lines.length + " lines";
        $("rscPre").innerHTML = filtered.slice(0, 2000).map((x) =>
          '<span style="color:#64748b;display:inline-block;width:40px;user-select:none">' + x.idx + '</span> ' + esc(x.l)
        ).join("\\n");
      };
    } catch (err) { showError(err.message); }
  };

  window.diffSnapshot = async function (routerId, snapshotId) {
    try {
      openModal("Computing Diff...", '<div class="meta">Exporting live configuration from router and computing unified diff...</div>');
      const res = await api("/api/dashboard/snapshots/" + encodeURIComponent(routerId) + "/" + encodeURIComponent(snapshotId) + "/diff?to=live");
      let bodyHtml = "";
      if (res.identical) {
        bodyHtml = '<div class="card" style="background:#052e16;border-color:#166534;color:#86efac;padding:16px;text-align:center"><strong>✓ Identical Configurations</strong><br/><span class="meta">The stored snapshot matches the live router configuration exactly (0 differences).</span></div>';
      } else {
        const diffLines = (res.unifiedDiff || "").split("\\n");
        bodyHtml = '<div style="margin-bottom:8px;display:flex;gap:10px;align-items:center">' +
          '<span class="pill ok">+' + res.addedLines + ' added</span>' +
          '<span class="pill crit">-' + res.removedLines + ' removed</span>' +
          '<span class="pill">' + res.hunkCount + ' hunk(s)</span>' +
          '<span class="meta">Comparing snapshot vs Live ' + esc(routerId) + '</span>' +
          '</div>' +
          '<div style="background:#070b16;border:1px solid var(--border);border-radius:8px;max-height:65vh;overflow:auto;padding:8px">' +
          diffLines.map((line) => {
            if (line.startsWith("+")) return '<div class="diff-line diff-add">' + esc(line) + '</div>';
            if (line.startsWith("-")) return '<div class="diff-line diff-del">' + esc(line) + '</div>';
            if (line.startsWith("@@")) return '<div class="diff-line diff-hunk">' + esc(line) + '</div>';
            return '<div class="diff-line diff-normal">' + esc(line) + '</div>';
          }).join("") +
          '</div>';
      }
      openModal("Config Diff: " + esc(snapshotId) + " vs Live", bodyHtml, {
        text: "📋 Copy Diff",
        onClick: () => {
          navigator.clipboard.writeText(res.unifiedDiff || "");
          showOk("Diff copied to clipboard!");
        }
      });
    } catch (err) { showError(err.message); }
  };

  window.downloadSnapshot = async function (routerId, snapshotId) {
    try {
      const res = await fetch("/api/dashboard/snapshots/" + encodeURIComponent(routerId) + "/" + encodeURIComponent(snapshotId) + "/download", {
        headers: { Authorization: "Bearer " + token }
      });
      if (!res.ok) throw new Error("HTTP " + res.status + ": Failed to download snapshot");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = snapshotId + ".rsc";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showOk("Downloaded " + snapshotId + ".rsc");
    } catch (err) { showError(err.message); }
  };

  window.deleteSnapshot = async function (routerId, snapshotId) {
    if (!confirm("Are you sure you want to permanently delete snapshot '" + snapshotId + "'?")) return;
    try {
      await api("/api/dashboard/snapshots/" + encodeURIComponent(routerId) + "/" + encodeURIComponent(snapshotId), "DELETE");
      showOk("Deleted snapshot " + snapshotId);
      loadSnapshots();
    } catch (err) { showError(err.message); }
  };

  $("takeSnapshotBtn").onclick = () => {
    const routerOpts = overviewRouters.map((r) => '<option value="' + esc(r.id) + '">' + esc(r.id) + ' (' + esc(r.host) + ')' + '</option>').join("");
    const html = '<div style="display:flex;flex-direction:column;gap:12px">' +
      '<div><label class="meta" style="display:block;margin-bottom:4px">Target Router:</label>' +
      '<select id="newSnapRouter" style="width:100%">' + (routerOpts || '<option value="local-router">local-router</option>') + '</select></div>' +
      '<div><label class="meta" style="display:block;margin-bottom:4px">Snapshot Label / Tag (optional):</label>' +
      '<input type="text" id="newSnapLabel" placeholder="e.g. pre-firewall-change, stable-state" style="width:100%" /></div>' +
      '<div><label style="font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer">' +
      '<input type="checkbox" id="newSnapSensitive" /> Include sensitive secrets (passwords/keys)</label></div>' +
      '</div>';
    openModal("📸 Capture New Router Configuration Snapshot", html, {
      text: "Capture Snapshot Now",
      className: "ok",
      onClick: async () => {
        const rid = $("newSnapRouter").value;
        const lbl = $("newSnapLabel").value.trim();
        const sens = $("newSnapSensitive").checked;
        $("modalActionBtn").disabled = true;
        $("modalActionBtn").textContent = "Capturing...";
        try {
          const res = await api("/api/dashboard/snapshots/capture", "POST", { routerId: rid, label: lbl, showSensitive: sens });
          closeModal();
          showOk("Captured snapshot " + res.snapshot.id + " (" + formatBytes(res.snapshot.bytes) + ")");
          loadSnapshots();
        } catch (err) {
          showError(err.message);
          $("modalActionBtn").disabled = false;
          $("modalActionBtn").textContent = "Capture Snapshot Now";
        }
      }
    });
  };

  // --- Tab Loaders ---
  async function loadOverview() {
    const data = await api("/api/dashboard/overview");
    overviewRouters = data.routers || [];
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

  async function loadTopology() {
    $("topoMeta").textContent = "Building topology across fleet...";
    const data = await api("/api/dashboard/topology");
    lastMermaid = data.mermaid || "";
    $("topoMeta").textContent = "Nodes: " + data.nodes.length + " | Links: " + data.edges.length + " | Issues: " + data.issues.length;
    $("mermaidPre").textContent = lastMermaid + (data.issues.length ? "\\n\\n# Issues:\\n- " + data.issues.join("\\n- ") : "");
    renderTopologySvg(data);
    setTimeout(fitTopology, 50);
  }

  async function loadSnapshots() {
    const data = await api("/api/dashboard/snapshots");
    $("snapMeta").textContent = "Storage: " + data.storageDir + " (" + data.snapshots.length + " snapshots)";
    $("snapTable").querySelector("tbody").innerHTML = data.snapshots.map((s) =>
      '<tr>' +
        '<td><strong>' + esc(s.routerId) + '</strong></td>' +
        '<td><strong>' + esc(s.label || s.id) + '</strong><br/><span class="meta">' + esc(s.id) + '</span></td>' +
        '<td class="meta">' + esc(s.createdAt) + '</td>' +
        '<td class="meta">' + esc(formatBytes(s.bytes)) + '</td>' +
        '<td class="meta">' + esc(s.routerVersion || "-") + '</td>' +
        '<td class="meta">' + esc((s.sha256 || "").slice(0, 12)) + '</td>' +
        '<td><div style="display:flex;gap:6px">' +
          '<button class="secondary" style="padding:4px 8px;font-size:11px" data-snap-action="view" data-router="' + esc(s.routerId) + '" data-id="' + esc(s.id) + '">👁️ View</button>' +
          '<button class="secondary" style="padding:4px 8px;font-size:11px" data-snap-action="diff" data-router="' + esc(s.routerId) + '" data-id="' + esc(s.id) + '">⚖️ Diff vs Live</button>' +
          '<button class="secondary" style="padding:4px 8px;font-size:11px" data-snap-action="download" data-router="' + esc(s.routerId) + '" data-id="' + esc(s.id) + '">⬇️ Download</button>' +
          '<button class="secondary crit" style="padding:4px 8px;font-size:11px" data-snap-action="delete" data-router="' + esc(s.routerId) + '" data-id="' + esc(s.id) + '">🗑️</button>' +
        '</div></td>' +
      '</tr>'
    ).join("") || '<tr><td colspan="7" class="meta" style="text-align:center;padding:20px">No snapshots captured yet. Click "📸 Take Snapshot Now" above to capture a configuration backup!</td></tr>';
  }

  async function loadIncidents() {
    const data = await api("/api/dashboard/incidents");
    $("incMeta").textContent = "Watcher: " + (data.status.running ? "running (" + data.status.interval_sec + "s)" : "idle (on-demand)") + " | Total: " + data.status.incidents.total + " | Open: " + data.status.incidents.open;
    $("incTable").querySelector("tbody").innerHTML = data.incidents.map((i) => {
      const sc = i.severity === "critical" ? "crit" : i.severity === "warning" ? "warn" : "ok";
      const srcPill = i.source && i.source !== "watcher" ? ' <span class="pill warn">' + esc(i.source) + '</span>' : "";
      const remPill = i.remediationState && i.remediationState !== "none" ? ' <span class="pill ok">' + esc(i.remediationState) + '</span>' : "";
      return '<tr><td><span class="pill ' + sc + '">' + esc(i.severity) + '</span>' + srcPill + '</td><td><span class="pill">' + esc(i.status) + '</span>' + remPill + '</td><td>' + esc(i.router) + '</td><td>' + esc(i.category) + '</td><td><strong>' + esc(i.title) + '</strong><br/><span class="meta">' + esc(i.details) + '</span></td><td class="meta">' + esc(i.lastSeen) + '</td></tr>';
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
  $("copyMermaidBtn").onclick = () => { if (lastMermaid && navigator.clipboard) { navigator.clipboard.writeText(lastMermaid); showOk("Mermaid diagram copied to clipboard!"); } };
  document.querySelectorAll("#topoFilters button").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll("#topoFilters button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderTopologySvg(lastTopoData, btn.dataset.filter);
    };
  });
  $("refreshSnaps").onclick = () => loadSnapshots().catch((e) => showError(e.message));
  $("snapTable").onclick = (e) => {
    const btn = e.target.closest("button[data-snap-action]");
    if (!btn) return;
    const action = btn.dataset.snapAction;
    const rid = btn.dataset.router;
    const sid = btn.dataset.id;
    if (action === "view") viewSnapshot(rid, sid);
    else if (action === "diff") diffSnapshot(rid, sid);
    else if (action === "download") downloadSnapshot(rid, sid);
    else if (action === "delete") deleteSnapshot(rid, sid);
  };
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
      if (tab === "topology") loadTopology().catch((e) => showError(e.message));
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
  allowedIps: string[] = [],
  trustedProxies: string[] = []
): void {
  const ipCheck = createIpWhitelistMiddleware(allowedIps, {
    contextName: "Web Dashboard",
    envVarName: "MCP_DASHBOARD_ALLOWED_IPS",
    trustedProxies,
  });

  const isReadOnlyRequest = (req: Request): boolean => {
    const scopes = req.auth?.scopes ?? [];
    return (
      globalReadOnly ||
      (!scopes.includes("mikrotik:admin") && scopes.includes("mikrotik:read"))
    );
  };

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
    const accessMode = isReadOnlyRequest(req) ? "readonly" : "admin";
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

  app.get("/api/dashboard/snapshots", ipCheck, ...authMiddlewares, (req: Request, res: Response) => {
    const readOnly = isReadOnlyRequest(req);
    res.status(200).json({
      storageDir: readOnly ? "(local-snapshot-store)" : manager.snapshotStore.baseDir,
      snapshots: manager.snapshotStore.listSnapshots(),
    });
  });

  app.post("/api/dashboard/snapshots/capture", ipCheck, ...authMiddlewares, async (req: Request, res: Response) => {
    const startedAt = Date.now();
    const routerId = String(req.body?.routerId || manager.registry.getDefaultRouterId() || "");
    if (isReadOnlyRequest(req)) {
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId || undefined,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:capture",
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        error: "Read-only token cannot capture new snapshots.",
      });
      res.status(403).json({ error: "Read-only token cannot capture new snapshots." });
      return;
    }
    if (!routerId || !manager.registry.has(routerId)) {
      res.status(400).json({ error: `Invalid or unknown router '${routerId}'` });
      return;
    }
    const label = typeof req.body?.label === "string" ? req.body.label : undefined;
    const showSensitive = Boolean(req.body?.showSensitive);
    try {
      const meta = await manager.withRouterLock(routerId, async () => {
        await manager.auditLogger.ensureRouterAuditLogging(manager, routerId);
        const exported = await exportFullRouterConfig(manager, {
          routerId,
          showSensitive,
        });
        let version: string | undefined;
        let board: string | undefined;
        try {
          const resInfo = await manager.queryMenu({
            routerId,
            menuPath: "system/resource",
            proplist: ["version", "board-name"],
          });
          if (resInfo.items.length > 0) {
            version = resInfo.items[0].version ? String(resInfo.items[0].version) : undefined;
            board = resInfo.items[0]["board-name"] ? String(resInfo.items[0]["board-name"]) : undefined;
          }
        } catch {
          // best effort
        }
        return manager.snapshotStore.saveSnapshot({
          routerId,
          rsc: exported.rsc,
          label,
          showSensitive,
          routerVersion: version,
          boardName: board,
          truncated: exported.truncated,
          incomplete: exported.incomplete,
          menuErrors: exported.menuErrors,
        });
      });
      const entry = manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:capture",
        target: meta.id,
        mutating: true,
        status: "ok",
        durationMs: Date.now() - startedAt,
        args: { routerId, label, showSensitive },
      });
      await manager.auditLogger.emitRouterMarker(manager, {
        routerId,
        tool: entry.tool,
        action: entry.action,
        target: entry.target,
        status: "ok",
      });
      res.status(200).json({ ok: true, snapshot: meta });
    } catch (err) {
      const errorText = err instanceof Error ? err.message : String(err);
      const entry = manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:capture",
        target: label,
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        args: { routerId, label, showSensitive },
        error: errorText,
      });
      await manager.auditLogger.emitRouterMarker(manager, {
        routerId,
        tool: entry.tool,
        action: entry.action,
        target: entry.target,
        status: "error",
        error: entry.error,
      });
      res.status(500).json({ error: errorText });
    }
  });

  app.get("/api/dashboard/snapshots/:routerId/:snapshotId/view", ipCheck, ...authMiddlewares, (req: Request, res: Response) => {
    try {
      const routerId = String(req.params.routerId);
      const snapshotId = String(req.params.snapshotId);
      const snap = manager.snapshotStore.readSnapshotFull(routerId, snapshotId);
      if (isReadOnlyRequest(req) && snap.meta.showSensitive) {
        res.status(403).json({
          error: "Read-only token cannot view snapshots captured with showSensitive=true.",
        });
        return;
      }
      res.status(200).json({ meta: snap.meta, rsc: snap.rsc });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get("/api/dashboard/snapshots/:routerId/:snapshotId/download", ipCheck, ...authMiddlewares, (req: Request, res: Response) => {
    try {
      const routerId = String(req.params.routerId);
      const snapshotId = String(req.params.snapshotId);
      const snap = manager.snapshotStore.readSnapshotFull(routerId, snapshotId);
      if (isReadOnlyRequest(req) && snap.meta.showSensitive) {
        res.status(403).send("Read-only token cannot download snapshots captured with showSensitive=true.");
        return;
      }
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${snap.meta.id}.rsc"`);
      res.status(200).send(snap.rsc);
    } catch (err) {
      res.status(404).send(err instanceof Error ? err.message : String(err));
    }
  });

  app.get("/api/dashboard/snapshots/:routerId/:snapshotId/diff", ipCheck, ...authMiddlewares, async (req: Request, res: Response) => {
    const startedAt = Date.now();
    const routerId = String(req.params.routerId);
    const snapshotId = String(req.params.snapshotId);
    const to = String(req.query.to || "live");
    const readOnly = isReadOnlyRequest(req);
    try {
      if (readOnly && to === "live") {
        res.status(403).json({
          error: "Read-only token cannot run live router export diff; compare two stored non-sensitive snapshots instead.",
        });
        return;
      }
      const fromSnap = manager.snapshotStore.readSnapshotFull(routerId, snapshotId);
      if (readOnly && fromSnap.meta.showSensitive) {
        res.status(403).json({
          error: "Read-only token cannot diff snapshots captured with showSensitive=true.",
        });
        return;
      }
      let toRsc: string;
      let toLabel: string;
      let toMeta: Record<string, unknown>;

      if (to === "live") {
        const exported = await manager.withRouterLock(routerId, async () => {
          await manager.auditLogger.ensureRouterAuditLogging(manager, routerId);
          return exportFullRouterConfig(manager, {
            routerId,
            showSensitive: fromSnap.meta.showSensitive,
          });
        });
        toRsc = exported.rsc;
        toLabel = `live:${routerId}`;
        toMeta = { source: "live", routerId };
        manager.auditLogger.record({
          ts: new Date().toISOString(),
          router: routerId,
          protocol: "dashboard",
          tool: "dashboard_snapshots",
          action: "snapshot:diff_live",
          target: fromSnap.meta.id,
          mutating: true,
          status: "ok",
          durationMs: Date.now() - startedAt,
          args: { routerId, snapshotId, showSensitive: fromSnap.meta.showSensitive },
        });
      } else {
        const toSnap = manager.snapshotStore.readSnapshotFull(routerId, to);
        if (readOnly && toSnap.meta.showSensitive) {
          res.status(403).json({
            error: "Read-only token cannot diff snapshots captured with showSensitive=true.",
          });
          return;
        }
        toRsc = toSnap.rsc;
        toLabel = `${routerId}/${toSnap.meta.id}`;
        toMeta = { source: "snapshot", id: toSnap.meta.id, createdAt: toSnap.meta.createdAt };
      }

      const diff = computeUnifiedDiff(
        fromSnap.rsc,
        toRsc,
        `${routerId}/${fromSnap.meta.id}`,
        toLabel,
        3
      );
      res.status(200).json({
        from: fromSnap.meta,
        to: toMeta,
        ...diff,
      });
    } catch (err) {
      const errorText = err instanceof Error ? err.message : String(err);
      if (to === "live") {
        manager.auditLogger.record({
          ts: new Date().toISOString(),
          router: routerId,
          protocol: "dashboard",
          tool: "dashboard_snapshots",
          action: "snapshot:diff_live",
          target: snapshotId,
          mutating: true,
          status: "error",
          durationMs: Date.now() - startedAt,
          error: errorText,
        });
      }
      res.status(500).json({ error: errorText });
    }
  });

  app.delete("/api/dashboard/snapshots/:routerId/:snapshotId", ipCheck, ...authMiddlewares, async (req: Request, res: Response) => {
    const startedAt = Date.now();
    const routerId = String(req.params.routerId);
    const snapshotId = String(req.params.snapshotId);
    if (isReadOnlyRequest(req)) {
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:delete",
        target: snapshotId,
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        error: "Read-only token cannot delete snapshots.",
      });
      res.status(403).json({ error: "Read-only token cannot delete snapshots." });
      return;
    }
    try {
      const runDelete = async () => manager.snapshotStore.deleteSnapshot(routerId, snapshotId);
      const removed = manager.registry.has(routerId)
        ? await manager.withRouterLock(routerId, runDelete)
        : await runDelete();
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:delete",
        target: snapshotId,
        mutating: true,
        status: "ok",
        durationMs: Date.now() - startedAt,
        args: { routerId, snapshotId },
      });
      res.status(200).json({ ok: removed, snapshotId });
    } catch (err) {
      const errorText = err instanceof Error ? err.message : String(err);
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "dashboard",
        tool: "dashboard_snapshots",
        action: "snapshot:delete",
        target: snapshotId,
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        error: errorText,
      });
      res.status(500).json({ error: errorText });
    }
  });

  app.get("/api/dashboard/incidents", ipCheck, ...authMiddlewares, (_req: Request, res: Response) => {
    res.status(200).json({
      status: manager.fleetWatcher.getStatus(),
      incidents: manager.fleetWatcher.listIncidents({ status: "all" }),
    });
  });

  app.post("/api/dashboard/incidents/sweep", ipCheck, ...authMiddlewares, async (req: Request, res: Response) => {
    const startedAt = Date.now();
    if (isReadOnlyRequest(req)) {
      res.status(403).json({ error: "Read-only token cannot trigger active fleet sweeps." });
      return;
    }
    try {
      const summary = await manager.fleetWatcher.runCheckNow();
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: "fleet",
        protocol: "dashboard",
        tool: "dashboard_incidents",
        action: "incidents:sweep",
        mutating: true,
        status: "ok",
        durationMs: Date.now() - startedAt,
      });
      res.status(200).json(summary);
    } catch (err) {
      const errorText = err instanceof Error ? err.message : String(err);
      manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: "fleet",
        protocol: "dashboard",
        tool: "dashboard_incidents",
        action: "incidents:sweep",
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        error: errorText,
      });
      res.status(500).json({
        error: errorText,
      });
    }
  });

  app.get("/api/dashboard/audit-log", ipCheck, ...authMiddlewares, (_req: Request, res: Response) => {
    const entries = manager.auditLogger.query({ tail: true }).slice(0, 100);
    res.status(200).json({ entries });
  });
}
