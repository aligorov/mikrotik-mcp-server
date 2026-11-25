import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager, RequestedProtocol } from "../clients/router-manager.js";
import { parseRouterOsDurationSec } from "../monitoring/fleet-watcher.js";
import {
  ProtocolSchema,
  ResponseFormatSchema,
  buildSingleResult,
  createProgressReporter,
  runToolSafely,
  toolTextResult,
} from "./helpers.js";

export type TopologyNodeKind =
  | "managed_router"
  | "external_peer"
  | "wan"
  | "bridge"
  | "vlan"
  | "network_device"
  | "container"
  | "port";

export interface TopologyNode {
  id: string;
  label: string;
  kind: TopologyNodeKind;
  host?: string;
  identity?: string;
  board?: string;
  version?: string;
  reachable: boolean;
  subnets?: string[];
  group?: "wan" | "router" | "bridge" | "vlan" | "device" | "container";
  tier?: number;
  sub?: string;
  detail?: string;
  snmp?: {
    enabled: boolean;
    communityConfigured?: boolean;
    version?: string;
    engineId?: string;
  };
  traffic?: {
    rxBytes?: number;
    txBytes?: number;
    rxFormatted?: string;
    txFormatted?: string;
  };
}

export type TopologyEdgeKind =
  | "wireguard"
  | "vrrp"
  | "bgp"
  | "ospf"
  | "l2_neighbor"
  | "wan"
  | "bridge"
  | "vlan"
  | "port"
  | "container";

export interface TopologyEdge {
  from: string;
  to: string;
  kind: TopologyEdgeKind;
  label: string;
  healthy: boolean;
  detail?: string;
  traffic?: {
    rxBytes?: number;
    txBytes?: number;
    rxFormatted?: string;
    txFormatted?: string;
  };
}

export interface FleetTopologyReport {
  generated_at: string;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  issues: string[];
  mermaid: string;
}

function isTrue(v: unknown): boolean {
  if (typeof v === "boolean") return v;
  const s = String(v ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

function stripCidr(raw: unknown): string | undefined {
  if (!raw) return undefined;
  const s = String(raw).trim();
  if (!s) return undefined;
  return s.includes("/") ? s.split("/")[0].trim() : s;
}

function formatBytes(raw: unknown): string {
  const n = typeof raw === "number" ? raw : Number(raw);
  if (isNaN(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
}

function mermaidId(raw: string): string {
  return `n_${raw.replace(/[^a-zA-Z0-9_]/g, "_")}`;
}

function escapeMermaidLabel(raw: string): string {
  return raw.replace(/"/g, "'").replace(/[\r\n]+/g, " ");
}

async function querySafe(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[],
  protocol: "rest" | "api"
): Promise<Record<string, unknown>[]> {
  try {
    const res = await manager.queryMenu({
      routerId,
      menuPath,
      proplist,
      protocol,
    });
    return res.items;
  } catch {
    return [];
  }
}

export async function buildFleetTopology(
  manager: RouterManager,
  opts: {
    routerIds?: string[];
    tag?: string;
    includeExternal?: boolean;
    includeInfrastructure?: boolean;
    protocol?: RequestedProtocol;
    onProgress?: (done: number, total: number, rid: string) => Promise<void>;
  } = {}
): Promise<FleetTopologyReport> {
  let profiles = manager.registry.list();
  if (opts.routerIds && opts.routerIds.length > 0) {
    profiles = Array.from(new Set(opts.routerIds))
      .filter((id) => manager.registry.has(id))
      .map((id) => manager.registry.resolve(id));
  } else if (opts.tag) {
    profiles = profiles.filter((p) => p.tags.includes(opts.tag!));
  }

  const protoReq = opts.protocol ?? "auto";
  const includeExternal = opts.includeExternal ?? true;
  const includeInfrastructure = opts.includeInfrastructure ?? true;
  let done = 0;

  interface CollectedRouter {
    id: string;
    host: string;
    reachable: boolean;
    identity?: string;
    board?: string;
    version?: string;
    ips: Set<string>;
    subnets: string[];
    addrs: Record<string, unknown>[];
    ifaces: Record<string, unknown>[];
    bridges: Record<string, unknown>[];
    bridgePorts: Record<string, unknown>[];
    vlans: Record<string, unknown>[];
    routes: Record<string, unknown>[];
    containers: Record<string, unknown>[];
    wgIfaces: Record<string, unknown>[];
    wgPeers: Record<string, unknown>[];
    vrrp: Record<string, unknown>[];
    bgp: Record<string, unknown>[];
    ospf: Record<string, unknown>[];
    neighbors: Record<string, unknown>[];
    snmp: Record<string, unknown>[];
    snmpCommunity: Record<string, unknown>[];
  }

  const collected: CollectedRouter[] = await Promise.all(
    profiles.map(async (profile): Promise<CollectedRouter> => {
      let proto: "rest" | "api";
      try {
        proto = manager.resolveProtocol(profile, protoReq);
      } catch {
        done++;
        await opts.onProgress?.(done, profiles.length, profile.id);
        return {
          id: profile.id,
          host: profile.host,
          reachable: false,
          ips: new Set([profile.host]),
          subnets: [],
          addrs: [],
          ifaces: [],
          bridges: [],
          bridgePorts: [],
          vlans: [],
          routes: [],
          containers: [],
          wgIfaces: [],
          wgPeers: [],
          vrrp: [],
          bgp: [],
          ospf: [],
          neighbors: [],
          snmp: [],
          snmpCommunity: [],
        };
      }

      const [identity, resource] = await Promise.all([
        querySafe(manager, profile.id, "system/identity", ["name"], proto),
        querySafe(manager, profile.id, "system/resource", ["version", "board-name"], proto),
      ]);

      if (identity.length === 0 && resource.length === 0) {
        done++;
        await opts.onProgress?.(done, profiles.length, profile.id);
        return {
          id: profile.id,
          host: profile.host,
          reachable: false,
          ips: new Set([profile.host]),
          subnets: [],
          addrs: [],
          ifaces: [],
          bridges: [],
          bridgePorts: [],
          vlans: [],
          routes: [],
          containers: [],
          wgIfaces: [],
          wgPeers: [],
          vrrp: [],
          bgp: [],
          ospf: [],
          neighbors: [],
          snmp: [],
          snmpCommunity: [],
        };
      }

      const [
        addrs,
        ifaces,
        bridges,
        bridgePorts,
        vlans,
        routes,
        neighbors,
        containers,
        wgIfaces,
        wgPeers,
        vrrp,
        bgp,
        ospf,
        snmp,
        snmpCommunity,
      ] = await Promise.all([
        querySafe(manager, profile.id, "ip/address", ["address", "network", "interface", "disabled"], proto),
        querySafe(manager, profile.id, "interface", ["name", "type", "running", "comment", "disabled", "rx-byte", "tx-byte", "mac-address", "actual-mtu"], proto),
        querySafe(manager, profile.id, "interface/bridge", ["name", "disabled"], proto),
        querySafe(manager, profile.id, "interface/bridge/port", ["interface", "bridge", "pvid", "disabled"], proto),
        querySafe(manager, profile.id, "interface/vlan", ["name", "vlan-id", "interface", "comment", "disabled"], proto),
        querySafe(manager, profile.id, "ip/route", ["dst-address", "gateway", "immediate-gw", "routing-table", "active", "disabled"], proto),
        querySafe(manager, profile.id, "ip/neighbor", ["interface", "identity", "address", "address4", "board", "platform", "mac-address"], proto),
        querySafe(manager, profile.id, "container", ["name", "interface", "status", "comment"], proto),
        querySafe(manager, profile.id, "interface/wireguard", ["name", "listen-port", "public-key", "disabled"], proto),
        querySafe(
          manager,
          profile.id,
          "interface/wireguard/peers",
          ["name", "interface", "public-key", "endpoint-address", "allowed-address", "last-handshake", "disabled"],
          proto
        ),
        querySafe(
          manager,
          profile.id,
          "interface/vrrp",
          ["name", "interface", "vrid", "priority", "remote-address", "sync-connection-tracking", "running", "disabled"],
          proto
        ),
        querySafe(manager, profile.id, "routing/bgp/session", ["name", "remote.address", "remote.as", "established"], proto),
        querySafe(manager, profile.id, "routing/ospf/neighbor", ["address", "router-id", "state"], proto),
        querySafe(manager, profile.id, "snmp", ["enabled", "trap-community", "trap-version", "engine-id"], proto),
        querySafe(manager, profile.id, "snmp/community", ["name", "addresses", "read-access", "write-access"], proto),
      ]);

      const ips = new Set<string>([profile.host]);
      const subnets: string[] = [];
      for (const a of addrs) {
        if (isTrue(a.disabled)) continue;
        const ip = stripCidr(a.address);
        if (ip) ips.add(ip);
        if (a.address) subnets.push(String(a.address));
      }

      done++;
      await opts.onProgress?.(done, profiles.length, profile.id);

      return {
        id: profile.id,
        host: profile.host,
        reachable: true,
        identity: identity[0]?.name ? String(identity[0].name) : undefined,
        board: resource[0]?.["board-name"] ? String(resource[0]["board-name"]) : undefined,
        version: resource[0]?.version ? String(resource[0].version) : undefined,
        ips,
        subnets: subnets.slice(0, 16),
        addrs,
        ifaces,
        bridges,
        bridgePorts,
        vlans,
        routes,
        containers,
        wgIfaces,
        wgPeers,
        vrrp,
        bgp,
        ospf,
        neighbors,
        snmp,
        snmpCommunity,
      };
    })
  );

  // Lookup indexes to correlate links between managed routers
  const ipToRouter = new Map<string, string>();
  const wgPubKeyToRouter = new Map<string, { routerId: string; ifaceName: string }>();
  const identityToRouter = new Map<string, string>();

  for (const r of collected) {
    for (const ip of r.ips) ipToRouter.set(ip, r.id);
    if (r.identity) identityToRouter.set(r.identity.toLowerCase(), r.id);
    for (const wg of r.wgIfaces) {
      if (wg["public-key"]) {
        wgPubKeyToRouter.set(String(wg["public-key"]), {
          routerId: r.id,
          ifaceName: String(wg.name ?? "wg"),
        });
      }
    }
  }

  const nodesMap = new Map<string, TopologyNode>();
  const edges: TopologyEdge[] = [];
  const edgeDedup = new Set<string>();
  const issues: string[] = [];

  const addEdge = (edge: TopologyEdge, bidirectional = false) => {
    const pair = bidirectional
      ? [edge.from, edge.to].sort().join("<->")
      : `${edge.from}->${edge.to}`;
    const key = `${edge.kind}:${pair}:${edge.label}`;
    if (edgeDedup.has(key)) return;
    edgeDedup.add(key);
    edges.push(edge);
  };

  for (const r of collected) {
    if (!r.reachable) {
      nodesMap.set(r.id, {
        id: r.id,
        label: r.id,
        kind: "managed_router",
        group: "router",
        tier: 1,
        host: r.host,
        reachable: false,
        detail: "Unreachable / Offline",
      });
      issues.push(`Router '${r.id}' (${r.host}) is unreachable.`);
      continue;
    }

    // 1. Managed Router Node
    const snmpActive = isTrue(r.snmp[0]?.enabled);
    const snmpComm = r.snmpCommunity[0]?.name ? String(r.snmpCommunity[0].name) : (r.snmp[0]?.["trap-community"] ? String(r.snmp[0]["trap-community"]) : undefined);
    const snmpVer = r.snmp[0]?.["trap-version"] ? String(r.snmp[0]["trap-version"]) : undefined;
    const snmpEngine = r.snmp[0]?.["engine-id"] ? String(r.snmp[0]["engine-id"]) : undefined;

    nodesMap.set(r.id, {
      id: r.id,
      label: r.identity && r.identity !== r.id ? `${r.identity} (${r.id})` : r.identity || r.id,
      kind: "managed_router",
      group: "router",
      tier: 1,
      host: r.host,
      identity: r.identity,
      board: r.board,
      version: r.version,
      reachable: true,
      subnets: r.subnets,
      snmp: {
        enabled: snmpActive,
        communityConfigured: Boolean(snmpComm),
        version: snmpVer,
        engineId: snmpEngine,
      },
      detail: [
        r.board,
        r.version,
        snmpActive ? `SNMP v${snmpVer || "2c"}` : undefined,
      ].filter(Boolean).join(" • ") || r.host,
    });

    const ifaceMap = new Map<string, Record<string, unknown>>();
    for (const i of r.ifaces) {
      if (i.name) ifaceMap.set(String(i.name), i);
    }
    const addrByIface = new Map<string, string>();
    for (const a of r.addrs) {
      if (a.interface && a.address && !isTrue(a.disabled)) {
        addrByIface.set(String(a.interface), String(a.address));
      }
    }

    // 2. WAN / Internet Uplink
    if (includeInfrastructure) {
      for (const rt of r.routes) {
        if (
          String(rt["dst-address"] ?? "") === "0.0.0.0/0" &&
          isTrue(rt.active) &&
          !isTrue(rt.disabled) &&
          (String(rt["routing-table"] ?? "main") === "main" || !rt["routing-table"])
        ) {
          const rawGw = String(rt.gateway ?? "");
          const gwIp = stripCidr(rawGw) || rawGw;
          const imm = String(rt["immediate-gw"] ?? "");
          let ifaceName = imm.includes("%") ? imm.split("%")[1] : imm;
          if (!ifaceName) ifaceName = rawGw;
          const comm = ifaceMap.get(ifaceName)?.comment ? String(ifaceMap.get(ifaceName)?.comment) : "";
          const wanId = `wan_${r.id}_${gwIp.replace(/[^a-zA-Z0-9_]/g, "_") || "default"}`;
          const ifaceObj = ifaceMap.get(ifaceName);
          const rxB = Number(ifaceObj?.["rx-byte"] ?? 0);
          const txB = Number(ifaceObj?.["tx-byte"] ?? 0);
          const traffic = (rxB > 0 || txB > 0) ? {
            rxBytes: rxB,
            txBytes: txB,
            rxFormatted: formatBytes(rxB),
            txFormatted: formatBytes(txB),
          } : undefined;

          nodesMap.set(wanId, {
            id: wanId,
            label: `Internet / ISP (${gwIp || "Default"})`,
            kind: "wan",
            group: "wan",
            tier: 0,
            reachable: true,
            detail: `via ${ifaceName}${comm ? ` [${comm}]` : ""}${traffic ? ` • ${traffic.rxFormatted} Rx / ${traffic.txFormatted} Tx` : ""}`,
            traffic,
          });
          addEdge({
            from: wanId,
            to: r.id,
            kind: "wan",
            label: `${ifaceName}${comm ? ` [${comm}]` : ""}${traffic ? ` (${traffic.rxFormatted} Rx / ${traffic.txFormatted} Tx)` : ""}`.trim(),
            healthy: true,
            traffic,
          });
        }
      }
    }

    // 3. WireGuard Tunnels
    for (const peer of r.wgPeers) {
      if (isTrue(peer.disabled)) continue;
      const pubKey = String(peer["public-key"] ?? "");
      const epIp = stripCidr(peer["endpoint-address"]);
      const peerName = peer.name ? String(peer.name) : undefined;
      const ageSec = parseRouterOsDurationSec(peer["last-handshake"]);
      const healthy = ageSec !== null && ageSec <= 600;
      const peerMatch =
        (pubKey ? wgPubKeyToRouter.get(pubKey)?.routerId : undefined) ??
        (epIp ? ipToRouter.get(epIp) : undefined);

      if (peerMatch && peerMatch !== r.id) {
        addEdge(
          {
            from: r.id,
            to: peerMatch,
            kind: "wireguard",
            label: `WG ${peer.interface ?? ""}${healthy ? "" : " (stale)"}`.trim(),
            healthy,
            detail: `last-handshake=${peer["last-handshake"] ?? "never"}`,
          },
          true
        );
        if (!healthy) {
          issues.push(
            `WireGuard link ${r.id} <-> ${peerMatch} (${peer.interface ?? "wg"}) has stale handshake (${peer["last-handshake"] ?? "never"}).`
          );
        }
      } else if (includeExternal && (epIp || peerName)) {
        const extId = `ext_wg_${(peerName ?? epIp ?? "peer").replace(/[^a-zA-Z0-9_]/g, "_")}`;
        nodesMap.set(extId, {
          id: extId,
          label: `WireGuard: ${peerName || epIp}`,
          kind: "external_peer",
          group: "wan",
          tier: 0,
          reachable: healthy,
          host: epIp,
          detail: `Endpoint: ${epIp ?? "dynamic"} • Handshake: ${peer["last-handshake"] ?? "never"}`,
        });
        addEdge({
          from: r.id,
          to: extId,
          kind: "wireguard",
          label: `WG ${peer.interface ?? ""}${healthy ? "" : " (stale)"}`.trim(),
          healthy,
          detail: `last-handshake=${peer["last-handshake"] ?? "never"}`,
        });
      }
    }

    // 4. BGP Sessions
    for (const s of r.bgp) {
      const remoteIp = stripCidr(s["remote.address"]);
      if (!remoteIp) continue;
      const established = isTrue(s.established);
      const targetId = ipToRouter.get(remoteIp);
      if (targetId && targetId !== r.id) {
        addEdge(
          {
            from: r.id,
            to: targetId,
            kind: "bgp",
            label: `BGP AS${s["remote.as"] ?? "?"}${established ? "" : " (DOWN)"}`,
            healthy: established,
          },
          true
        );
      } else if (includeExternal) {
        const extId = `ext_bgp_${remoteIp.replace(/[^a-zA-Z0-9_]/g, "_")}`;
        nodesMap.set(extId, {
          id: extId,
          label: `BGP ${remoteIp} (AS${s["remote.as"] ?? "?"})`,
          kind: "external_peer",
          group: "wan",
          tier: 0,
          reachable: established,
          host: remoteIp,
          detail: `AS${s["remote.as"] ?? "?"}`,
        });
        addEdge({
          from: r.id,
          to: extId,
          kind: "bgp",
          label: `BGP${established ? "" : " (DOWN)"}`,
          healthy: established,
        });
      }
      if (!established) {
        issues.push(`BGP session on '${r.id}' to ${remoteIp} is DOWN.`);
      }
    }

    // 5. OSPF Neighbors
    for (const o of r.ospf) {
      const peerIp = stripCidr(o.address);
      if (!peerIp) continue;
      const state = String(o.state ?? "");
      const healthy = /^full/i.test(state);
      const targetId = ipToRouter.get(peerIp);
      if (targetId && targetId !== r.id) {
        addEdge(
          {
            from: r.id,
            to: targetId,
            kind: "ospf",
            label: `OSPF (${state || "?"})`,
            healthy,
          },
          true
        );
      } else if (includeExternal) {
        const extId = `ext_ospf_${peerIp.replace(/[^a-zA-Z0-9_]/g, "_")}`;
        nodesMap.set(extId, {
          id: extId,
          label: `OSPF ${o["router-id"] ?? peerIp}`,
          kind: "external_peer",
          group: "wan",
          tier: 0,
          reachable: healthy,
          host: peerIp,
          detail: `State: ${state || "?"}`,
        });
        addEdge({
          from: r.id,
          to: extId,
          kind: "ospf",
          label: `OSPF (${state || "?"})`,
          healthy,
        });
      }
      if (!healthy) {
        issues.push(`OSPF neighbor ${peerIp} on '${r.id}' is in state '${state}'.`);
      }
    }

    // 6. VRRP Links
    for (const v of r.vrrp) {
      if (isTrue(v.disabled)) continue;
      const vrid = String(v.vrid ?? "");
      const remoteIp = stripCidr(v["remote-address"]);
      let peerRouterId = remoteIp ? ipToRouter.get(remoteIp) : undefined;
      if (!peerRouterId && vrid) {
        const other = collected.find(
          (c) =>
            c.id !== r.id &&
            c.vrrp.some((ov) => !isTrue(ov.disabled) && String(ov.vrid ?? "") === vrid)
        );
        peerRouterId = other?.id;
      }
      if (peerRouterId && peerRouterId !== r.id) {
        const role = isTrue(v.running) ? "M" : "B";
        addEdge(
          {
            from: r.id,
            to: peerRouterId,
            kind: "vrrp",
            label: `VRRP vrid=${vrid}${isTrue(v["sync-connection-tracking"]) ? " +conntrack" : ""}`,
            healthy: true,
            detail: `${r.id}:${role}`,
          },
          true
        );
      }
    }

    // 7. Bridges & VLANs
    if (includeInfrastructure) {
      for (const b of r.bridges) {
        if (isTrue(b.disabled)) continue;
        const bName = String(b.name ?? "");
        const brId = `br_${r.id}_${bName}`;
        const sub = addrByIface.get(bName);
        const bComm = ifaceMap.get(bName)?.comment ? String(ifaceMap.get(bName)?.comment) : "";
        nodesMap.set(brId, {
          id: brId,
          label: `Bridge: ${bName}${bComm ? ` [${bComm}]` : ""}`,
          kind: "bridge",
          group: "bridge",
          tier: 2,
          reachable: true,
          detail: sub ?? "Layer 2 Bridge",
        });
        addEdge({
          from: r.id,
          to: brId,
          kind: "bridge",
          label: "bridge",
          healthy: true,
        });
      }

      for (const v of r.vlans) {
        if (isTrue(v.disabled)) continue;
        const vName = String(v.name ?? "");
        const vlanId = String(v["vlan-id"] ?? "");
        const parentIface = String(v.interface ?? "");
        const vComm = v.comment ? String(v.comment) : "";
        const sub = addrByIface.get(vName);
        const vid = `vlan_${r.id}_${vName}`;
        nodesMap.set(vid, {
          id: vid,
          label: `${vName}${vComm ? ` [${vComm}]` : ""}`,
          kind: "vlan",
          group: "vlan",
          tier: 2,
          reachable: true,
          detail: `ID ${vlanId}${sub ? ` • ${sub}` : ""}`,
        });
        const parentBridge = r.bridges.find((b) => String(b.name) === parentIface);
        const edgeFrom = parentBridge ? `br_${r.id}_${parentBridge.name}` : r.id;
        addEdge({
          from: edgeFrom,
          to: vid,
          kind: "vlan",
          label: `VLAN ${vlanId}`,
          healthy: true,
        });
      }
    }

    // 8. L2 Neighbors (Discovered Switches, Access Points, Network Hardware)
    const neighborPorts = new Set<string>();
    for (const n of r.neighbors) {
      const nIdent = String(n.identity || "Device");
      const nBoard = n.board ? String(n.board) : "";
      const nPlat = n.platform ? String(n.platform) : "";
      const nAddr = stripCidr(n.address4 ?? n.address);
      const nIface = String(n.interface ?? "");
      const portName = nIface.split(",")[0].trim();
      if (portName) neighborPorts.add(portName);
      const portComm = ifaceMap.get(portName)?.comment ? String(ifaceMap.get(portName)?.comment) : "";

      const matchedRouter =
        (nAddr ? ipToRouter.get(nAddr) : undefined) ??
        identityToRouter.get(nIdent.toLowerCase());

      if (matchedRouter && matchedRouter !== r.id) {
        addEdge(
          {
            from: r.id,
            to: matchedRouter,
            kind: "l2_neighbor",
            label: `L2 ${portName}${portComm ? ` [${portComm}]` : ""}`.trim(),
            healthy: true,
          },
          true
        );
      } else if (includeInfrastructure) {
        const devId = `dev_${r.id}_${nIdent.replace(/[^a-zA-Z0-9_]/g, "_")}`;
        const desc = [nBoard, nPlat].filter(Boolean).join(" • ");
        nodesMap.set(devId, {
          id: devId,
          label: `${nIdent}${desc ? ` (${desc})` : ""}`,
          kind: "network_device",
          group: "device",
          tier: 3,
          reachable: true,
          detail: `${nAddr ? `${nAddr} • ` : ""}Port: ${portName}${portComm ? ` [${portComm}]` : ""}`,
        });
        const bPort = r.bridgePorts.find((bp) => String(bp.interface) === portName);
        const edgeFrom = bPort ? `br_${r.id}_${bPort.bridge}` : r.id;
        addEdge({
          from: edgeFrom,
          to: devId,
          kind: "l2_neighbor",
          label: `${portName}${portComm ? ` [${portComm}]` : ""}`.trim(),
          healthy: true,
        });
      }
    }

    // 9. Physical Ports with Meaningful Comments (e.g. ether8 [pve] Proxmox)
    if (includeInfrastructure) {
      for (const p of r.ifaces) {
        const pName = String(p.name ?? "");
        const pComm = p.comment ? String(p.comment) : "";
        const pType = String(p.type ?? "");
        if (
          pType === "ether" &&
          pComm &&
          !neighborPorts.has(pName) &&
          pComm.toUpperCase() !== "ISP"
        ) {
          const isRunning = isTrue(p.running);
          const portId = `port_${r.id}_${pName}`;
          const rxB = Number(p["rx-byte"] ?? 0);
          const txB = Number(p["tx-byte"] ?? 0);
          const traffic = (rxB > 0 || txB > 0) ? {
            rxBytes: rxB,
            txBytes: txB,
            rxFormatted: formatBytes(rxB),
            txFormatted: formatBytes(txB),
          } : undefined;

          nodesMap.set(portId, {
            id: portId,
            label: `${pName} [${pComm}]`,
            kind: "port",
            group: "device",
            tier: 3,
            reachable: isRunning,
            detail: `${isRunning ? "Link UP" : "Link DOWN"}${traffic ? ` • ${traffic.rxFormatted} Rx / ${traffic.txFormatted} Tx` : ""}`,
            traffic,
          });
          const bPort = r.bridgePorts.find((bp) => String(bp.interface) === pName);
          const edgeFrom = bPort ? `br_${r.id}_${bPort.bridge}` : r.id;
          addEdge({
            from: edgeFrom,
            to: portId,
            kind: "port",
            label: `${pName}${traffic ? ` (${traffic.rxFormatted} / ${traffic.txFormatted})` : ""}`,
            healthy: isRunning,
            traffic,
          });
        }
      }

      // 10. Containers
      for (const c of r.containers) {
        const cName = String(c.name || "container");
        const cIface = String(c.interface || "");
        const cid = `cnt_${r.id}_${cName.replace(/[^a-zA-Z0-9_]/g, "_")}`;
        nodesMap.set(cid, {
          id: cid,
          label: `App: ${cName}`,
          kind: "container",
          group: "container",
          tier: 4,
          reachable: true,
          detail: cIface,
        });
        const bPort = r.bridgePorts.find((bp) => String(bp.interface) === cIface);
        const edgeFrom = bPort ? `br_${r.id}_${bPort.bridge}` : r.id;
        addEdge({
          from: edgeFrom,
          to: cid,
          kind: "container",
          label: "veth",
          healthy: true,
        });
      }
    }
  }

  // Render Mermaid with grouped subgraphs for readability
  const mermaidLines: string[] = ["flowchart TD"];

  const wanNodes = Array.from(nodesMap.values()).filter((n) => n.group === "wan");
  const coreNodes = Array.from(nodesMap.values()).filter((n) => n.group === "router");
  const bridgeNodes = Array.from(nodesMap.values()).filter(
    (n) => n.group === "bridge" || n.group === "vlan"
  );
  const devNodes = Array.from(nodesMap.values()).filter((n) => n.group === "device");
  const cntNodes = Array.from(nodesMap.values()).filter((n) => n.group === "container");
  const otherNodes = Array.from(nodesMap.values()).filter(
    (n) => !n.group || !["wan", "router", "bridge", "vlan", "device", "container"].includes(n.group)
  );

  const emitNode = (node: TopologyNode) => {
    const mid = mermaidId(node.id);
    const meta = node.detail ? ` — ${node.detail}` : "";
    const statusIcon = node.reachable ? "" : " [OFFLINE]";
    const rawLabel = `${node.label}${meta}${statusIcon}`;
    const safeLabel = escapeMermaidLabel(rawLabel);
    if (node.kind === "managed_router") {
      return `    ${mid}["${safeLabel}"]`;
    } else if (node.kind === "wan" || node.kind === "external_peer") {
      return `    ${mid}(["${safeLabel}"])`;
    } else if (node.kind === "container") {
      return `    ${mid}[/"${safeLabel}"/]`;
    } else {
      return `    ${mid}["${safeLabel}"]`;
    }
  };

  if (wanNodes.length > 0) {
    mermaidLines.push('  subgraph WAN ["Внешние сети и туннели (WAN & VPN)"]');
    for (const n of wanNodes) mermaidLines.push(emitNode(n));
    mermaidLines.push("  end");
  }

  if (coreNodes.length > 0) {
    mermaidLines.push('  subgraph Core ["Маршрутизатор(ы)"]');
    for (const n of coreNodes) mermaidLines.push(emitNode(n));
    mermaidLines.push("  end");
  }

  if (bridgeNodes.length > 0) {
    mermaidLines.push('  subgraph Bridges ["Мосты и VLAN"]');
    for (const n of bridgeNodes) mermaidLines.push(emitNode(n));
    mermaidLines.push("  end");
  }

  if (devNodes.length > 0) {
    mermaidLines.push('  subgraph Infrastructure ["Сетевое оборудование (L2 Neighbors & Ports)"]');
    for (const n of devNodes) mermaidLines.push(emitNode(n));
    mermaidLines.push("  end");
  }

  if (cntNodes.length > 0) {
    mermaidLines.push('  subgraph Containers ["Контейнеры"]');
    for (const n of cntNodes) mermaidLines.push(emitNode(n));
    mermaidLines.push("  end");
  }

  for (const n of otherNodes) {
    mermaidLines.push(emitNode(n).slice(2));
  }

  for (const edge of edges) {
    const fromId = mermaidId(edge.from);
    const toId = mermaidId(edge.to);
    const lbl = escapeMermaidLabel(edge.label);
    const arrow = edge.healthy
      ? edge.kind === "vrrp" || edge.kind === "bridge"
        ? `<==>|"${lbl}"|`
        : `---|"${lbl}"|`
      : `-.-x|"${lbl}"|`;
    mermaidLines.push(`  ${fromId} ${arrow} ${toId}`);
  }

  return {
    generated_at: new Date().toISOString(),
    nodes: Array.from(nodesMap.values()),
    edges,
    issues,
    mermaid: mermaidLines.join("\n"),
  };
}

export function registerTopologyTools(
  server: McpServer,
  manager: RouterManager
): void {
  const TopologySchema = z
    .object({
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Specific router IDs to map (omit for all configured routers)"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Map routers carrying this tag"),
      include_external: z
        .boolean()
        .default(true)
        .describe("Include unmanaged external WireGuard/BGP/OSPF peers as satellite nodes (default true)"),
      include_infrastructure: z
        .boolean()
        .default(true)
        .describe("Include local bridges, VLANs, L2 neighbors (APs/switches), and containers in topology (default true)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_topology_map",
    {
      title: "Automatic Deep Network Topology Map (Mermaid + JSON Graph)",
      description: `Build a comprehensive live L2/L3/VLAN/WAN/VPN network topology graph across your MikroTik infrastructure.

Includes:
  - WAN uplink & default gateway
  - WireGuard tunnels & VPN endpoints with handshake health
  - Bridges & sub-VLANs with configured subnets
  - Discovered L2 equipment (UniFi APs, MikroTik switches, servers) via MNDP/LLDP
  - Physical ports with configured roles (WIFI, floor1, PVE server, NAS)
  - RouterOS containers (MCP Server, AmneziaWG, OpenChat) and their bridge attachments
  - VRRP HA pairs, BGP sessions & OSPF neighbor adjacencies

Returns both a ready-to-render Mermaid diagram with subgraphs and a structured JSON node/edge/issues graph.`,
      inputSchema: TopologySchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        const total =
          args.routers?.length ?? manager.registry.list().length;
        await progress.report(0, total, "Mapping network topology...");

        const report = await buildFleetTopology(manager, {
          routerIds: args.routers,
          tag: args.tag,
          includeExternal: args.include_external,
          includeInfrastructure: args.include_infrastructure,
          protocol: args.protocol,
          onProgress: async (done, count, rid) => {
            await progress.report(done, count, `Collected links from ${rid}`);
          },
        });

        if (args.response_format === "json") {
          return buildSingleResult({
            title: "Fleet Network Topology",
            router: "fleet",
            protocol: "gateway",
            data: report,
            responseFormat: "json",
          });
        }

        const lines = [
          "# Network Topology Map",
          `- **Nodes**: ${report.nodes.length} (${report.nodes.filter((n) => n.kind === "managed_router").length} router, ${report.nodes.filter((n) => n.kind === "network_device").length} devices, ${report.nodes.filter((n) => n.kind === "container").length} containers) | **Links**: ${report.edges.length} | **Issues**: ${report.issues.length}`,
          "",
          "```mermaid",
          report.mermaid,
          "```",
        ];
        if (report.issues.length > 0) {
          lines.push("", "## Detected Link / Node Issues");
          for (const issue of report.issues) {
            lines.push(`- ${issue}`);
          }
        }
        return toolTextResult(
          lines.join("\n"),
          report as unknown as Record<string, unknown>
        );
      })
  );
}
