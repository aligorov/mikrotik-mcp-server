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

export interface TopologyNode {
  id: string;
  label: string;
  kind: "managed_router" | "external_peer";
  host?: string;
  identity?: string;
  board?: string;
  version?: string;
  reachable: boolean;
  subnets?: string[];
}

export interface TopologyEdge {
  from: string;
  to: string;
  kind: "wireguard" | "vrrp" | "bgp" | "ospf" | "l2_neighbor";
  label: string;
  healthy: boolean;
  detail?: string;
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
    wgIfaces: Record<string, unknown>[];
    wgPeers: Record<string, unknown>[];
    vrrp: Record<string, unknown>[];
    bgp: Record<string, unknown>[];
    ospf: Record<string, unknown>[];
    neighbors: Record<string, unknown>[];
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
          wgIfaces: [],
          wgPeers: [],
          vrrp: [],
          bgp: [],
          ospf: [],
          neighbors: [],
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
          wgIfaces: [],
          wgPeers: [],
          vrrp: [],
          bgp: [],
          ospf: [],
          neighbors: [],
        };
      }

      const [addrs, wgIfaces, wgPeers, vrrp, bgp, ospf, neighbors] = await Promise.all([
        querySafe(manager, profile.id, "ip/address", ["address", "network", "interface", "disabled"], proto),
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
        querySafe(
          manager,
          profile.id,
          "ip/neighbor",
          ["address", "address4", "identity", "interface", "platform", "board"],
          proto
        ),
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
        subnets: subnets.slice(0, 12),
        wgIfaces,
        wgPeers,
        vrrp,
        bgp,
        ospf,
        neighbors,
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
  for (const r of collected) {
    nodesMap.set(r.id, {
      id: r.id,
      label: r.identity && r.identity !== r.id ? `${r.id} (${r.identity})` : r.id,
      kind: "managed_router",
      host: r.host,
      identity: r.identity,
      board: r.board,
      version: r.version,
      reachable: r.reachable,
      subnets: r.subnets,
    });
  }

  const ensureExternalNode = (id: string, label: string, host?: string) => {
    if (!nodesMap.has(id)) {
      nodesMap.set(id, {
        id,
        label,
        kind: "external_peer",
        host,
        reachable: true,
      });
    }
  };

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
      issues.push(`Router '${r.id}' (${r.host}) is unreachable.`);
      continue;
    }

    // 1. WireGuard tunnels
    for (const peer of r.wgPeers) {
      if (isTrue(peer.disabled)) continue;
      const pubKey = String(peer["public-key"] ?? "");
      const epIp = stripCidr(peer["endpoint-address"]);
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
      } else if (includeExternal && epIp) {
        const extId = `ext_wg_${epIp}`;
        ensureExternalNode(
          extId,
          `${peer.name ? `${peer.name} ` : ""}${epIp}`,
          epIp
        );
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

    // 2. BGP sessions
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
        const extId = `ext_bgp_${remoteIp}`;
        ensureExternalNode(extId, `BGP ${remoteIp} (AS${s["remote.as"] ?? "?"})`, remoteIp);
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

    // 3. OSPF neighbors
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
        const extId = `ext_ospf_${peerIp}`;
        ensureExternalNode(extId, `OSPF ${o["router-id"] ?? peerIp}`, peerIp);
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

    // 4. VRRP links (via remote-address or shared VRID across collected routers)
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

    // 5. L2 Neighbors (MNDP/LLDP/CDP)
    for (const n of r.neighbors) {
      const nIp = stripCidr(n.address4 ?? n.address);
      const nIdentity = n.identity ? String(n.identity) : undefined;
      const matchedRouter =
        (nIp ? ipToRouter.get(nIp) : undefined) ??
        (nIdentity ? identityToRouter.get(nIdentity.toLowerCase()) : undefined);
      if (matchedRouter && matchedRouter !== r.id) {
        addEdge(
          {
            from: r.id,
            to: matchedRouter,
            kind: "l2_neighbor",
            label: `L2 ${n.interface ?? ""}`.trim(),
            healthy: true,
          },
          true
        );
      }
    }
  }

  // Render Mermaid flowchart LR
  const mermaidLines: string[] = ["flowchart LR"];
  for (const node of nodesMap.values()) {
    const mid = mermaidId(node.id);
    const meta = [node.board, node.version].filter(Boolean).join(" / ");
    const statusIcon = node.reachable ? "" : " [OFFLINE]";
    const rawLabel = `${node.label}${meta ? ` — ${meta}` : ""}${statusIcon}`;
    const safeLabel = escapeMermaidLabel(rawLabel);
    if (node.kind === "managed_router") {
      mermaidLines.push(`  ${mid}["${safeLabel}"]`);
    } else {
      mermaidLines.push(`  ${mid}(["${safeLabel}"])`);
    }
  }

  for (const edge of edges) {
    const fromId = mermaidId(edge.from);
    const toId = mermaidId(edge.to);
    const lbl = escapeMermaidLabel(edge.label);
    const arrow = edge.healthy
      ? edge.kind === "vrrp"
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
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_topology_map",
    {
      title: "Automatic Multi-Router Network Topology Map (Mermaid + JSON Graph)",
      description: `Build a live L2/L3/VPN/HA network topology graph across your MikroTik fleet in parallel.

Correlates:
  - WireGuard tunnels (matched precisely by public-key & endpoint, with handshake health)
  - VRRP HA pairs (VRID, Master/Backup, conntrack sync)
  - BGP sessions & OSPF neighbor adjacencies
  - L2 MNDP/LLDP/CDP links between routers

Returns both a ready-to-render Mermaid diagram and a structured JSON node/edge/issues graph.`,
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
        await progress.report(0, total, "Mapping fleet topology...");

        const report = await buildFleetTopology(manager, {
          routerIds: args.routers,
          tag: args.tag,
          includeExternal: args.include_external,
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
          "# Fleet Network Topology",
          `- **Nodes**: ${report.nodes.length} (${report.nodes.filter((n) => n.kind === "managed_router").length} managed) | **Links**: ${report.edges.length} | **Issues**: ${report.issues.length}`,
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
