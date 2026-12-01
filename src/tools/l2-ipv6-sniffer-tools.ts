import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  AnyParamsRecordSchema,
  FilterRecordSchema,
  OrderByParamSchema,
  PaginationShape,
  ProplistParamSchema,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildPaginatedResult,
  buildSingleResult,
  createProgressReporter,
  executeCrudAction,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

function isTrue(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

function splitCsv(val: unknown): string[] {
  return String(val ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseVlanIdsSpec(spec: unknown): number[] {
  const out = new Set<number>();
  for (const part of splitCsv(spec)) {
    const rangeMatch = /^(\d+)-(\d+)$/.exec(part);
    if (rangeMatch) {
      const start = Number.parseInt(rangeMatch[1], 10);
      const end = Number.parseInt(rangeMatch[2], 10);
      if (start >= 1 && end <= 4094 && start <= end && end - start <= 512) {
        for (let v = start; v <= end; v++) out.add(v);
      }
      continue;
    }
    if (/^\d+$/.test(part)) {
      const v = Number.parseInt(part, 10);
      if (v >= 1 && v <= 4094) out.add(v);
    }
  }
  return Array.from(out).sort((a, b) => a - b);
}

export interface BridgeVlanFinding {
  severity: "high" | "medium" | "low" | "info";
  code: string;
  bridge: string;
  vlan_id?: number;
  interface?: string;
  detail: string;
  remediation: string;
}

export function analyzeBridgeVlanTopology(opts: {
  bridges: Record<string, unknown>[];
  ports: Record<string, unknown>[];
  bridgeVlans: Record<string, unknown>[];
  vlanInterfaces: Record<string, unknown>[];
  fdbHosts?: Record<string, unknown>[];
  filterVlanId?: number;
  filterMac?: string;
  filterInterface?: string;
  fdbLimit?: number;
}): {
  bridges: Array<Record<string, unknown>>;
  vlan_matrix: Array<{
    bridge: string;
    vlan_id: number;
    configured_tagged: string[];
    configured_untagged: string[];
    current_tagged: string[];
    current_untagged: string[];
    pvid_ports: string[];
    svi_interfaces: string[];
    cpu_bridge_reachable: boolean;
  }>;
  hw_offload_summary: {
    total_ports: number;
    hw_offloaded_active: number;
    hw_disabled_or_inactive: Array<{
      bridge: string;
      interface: string;
      hw_configured: boolean;
      hw_offload_active: boolean;
    }>;
  };
  fdb_summary: {
    total_entries: number;
    matched_entries: number;
    returned_entries: number;
    truncated: boolean;
    entries: Array<Record<string, unknown>>;
  };
  findings: BridgeVlanFinding[];
} {
  const findings: BridgeVlanFinding[] = [];
  const bridgeMap = new Map<string, Record<string, unknown>>();
  for (const b of opts.bridges) {
    if (isTrue(b.disabled)) continue;
    const name = String(b.name ?? "");
    if (name) bridgeMap.set(name, b);
  }

  const activePorts = opts.ports.filter((p) => !isTrue(p.disabled));
  const activeBridgeVlans = opts.bridgeVlans.filter((v) => !isTrue(v.disabled));
  const activeSvis = opts.vlanInterfaces.filter((v) => !isTrue(v.disabled));

  // Build VLAN matrix per (bridge, vlanId)
  interface VlanCell {
    bridge: string;
    vlan_id: number;
    configured_tagged: Set<string>;
    configured_untagged: Set<string>;
    current_tagged: Set<string>;
    current_untagged: Set<string>;
    pvid_ports: Set<string>;
    svi_interfaces: Set<string>;
    hasExplicitBridgeVlanRow: boolean;
  }

  const cells = new Map<string, VlanCell>();
  const getCell = (bridge: string, vlanId: number): VlanCell => {
    const key = `${bridge}|${vlanId}`;
    let cell = cells.get(key);
    if (!cell) {
      cell = {
        bridge,
        vlan_id: vlanId,
        configured_tagged: new Set(),
        configured_untagged: new Set(),
        current_tagged: new Set(),
        current_untagged: new Set(),
        pvid_ports: new Set(),
        svi_interfaces: new Set(),
        hasExplicitBridgeVlanRow: false,
      };
      cells.set(key, cell);
    }
    return cell;
  };

  for (const bv of activeBridgeVlans) {
    const br = String(bv.bridge ?? "");
    if (!br) continue;
    const vids = parseVlanIdsSpec(bv["vlan-ids"]);
    const tagged = splitCsv(bv.tagged);
    const untagged = splitCsv(bv.untagged);
    const curTagged = splitCsv(bv["current-tagged"]);
    const curUntagged = splitCsv(bv["current-untagged"]);
    const isDynamic = isTrue(bv.dynamic);
    for (const vid of vids) {
      const c = getCell(br, vid);
      if (!isDynamic) c.hasExplicitBridgeVlanRow = true;
      for (const t of tagged) c.configured_tagged.add(t);
      for (const u of untagged) c.configured_untagged.add(u);
      for (const t of curTagged) c.current_tagged.add(t);
      for (const u of curUntagged) c.current_untagged.add(u);
    }
  }

  const hwInactive: Array<{
    bridge: string;
    interface: string;
    hw_configured: boolean;
    hw_offload_active: boolean;
  }> = [];
  let hwActiveCount = 0;

  for (const p of activePorts) {
    const br = String(p.bridge ?? "");
    const iface = String(p.interface ?? "");
    if (!br || !iface) continue;
    const pvid = Number.parseInt(String(p.pvid ?? "1"), 10);
    const frameTypes = String(p["frame-types"] ?? "admit-all");
    if (Number.isFinite(pvid) && pvid >= 1 && frameTypes !== "admit-only-vlan-tagged") {
      getCell(br, pvid).pvid_ports.add(iface);
    }

    const hwConfigured = p.hw === undefined ? true : isTrue(p.hw);
    const hwOffload = isTrue(p["hw-offload"]);
    if (hwOffload) {
      hwActiveCount++;
    } else {
      hwInactive.push({
        bridge: br,
        interface: iface,
        hw_configured: hwConfigured,
        hw_offload_active: false,
      });
      if (hwConfigured && !isTrue(p.inactive)) {
        findings.push({
          severity: "low",
          code: "bridge-port-hw-offload-inactive",
          bridge: br,
          interface: iface,
          detail: `Bridge port '${iface}' on '${br}' has hw=yes configured, but active switch hardware offload is false.`,
          remediation: `Check if multiple bridges share one switch chip or if software bridge features (horizon/igmp/dhcp-snooping on unsupported ASIC) disabled L2HW.`,
        });
      }
    }

    const brObj = bridgeMap.get(br);
    if (brObj && isTrue(brObj["vlan-filtering"]) && p["ingress-filtering"] !== undefined && !isTrue(p["ingress-filtering"])) {
      findings.push({
        severity: "low",
        code: "bridge-port-ingress-filtering-disabled",
        bridge: br,
        interface: iface,
        detail: `Bridge port '${iface}' on VLAN-filtered bridge '${br}' has ingress-filtering=no, permitting frames with unauthorized VLAN tags on ingress.`,
        remediation: `/interface/bridge/port/set [find where bridge="${br}" interface="${iface}"] ingress-filtering=yes`,
      });
    }
  }

  for (const svi of activeSvis) {
    const parent = String(svi.interface ?? "");
    const vid = Number.parseInt(String(svi["vlan-id"] ?? ""), 10);
    const sviName = String(svi.name ?? "");
    if (bridgeMap.has(parent) && Number.isFinite(vid) && sviName) {
      getCell(parent, vid).svi_interfaces.add(sviName);
    }
  }

  // Evaluate bridge-level & VLAN-level invariants
  for (const [brName, brObj] of bridgeMap.entries()) {
    const vlanFiltering = isTrue(brObj["vlan-filtering"]);
    const bridgePvid = Number.parseInt(String(brObj.pvid ?? "1"), 10);
    const brHasExplicitVlans = activeBridgeVlans.some(
      (v) => String(v.bridge ?? "") === brName && !isTrue(v.dynamic)
    );
    const brHasCustomPvid = activePorts.some(
      (p) => String(p.bridge ?? "") === brName && Number.parseInt(String(p.pvid ?? "1"), 10) !== 1
    );

    if (!vlanFiltering && (brHasExplicitVlans || brHasCustomPvid)) {
      findings.push({
        severity: "medium",
        code: "bridge-vlan-filtering-disabled",
        bridge: brName,
        detail: `Bridge '${brName}' defines /interface/bridge/vlan entries or non-default port PVIDs, but vlan-filtering=no — VLAN tags and PVID isolation are NOT enforced.`,
        remediation: `Verify management CPU port membership first, then enable in Safe Mode: /interface/bridge/set "${brName}" vlan-filtering=yes`,
      });
    }

    for (const cell of cells.values()) {
      if (cell.bridge !== brName) continue;
      const cpuTagged =
        cell.configured_tagged.has(brName) ||
        cell.current_tagged.has(brName) ||
        (bridgePvid === cell.vlan_id && String(brObj["frame-types"] ?? "admit-all") !== "admit-only-vlan-tagged");

      if (vlanFiltering && cell.svi_interfaces.size > 0 && !cpuTagged) {
        const svis = Array.from(cell.svi_interfaces).join(", ");
        findings.push({
          severity: "high",
          code: "svi-missing-bridge-cpu-tagged",
          bridge: brName,
          vlan_id: cell.vlan_id,
          detail: `L3 VLAN interface(s) [${svis}] sit on bridge '${brName}' (vlan-id=${cell.vlan_id}), but '${brName}' itself is NOT in tagged= of /interface/bridge/vlan — CPU L3 traffic for VLAN ${cell.vlan_id} is blackholed!`,
          remediation: cell.hasExplicitBridgeVlanRow
            ? `/interface/bridge/vlan/set [find where bridge="${brName}" vlan-ids~"(^|,)${cell.vlan_id}(,|\$)"] tagged=([get [find where bridge="${brName}" vlan-ids~"(^|,)${cell.vlan_id}(,|\$)"] tagged], "${brName}")`
            : `/interface/bridge/vlan/add bridge="${brName}" vlan-ids=${cell.vlan_id} tagged="${brName}"`,
        });
      }

      if (vlanFiltering && cell.pvid_ports.size > 0 && cell.hasExplicitBridgeVlanRow) {
        for (const pName of cell.pvid_ports) {
          const admitted =
            cell.configured_untagged.has(pName) ||
            cell.current_untagged.has(pName) ||
            cell.configured_tagged.has(pName);
          if (!admitted && cell.current_untagged.size > 0) {
            findings.push({
              severity: "medium",
              code: "port-pvid-unlisted-in-vlan-row",
              bridge: brName,
              vlan_id: cell.vlan_id,
              interface: pName,
              detail: `Port '${pName}' has pvid=${cell.vlan_id}, but is absent from current/configured untagged membership of VLAN ${cell.vlan_id} on '${brName}'.`,
              remediation: `Verify frame-types on '${pName}' or add '${pName}' to untagged= of VLAN ${cell.vlan_id} on '${brName}'.`,
            });
          }
        }
      }
    }
  }

  let vlanMatrix = Array.from(cells.values())
    .map((c) => {
      const brObj = bridgeMap.get(c.bridge);
      const bridgePvid = Number.parseInt(String(brObj?.pvid ?? "1"), 10);
      const cpuReachable =
        !isTrue(brObj?.["vlan-filtering"]) ||
        c.configured_tagged.has(c.bridge) ||
        c.current_tagged.has(c.bridge) ||
        bridgePvid === c.vlan_id;
      return {
        bridge: c.bridge,
        vlan_id: c.vlan_id,
        configured_tagged: Array.from(c.configured_tagged),
        configured_untagged: Array.from(c.configured_untagged),
        current_tagged: Array.from(c.current_tagged),
        current_untagged: Array.from(c.current_untagged),
        pvid_ports: Array.from(c.pvid_ports),
        svi_interfaces: Array.from(c.svi_interfaces),
        cpu_bridge_reachable: cpuReachable,
      };
    })
    .sort((a, b) => a.bridge.localeCompare(b.bridge) || a.vlan_id - b.vlan_id);

  if (opts.filterVlanId !== undefined) {
    vlanMatrix = vlanMatrix.filter((m) => m.vlan_id === opts.filterVlanId);
  }
  if (opts.filterInterface) {
    const needle = opts.filterInterface;
    vlanMatrix = vlanMatrix.filter(
      (m) =>
        m.configured_tagged.includes(needle) ||
        m.configured_untagged.includes(needle) ||
        m.current_tagged.includes(needle) ||
        m.current_untagged.includes(needle) ||
        m.pvid_ports.includes(needle) ||
        m.svi_interfaces.includes(needle)
    );
  }

  const allHosts = opts.fdbHosts ?? [];
  const macNeedle = opts.filterMac?.trim().toLowerCase();
  const filteredHosts = allHosts.filter((h) => {
    if (opts.filterVlanId !== undefined && Number(h.vid ?? -1) !== opts.filterVlanId) {
      return false;
    }
    if (opts.filterInterface && String(h["on-interface"] ?? h.interface ?? "") !== opts.filterInterface) {
      return false;
    }
    if (macNeedle && !String(h["mac-address"] ?? "").toLowerCase().includes(macNeedle)) {
      return false;
    }
    return true;
  });

  const bridgeSummaries = Array.from(bridgeMap.values()).map((b) => ({
    name: b.name,
    vlan_filtering: isTrue(b["vlan-filtering"]),
    protocol_mode: b["protocol-mode"] ?? "rstp",
    pvid: Number.parseInt(String(b.pvid ?? "1"), 10),
    frame_types: b["frame-types"] ?? "admit-all",
    ingress_filtering: b["ingress-filtering"] ?? null,
    igmp_snooping: isTrue(b["igmp-snooping"]),
    dhcp_snooping: isTrue(b["dhcp-snooping"]),
    mac_address: b["mac-address"] ?? null,
  }));

  const sevOrder: Record<BridgeVlanFinding["severity"], number> = {
    high: 0,
    medium: 1,
    low: 2,
    info: 3,
  };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

  const fdbCap = Math.max(1, Math.min(100, opts.fdbLimit ?? 30));
  const compactHosts = filteredHosts.map((h) => ({
    mac_address: h["mac-address"] ?? null,
    vid: h.vid ?? null,
    interface: h["on-interface"] ?? h.interface ?? null,
    bridge: h.bridge ?? null,
    dynamic: isTrue(h.dynamic),
    local: isTrue(h.local),
    ...(h.age !== undefined ? { age: h.age } : {}),
  }));

  let fdbSlice = compactHosts.slice(0, fdbCap);
  let fdbTruncated = compactHosts.length > fdbSlice.length;

  const buildOut = (entries: Array<Record<string, unknown>>, truncated: boolean) => ({
    bridges: bridgeSummaries,
    vlan_matrix: vlanMatrix,
    hw_offload_summary: {
      total_ports: activePorts.length,
      hw_offloaded_active: hwActiveCount,
      hw_disabled_or_inactive: hwInactive,
    },
    fdb_summary: {
      total_entries: allHosts.length,
      matched_entries: filteredHosts.length,
      returned_entries: entries.length,
      truncated,
      entries,
    },
    findings,
  });

  let out = buildOut(fdbSlice, fdbTruncated);
  while (fdbSlice.length > 0 && Buffer.byteLength(JSON.stringify(out), "utf8") > 24000) {
    fdbSlice = fdbSlice.slice(0, Math.max(0, Math.floor(fdbSlice.length / 2)));
    fdbTruncated = true;
    out = buildOut(fdbSlice, true);
  }
  return out;
}

export function registerL2Ipv6SnifferTools(
  server: McpServer,
  manager: RouterManager
): void {
  // 4. Read-Only Bridge VLAN Filtering, CPU-Tag Lockout & FDB/L2HW Analyzer
  const DiagnoseBridgeVlanSchema = z
    .object({
      ...RouterParamShape,
      bridge: z
        .string()
        .min(1)
        .optional()
        .describe("Optional bridge name filter (e.g. 'bridge' or 'br-main')"),
      vlan_id: z
        .number()
        .int()
        .min(1)
        .max(4094)
        .optional()
        .describe("Optional VLAN ID filter (1-4094)"),
      interface_filter: z
        .string()
        .min(1)
        .optional()
        .describe("Optional bridge port or SVI interface name filter (e.g. 'sfp-sfpplus1', 'vlan20')"),
      mac_address: z
        .string()
        .min(2)
        .optional()
        .describe("Optional full or partial MAC substring filter for FDB host table (/interface/bridge/host)"),
      include_fdb: z
        .boolean()
        .default(true)
        .describe("Fetch /interface/bridge/host MAC forwarding database entries (default: true)"),
      fdb_limit: z
        .number()
        .int()
        .min(1)
        .max(100)
        .default(30)
        .describe("Maximum FDB MAC entries to include in fdb_summary (1-100, default: 30; auto-bounded to fit 32KB budget)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_diagnose_bridge_vlan",
    {
      title: "Diagnose Bridge VLAN Filtering, SVI CPU Tags, L2HW Offload & FDB MAC Table",
      description: `Read-only L2 switching & VLAN consistency analyzer across /interface/bridge, /interface/bridge/port, /interface/bridge/vlan, /interface/vlan, and /interface/bridge/host.

Detects RouterOS 7 CPU bridge-tag lockouts on L3 VLAN SVIs, disabled vlan-filtering with active VLAN rules, port PVID mismatches, inactive L2 hardware offloading, and looks up MAC addresses in the bridge FDB.`,
      inputSchema: DiagnoseBridgeVlanSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);

        const [bridgesRes, portsRes, vlansRes, svisRes, fdbRes] = await Promise.all([
          manager.queryMenu({
            routerId: profile.id,
            menuPath: "interface/bridge",
            filterParams: args.bridge ? { name: args.bridge } : undefined,
            protocol: proto,
            readOnly: true,
          }),
          manager.queryMenu({
            routerId: profile.id,
            menuPath: "interface/bridge/port",
            filterParams: args.bridge ? { bridge: args.bridge } : undefined,
            protocol: proto,
            readOnly: true,
          }),
          manager.queryMenu({
            routerId: profile.id,
            menuPath: "interface/bridge/vlan",
            filterParams: args.bridge ? { bridge: args.bridge } : undefined,
            protocol: proto,
            readOnly: true,
          }),
          manager.queryMenu({
            routerId: profile.id,
            menuPath: "interface/vlan",
            protocol: proto,
            readOnly: true,
          }),
          args.include_fdb
            ? manager
                .queryMenu({
                  routerId: profile.id,
                  menuPath: "interface/bridge/host",
                  proplist: [
                    ".id",
                    "mac-address",
                    "vid",
                    "on-interface",
                    "bridge",
                    "dynamic",
                    "local",
                    "age",
                  ],
                  filterParams: args.bridge ? { bridge: args.bridge } : undefined,
                  protocol: proto,
                  readOnly: true,
                })
                .catch(() => ({ items: [] as Record<string, unknown>[] }))
            : Promise.resolve({ items: [] as Record<string, unknown>[] }),
        ]);

        const analysis = analyzeBridgeVlanTopology({
          bridges: bridgesRes.items,
          ports: portsRes.items,
          bridgeVlans: vlansRes.items,
          vlanInterfaces: svisRes.items,
          fdbHosts: fdbRes.items,
          filterVlanId: args.vlan_id,
          filterMac: args.mac_address,
          filterInterface: args.interface_filter,
          fdbLimit: args.fdb_limit,
        });

        return buildSingleResult({
          title: `Bridge VLAN & FDB Diagnostics: ${profile.id}${args.bridge ? ` (${args.bridge})` : ""}`,
          router: profile.id,
          protocol: proto,
          data: analysis,
          responseFormat: args.response_format,
        });
      })
  );

  // 5. Bounded Safe Packet Sniffer (/tool/sniffer)
  const PacketCaptureSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum(["capture", "status", "hosts", "protocols", "read_packets"])
        .default("capture")
        .describe(
          "'capture' runs a bounded in-memory header capture and guarantees /tool/sniffer/stop; 'status'/'hosts'/'protocols' are read-only; 'read_packets' reads existing sniffer buffer"
        ),
      interface: z
        .string()
        .optional()
        .describe("Interface filter for action='capture' (e.g. 'ether1', 'wg0', or 'all')"),
      ip_address: z
        .string()
        .optional()
        .describe("IPv4/IPv6 host or CIDR filter (e.g. '10.10.20.1', '192.168.88.0/24')"),
      port: z
        .string()
        .optional()
        .describe("TCP/UDP port filter (e.g. '51820', '1812,1813', '179')"),
      ip_protocol: z
        .string()
        .optional()
        .describe("IP protocol filter (e.g. 'tcp', 'udp', 'icmp', 'vrrp', 'ospf', 'ipsec-esp')"),
      mac_protocol: z
        .string()
        .optional()
        .describe("EtherType / MAC protocol filter (e.g. 'ip', 'ipv6', 'arp', 'vlan', 'pppoe')"),
      vlan_id: z
        .string()
        .optional()
        .describe("VLAN ID filter (e.g. '10' or '10,20')"),
      direction: z
        .enum(["any", "rx", "tx"])
        .default("any")
        .describe("Packet direction filter ('any', 'rx', or 'tx')"),
      duration_sec: z
        .number()
        .int()
        .min(1)
        .max(10)
        .default(3)
        .describe("Capture duration in seconds before stopping (1-10, default: 3)"),
      memory_limit_kb: z
        .number()
        .int()
        .min(64)
        .max(1024)
        .default(256)
        .describe("Bounded RAM buffer limit in KiB (64-1024, default: 256; never writes .pcap to NAND flash)"),
      only_headers: z
        .boolean()
        .default(true)
        .describe("Capture packet headers only (default: true; avoids capturing L7 payload secrets)"),
      max_packets: z
        .number()
        .int()
        .min(1)
        .max(200)
        .default(50)
        .describe("Maximum packet rows to return (1-200, default: 50)"),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_packet_capture",
    {
      title: "Run Bounded In-Memory Packet Sniffer (/tool/sniffer)",
      description: `Capture and inspect live packet headers (direction rx/tx, src/dst MAC & IP:port, TCP flags, VLAN ID, protocol, packet size) via /tool/sniffer in bounded RAM (no NAND flash writes), guaranteeing /tool/sniffer/stop and restoring prior settings.

WARNING: Like /tool/torch, active /tool/sniffer temporarily bypasses IPv4 FastTrack for matching flows during the 1–10s capture window.`,
      inputSchema: PacketCaptureSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);
        const progress = createProgressReporter(extra);

        if (args.action === "status") {
          const res = await manager.queryMenu({
            routerId: profile.id,
            menuPath: "tool/sniffer",
            protocol: proto,
            readOnly: true,
          });
          return buildSingleResult({
            title: `Packet Sniffer Status: ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: res.items[0] ?? {},
            responseFormat: args.response_format,
          });
        }

        if (args.action === "hosts" || args.action === "protocols" || args.action === "read_packets") {
          const sub =
            args.action === "hosts"
              ? "tool/sniffer/host"
              : args.action === "protocols"
                ? "tool/sniffer/protocol"
                : "tool/sniffer/packet";
          const res = await manager.queryMenu({
            routerId: profile.id,
            menuPath: sub,
            protocol: proto,
            readOnly: args.action !== "read_packets",
          });
          return buildPaginatedResult({
            title: `Packet Sniffer (${args.action})`,
            router: profile.id,
            protocol: proto,
            menu: sub,
            allItems: res.items,
            limit: args.action === "read_packets" ? Math.min(args.limit, args.max_packets) : args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        // action === "capture"
        const prevRes = await manager.queryMenu({
          routerId: profile.id,
          menuPath: "tool/sniffer",
          protocol: proto,
          readOnly: false,
        });
        const prevCfg = prevRes.items[0] ?? {};

        const restoreKeys = [
          "filter-interface",
          "filter-ip-address",
          "filter-port",
          "filter-ip-protocol",
          "filter-mac-protocol",
          "filter-vlan",
          "filter-direction",
          "memory-limit",
          "only-headers",
          "streaming-enabled",
        ] as const;

        await manager
          .runCommand({
            routerId: profile.id,
            commandPath: "tool/sniffer/stop",
            params: {},
            protocol: proto,
          })
          .catch(() => {});

        try {
          await manager.runCommand({
            routerId: profile.id,
            commandPath: "tool/sniffer/set",
            params: {
              "file-name": "",
              "streaming-enabled": "no",
              "memory-limit": `${args.memory_limit_kb}KiB`,
              "only-headers": args.only_headers ? "yes" : "no",
              "filter-interface": args.interface ?? "",
              "filter-ip-address": args.ip_address ?? "",
              "filter-port": args.port ?? "",
              "filter-ip-protocol": args.ip_protocol ?? "",
              "filter-mac-protocol": args.mac_protocol ?? "",
              "filter-vlan": args.vlan_id ?? "",
              "filter-direction": args.direction,
            },
            protocol: proto,
          });

          await progress.report(0, args.duration_sec, `Capturing packets for ${args.duration_sec}s...`);
          await manager.runCommand({
            routerId: profile.id,
            commandPath: "tool/sniffer/start",
            params: {},
            protocol: proto,
          });

          await new Promise<void>((resolve) => setTimeout(resolve, args.duration_sec * 1000));
        } finally {
          await manager
            .runCommand({
              routerId: profile.id,
              commandPath: "tool/sniffer/stop",
              params: {},
              protocol: proto,
            })
            .catch(() => {});
        }

        await progress.report(args.duration_sec, args.duration_sec, "Reading captured packet headers...");

        const [packetsRes, protocolsRes, hostsRes] = await Promise.all([
          manager.queryMenu({
            routerId: profile.id,
            menuPath: "tool/sniffer/packet",
            proplist: [
              "number",
              "time",
              "interface",
              "direction",
              "src-mac-address",
              "dst-mac-address",
              "vlan-id",
              "src-address",
              "dst-address",
              "protocol",
              "ip-protocol",
              "size",
              "tcp-flags",
              "dscp",
              "fragment-offset",
            ],
            protocol: proto,
            readOnly: false,
          }),
          manager
            .queryMenu({
              routerId: profile.id,
              menuPath: "tool/sniffer/protocol",
              protocol: proto,
              readOnly: false,
            })
            .catch(() => ({ items: [] as Record<string, unknown>[] })),
          manager
            .queryMenu({
              routerId: profile.id,
              menuPath: "tool/sniffer/host",
              protocol: proto,
              readOnly: false,
            })
            .catch(() => ({ items: [] as Record<string, unknown>[] })),
        ]);

        // Best-effort restore of previous non-file sniffer filter configuration
        const restorePayload: Record<string, unknown> = {};
        for (const k of restoreKeys) {
          if (prevCfg[k] !== undefined) {
            restorePayload[k] = prevCfg[k];
          }
        }
        if (Object.keys(restorePayload).length > 0) {
          await manager
            .runCommand({
              routerId: profile.id,
              commandPath: "tool/sniffer/set",
              params: restorePayload,
              protocol: proto,
            })
            .catch(() => {});
        }

        const packets = packetsRes.items.slice(0, args.max_packets);
        return buildSingleResult({
          title: `Packet Sniffer Capture (${packetsRes.items.length} packet(s) in ${args.duration_sec}s)`,
          router: profile.id,
          protocol: proto,
          data: {
            duration_sec: args.duration_sec,
            only_headers: args.only_headers,
            memory_limit_kb: args.memory_limit_kb,
            fasttrack_note:
              "IPv4 FastTrack was temporarily bypassed only during the active capture window and is now restored after /tool/sniffer/stop.",
            filters: {
              interface: args.interface ?? "all",
              ip_address: args.ip_address ?? null,
              port: args.port ?? null,
              ip_protocol: args.ip_protocol ?? null,
              vlan_id: args.vlan_id ?? null,
              direction: args.direction,
            },
            total_captured: packetsRes.items.length,
            returned_packets: packets.length,
            protocols: protocolsRes.items.slice(0, 20),
            top_hosts: hostsRes.items.slice(0, 20),
            packets,
          },
          responseFormat: args.response_format,
        });
      })
  );

  // 6. Dual-Stack IPv6 Neighbor Discovery (SLAAC/RA), DHCPv6-PD Client & DHCPv6 Server
  const ManageIpv6NdDhcpSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "ipv6_settings",
          "nd",
          "nd_prefix",
          "nd_prefix_default",
          "dhcpv6_client",
          "dhcpv6_server",
          "dhcpv6_binding",
          "dhcpv6_option",
          "dhcpv6_relay",
        ])
        .default("nd")
        .describe(
          "IPv6 control-plane menu: 'ipv6_settings' (/ipv6/settings), 'nd' (/ipv6/nd SLAAC Router Advertisements), 'nd_prefix' (/ipv6/nd/prefix), 'nd_prefix_default' (/ipv6/nd/prefix/default), 'dhcpv6_client' (/ipv6/dhcp-client PD), 'dhcpv6_server', 'dhcpv6_binding', 'dhcpv6_option', or 'dhcpv6_relay'"
        ),
      action: z
        .enum([
          "status",
          "list",
          "add",
          "set",
          "remove",
          "enable",
          "disable",
          "release_client",
          "renew_client",
        ])
        .default("status")
        .describe(
          "Use 'status' for full IPv6 SLAAC/RA + DHCPv6-PD + Pool overview, 'release_client'/'renew_client' on target='dhcpv6_client', or CRUD actions"
        ),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Parameters for add/set (e.g. accept-router-advertisements, forward, interface, ra-interval, managed-address-configuration, other-configuration, dns, request='address,prefix', pool-name, pool-prefix-length)"
      ),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_ipv6_nd_dhcp",
    {
      title: "Manage RouterOS 7 IPv6 Neighbor Discovery (SLAAC/RA) & DHCPv6-PD",
      description: `Inspect and configure RouterOS 7.24+ IPv6 control plane: global IPv6 stack settings (/ipv6/settings), SLAAC Router Advertisements (/ipv6/nd, /ipv6/nd/prefix), ISP Prefix Delegation DHCPv6 client (/ipv6/dhcp-client with release/renew), and DHCPv6 server/bindings/options/relay.`,
      inputSchema: ManageIpv6NdDhcpSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const routerId = resolveRouterParam(args);

        if (args.action === "status") {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const safeMenu = async (menuPath: string) => {
            try {
              return (
                await manager.queryMenu({
                  routerId: profile.id,
                  menuPath,
                  protocol: proto,
                  readOnly: true,
                })
              ).items;
            } catch {
              return [];
            }
          };

          const [settings, nd, ndPrefixes, dhcpClients, dhcpServers, pools] = await Promise.all([
            safeMenu("ipv6/settings"),
            safeMenu("ipv6/nd"),
            safeMenu("ipv6/nd/prefix"),
            safeMenu("ipv6/dhcp-client"),
            safeMenu("ipv6/dhcp-server"),
            safeMenu("ipv6/pool"),
          ]);

          return buildSingleResult({
            title: `IPv6 SLAAC/ND & DHCPv6-PD Status: ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: {
              ipv6_settings: settings[0] ?? null,
              nd_interfaces: nd,
              nd_prefixes: ndPrefixes,
              dhcpv6_clients: dhcpClients,
              dhcpv6_servers: dhcpServers,
              ipv6_pools: pools,
            },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "release_client" || args.action === "renew_client") {
          if (args.target !== "dhcpv6_client") {
            throw new Error(`action='${args.action}' is only supported for target='dhcpv6_client'.`);
          }
          if (!args.id) {
            throw new Error(`'id' (.id or interface) is required for action='${args.action}'.`);
          }
          const verb = args.action === "release_client" ? "release" : "renew";
          const res = await manager.runCommand({
            routerId,
            commandPath: `ipv6/dhcp-client/${verb}`,
            params: { numbers: args.id },
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `DHCPv6 Client ${verb.toUpperCase()} (${args.id})`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          ipv6_settings: { menu: "ipv6/settings", singleton: true },
          nd: { menu: "ipv6/nd" },
          nd_prefix: { menu: "ipv6/nd/prefix" },
          nd_prefix_default: { menu: "ipv6/nd/prefix/default", singleton: true },
          dhcpv6_client: { menu: "ipv6/dhcp-client" },
          dhcpv6_server: { menu: "ipv6/dhcp-server" },
          dhcpv6_binding: { menu: "ipv6/dhcp-server/binding" },
          dhcpv6_option: { menu: "ipv6/dhcp-server/option" },
          dhcpv6_relay: { menu: "ipv6/dhcp-relay" },
        };
        const meta = menuMap[args.target];

        return executeCrudAction(manager, {
          routerId,
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `IPv6 (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );
}
