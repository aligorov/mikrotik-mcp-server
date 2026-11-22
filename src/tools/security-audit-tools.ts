import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager, RequestedProtocol } from "../clients/router-manager.js";
import { parseRouterOsDurationSec } from "../monitoring/fleet-watcher.js";
import {
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildSingleResult,
  createProgressReporter,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

export type AuditSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface AuditFinding {
  id: string;
  severity: AuditSeverity;
  category: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface RouterAuditReport {
  router: string;
  host: string;
  reachable: boolean;
  protocol?: "rest" | "api";
  identity?: string;
  version?: string;
  board?: string;
  score: number;
  counts: Record<AuditSeverity, number>;
  findings: AuditFinding[];
  error?: string;
}

export interface FleetAuditReport {
  audited_at: string;
  routers_total: number;
  routers_reachable: number;
  average_score: number;
  fleet_findings: AuditFinding[];
  routers: RouterAuditReport[];
}

function isTrue(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

async function querySafe(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[] | undefined,
  protocol: "rest" | "api"
): Promise<Record<string, unknown>[] | null> {
  try {
    const res = await manager.queryMenu({
      routerId,
      menuPath,
      proplist,
      protocol,
    });
    return res.items;
  } catch {
    return null;
  }
}

export async function runSecurityAudit(
  manager: RouterManager,
  opts: {
    routerIds: string[];
    protocol?: RequestedProtocol;
    minSeverity?: AuditSeverity;
    onProgress?: (done: number, total: number, routerId: string) => Promise<void>;
  }
): Promise<FleetAuditReport> {
  const severityOrder: Record<AuditSeverity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
  };
  const minRank = severityOrder[opts.minSeverity ?? "info"];
  const protoReq = opts.protocol ?? "auto";
  let completed = 0;

  const routerReports = await Promise.all(
    opts.routerIds.map(async (id): Promise<RouterAuditReport> => {
      if (!manager.registry.has(id)) {
        return {
          router: id,
          host: "unknown",
          reachable: false,
          score: 0,
          counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          findings: [],
          error: `Unknown router profile '${id}'`,
        };
      }

      const profile = manager.registry.resolve(id);
      let proto: "rest" | "api";
      try {
        proto = manager.resolveProtocol(profile, protoReq);
      } catch (err) {
        return {
          router: profile.id,
          host: profile.host,
          reachable: false,
          score: 0,
          counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          findings: [],
          error: err instanceof Error ? err.message : String(err),
        };
      }

      const [identity, resource] = await Promise.all([
        querySafe(manager, profile.id, "system/identity", ["name"], proto),
        querySafe(
          manager,
          profile.id,
          "system/resource",
          [
            "version",
            "board-name",
            "cpu-load",
            "free-memory",
            "total-memory",
            "free-hdd-space",
            "total-hdd-space",
            "write-sect-total",
            "bad-blocks",
          ],
          proto
        ),
      ]);

      if (!resource || resource.length === 0) {
        completed++;
        await opts.onProgress?.(completed, opts.routerIds.length, profile.id);
        return {
          router: profile.id,
          host: profile.host,
          reachable: false,
          protocol: proto,
          score: 0,
          counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
          findings: [
            {
              id: "connectivity-unreachable",
              severity: "critical",
              category: "connectivity",
              title: "Router unreachable during audit",
              detail: `Could not reach ${profile.host} via ${proto}.`,
              remediation: "Verify network route, firewall input rules, and API/REST service status.",
            },
          ],
          error: `Unreachable via ${proto}`,
        };
      }

      const [
        services,
        webserver,
        filterRules,
        mangleRules,
        queuesSimple,
        queuesTree,
        ipsecPolicies,
        dns,
        routerboard,
        macServer,
        macWinbox,
        neighborSettings,
        upnp,
        proxy,
        socks,
        certs,
        vrrp,
        connTrack,
        wgPeers,
      ] = await Promise.all([
        querySafe(manager, profile.id, "ip/service", ["name", "port", "address", "disabled"], proto),
        querySafe(manager, profile.id, "ip/service/webserver", undefined, proto),
        querySafe(
          manager,
          profile.id,
          "ip/firewall/filter",
          ["chain", "action", "in-interface-list", "in-interface", "protocol", "dst-port", "disabled", "comment"],
          proto
        ),
        querySafe(manager, profile.id, "ip/firewall/mangle", ["chain", "action", "disabled"], proto),
        querySafe(manager, profile.id, "queue/simple", ["name", "disabled"], proto),
        querySafe(manager, profile.id, "queue/tree", ["name", "disabled"], proto),
        querySafe(manager, profile.id, "ip/ipsec/policy", ["dst-address", "disabled", "template"], proto),
        querySafe(manager, profile.id, "ip/dns", ["allow-remote-requests", "servers", "use-doh-server"], proto),
        querySafe(manager, profile.id, "system/routerboard", ["current-firmware", "upgrade-firmware", "model"], proto),
        querySafe(manager, profile.id, "tool/mac-server", ["allowed-interface-list"], proto),
        querySafe(manager, profile.id, "tool/mac-server/mac-winbox", ["allowed-interface-list"], proto),
        querySafe(manager, profile.id, "ip/neighbor/discovery-settings", ["discover-interface-list"], proto),
        querySafe(manager, profile.id, "ip/upnp", ["enabled"], proto),
        querySafe(manager, profile.id, "ip/proxy", ["enabled"], proto),
        querySafe(manager, profile.id, "ip/socks", ["enabled"], proto),
        querySafe(manager, profile.id, "certificate", ["name", "expired", "invalid-after", "days-left"], proto),
        querySafe(manager, profile.id, "interface/vrrp", ["name", "sync-connection-tracking", "disabled"], proto),
        querySafe(manager, profile.id, "ip/firewall/connection/tracking", ["enabled"], proto),
        querySafe(manager, profile.id, "interface/wireguard/peers", ["name", "interface", "last-handshake", "disabled"], proto),
      ]);

      const findings: AuditFinding[] = [];
      const addFinding = (f: AuditFinding) => findings.push(f);

      // 1. Management services
      for (const svc of services ?? []) {
        if (isTrue(svc.disabled)) continue;
        const name = String(svc.name ?? "").toLowerCase();
        const addr = String(svc.address ?? "").trim();
        if (name === "telnet" || name === "ftp") {
          addFinding({
            id: `service-insecure-${name}`,
            severity: "critical",
            category: "services",
            title: `Insecure legacy service '${name}' is enabled`,
            detail: `Service '${name}' (port ${svc.port ?? "?"}) transmits credentials in cleartext.`,
            remediation: `/ip/service/disable ${name}`,
          });
        } else if ((name === "www" || name === "api") && !addr) {
          addFinding({
            id: `service-plaintext-unrestricted-${name}`,
            severity: "high",
            category: "services",
            title: `Plaintext service '${name}' has no IP address restriction`,
            detail: `'${name}' (port ${svc.port ?? "?"}) is enabled with empty 'address' allowlist.`,
            remediation: `/ip/service/set ${name} address=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12 (or switch to ${name}-ssl)`,
          });
        } else if (["winbox", "ssh", "www-ssl", "api-ssl"].includes(name) && !addr) {
          addFinding({
            id: `service-unrestricted-${name}`,
            severity: "medium",
            category: "services",
            title: `Management service '${name}' has no 'address' allowlist`,
            detail: `'${name}' (port ${svc.port ?? "?"}) accepts connections from any source IP allowed by firewall.`,
            remediation: `/ip/service/set ${name} address=<mgmt-subnet>`,
          });
        }
      }

      // 2. Webserver REST plain
      const ws0 = webserver?.[0];
      if (ws0 && isTrue(ws0["rest-plain"])) {
        addFinding({
          id: "webserver-rest-plain",
          severity: "low",
          category: "services",
          title: "Plaintext REST API (rest-plain) is enabled",
          detail: "/ip/service/webserver has rest-plain=yes; ensure www is restricted to management/container subnets.",
          remediation: "Prefer www-ssl (rest-secure=yes) and restrict /ip/service/www address.",
        });
      }

      // 3. Firewall filter checks
      const activeFilter = (filterRules ?? []).filter((r) => !isTrue(r.disabled));
      const hasInputDrop = activeFilter.some(
        (r) =>
          String(r.chain ?? "") === "input" &&
          (String(r.action ?? "") === "drop" || String(r.action ?? "") === "reject")
      );
      const hasForwardDrop = activeFilter.some(
        (r) =>
          String(r.chain ?? "") === "forward" &&
          (String(r.action ?? "") === "drop" || String(r.action ?? "") === "reject")
      );

      if (filterRules && activeFilter.length === 0) {
        addFinding({
          id: "firewall-empty",
          severity: "critical",
          category: "firewall",
          title: "No active IPv4 firewall filter rules configured",
          detail: "/ip/firewall/filter contains zero enabled rules — router accepts all input and forwarded traffic.",
          remediation: "Configure stateful established/related accept rules and drop invalid + non-LAN input/forward traffic.",
        });
      } else {
        if (filterRules && !hasInputDrop) {
          addFinding({
            id: "firewall-no-input-drop",
            severity: "critical",
            category: "firewall",
            title: "Missing drop/reject rule in 'input' chain",
            detail: "No enabled drop/reject rule found in /ip/firewall/filter chain=input.",
            remediation: "Add a final 'chain=input in-interface-list=!LAN action=drop' (verify management access first with Safe Mode!).",
          });
        }
        if (filterRules && !hasForwardDrop) {
          addFinding({
            id: "firewall-no-forward-drop",
            severity: "high",
            category: "firewall",
            title: "Missing drop/reject rule in 'forward' chain",
            detail: "No enabled drop/reject rule found in /ip/firewall/filter chain=forward.",
            remediation: "Add 'chain=forward connection-state=new connection-nat-state=!dstnat in-interface-list=WAN action=drop'.",
          });
        }
      }

      // 4. FastTrack vs QoS / Mangle / IPsec trap
      const hasFasttrack = activeFilter.some(
        (r) => String(r.action ?? "") === "fasttrack-connection"
      );
      if (hasFasttrack) {
        const activeSimple = (queuesSimple ?? []).filter((q) => !isTrue(q.disabled)).length;
        const activeTree = (queuesTree ?? []).filter((q) => !isTrue(q.disabled)).length;
        const activeMangle = (mangleRules ?? []).filter((m) => !isTrue(m.disabled)).length;
        const activeIpsec = (ipsecPolicies ?? []).filter(
          (p) => !isTrue(p.disabled) && !isTrue(p.template)
        ).length;
        const conflicts: string[] = [];
        if (activeSimple > 0) conflicts.push(`${activeSimple} simple queue(s)`);
        if (activeTree > 0) conflicts.push(`${activeTree} queue tree(s)`);
        if (activeMangle > 0) conflicts.push(`${activeMangle} mangle rule(s)`);
        if (activeIpsec > 0) conflicts.push(`${activeIpsec} IPsec policy(ies)`);
        if (conflicts.length > 0) {
          addFinding({
            id: "firewall-fasttrack-conflict",
            severity: "medium",
            category: "firewall",
            title: "FastTrack enabled alongside QoS/Mangle/IPsec",
            detail: `FastTrack bypasses queues, mangle, and IPsec unless explicitly excluded. Active: ${conflicts.join(", ")}.`,
            remediation: "Restrict fasttrack rule (e.g. connection-mark=no-mark, ipsec-policy=out,none) or disable fasttrack for shaped/PBR flows.",
          });
        }
      }

      // 5. DNS open resolver risk
      const dns0 = dns?.[0];
      if (dns0 && isTrue(dns0["allow-remote-requests"])) {
        if (!hasInputDrop) {
          addFinding({
            id: "dns-open-resolver",
            severity: "critical",
            category: "dns",
            title: "Potential Open DNS Resolver on WAN",
            detail: "allow-remote-requests=yes while firewall input chain has no drop rule.",
            remediation: "Drop UDP/TCP port 53 from WAN in /ip/firewall/filter chain=input.",
          });
        } else {
          addFinding({
            id: "dns-remote-requests-info",
            severity: "info",
            category: "dns",
            title: "DNS allow-remote-requests is enabled",
            detail: "Ensure WAN input traffic to UDP/TCP 53 is dropped by firewall filter rules.",
            remediation: "Verify input chain drops non-LAN DNS queries.",
          });
        }
      }

      // 6. L2 / Proxy / UPnP exposure
      if (macServer?.[0] && String(macServer[0]["allowed-interface-list"] ?? "").toLowerCase() === "all") {
        addFinding({
          id: "l2-mac-server-all",
          severity: "medium",
          category: "hardening",
          title: "MAC-Telnet server allowed on all interfaces",
          detail: "/tool/mac-server allowed-interface-list is 'all'.",
          remediation: "/tool/mac-server/set allowed-interface-list=LAN (or none)",
        });
      }
      if (macWinbox?.[0] && String(macWinbox[0]["allowed-interface-list"] ?? "").toLowerCase() === "all") {
        addFinding({
          id: "l2-mac-winbox-all",
          severity: "medium",
          category: "hardening",
          title: "MAC-WinBox allowed on all interfaces",
          detail: "/tool/mac-server/mac-winbox allowed-interface-list is 'all'.",
          remediation: "/tool/mac-server/mac-winbox/set allowed-interface-list=LAN",
        });
      }
      if (
        neighborSettings?.[0] &&
        String(neighborSettings[0]["discover-interface-list"] ?? "").toLowerCase() === "all"
      ) {
        addFinding({
          id: "l2-mndp-all",
          severity: "low",
          category: "hardening",
          title: "Neighbor discovery (MNDP/LLDP/CDP) enabled on all interfaces",
          detail: "Broadcasts board model, version, and identity on WAN interfaces.",
          remediation: "/ip/neighbor/discovery-settings/set discover-interface-list=LAN",
        });
      }
      if (upnp?.[0] && isTrue(upnp[0].enabled)) {
        addFinding({
          id: "service-upnp-enabled",
          severity: "medium",
          category: "hardening",
          title: "UPnP is enabled",
          detail: "LAN clients can dynamically open inbound NAT pinholes without administrator approval.",
          remediation: "/ip/upnp/set enabled=no",
        });
      }
      if (proxy?.[0] && isTrue(proxy[0].enabled)) {
        addFinding({
          id: "service-http-proxy-enabled",
          severity: "high",
          category: "hardening",
          title: "RouterOS HTTP Proxy is enabled",
          detail: "Misconfigured /ip/proxy can become an open proxy.",
          remediation: "/ip/proxy/set enabled=no (unless explicitly required and firewalled)",
        });
      }
      if (socks?.[0] && isTrue(socks[0].enabled)) {
        addFinding({
          id: "service-socks-enabled",
          severity: "high",
          category: "hardening",
          title: "RouterOS SOCKS Proxy is enabled",
          detail: "SOCKS proxy is enabled under /ip/socks.",
          remediation: "/ip/socks/set enabled=no (unless explicitly required and firewalled)",
        });
      }

      // 7. Firmware & Storage / Resource health
      const rb0 = routerboard?.[0];
      if (
        rb0 &&
        rb0["current-firmware"] &&
        rb0["upgrade-firmware"] &&
        String(rb0["current-firmware"]) !== String(rb0["upgrade-firmware"])
      ) {
        addFinding({
          id: "firmware-upgrade-pending",
          severity: "medium",
          category: "system",
          title: "RouterBOARD firmware out of date",
          detail: `current-firmware=${rb0["current-firmware"]} vs upgrade-firmware=${rb0["upgrade-firmware"]}.`,
          remediation: "Run '/system/routerboard/upgrade' followed by a scheduled reboot.",
        });
      }

      const res0 = resource[0];
      const freeHdd = Number(res0["free-hdd-space"] ?? 0);
      const totalHdd = Number(res0["total-hdd-space"] ?? 0);
      const badBlocks = Number(res0["bad-blocks"] ?? 0);
      const writeSectTotal = Number(res0["write-sect-total"] ?? 0);
      if (totalHdd > 0) {
        const pct = (freeHdd / totalHdd) * 100;
        if (pct < 8) {
          addFinding({
            id: "storage-critical-low",
            severity: "critical",
            category: "storage",
            title: `Critically low internal storage (${pct.toFixed(1)}% free)`,
            detail: `${(freeHdd / (1024 * 1024)).toFixed(1)} MiB free of ${(totalHdd / (1024 * 1024)).toFixed(1)} MiB.`,
            remediation: "Clean old backups/files and move container volumes/logs to external USB/NVMe storage.",
          });
        } else if (pct < 15) {
          addFinding({
            id: "storage-low",
            severity: "high",
            category: "storage",
            title: `Low internal storage (${pct.toFixed(1)}% free)`,
            detail: `${(freeHdd / (1024 * 1024)).toFixed(1)} MiB free of ${(totalHdd / (1024 * 1024)).toFixed(1)} MiB.`,
            remediation: "Remove unused packages/files or relocate container mounts.",
          });
        }
      }
      if (badBlocks > 0) {
        addFinding({
          id: "storage-bad-blocks",
          severity: "critical",
          category: "storage",
          title: `NAND flash reports ${badBlocks}% bad blocks`,
          detail: "Hardware flash degradation detected.",
          remediation: "Maintain off-router config snapshots/backups and plan hardware replacement if growing.",
        });
      }
      if (writeSectTotal > 10_000_000) {
        addFinding({
          id: "storage-nand-wear",
          severity: "medium",
          category: "storage",
          title: `High NAND sector write count (${writeSectTotal.toLocaleString()})`,
          detail: "Heavy writes to internal flash accelerate wear.",
          remediation: "Ensure container data, logs (mcpdisk), and graphs use external storage or RAM.",
        });
      }

      // 8. Certificates
      for (const cert of certs ?? []) {
        const name = String(cert.name ?? "unnamed");
        if (isTrue(cert.expired)) {
          addFinding({
            id: `cert-expired-${name}`,
            severity: "high",
            category: "certificates",
            title: `Certificate '${name}' is expired`,
            detail: `invalid-after=${cert["invalid-after"] ?? "unknown"}.`,
            remediation: "Renew or remove expired certificate under /certificate.",
          });
        } else if (cert["days-left"] !== undefined) {
          const days = Number(cert["days-left"]);
          if (Number.isFinite(days) && days >= 0 && days <= 30) {
            addFinding({
              id: `cert-expiring-${name}`,
              severity: "medium",
              category: "certificates",
              title: `Certificate '${name}' expires in ${days} day(s)`,
              detail: `invalid-after=${cert["invalid-after"] ?? "unknown"}.`,
              remediation: "Renew certificate before expiration to avoid TLS/API/VPN outage.",
            });
          }
        }
      }

      // 9. VRRP HA integrity
      const activeVrrp = (vrrp ?? []).filter((v) => !isTrue(v.disabled));
      const syncVrrp = activeVrrp.filter((v) => isTrue(v["sync-connection-tracking"]));
      if (syncVrrp.length > 1) {
        addFinding({
          id: "vrrp-multiple-conntrack-sync",
          severity: "high",
          category: "ha",
          title: `Multiple VRRP interfaces have sync-connection-tracking=yes (${syncVrrp.length})`,
          detail: `Interfaces: ${syncVrrp.map((v) => String(v.name ?? "?")).join(", ")}. MikroTik requires sync-connection-tracking=yes on ONLY ONE lead group-authority VRRP interface.`,
          remediation: "Keep sync-connection-tracking=yes only on the group-authority=self VRRP interface.",
        });
      }
      const ctEnabled = String(connTrack?.[0]?.enabled ?? "").toLowerCase();
      if (syncVrrp.length > 0 && ctEnabled && ctEnabled !== "yes") {
        addFinding({
          id: "vrrp-conntrack-not-forced",
          severity: "high",
          category: "ha",
          title: `Connection tracking is '${ctEnabled}' with VRRP conntrack sync enabled`,
          detail: "An idle backup node with enabled=auto may deactivate connection tracking.",
          remediation: "/ip/firewall/connection/tracking/set enabled=yes",
        });
      }

      // 10. WireGuard stale peers
      const stalePeers = (wgPeers ?? []).filter((p) => {
        if (isTrue(p.disabled)) return false;
        const age = parseRouterOsDurationSec(p["last-handshake"]);
        return age === null || age > 600;
      });
      if (stalePeers.length > 0) {
        addFinding({
          id: "wireguard-stale-peers",
          severity: "low",
          category: "vpn",
          title: `${stalePeers.length} enabled WireGuard peer(s) have stale/missing handshake (>10m)`,
          detail: `Peers: ${stalePeers
            .slice(0, 8)
            .map((p) => `${p.name ?? p.interface ?? "peer"}(${p["last-handshake"] ?? "never"})`)
            .join(", ")}`,
          remediation: "Verify endpoint reachability, UDP listen-port firewall rules, and persistent-keepalive.",
        });
      }

      const counts: Record<AuditSeverity, number> = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
      };
      for (const f of findings) counts[f.severity]++;
      const penalty =
        counts.critical * 25 +
        counts.high * 12 +
        counts.medium * 5 +
        counts.low * 2;
      const score = Math.max(0, 100 - penalty);

      const visibleFindings = findings
        .filter((f) => severityOrder[f.severity] >= minRank)
        .sort((a, b) => severityOrder[b.severity] - severityOrder[a.severity]);

      completed++;
      await opts.onProgress?.(completed, opts.routerIds.length, profile.id);

      return {
        router: profile.id,
        host: profile.host,
        reachable: true,
        protocol: proto,
        identity: identity?.[0]?.name ? String(identity[0].name) : undefined,
        version: res0.version ? String(res0.version) : undefined,
        board: res0["board-name"] ? String(res0["board-name"]) : undefined,
        score,
        counts,
        findings: visibleFindings,
      };
    })
  );

  const reachable = routerReports.filter((r) => r.reachable);
  const fleetFindings: AuditFinding[] = [];

  // Cross-fleet version skew check
  if (reachable.length >= 2) {
    const versions = new Map<string, string[]>();
    for (const r of reachable) {
      const v = r.version ?? "unknown";
      const list = versions.get(v) ?? [];
      list.push(r.router);
      versions.set(v, list);
    }
    if (versions.size > 1) {
      const summary = Array.from(versions.entries())
        .map(([v, rids]) => `${v}: [${rids.join(", ")}]`)
        .join("; ");
      fleetFindings.push({
        id: "fleet-version-skew",
        severity: "medium",
        category: "fleet",
        title: `RouterOS version skew detected across fleet (${versions.size} distinct versions)`,
        detail: summary,
        remediation: "Align RouterOS versions across VRRP/HA pairs and fleet nodes via mikrotik_fleet_updates.",
      });
    }
  }

  const avgScore =
    reachable.length > 0
      ? Math.round(
          reachable.reduce((sum, r) => sum + r.score, 0) / reachable.length
        )
      : 0;

  return {
    audited_at: new Date().toISOString(),
    routers_total: routerReports.length,
    routers_reachable: reachable.length,
    average_score: avgScore,
    fleet_findings: fleetFindings.filter(
      (f) => severityOrder[f.severity] >= minRank
    ),
    routers: routerReports,
  };
}

export function registerSecurityAuditTools(
  server: McpServer,
  manager: RouterManager
): void {
  const SecurityAuditSchema = z
    .object({
      ...RouterParamShape,
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Specific router IDs to audit in parallel"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Audit all routers carrying this tag"),
      all_routers: z
        .boolean()
        .default(false)
        .describe("Audit all configured routers in parallel"),
      min_severity: z
        .enum(["critical", "high", "medium", "low", "info"])
        .default("low")
        .describe("Minimum finding severity to include (default 'low')"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_security_audit",
    {
      title: "Security & Health Hardening Audit (Single or Fleet)",
      description: `Run a fast, deterministic RouterOS 7.24+ security and health audit on one router or across the entire fleet in parallel.

Checks:
  - Insecure/unrestricted services (telnet, ftp, plaintext www/api, unrestricted winbox/ssh, rest-plain)
  - Firewall filter gaps (missing input/forward drop rules) and FastTrack conflicts with Queues/Mangle/IPsec
  - Open DNS resolver exposure, MAC-Telnet/MAC-WinBox/MNDP scope, UPnP/HTTP Proxy/SOCKS exposure
  - RouterBOARD firmware drift, internal storage/NAND wear & bad blocks
  - Expired/expiring TLS certificates, VRRP HA connection-tracking pitfalls, stale WireGuard peers
  - Fleet-wide RouterOS version skew (when auditing 2+ routers)

Returns a 0–100 security score per router and actionable RouterOS remediation commands.`,
      inputSchema: SecurityAuditSchema,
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
        let targetIds: string[];
        if (args.routers && args.routers.length > 0) {
          targetIds = Array.from(new Set(args.routers));
        } else if (args.tag) {
          targetIds = manager.registry
            .list()
            .filter((p) => p.tags.includes(args.tag!))
            .map((p) => p.id);
        } else if (args.all_routers) {
          targetIds = manager.registry.list().map((p) => p.id);
        } else {
          const single = manager.registry.resolve(resolveRouterParam(args));
          targetIds = [single.id];
        }

        if (targetIds.length === 0) {
          throw new Error("No routers matched selection for security audit.");
        }

        await progress.report(0, targetIds.length, "Starting security audit...");
        const report = await runSecurityAudit(manager, {
          routerIds: targetIds,
          protocol: args.protocol,
          minSeverity: args.min_severity,
          onProgress: async (done, total, rid) => {
            await progress.report(done, total, `Audited ${rid} (${done}/${total})`);
          },
        });

        const isFleet = targetIds.length > 1 || args.all_routers || Boolean(args.tag);
        return buildSingleResult({
          title: isFleet
            ? `Fleet Security Audit (avg score: ${report.average_score}/100 across ${report.routers_reachable}/${report.routers_total})`
            : `Security Audit: ${targetIds[0]} (score: ${report.routers[0]?.score ?? 0}/100)`,
          router: isFleet ? "fleet" : targetIds[0],
          protocol: "gateway",
          data: report,
          responseFormat: args.response_format,
        });
      })
  );
}
