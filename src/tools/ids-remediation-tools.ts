import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { RequestedProtocol, RouterManager } from "../clients/router-manager.js";
import { MikroTikError } from "../clients/errors.js";
import { parseRouterOsDurationSec } from "../monitoring/fleet-watcher.js";
import { matchCidr, parseIp } from "../server/ip-filter.js";
import {
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildSingleResult,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

const SURICATA_DROP_LIST = "Suricata_Drop";
const SURICATA_IOC_LIST = "Suricata_IOC_Drop";
const SURICATA_QUARANTINE_LIST = "Suricata_Quarantine";
const MANAGED_LISTS = [
  SURICATA_DROP_LIST,
  SURICATA_IOC_LIST,
  SURICATA_QUARANTINE_LIST,
] as const;

const RAW_SUBCHAIN = "mcp-ids-raw";
const IDS_COMMENT_PREFIX = "[MCP-IDS]";
const MAX_BAN_TIMEOUT_SEC = 7 * 86400; // 7d hard ceiling — dynamic RAM entries only

function isTrue(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

function stripIpAndMask(raw: string): { ip: string; cidr: string } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf("/");
  const ip = (slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx)).trim();
  const parsed = parseIp(ip);
  if (!parsed) return null;
  if (slashIdx !== -1) {
    const mask = Number.parseInt(trimmed.slice(slashIdx + 1).trim(), 10);
    const fullBits = parsed.version === 4 ? 32 : 128;
    if (!Number.isInteger(mask) || mask !== fullBits) {
      return null;
    }
  }
  const canonicalIp = parsed.version === 4 ? ip : ip.replace(/^\[|\]$/g, "");
  return { ip: canonicalIp, cidr: canonicalIp };
}

function extractConnectionHostIp(endpoint: unknown): string | undefined {
  if (typeof endpoint !== "string") return undefined;
  const trimmed = endpoint.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith("[")) {
    const endBracket = trimmed.indexOf("]");
    if (endBracket > 1) return trimmed.slice(1, endBracket);
  }
  // IPv4 with optional :port vs bare IPv6
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0) {
    const beforeColon = trimmed.slice(0, lastColon);
    const afterColon = trimmed.slice(lastColon + 1);
    if (/^\d+$/.test(afterColon) && parseIp(beforeColon)) {
      return beforeColon;
    }
  }
  return parseIp(trimmed) ? trimmed : undefined;
}

function extractIpCandidatesFromString(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  const out: string[] = [];
  for (const token of raw.split(/[\s,;]+/)) {
    const t = token.trim();
    if (!t) continue;
    try {
      if (/^https?:\/\//i.test(t)) {
        const host = new URL(t).hostname.replace(/^\[|\]$/g, "");
        if (parseIp(host)) out.push(host);
        continue;
      }
    } catch {
      // Fall through to host/CIDR check
    }
    const noPort = extractConnectionHostIp(t) ?? t.split("/")[0];
    if (parseIp(noPort)) out.push(noPort);
  }
  return out;
}

function isSpecialReservedIp(ip: string, version: 4 | 6): boolean {
  if (version === 4) {
    return (
      matchCidr(ip, "0.0.0.0/8") ||
      matchCidr(ip, "127.0.0.0/8") ||
      matchCidr(ip, "169.254.0.0/16") ||
      matchCidr(ip, "224.0.0.0/4") ||
      matchCidr(ip, "240.0.0.0/4")
    );
  }
  return (
    matchCidr(ip, "::/128") ||
    matchCidr(ip, "::1/128") ||
    matchCidr(ip, "fe80::/10") ||
    matchCidr(ip, "ff00::/8")
  );
}

function isRfc1918OrUla(ip: string, version: 4 | 6): boolean {
  if (version === 4) {
    return (
      matchCidr(ip, "10.0.0.0/8") ||
      matchCidr(ip, "172.16.0.0/12") ||
      matchCidr(ip, "192.168.0.0/16") ||
      matchCidr(ip, "100.64.0.0/10")
    );
  }
  return matchCidr(ip, "fc00::/7");
}

function isHostOnlyCidrRule(rule: string): boolean {
  const slashIdx = rule.indexOf("/");
  if (slashIdx === -1) return true;
  const hostPart = rule.slice(0, slashIdx).trim();
  const bits = Number.parseInt(rule.slice(slashIdx + 1).trim(), 10);
  const parsed = parseIp(hostPart);
  if (!parsed) return false;
  return parsed.version === 4 ? bits === 32 : bits === 128;
}

function isMenuUnsupportedError(err: unknown): boolean {
  if (err instanceof MikroTikError) {
    if (err.statusCode === 404) return true;
    const msg = err.message.toLowerCase();
    return (
      msg.includes("no such command") ||
      msg.includes("unknown command") ||
      msg.includes("menu path or item .id does not exist")
    );
  }
  return false;
}

async function queryStrict(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[] | undefined,
  protocol: "rest" | "api",
  opts?: { restQuery?: string[]; apiQueries?: string[]; timeoutMs?: number }
): Promise<Record<string, unknown>[]> {
  const res = await manager.queryMenu({
    routerId,
    menuPath,
    proplist,
    restQuery: opts?.restQuery,
    apiQueries: opts?.apiQueries,
    timeoutMs: opts?.timeoutMs,
    protocol,
    readOnly: true,
  });
  return res.items;
}

async function queryOptionalMenu(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[] | undefined,
  protocol: "rest" | "api",
  timeoutMs?: number
): Promise<Record<string, unknown>[]> {
  try {
    return await queryStrict(manager, routerId, menuPath, proplist, protocol, { timeoutMs });
  } catch (err) {
    if (isMenuUnsupportedError(err)) {
      return [];
    }
    throw err;
  }
}

async function queryAddressListTargeted(
  manager: RouterManager,
  routerId: string,
  family: "ip" | "ipv6",
  listNames: string[],
  proplist: string[],
  protocol: "rest" | "api"
): Promise<Record<string, unknown>[]> {
  const restQuery = [
    ...listNames.map((n) => `list=${n}`),
    ...Array(Math.max(0, listNames.length - 1)).fill("#|"),
  ];
  const apiQueries = [
    ...listNames.map((n) => `?list=${n}`),
    ...Array(Math.max(0, listNames.length - 1)).fill("?#|"),
  ];
  return queryStrict(manager, routerId, `${family}/firewall/address-list`, proplist, protocol, {
    restQuery,
    apiQueries,
    timeoutMs: 60_000,
  });
}

async function querySafe(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[] | undefined,
  protocol: "rest" | "api"
): Promise<Record<string, unknown>[]> {
  try {
    const res = await manager.queryMenu({
      routerId,
      menuPath,
      proplist,
      protocol,
      readOnly: true,
    });
    return res.items;
  } catch {
    return [];
  }
}

async function crudAdd(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  params: Record<string, unknown>,
  proto: "rest" | "api"
): Promise<unknown> {
  if (proto === "rest") {
    return manager.getRestClient(routerId, { account: "write" }).client.put(menuPath, params);
  }
  return (
    await manager.runCommand({
      routerId,
      commandPath: `${menuPath}/add`,
      params,
      protocol: "api",
    })
  ).data;
}

async function crudSetById(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  id: string,
  params: Record<string, unknown>,
  proto: "rest" | "api"
): Promise<unknown> {
  if (proto === "rest") {
    return manager
      .getRestClient(routerId, { account: "write" })
      .client.patch(`${menuPath}/${encodeURIComponent(id)}`, params);
  }
  return (
    await manager.runCommand({
      routerId,
      commandPath: `${menuPath}/set`,
      params: { ".id": id, ...params },
      protocol: "api",
    })
  ).data;
}

async function crudRemoveById(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  id: string,
  proto: "rest" | "api"
): Promise<unknown> {
  if (proto === "rest") {
    return manager
      .getRestClient(routerId, { account: "write" })
      .client.delete(`${menuPath}/${encodeURIComponent(id)}`);
  }
  return (
    await manager.runCommand({
      routerId,
      commandPath: `${menuPath}/remove`,
      params: { ".id": id },
      protocol: "api",
    })
  ).data;
}

export interface TopologyGuardrailEvaluation {
  allowed: boolean;
  family: "ip" | "ipv6";
  targetIp: string;
  reasons: string[];
  warnings: string[];
  internalSubnets: string[];
  isInternalTarget: boolean;
  l3hwActive: boolean;
}

/**
 * Evaluate fail-closed topology, anti-spoofing, and L3HW safety guardrails before blocking any IP.
 */
export async function evaluateIdsGuardrails(
  manager: RouterManager,
  opts: {
    routerId: string;
    action: "ban_external" | "block_ioc" | "quarantine_internal";
    targetIp: string;
    protocol: "rest" | "api";
    protoHint?: string;
    flowEstablished?: boolean;
    crowdsecVerified?: boolean;
    allowStatelessUdp?: boolean;
  }
): Promise<TopologyGuardrailEvaluation> {
  const normalized = stripIpAndMask(opts.targetIp);
  if (!normalized) {
    throw new Error(
      `Invalid target_ip '${opts.targetIp}': specify a single valid IPv4 or IPv6 host address.`
    );
  }
  const parsed = parseIp(normalized.ip)!;
  const family: "ip" | "ipv6" = parsed.version === 4 ? "ip" : "ipv6";
  const targetIp = normalized.ip;

  const checkLabels = [
    `${family}/firewall/address-list (My_IP, BF_Allowlist)`,
    `${family}/address`,
    "interface/list/member",
    "interface/wireguard/peers",
    "routing/bgp/session",
    "routing/ospf/neighbor",
    "ip/dns",
    "ip/dns/forwarders",
    "interface/ethernet/switch",
  ] as const;

  const settled = await Promise.allSettled([
    queryAddressListTargeted(
      manager,
      opts.routerId,
      family,
      ["My_IP", "BF_Allowlist"],
      [".id", "list", "address", "disabled", "dynamic"],
      opts.protocol
    ),
    queryStrict(
      manager,
      opts.routerId,
      `${family}/address`,
      ["address", "network", "interface", "disabled"],
      opts.protocol
    ),
    queryStrict(
      manager,
      opts.routerId,
      "interface/list/member",
      ["list", "interface", "disabled"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "interface/wireguard/peers",
      ["name", "endpoint-address", "disabled"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "routing/bgp/session",
      ["name", "remote.address", "established"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "routing/ospf/neighbor",
      ["address", "state"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "ip/dns",
      ["servers", "dynamic-servers", "use-doh-server"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "ip/dns/forwarders",
      ["name", "dns-servers", "doh-servers", "disabled"],
      opts.protocol
    ),
    queryOptionalMenu(
      manager,
      opts.routerId,
      "interface/ethernet/switch",
      ["name", "type", "l3-hw-offloading"],
      opts.protocol
    ),
  ]);

  const reasons: string[] = [];
  const warnings: string[] = [];

  const unwrapRows = (idx: number): Record<string, unknown>[] => {
    const r = settled[idx];
    if (r.status === "fulfilled") return r.value;
    const msg = r.reason instanceof Error ? r.reason.message : String(r.reason);
    reasons.push(
      `Topology guardrail fail-closed: failed to verify ${checkLabels[idx]} (${msg}); refusing automated remediation.`
    );
    return [];
  };

  const addrLists = unwrapRows(0);
  const routerAddrs = unwrapRows(1);
  const ifListMembers = unwrapRows(2);
  const wgPeers = unwrapRows(3);
  const bgpSessions = unwrapRows(4);
  const ospfNeighbors = unwrapRows(5);
  const dnsSingleton = unwrapRows(6);
  const dnsForwarders = unwrapRows(7);
  const switches = unwrapRows(8);

  if (isSpecialReservedIp(targetIp, parsed.version)) {
    reasons.push(`Target IP '${targetIp}' is a loopback, link-local, unspecified, or multicast address.`);
  }

  // Anti-spoofing check for single-packet stateless UDP alerts
  const isUdpAlert = opts.protoHint?.trim().toUpperCase() === "UDP";
  if (
    isUdpAlert &&
    !opts.flowEstablished &&
    !opts.crowdsecVerified &&
    !opts.allowStatelessUdp
  ) {
    reasons.push(
      "Anti-spoofing guardrail: stateless UDP alert cannot trigger automated blocking without flow_established=true, crowdsec_verified=true, or explicit allow_stateless_udp=true."
    );
  }

  const wanIfaces = new Set<string>();
  for (const m of ifListMembers) {
    if (!isTrue(m.disabled) && String(m.list ?? "").toUpperCase() === "WAN") {
      wanIfaces.add(String(m.interface ?? ""));
    }
  }

  const internalSubnets: string[] = [];
  for (const a of routerAddrs) {
    if (isTrue(a.disabled)) continue;
    const rawAddr = String(a.address ?? "").trim();
    const iface = String(a.interface ?? "");
    const ipPart = rawAddr.split("/")[0]?.trim();
    if (ipPart && parseIp(ipPart) && matchCidr(targetIp, ipPart)) {
      reasons.push(
        `Topology guardrail: target '${targetIp}' is one of router '${opts.routerId}'s own interface IPs (${iface}: ${rawAddr}).`
      );
    }
    if (!wanIfaces.has(iface) && rawAddr.includes("/")) {
      const prefixLen = Number.parseInt(rawAddr.split("/")[1] ?? "", 10);
      const netBase = String(a.network ?? "").trim() || ipPart;
      if (netBase && Number.isInteger(prefixLen) && prefixLen > 0) {
        const cidr = `${netBase}/${prefixLen}`;
        if (!internalSubnets.includes(cidr)) internalSubnets.push(cidr);
      }
    }
  }

  for (const entry of addrLists) {
    if (isTrue(entry.disabled)) continue;
    const listName = String(entry.list ?? "");
    const ruleAddr = String(entry.address ?? "").trim();
    if (!ruleAddr) continue;

    if (listName === "My_IP" && matchCidr(targetIp, ruleAddr)) {
      reasons.push(`Topology guardrail: '${targetIp}' is protected by address-list 'My_IP' (${ruleAddr}).`);
    } else if (listName === "BF_Allowlist" && matchCidr(targetIp, ruleAddr)) {
      if (opts.action === "quarantine_internal") {
        if (isHostOnlyCidrRule(ruleAddr)) {
          reasons.push(
            `Topology guardrail: '${targetIp}' is explicitly host-exempted in 'BF_Allowlist' (${ruleAddr}).`
          );
        }
      } else {
        reasons.push(
          `Topology guardrail: '${targetIp}' matches 'BF_Allowlist' (${ruleAddr}); use 'quarantine_internal' if quarantining an internal LAN host.`
        );
      }
    }
  }

  for (const peer of wgPeers) {
    if (isTrue(peer.disabled)) continue;
    const ep = String(peer["endpoint-address"] ?? "").trim();
    if (ep && parseIp(ep) && matchCidr(targetIp, ep)) {
      reasons.push(
        `Topology guardrail: '${targetIp}' is a configured WireGuard peer endpoint (${String(peer.name ?? "wg-peer")}).`
      );
    }
  }

  for (const bgp of bgpSessions) {
    const remote = String(bgp["remote.address"] ?? "").split("/")[0]?.trim();
    if (remote && parseIp(remote) && matchCidr(targetIp, remote)) {
      reasons.push(
        `Topology guardrail: '${targetIp}' is a BGP session peer (${String(bgp.name ?? remote)}).`
      );
    }
  }

  for (const ospf of ospfNeighbors) {
    const nAddr = String(ospf.address ?? "").split("/")[0]?.trim();
    if (nAddr && parseIp(nAddr) && matchCidr(targetIp, nAddr)) {
      reasons.push(`Topology guardrail: '${targetIp}' is an active OSPF neighbor.`);
    }
  }

  const protectedDnsIps = new Set<string>();
  for (const d of dnsSingleton) {
    for (const ip of [
      ...extractIpCandidatesFromString(d.servers),
      ...extractIpCandidatesFromString(d["dynamic-servers"]),
      ...extractIpCandidatesFromString(d["use-doh-server"]),
    ]) {
      protectedDnsIps.add(ip);
    }
  }
  for (const fw of dnsForwarders) {
    if (isTrue(fw.disabled)) continue;
    for (const ip of [
      ...extractIpCandidatesFromString(fw["dns-servers"]),
      ...extractIpCandidatesFromString(fw["doh-servers"]),
    ]) {
      protectedDnsIps.add(ip);
    }
  }
  for (const dnsIp of protectedDnsIps) {
    if (matchCidr(targetIp, dnsIp)) {
      reasons.push(`Topology guardrail: '${targetIp}' is a configured router DNS/DoH server.`);
    }
  }

  const matchesRouterLan = internalSubnets.some((cidr) => matchCidr(targetIp, cidr));
  const isInternalTarget = matchesRouterLan || isRfc1918OrUla(targetIp, parsed.version);

  if (opts.action === "quarantine_internal" && !isInternalTarget) {
    reasons.push(
      `Direction guardrail: '${targetIp}' does not belong to router internal subnets (${internalSubnets.join(", ") || "RFC1918/ULA"}); use action='ban_external' or 'block_ioc' for external IPs.`
    );
  }
  if (
    (opts.action === "ban_external" || opts.action === "block_ioc") &&
    isInternalTarget
  ) {
    reasons.push(
      `Direction guardrail: '${targetIp}' is an internal/private address; use action='quarantine_internal' (${SURICATA_QUARANTINE_LIST}) instead of '${opts.action}'.`
    );
  }

  const l3hwActive = switches.some((s) => isTrue(s["l3-hw-offloading"]));
  if (l3hwActive && opts.action === "quarantine_internal") {
    warnings.push(
      "Stateless L3HW offloading is enabled on switch hardware; inter-VLAN ASIC-routed traffic may bypass software forward filter quarantine unless blocked by switch ACL or excluding the VLAN from L3HW."
    );
  }

  return {
    allowed: reasons.length === 0,
    family,
    targetIp,
    reasons,
    warnings,
    internalSubnets,
    isInternalTarget,
    l3hwActive,
  };
}

async function provisionStaticGuardRules(
  manager: RouterManager,
  opts: {
    routerId: string;
    family: "ip" | "ipv6";
    protocol: "rest" | "api";
    dryRun: boolean;
  }
): Promise<Record<string, unknown>> {
  const [rawRules, filterRules, ifLists] = await Promise.all([
    querySafe(
      manager,
      opts.routerId,
      `${opts.family}/firewall/raw`,
      [".id", "chain", "action", "src-address-list", "dst-address-list", "jump-target", "comment"],
      opts.protocol
    ),
    querySafe(
      manager,
      opts.routerId,
      `${opts.family}/firewall/filter`,
      [".id", "chain", "action", "src-address-list", "in-interface-list", "out-interface-list", "comment", "disabled"],
      opts.protocol
    ),
    querySafe(manager, opts.routerId, "interface/list", ["name"], opts.protocol),
  ]);

  const listNames = new Set(ifLists.map((l) => String(l.name ?? "")));
  const missingIfLists = ["LAN", "WAN"].filter((name) => !listNames.has(name));
  const warnings: string[] = [];
  if (missingIfLists.length > 0) {
    warnings.push(
      `Router '${opts.routerId}' is missing interface list(s): ${missingIfLists.join(", ")}. Forward quarantine rule assumes LAN/WAN interface lists exist.`
    );
  }

  const desiredRawSubchain: Array<{
    key: string;
    params: Record<string, unknown>;
  }> = [
    {
      key: `${IDS_COMMENT_PREFIX} Exempt My_IP`,
      params: {
        chain: RAW_SUBCHAIN,
        "src-address-list": "My_IP",
        action: "return",
        comment: `${IDS_COMMENT_PREFIX} Exempt My_IP`,
      },
    },
    {
      key: `${IDS_COMMENT_PREFIX} Drop confirmed C2/IOC egress`,
      params: {
        chain: RAW_SUBCHAIN,
        "dst-address-list": SURICATA_IOC_LIST,
        action: "drop",
        log: "yes",
        "log-prefix": "SURICATA_IOC_DROP",
        comment: `${IDS_COMMENT_PREFIX} Drop confirmed C2/IOC egress`,
      },
    },
    {
      key: `${IDS_COMMENT_PREFIX} Exempt BF_Allowlist`,
      params: {
        chain: RAW_SUBCHAIN,
        "src-address-list": "BF_Allowlist",
        action: "return",
        comment: `${IDS_COMMENT_PREFIX} Exempt BF_Allowlist`,
      },
    },
    {
      key: `${IDS_COMMENT_PREFIX} Drop confirmed external attackers`,
      params: {
        chain: RAW_SUBCHAIN,
        "src-address-list": SURICATA_DROP_LIST,
        action: "drop",
        log: "yes",
        "log-prefix": "SURICATA_DROP",
        comment: `${IDS_COMMENT_PREFIX} Drop confirmed external attackers`,
      },
    },
  ];

  const jumpComment = `${IDS_COMMENT_PREFIX} Jump to Suricata/CrowdSec RAW guard`;
  const jumpExists = rawRules.some(
    (r) =>
      String(r.chain ?? "") === "prerouting" &&
      String(r.action ?? "") === "jump" &&
      String(r["jump-target"] ?? "") === RAW_SUBCHAIN
  );
  const quarantineComment = `${IDS_COMMENT_PREFIX} Quarantine compromised LAN hosts`;
  const quarantineExists = filterRules.some(
    (r) =>
      String(r.chain ?? "") === "forward" &&
      String(r["src-address-list"] ?? "") === SURICATA_QUARANTINE_LIST &&
      String(r.action ?? "") === "drop"
  );

  const planned: Array<{ table: string; params: Record<string, unknown> }> = [];
  for (const spec of desiredRawSubchain) {
    const exists = rawRules.some(
      (r) =>
        String(r.chain ?? "") === RAW_SUBCHAIN &&
        String(r.comment ?? "") === spec.key
    );
    if (!exists) {
      planned.push({ table: `${opts.family}/firewall/raw`, params: spec.params });
    }
  }
  if (!jumpExists) {
    const firstPrerouting = rawRules.find((r) => String(r.chain ?? "") === "prerouting");
    planned.push({
      table: `${opts.family}/firewall/raw`,
      params: {
        chain: "prerouting",
        action: "jump",
        "jump-target": RAW_SUBCHAIN,
        ...(firstPrerouting?.[".id"] ? { "place-before": firstPrerouting[".id"] } : {}),
        comment: jumpComment,
      },
    });
  }
  if (!quarantineExists && missingIfLists.length === 0) {
    const fasttrackAnchor =
      filterRules.find(
        (r) =>
          String(r.chain ?? "") === "forward" &&
          String(r.action ?? "") === "fasttrack-connection" &&
          !isTrue(r.disabled)
      ) ??
      filterRules.find(
        (r) =>
          String(r.chain ?? "") === "forward" &&
          String(r.action ?? "") === "fasttrack-connection"
      );
    planned.push({
      table: `${opts.family}/firewall/filter`,
      params: {
        chain: "forward",
        "in-interface-list": "LAN",
        "out-interface-list": "WAN",
        "src-address-list": SURICATA_QUARANTINE_LIST,
        action: "drop",
        log: "yes",
        "log-prefix": "SURICATA_QUARANTINE",
        ...(fasttrackAnchor?.[".id"] ? { "place-before": fasttrackAnchor[".id"] } : {}),
        comment: quarantineComment,
      },
    });
  }

  if (!opts.dryRun) {
    for (const step of planned) {
      await crudAdd(manager, opts.routerId, step.table, step.params, opts.protocol);
    }
  }

  return {
    action: "provision_rules",
    family: opts.family,
    dry_run: opts.dryRun,
    already_present: planned.length === 0,
    rules_added: opts.dryRun ? 0 : planned.length,
    planned_rules: planned,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

export function registerIdsRemediationTools(
  server: McpServer,
  manager: RouterManager
): void {
  const IdsRemediateSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum([
          "ban_external",
          "block_ioc",
          "quarantine_internal",
          "unban",
          "release_quarantine",
          "provision_rules",
        ])
        .describe(
          "Remediation action: 'ban_external' (Suricata_Drop), 'block_ioc' (Suricata_IOC_Drop), 'quarantine_internal' (Suricata_Quarantine), 'unban'/'release_quarantine', or 'provision_rules' (one-time RAW + forward FastTrack-safe guard setup)"
        ),
      target_ip: z
        .string()
        .min(1)
        .max(128)
        .optional()
        .describe("Single target IPv4 or IPv6 host IP (required for all actions except 'provision_rules')"),
      family: z
        .enum(["ip", "ipv6"])
        .default("ip")
        .describe("IP family for 'provision_rules' (default 'ip')"),
      timeout: z
        .string()
        .min(2)
        .max(24)
        .default("1h")
        .describe("Dynamic RAM address-list timeout (e.g. '15m', '1h', '4h', '1d', max '7d'; static endless bans are forbidden)"),
      incident_id: z
        .string()
        .min(1)
        .max(64)
        .optional()
        .describe("Optional FleetWatcher/Suricata incident ID (e.g. 'inc-a1b2c3d4') to link remediation state"),
      reason: z
        .string()
        .max(200)
        .optional()
        .describe("Short incident/SID reason written into RouterOS address-list comment"),
      proto_hint: z
        .string()
        .max(16)
        .optional()
        .describe("Alert transport protocol hint (e.g. 'TCP' or 'UDP' for stateless UDP anti-spoofing check)"),
      flow_established: z
        .boolean()
        .default(false)
        .describe("Set true when Suricata/EveBox confirmed TCP handshake / established flow"),
      crowdsec_verified: z
        .boolean()
        .default(false)
        .describe("Set true when CrowdSec scenario already correlated multi-event confirmation"),
      allow_stateless_udp: z
        .boolean()
        .default(false)
        .describe("Explicit operator override allowing ban/quarantine from a single stateless UDP alert"),
      dry_run: z
        .boolean()
        .default(false)
        .describe("Check all topology/anti-spoofing guardrails and inspect matching conntrack sessions without modifying the router"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_ids_remediate",
    {
      title: "Guarded Suricata/CrowdSec IDS Remediation (RAM Ban + Conntrack Kill)",
      description: `Safely enforce or lift Suricata/CrowdSec incident blocks on RouterOS 7.24+ with fail-closed topology guardrails, L3HW warnings, dynamic RAM-only address-list entries (zero NAND wear), and immediate FastTrack/conntrack session termination.

Actions:
  - provision_rules: One-time idempotent setup of 'mcp-ids-raw' (My_IP/BF_Allowlist exempt -> Suricata_Drop / Suricata_IOC_Drop) and 'forward' Suricata_Quarantine above FastTrack
  - ban_external: Add external attacker IP to RAM 'Suricata_Drop' (with timeout) + kill active conntrack flows
  - block_ioc: Add external C2/IOC IP to RAM 'Suricata_IOC_Drop' (with timeout) + kill active conntrack flows
  - quarantine_internal: Isolate compromised LAN IP via 'Suricata_Quarantine' (LAN->WAN drop) + kill active conntrack flows + collect MAC/DHCP context
  - unban / release_quarantine: Remove target IP from Suricata_* address lists and update linked incident`,
      inputSchema: IdsRemediateSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, (args.protocol ?? "auto") as RequestedProtocol);

        if (args.action === "provision_rules") {
          const provResult = await provisionStaticGuardRules(manager, {
            routerId: profile.id,
            family: args.family,
            protocol: proto,
            dryRun: args.dry_run,
          });
          return buildSingleResult({
            title: args.dry_run
              ? `IDS Guard Rules Dry-Run (${profile.id})`
              : `IDS Guard Rules Provisioned (${profile.id})`,
            router: profile.id,
            protocol: proto,
            data: provResult,
            responseFormat: args.response_format,
          });
        }

        if (!args.target_ip) {
          throw new Error(`'target_ip' is required for action='${args.action}'.`);
        }

        if (args.action === "unban" || args.action === "release_quarantine") {
          const normalized = stripIpAndMask(args.target_ip);
          if (!normalized) {
            throw new Error(`Invalid target_ip '${args.target_ip}'.`);
          }
          const parsed = parseIp(normalized.ip)!;
          const family: "ip" | "ipv6" = parsed.version === 4 ? "ip" : "ipv6";
          const targetLists =
            args.action === "release_quarantine"
              ? new Set<string>([SURICATA_QUARANTINE_LIST])
              : new Set<string>(MANAGED_LISTS);
          const addrLists = await queryAddressListTargeted(
            manager,
            profile.id,
            family,
            Array.from(targetLists),
            [".id", "list", "address"],
            proto
          );
          const matched = addrLists.filter(
            (e) =>
              targetLists.has(String(e.list ?? "")) &&
              String(e.address ?? "").split("/")[0]?.trim() === normalized.ip
          );

          if (!args.dry_run) {
            for (const entry of matched) {
              if (entry[".id"]) {
                await crudRemoveById(
                  manager,
                  profile.id,
                  `${family}/firewall/address-list`,
                  String(entry[".id"]),
                  proto
                );
              }
            }
            if (args.incident_id && manager.fleetWatcher.getIncident(args.incident_id)) {
              manager.fleetWatcher.updateIncidentRemediation(args.incident_id, {
                remediationState: "resolved",
                status: "resolved",
              });
            }
          }

          return buildSingleResult({
            title: args.dry_run
              ? `Dry-Run ${args.action}: ${normalized.ip}`
              : `${args.action}: ${normalized.ip} (${matched.length} removed)`,
            router: profile.id,
            protocol: proto,
            data: {
              action: args.action,
              target_ip: normalized.ip,
              dry_run: args.dry_run,
              removed_entries: matched.map((m) => ({
                id: m[".id"],
                list: m.list,
                address: m.address,
              })),
            },
            responseFormat: args.response_format,
          });
        }

        // Validate timeout strictly (RAM dynamic only; reject endless/invalid timeouts)
        const timeoutSec = parseRouterOsDurationSec(args.timeout);
        if (timeoutSec === null || timeoutSec < 5 || timeoutSec > MAX_BAN_TIMEOUT_SEC) {
          throw new Error(
            `Invalid timeout '${args.timeout}': must be between 5s and 7d (e.g. '15m', '1h', '4h', '1d') to keep entries strictly in RAM without NAND writes.`
          );
        }

        const evalResult = await evaluateIdsGuardrails(manager, {
          routerId: profile.id,
          action: args.action,
          targetIp: args.target_ip,
          protocol: proto,
          protoHint: args.proto_hint,
          flowEstablished: args.flow_established,
          crowdsecVerified: args.crowdsec_verified,
          allowStatelessUdp: args.allow_stateless_udp,
        });

        if (!evalResult.allowed) {
          throw new Error(
            `IDS Remediation blocked by guardrails for '${evalResult.targetIp}': ${evalResult.reasons.join(" | ")}`
          );
        }

        const targetList =
          args.action === "ban_external"
            ? SURICATA_DROP_LIST
            : args.action === "block_ioc"
              ? SURICATA_IOC_LIST
              : SURICATA_QUARANTINE_LIST;

        const comment = `${IDS_COMMENT_PREFIX} ${args.incident_id ? `${args.incident_id} ` : ""}${args.reason ? args.reason.slice(0, 120) : args.action}`.trim();

        const conns = await querySafe(
          manager,
          profile.id,
          `${evalResult.family}/firewall/connection`,
          [
            ".id",
            "src-address",
            "dst-address",
            "reply-src-address",
            "reply-dst-address",
            "fasttrack",
            "tcp-state",
          ],
          proto
        );
        const matchedConnIds: string[] = [];
        for (const c of conns) {
          const cid = String(c[".id"] ?? "");
          if (!cid) continue;
          const endpoints = [
            extractConnectionHostIp(c["src-address"]),
            extractConnectionHostIp(c["dst-address"]),
            extractConnectionHostIp(c["reply-src-address"]),
            extractConnectionHostIp(c["reply-dst-address"]),
          ];
          if (endpoints.some((ip) => ip === evalResult.targetIp)) {
            matchedConnIds.push(cid);
          }
        }

        let lanContext: Record<string, unknown> | undefined;
        if (args.action === "quarantine_internal" && evalResult.family === "ip") {
          const [arpRows, leaseRows] = await Promise.all([
            querySafe(manager, profile.id, "ip/arp", ["address", "mac-address", "interface"], proto),
            querySafe(
              manager,
              profile.id,
              "ip/dhcp-server/lease",
              ["address", "mac-address", "host-name", "server", "status"],
              proto
            ),
          ]);
          const arp = arpRows.find((r) => String(r.address ?? "") === evalResult.targetIp);
          const lease = leaseRows.find((r) => String(r.address ?? "") === evalResult.targetIp);
          if (arp || lease) {
            lanContext = {
              ...(arp ? { arp } : {}),
              ...(lease ? { dhcp_lease: lease } : {}),
            };
          }
        }

        if (args.dry_run) {
          return buildSingleResult({
            title: `IDS Remediation Dry-Run: ${args.action} ${evalResult.targetIp}`,
            router: profile.id,
            protocol: proto,
            data: {
              dry_run: true,
              action: args.action,
              family: evalResult.family,
              target_ip: evalResult.targetIp,
              target_list: targetList,
              timeout: args.timeout,
              guardrails_passed: true,
              matched_connections_to_kill: matchedConnIds.length,
              matched_connection_ids: matchedConnIds.slice(0, 50),
              warnings: evalResult.warnings,
              ...(lanContext ? { lan_context: lanContext } : {}),
            },
            responseFormat: args.response_format,
          });
        }

        // Strict execution order:
        // 1) Upsert RAM dynamic address-list entry with timeout
        const existingLists = await queryAddressListTargeted(
          manager,
          profile.id,
          evalResult.family,
          [targetList],
          [".id", "list", "address"],
          proto
        );
        const existingEntry = existingLists.find(
          (e) =>
            String(e.list ?? "") === targetList &&
            String(e.address ?? "").split("/")[0]?.trim() === evalResult.targetIp
        );

        let listResult: unknown;
        let listOp: "updated" | "added";
        if (existingEntry?.[".id"]) {
          listOp = "updated";
          listResult = await crudSetById(
            manager,
            profile.id,
            `${evalResult.family}/firewall/address-list`,
            String(existingEntry[".id"]),
            { timeout: args.timeout, comment },
            proto
          );
        } else {
          listOp = "added";
          listResult = await crudAdd(
            manager,
            profile.id,
            `${evalResult.family}/firewall/address-list`,
            {
              list: targetList,
              address: evalResult.targetIp,
              timeout: args.timeout,
              comment,
            },
            proto
          );
        }

        // 2) Only AFTER address-list rule is active, kill matched FastTrack/conntrack sessions
        let connectionsRemoved = 0;
        const BATCH_SIZE = 50;
        for (let i = 0; i < matchedConnIds.length; i += BATCH_SIZE) {
          const batch = matchedConnIds.slice(i, i + BATCH_SIZE);
          await manager.runCommand({
            routerId: profile.id,
            commandPath: `${evalResult.family}/firewall/connection/remove`,
            params: { numbers: batch.join(",") },
            protocol: proto,
          });
          connectionsRemoved += batch.length;
        }

        const banExpiresAt = new Date(Date.now() + timeoutSec * 1000).toISOString();
        if (args.incident_id && manager.fleetWatcher.getIncident(args.incident_id)) {
          manager.fleetWatcher.updateIncidentRemediation(args.incident_id, {
            remediationState: "quarantined",
            banList: targetList,
            banExpiresAt,
            status: "acknowledged",
          });
        }

        return buildSingleResult({
          title: `IDS Remediated: ${evalResult.targetIp} -> ${targetList} (${args.timeout})`,
          router: profile.id,
          protocol: proto,
          data: {
            action: args.action,
            family: evalResult.family,
            target_ip: evalResult.targetIp,
            target_list: targetList,
            address_list_op: listOp,
            timeout: args.timeout,
            ban_expires_at: banExpiresAt,
            connections_killed: connectionsRemoved,
            list_entry: listResult,
            warnings: evalResult.warnings,
            ...(lanContext ? { lan_context: lanContext } : {}),
          },
          responseFormat: args.response_format,
        });
      })
  );
}
