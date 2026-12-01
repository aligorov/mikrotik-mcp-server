import fs from "node:fs";
import path from "node:path";
import { RouterManager } from "../clients/router-manager.js";

export const MCP_AUDIT_ACTION_NAME = "mcpdisk";
export const MCP_AUDIT_COMMENT_PREFIX = "[MCP-LOG]";

const MAX_MEMORY_ENTRIES = 500;
const MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024;
const MAX_AUDIT_ROTATIONS = 2;
const FAILURE_COOLDOWN_MS = 60_000;
const MAX_STRING_LEN = 280;
const MAX_ARRAY_ITEMS = 20;
const MAX_OBJECT_KEYS = 25;
const MAX_DEPTH = 4;

const SENSITIVE_KEY_RE =
  /password|secret|private[-_]?key|pre[-_]?shared[-_]?key|passphrase|token|api[-_]?key|md5[-_]?key|eab[-_]?hmac[-_]?key|psk|credential|auth|sensitive|community|webhook[-_]?url|(?:^|[-_])pin(?:$|[-_])/i;
const OPAQUE_KEY_RE =
  /^(?:script|per[-_]?router[-_]?scripts|per[-_]?router[-_]?vars|source|input|contents?|on[-_]?event|(?:up|down|test)[-_]script|file[-_]contents?|script[-_]source)$/i;

/**
 * Best-effort detection, not a RouterOS/URL/JSON parser. Once a protected
 * assignment is found, omit the rest: API word values can contain arbitrary
 * whitespace, quotes and delimiters. Redact before applying length limits.
 */
function findProtectedAssignment(value: string): RegExpMatchArray | undefined {
  const assignments = /(?<![\w.-])["']?([\w.-]+)["']?\s*(?:=|:)\s*/g;
  for (const match of value.matchAll(assignments)) {
    if (SENSITIVE_KEY_RE.test(match[1]) || OPAQUE_KEY_RE.test(match[1])) return match;
  }
  return undefined;
}

function redactAuditText(value: string): string {
  const match = findProtectedAssignment(value);
  if (match) {
    value = `${value.slice(0, match.index! + match[0].length)}[REDACTED]`;
  }
  value = value
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 [REDACTED]")
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/]*@/gi, "$1[REDACTED]@");
  return value;
}

// Keep known protected strings out of sibling fields and echoed error messages.
// Traversal has the same bounds as the audit payload, not an exhaustive parser.
function collectAuditSecrets(
  value: unknown,
  secrets: Set<string>,
  keyName?: string,
  depth = 0,
  protectedValue = false
): void {
  protectedValue ||= Boolean(
    keyName && (SENSITIVE_KEY_RE.test(keyName) || OPAQUE_KEY_RE.test(keyName))
  );
  if (typeof value === "string") {
    if (protectedValue && value) secrets.add(value);
    const assignment = findProtectedAssignment(value);
    if (assignment) {
      // API/query words have no quoting grammar: everything after '=' is value.
      const suffix = value.slice(assignment.index! + assignment[0].length);
      if (suffix) secrets.add(suffix);
    }
    return;
  }
  if (!value || typeof value !== "object" || depth >= MAX_DEPTH) return;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, MAX_ARRAY_ITEMS)) {
      collectAuditSecrets(item, secrets, undefined, depth + 1, protectedValue);
    }
  } else {
    for (const [key, item] of Object.entries(value).slice(0, MAX_OBJECT_KEYS)) {
      collectAuditSecrets(item, secrets, key, depth + 1, protectedValue);
    }
  }
}

export interface McpAuditEntry {
  ts: string;
  router?: string;
  protocol?: string;
  tool: string;
  action: string;
  target?: string;
  mutating: boolean;
  status: "ok" | "error";
  durationMs: number;
  args?: Record<string, unknown>;
  error?: string;
}

export interface ToolClassification {
  routerId?: string;
  multiRouter?: boolean;
  action: string;
  target?: string;
  mutating: boolean;
  skipRouterProvisioning: boolean;
  skipRouterMarker: boolean;
  skipRouterLock?: boolean;
}

export interface McpAuditLoggerConfig {
  auditLogPath?: string;
  routerAuditLog: boolean;
  routerLogMarkers: boolean;
}

export function escapePosixRegex(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Omit opaque bodies, redact credentials and cap payload size for audit entries.
 */
export function sanitizeAuditValue(
  value: unknown,
  keyName?: string,
  depth = 0
): unknown {
  const secrets = new Set<string>();
  collectAuditSecrets(value, secrets, keyName, depth);
  return sanitizeValue(value, keyName, depth, [...secrets].sort((a, b) => b.length - a.length));
}

function sanitizeValue(
  value: unknown,
  keyName: string | undefined,
  depth: number,
  secrets: readonly string[]
): unknown {
  if (keyName && (SENSITIVE_KEY_RE.test(keyName) || OPAQUE_KEY_RE.test(keyName))) {
    return "[REDACTED]";
  }
  if (value === null || value === undefined) return value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") {
    let text = value;
    for (const secret of secrets) {
      text = text.split(secret).join("[REDACTED]");
    }
    text = redactAuditText(text);
    if (text.length > MAX_STRING_LEN) {
      return `${text.slice(0, MAX_STRING_LEN)}... (${text.length} chars)`;
    }
    return text;
  }
  if (depth >= MAX_DEPTH) {
    return "[truncated]";
  }
  if (Array.isArray(value)) {
    const sliced = value
      .slice(0, MAX_ARRAY_ITEMS)
      .map((item) => sanitizeValue(item, undefined, depth + 1, secrets));
    if (value.length > MAX_ARRAY_ITEMS) {
      sliced.push(`... (+${value.length - MAX_ARRAY_ITEMS} more)`);
    }
    return sliced;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>);
    for (const [k, v] of entries.slice(0, MAX_OBJECT_KEYS)) {
      if (v === undefined) continue;
      out[k] = sanitizeValue(v, k, depth + 1, secrets);
    }
    if (entries.length > MAX_OBJECT_KEYS) {
      out._truncatedKeys = entries.length - MAX_OBJECT_KEYS;
    }
    return out;
  }
  return sanitizeValue(String(value), keyName, depth, secrets);
}

/**
 * Classify an MCP tool invocation as read-only vs mutating and extract concise audit metadata.
 */
export function classifyToolExecution(
  toolName: string,
  rawArgs: Record<string, unknown> | undefined
): ToolClassification {
  const args = rawArgs ?? {};
  const rawRouterCandidate =
    typeof args.router === "string" && args.router.trim()
      ? args.router.trim()
      : typeof args.router_id === "string" && args.router_id.trim()
        ? args.router_id.trim()
        : typeof args.routerId === "string" && args.routerId.trim()
          ? args.routerId.trim()
          : undefined;
  const routerId = rawRouterCandidate;

  if (toolName === "mikrotik_manage_router_profile") {
    return {
      routerId: typeof args.id === "string" && args.id.trim() ? args.id.trim() : routerId,
      action: String(args.action ?? "manage"),
      target: "gateway_profile",
      mutating: true,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (toolName === "mikrotik_fleet_execute") {
    const dryRun = Boolean(args.dry_run);
    return {
      routerId: "fleet",
      multiRouter: true,
      action: dryRun ? "fleet_dry_run" : "fleet_execute",
      target: Array.isArray(args.routers)
        ? (args.routers as unknown[]).map(String).join(",")
        : typeof args.tag === "string"
          ? `tag:${args.tag}`
          : "all",
      mutating: !dryRun,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (toolName === "mikrotik_safe_mode") {
    const action = String(args.action ?? "status");
    const mutating = action !== "status";
    return {
      routerId,
      action: `safe_mode:${action}`,
      target: "safe-mode",
      mutating,
      skipRouterProvisioning: false,
      skipRouterMarker: !mutating,
    };
  }

  if (toolName === "mikrotik_discover_routers") {
    const mutating = Boolean(args.auto_register) || Boolean(args.probe);
    const isFleetCall = Boolean(args.all_routers);
    return {
      routerId: isFleetCall ? "fleet" : routerId,
      multiRouter: isFleetCall || undefined,
      action: args.auto_register
        ? "discover_register"
        : args.probe
          ? "discover_probe"
          : "discover",
      target: args.probe || args.auto_register ? "probe" : "passive",
      mutating,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (toolName === "mikrotik_fleet_updates") {
    const checkOnline = Boolean(args.check_online);
    return {
      routerId: "fleet",
      multiRouter: true,
      action: checkOnline ? "fleet_updates:check_online" : "fleet_updates",
      mutating: checkOnline,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (toolName === "mikrotik_config_snapshots") {
    const action = String(args.action ?? "list");
    const isFleetCall =
      Boolean(args.all_routers) ||
      Boolean(args.tag) ||
      (Array.isArray(args.routers) && args.routers.length > 0);
    const isLiveDiff =
      action === "diff" &&
      (args.to_snapshot === undefined || args.to_snapshot === "live");
    const mutating =
      action === "capture" || action === "delete" || isLiveDiff;
    return {
      routerId: isFleetCall ? "fleet" : routerId,
      multiRouter: isFleetCall || undefined,
      action: `snapshot:${action}`,
      target:
        typeof args.snapshot_id === "string"
          ? args.snapshot_id
          : typeof args.label === "string"
            ? args.label
            : undefined,
      mutating,
      skipRouterProvisioning: action !== "capture" && !isLiveDiff,
      skipRouterMarker: true,
      skipRouterLock: action === "delete" || isFleetCall,
    };
  }

  if (toolName === "mikrotik_fleet_incidents") {
    const action = String(args.action ?? "list");
    const mutating = new Set([
      "check_now",
      "acknowledge",
      "resolve",
      "clear",
      "configure",
    ]).has(action);
    return {
      routerId: routerId ?? "fleet",
      multiRouter: true,
      action: `incidents:${action}`,
      target:
        typeof args.incident_id === "string" ? args.incident_id : undefined,
      mutating,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (toolName === "mikrotik_manage_gateway_policy") {
    const action = String(args.action ?? "get");
    const mutating = action !== "get";
    return {
      routerId: "gateway",
      action: `gateway_policy:${action}`,
      target: typeof args.policy_id === "string" ? args.policy_id : undefined,
      mutating,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
      skipRouterLock: true,
    };
  }

  if (
    toolName === "mikrotik_list_routers" ||
    toolName === "mikrotik_test_connection" ||
    toolName === "mikrotik_router_snapshot" ||
    toolName === "mikrotik_fleet_overview" ||
    toolName === "mikrotik_validate_script" ||
    toolName === "mikrotik_watch_logs" ||
    toolName === "mikrotik_analyze_logs" ||
    toolName === "mikrotik_compare_routers" ||
    toolName === "mikrotik_console_inspect" ||
    toolName === "mikrotik_system_info" ||
    toolName === "mikrotik_get_logs" ||
    toolName === "mikrotik_list_interfaces" ||
    toolName === "mikrotik_diagnose_route" ||
    toolName === "mikrotik_diagnose_bridge_vlan" ||
    toolName === "mikrotik_ping" ||
    toolName === "mikrotik_traceroute" ||
    toolName === "mikrotik_monitor_traffic" ||
    toolName === "mikrotik_torch" ||
    toolName === "mikrotik_security_audit" ||
    toolName === "mikrotik_fleet_diff" ||
    toolName === "mikrotik_topology_map" ||
    toolName === "mikrotik_analyze_firmware_changelog"
  ) {
    const isFleetCall =
      toolName === "mikrotik_fleet_overview" ||
      toolName === "mikrotik_compare_routers" ||
      toolName === "mikrotik_fleet_diff" ||
      toolName === "mikrotik_topology_map" ||
      (toolName === "mikrotik_analyze_firmware_changelog" &&
        (Boolean(args.all_routers) ||
          (Array.isArray(args.routers) && args.routers.length > 0) ||
          (typeof args.installed_version === "string" && !args.router && !args.router_id && !args.routerId))) ||
      (toolName === "mikrotik_analyze_logs" && Boolean(args.all_routers)) ||
      ((toolName === "mikrotik_test_connection" ||
        toolName === "mikrotik_security_audit") &&
        (Boolean(args.all_routers) ||
          Boolean(args.tag) ||
          (Array.isArray(args.routers) && args.routers.length > 0)));
    const effectiveRouterId =
      toolName === "mikrotik_compare_routers" &&
      typeof args.primary_router === "string" &&
      typeof args.secondary_router === "string"
        ? `${args.primary_router} vs ${args.secondary_router}`
        : isFleetCall
          ? "fleet"
          : routerId;
    return {
      routerId: effectiveRouterId,
      multiRouter: isFleetCall || undefined,
      action: toolName.replace(/^mikrotik_/, ""),
      target:
        typeof args.menu_path === "string"
          ? args.menu_path
          : typeof args.kind === "string"
            ? args.kind
            : typeof args.prefix === "string"
              ? args.prefix
              : undefined,
      mutating: false,
      skipRouterProvisioning:
        toolName === "mikrotik_list_routers" || isFleetCall,
      skipRouterMarker: true,
    };
  }

  // Even though paging an existing file can be read-only, export normally writes
  // and removes a router file (or overwrites keep_file). Classify conservatively.
  if (toolName === "mikrotik_export_config") {
    return {
      routerId,
      action: "export_config",
      target: typeof args.menu_path === "string" ? args.menu_path : undefined,
      mutating: true,
      skipRouterProvisioning: false,
      skipRouterMarker: false,
    };
  }

  if (toolName === "mikrotik_manage_files_and_backups") {
    const action = String(args.action ?? "unknown");
    const readOnlyActions = new Set([
      "list_files",
      "list_scripts",
      "list_scheduler",
    ]);
    const mutating = !readOnlyActions.has(action);
    return {
      routerId,
      action,
      target: typeof args.name === "string" ? args.name : undefined,
      mutating,
      skipRouterProvisioning: false,
      skipRouterMarker:
        !mutating ||
        action === "reboot" ||
        action === "shutdown" ||
        action === "read_file",
    };
  }

  if (toolName === "mikrotik_item_action") {
    const action = String(args.action ?? "get");
    const mutating = action !== "get";
    return {
      routerId,
      action,
      target:
        typeof args.menu_path === "string"
          ? `${args.menu_path}/${String(args.id ?? "")}`
          : undefined,
      mutating,
      skipRouterProvisioning:
        typeof args.menu_path === "string" &&
        args.menu_path.includes("system/logging"),
      skipRouterMarker: !mutating,
    };
  }

  if (toolName === "mikrotik_diagnostics") {
    const tool = String(args.tool ?? "unknown");
    const mutating = new Set([
      "netwatch_add",
      "netwatch_set",
      "netwatch_remove",
      "netwatch_enable",
      "netwatch_disable",
      "poe_set",
      "cable_test",
    ]).has(tool);
    return {
      routerId,
      action: tool,
      target: typeof args.target === "string" ? args.target : undefined,
      mutating,
      skipRouterProvisioning: false,
      skipRouterMarker: !mutating,
    };
  }

  if (toolName === "mikrotik_rest_request") {
    const method = String(args.method ?? "GET").toUpperCase();
    const cleanPath = String(args.path ?? "")
      .trim()
      .replace(/^\/+|\/+$/g, "");
    const bodyObj =
      args.body && typeof args.body === "object" && !Array.isArray(args.body)
        ? (args.body as Record<string, unknown>)
        : undefined;
    const writesFile = bodyObj
      ? Object.keys(bodyObj).some((k) => /^[?=]*(?:file|append)$/i.test(k.trim()))
      : false;
    const isReadOnly =
      method === "GET" ||
      (method === "POST" &&
        !writesFile &&
        (cleanPath === "print" ||
          cleanPath.endsWith("/print") ||
          cleanPath === "console/inspect"));
    return {
      routerId,
      action: method,
      target: cleanPath || undefined,
      mutating: !isReadOnly,
      skipRouterProvisioning: cleanPath.startsWith("system/logging"),
      skipRouterMarker: isReadOnly || cleanPath.startsWith("log/"),
    };
  }

  if (toolName === "mikrotik_api_command") {
    const cleanCmd = String(args.command ?? "")
      .trim()
      .replace(/^\/+|\/+$/g, "");
    const paramsObj =
      args.params && typeof args.params === "object" && !Array.isArray(args.params)
        ? (args.params as Record<string, unknown>)
        : undefined;
    const writesViaParams = paramsObj
      ? Object.keys(paramsObj).some((k) => /^[?=]*(?:file|append)$/i.test(k.trim()))
      : false;
    const writesViaQueries = Array.isArray(args.queries)
      ? args.queries.some((q) => /^[?=]*(?:file|append)=/i.test(String(q).trim()))
      : false;
    const isReadOnly =
      !writesViaParams &&
      !writesViaQueries &&
      (cleanCmd === "print" ||
        cleanCmd.endsWith("/print") ||
        cleanCmd === "listen" ||
        cleanCmd.endsWith("/listen") ||
        cleanCmd === "console/inspect");
    return {
      routerId,
      action: cleanCmd,
      mutating: !isReadOnly,
      skipRouterProvisioning: cleanCmd.startsWith("system/logging"),
      skipRouterMarker: isReadOnly || cleanCmd.startsWith("log/"),
    };
  }

  if (toolName === "mikrotik_ids_remediate") {
    const dryRun = Boolean(args.dry_run);
    const action = String(args.action ?? "ban_external");
    const target =
      typeof args.target_ip === "string" && args.target_ip.trim()
        ? args.target_ip.trim()
        : action === "provision_rules"
          ? String(args.family ?? "ip")
          : undefined;
    return {
      routerId,
      action: dryRun ? `ids:${action}:dry_run` : `ids:${action}`,
      target,
      mutating: !dryRun,
      skipRouterProvisioning: dryRun,
      skipRouterMarker: dryRun,
    };
  }

  if (toolName === "mikrotik_execute_script") {
    const mode = String(args.mode ?? "inline");
    return {
      routerId,
      action: `execute:${mode}`,
      target: mode === "saved_script" ? String(args.script ?? "") : "inline",
      mutating: true,
      skipRouterProvisioning: false,
      skipRouterMarker: false,
    };
  }

  if (toolName === "mikrotik_manage_certificates") {
    const action = String(args.action ?? "audit_expiry");
    const mutating =
      action !== "audit_expiry" && action !== "list" && action !== "list_crl";
    return {
      routerId,
      action: `certificates:${action}`,
      target:
        typeof args.id === "string"
          ? args.id
          : typeof args.cert_name === "string"
            ? args.cert_name
            : typeof args.dns_name === "string"
              ? args.dns_name
              : undefined,
      mutating,
      skipRouterProvisioning: !mutating,
      skipRouterMarker: !mutating,
    };
  }

  if (toolName === "mikrotik_packet_capture") {
    const action = String(args.action ?? "capture");
    const mutating = action === "capture" || action === "read_packets";
    return {
      routerId,
      action: `sniffer:${action}`,
      target: typeof args.interface === "string" ? args.interface : undefined,
      mutating,
      skipRouterProvisioning: !mutating,
      skipRouterMarker: !mutating,
    };
  }

  if (
    toolName === "mikrotik_manage_aaa_radius" ||
    toolName === "mikrotik_manage_telemetry_export" ||
    toolName === "mikrotik_manage_ipv6_nd_dhcp"
  ) {
    const action = String(args.action ?? "status");
    const target = typeof args.target === "string" ? args.target : undefined;
    const mutating = action !== "status" && action !== "list";
    const isSnmpCommunity =
      toolName === "mikrotik_manage_telemetry_export" && target === "snmp_community";
    return {
      routerId,
      action,
      target:
        target && typeof args.id === "string" && !isSnmpCommunity
          ? `${target}:${args.id}`
          : target,
      mutating,
      skipRouterProvisioning: !mutating,
      skipRouterMarker: !mutating,
    };
  }

  // Domain CRUD tools (`mikrotik_manage_*`)
  const action = String(args.action ?? "list");
  const target =
    typeof args.target === "string"
      ? args.target
      : typeof args.table === "string"
        ? args.table
        : typeof args.submenu === "string"
          ? args.submenu
          : undefined;
  const mutating = action !== "list";
  const isLoggingTool = toolName === "mikrotik_manage_logging";
  return {
    routerId,
    action,
    target:
      target && typeof args.id === "string"
        ? `${target}:${args.id}`
        : target ?? (typeof args.id === "string" ? args.id : undefined),
    mutating,
    skipRouterProvisioning: isLoggingTool,
    skipRouterMarker: !mutating || isLoggingTool,
  };
}

export const POWER_CMD_RE =
  /(?:^|[/\s;{":])sys(?:tem)?(?:\/|\s+)(?:reb(?:oot)?|shut(?:down)?|reset-configuration)\b/i;

/**
 * Detect router reboot/shutdown/reset-configuration attempts for `MCP_DENY_POWER_ACTIONS=true`.
 */
export function isPowerActionInvocation(
  toolName: string,
  rawArgs: Record<string, unknown> | undefined
): boolean {
  const args = rawArgs ?? {};
  if (toolName === "mikrotik_manage_files_and_backups") {
    const action = String(args.action ?? "").toLowerCase();
    if (action === "reboot" || action === "shutdown") return true;
    if (action === "upsert_script" || action === "upsert_scheduler") {
      if (POWER_CMD_RE.test(String(args.contents ?? ""))) return true;
      if (args.params && POWER_CMD_RE.test(JSON.stringify(args.params))) {
        return true;
      }
    }
    return false;
  }
  if (toolName === "mikrotik_rest_request") {
    if (POWER_CMD_RE.test(String(args.path ?? ""))) return true;
    if (args.body && POWER_CMD_RE.test(JSON.stringify(args.body))) return true;
    return false;
  }
  if (toolName === "mikrotik_api_command") {
    if (POWER_CMD_RE.test(String(args.command ?? ""))) return true;
    if (args.params && POWER_CMD_RE.test(JSON.stringify(args.params))) return true;
    if (Array.isArray(args.queries) && POWER_CMD_RE.test(args.queries.join(" "))) {
      return true;
    }
    return false;
  }
  if (toolName === "mikrotik_execute_script") {
    return POWER_CMD_RE.test(String(args.script ?? ""));
  }
  if (toolName === "mikrotik_fleet_execute") {
    if (Boolean(args.dry_run)) return false;
    if (POWER_CMD_RE.test(String(args.script ?? ""))) return true;
    const perRouter = args.per_router_scripts;
    if (perRouter && typeof perRouter === "object") {
      for (const s of Object.values(perRouter as Record<string, unknown>)) {
        if (POWER_CMD_RE.test(String(s ?? ""))) return true;
      }
    }
    if (args.per_router_vars && POWER_CMD_RE.test(JSON.stringify(args.per_router_vars))) {
      return true;
    }
  }
  return false;
}

/**
 * Select the safest disk path for RouterOS `target=disk` MCP audit logging,
 * preferring mounted non-network, non-tmpfs storage (e.g. `file--volume`, USB, NVMe)
 * before falling back to `flash/` or root storage.
 */
export function selectAuditDiskTarget(
  disks: Record<string, unknown>[],
  rootFiles: Record<string, unknown>[]
): {
  filePrefix: string;
  linesPerFile: number;
  fileCount: number;
  storageKind: "mounted_local" | "mounted_network" | "flash" | "root";
} {
  const candidates = disks.filter((d) => {
    const disabled = String(d.disabled ?? "false") === "true";
    const mounted = String(d.mounted ?? "false") === "true";
    const readOnly = String(d["mount-read-only"] ?? "false") === "true";
    const fsType = String(d.fs ?? "").toLowerCase();
    const mountPoint = String(d["mount-point"] ?? "").trim();
    const freeBytes = Number(d.free ?? 0);
    return (
      !disabled &&
      mounted &&
      !readOnly &&
      mountPoint.length > 0 &&
      fsType !== "tmpfs" &&
      (Number.isNaN(freeBytes) || freeBytes === 0 || freeBytes >= 5 * 1024 * 1024)
    );
  });

  const localDisk = candidates.find((d) => {
    const iface = String(d.interface ?? "").toLowerCase();
    const type = String(d.type ?? "").toLowerCase();
    return iface !== "network" && type !== "iscsi";
  });

  if (localDisk) {
    return {
      filePrefix: `${String(localDisk["mount-point"]).trim()}/mcpaudit`,
      linesPerFile: 5000,
      fileCount: 5,
      storageKind: "mounted_local",
    };
  }

  if (candidates[0]) {
    return {
      filePrefix: `${String(candidates[0]["mount-point"]).trim()}/mcpaudit`,
      linesPerFile: 5000,
      fileCount: 5,
      storageKind: "mounted_network",
    };
  }

  const hasFlashDir = rootFiles.some(
    (f) => String(f.name ?? "") === "flash" && String(f.type ?? "") === "directory"
  );
  if (hasFlashDir) {
    return {
      filePrefix: "flash/mcpaudit",
      linesPerFile: 1000,
      fileCount: 3,
      storageKind: "flash",
    };
  }

  return {
    filePrefix: "mcpaudit",
    linesPerFile: 1000,
    fileCount: 3,
    storageKind: "root",
  };
}

/**
 * Build the official RouterOS `/system/logging` filter rules for tracking MCP activity.
 */
export function buildRouterMcpLoggingRules(username: string): Array<{
  topics: string;
  regex: string;
  action: string;
  comment: string;
}> {
  const escapedUser = escapePosixRegex(username);
  return [
    {
      topics: "info,!account",
      regex: `by [a-z-]+:${escapedUser}(@|/| |$)|\\[MCP\\]`,
      action: MCP_AUDIT_ACTION_NAME,
      comment: `${MCP_AUDIT_COMMENT_PREFIX} MCP config changes & [MCP] markers`,
    },
    {
      topics: "warning",
      regex: `(^|[^a-zA-Z0-9_-])${escapedUser}([^a-zA-Z0-9_-]|$)|\\[MCP\\]`,
      action: MCP_AUDIT_ACTION_NAME,
      comment: `${MCP_AUDIT_COMMENT_PREFIX} MCP warnings`,
    },
    {
      topics: "error",
      regex: `(^|[^a-zA-Z0-9_-])${escapedUser}([^a-zA-Z0-9_-]|$)|\\[MCP\\]`,
      action: MCP_AUDIT_ACTION_NAME,
      comment: `${MCP_AUDIT_COMMENT_PREFIX} MCP errors & auth failures`,
    },
  ];
}

/**
 * Parse lines from RouterOS `target=disk` log files (`MMM/DD/YYYY HH:MM:SS topics message`).
 */
export function parseRouterDiskLogLines(rawText: string): Array<{
  time: string;
  topics: string;
  message: string;
}> {
  const rows: Array<{ time: string; topics: string; message: string }> = [];
  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Standard ROS disk log format: "Nov/16/2026 22:23:42 system,info message..."
    const mRos = /^([A-Za-z]{3}\/\d{2}\/\d{4}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/.exec(
      trimmed
    );
    if (mRos) {
      rows.push({ time: mRos[1], topics: mRos[2], message: mRos[3] });
      continue;
    }
    // ISO date fallback: "2026-11-16 22:23:42 system,info message..."
    const mIso = /^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/.exec(
      trimmed
    );
    if (mIso) {
      rows.push({ time: mIso[1], topics: mIso[2], message: mIso[3] });
      continue;
    }
    rows.push({ time: "", topics: "", message: trimmed });
  }
  return rows;
}

/**
 * Manages both container-side JSONL MCP audit logging and idempotent provisioning of a
 * dedicated RouterOS `/system/logging` target (`mcpdisk`) per router.
 */
export class McpAuditLogger {
  readonly auditLogPath?: string;
  readonly routerAuditLog: boolean;
  readonly routerLogMarkers: boolean;

  private readonly memoryEntries: McpAuditEntry[] = [];
  private readonly ensuredRouters = new Set<string>();
  private readonly failedCooldownUntil = new Map<string, number>();
  private readonly inFlightEnsures = new Map<string, Promise<void>>();
  private dirEnsured = false;

  constructor(config: McpAuditLoggerConfig) {
    this.auditLogPath = config.auditLogPath;
    this.routerAuditLog = config.routerAuditLog;
    this.routerLogMarkers = config.routerLogMarkers;
  }

  invalidateRouter(routerId: string): void {
    this.ensuredRouters.delete(routerId);
    this.failedCooldownUntil.delete(routerId);
  }

  record(entry: McpAuditEntry): McpAuditEntry {
    // Redact SNMP community names carried in `id` or `params.name` on snmp_community calls
    let preparedEntry = entry;
    if (
      entry.tool === "mikrotik_manage_telemetry_export" &&
      String(entry.args?.target ?? "") === "snmp_community" &&
      entry.args
    ) {
      const clonedArgs: Record<string, unknown> = { ...entry.args };
      if (typeof clonedArgs.id === "string" && !clonedArgs.id.startsWith("*")) {
        clonedArgs.id = "[REDACTED]";
      }
      if (clonedArgs.params && typeof clonedArgs.params === "object" && !Array.isArray(clonedArgs.params)) {
        const p = { ...(clonedArgs.params as Record<string, unknown>) };
        if (typeof p.name === "string") p.name = "[REDACTED]";
        clonedArgs.params = p;
      }
      preparedEntry = { ...entry, args: clonedArgs };
    }
    // Sanitize here, not just in the MCP wrapper: every caller and both stores
    // must see the same safe entry, including metadata and echoed errors.
    const safeEntry = {
      ...(sanitizeAuditValue(preparedEntry) as McpAuditEntry),
      // This trusted enum must remain queryable even if a body equals "error".
      status: entry.status,
    };
    this.memoryEntries.push(safeEntry);
    if (this.memoryEntries.length > MAX_MEMORY_ENTRIES) {
      this.memoryEntries.splice(0, this.memoryEntries.length - MAX_MEMORY_ENTRIES);
    }

    if (!this.auditLogPath) return safeEntry;

    try {
      if (!this.dirEnsured) {
        fs.mkdirSync(path.dirname(this.auditLogPath), {
          recursive: true,
          mode: 0o700,
        });
        this.dirEnsured = true;
      }
      this.rotateIfOversized(this.auditLogPath);
      fs.appendFileSync(this.auditLogPath, `${JSON.stringify(safeEntry)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch (err) {
      console.error(
        sanitizeAuditValue(`[mikrotik-mcp-server] Failed to write audit log '${this.auditLogPath}': ${err instanceof Error ? err.message : String(err)}`)
      );
    }
    return safeEntry;
  }

  private rotateIfOversized(filePath: string): void {
    if (!fs.existsSync(filePath)) return;
    const stat = fs.statSync(filePath);
    if (stat.size < MAX_AUDIT_FILE_BYTES) return;

    for (let i = MAX_AUDIT_ROTATIONS - 1; i >= 1; i--) {
      const older = `${filePath}.${i}`;
      const target = `${filePath}.${i + 1}`;
      if (fs.existsSync(older)) {
        fs.renameSync(older, target);
      }
    }
    fs.renameSync(filePath, `${filePath}.1`);
  }

  /**
   * Query gateway audit log entries (newest first by default), reading from disk if configured.
   */
  query(opts: {
    routerId?: string;
    mutationsOnly?: boolean;
    status?: "ok" | "error";
    contains?: string;
    tail?: boolean;
  }): McpAuditEntry[] {
    let entries: McpAuditEntry[] = [];
    if (this.auditLogPath && fs.existsSync(this.auditLogPath)) {
      try {
        const raw = fs.readFileSync(this.auditLogPath, "utf8");
        for (const line of raw.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            entries.push(JSON.parse(trimmed) as McpAuditEntry);
          } catch {
            // Skip malformed partial line
          }
        }
      } catch {
        entries = [...this.memoryEntries];
      }
    } else {
      entries = [...this.memoryEntries];
    }

    if (opts.routerId) {
      entries = entries.filter((e) => e.router === opts.routerId);
    }
    if (opts.mutationsOnly) {
      entries = entries.filter((e) => e.mutating);
    }
    if (opts.status) {
      entries = entries.filter((e) => e.status === opts.status);
    }
    if (opts.contains) {
      const needle = opts.contains.toLowerCase();
      entries = entries.filter((e) =>
        JSON.stringify(e).toLowerCase().includes(needle)
      );
    }

    return opts.tail === false ? entries : [...entries].reverse();
  }

  /**
   * Idempotently provision a dedicated `mcpdisk` action and `[MCP-LOG]` rules under
   * `/system/logging` on the target RouterOS device. Never throws into caller flows.
   */
  async ensureRouterAuditLogging(
    manager: RouterManager,
    routerId?: string
  ): Promise<void> {
    if (!this.routerAuditLog) return;

    let profile;
    try {
      profile = manager.registry.resolve(routerId);
    } catch {
      return;
    }

    if (this.ensuredRouters.has(profile.id)) return;

    const cooldownUntil = this.failedCooldownUntil.get(profile.id) ?? 0;
    if (Date.now() < cooldownUntil) return;

    const existingPromise = this.inFlightEnsures.get(profile.id);
    if (existingPromise) {
      await existingPromise;
      return;
    }

    const work = this._provisionOnRouter(manager, profile.id, profile.username)
      .then(() => {
        this.ensuredRouters.add(profile.id);
        this.failedCooldownUntil.delete(profile.id);
      })
      .catch((err) => {
        this.failedCooldownUntil.set(profile.id, Date.now() + FAILURE_COOLDOWN_MS);
        console.error(
          sanitizeAuditValue(`[mikrotik-mcp-server] Audit log setup skipped for '${profile.id}': ${err instanceof Error ? err.message : String(err)}`)
        );
      })
      .finally(() => {
        this.inFlightEnsures.delete(profile.id);
      });

    this.inFlightEnsures.set(profile.id, work);
    await work;
  }

  private async _provisionOnRouter(
    manager: RouterManager,
    routerId: string,
    username: string
  ): Promise<void> {
    const actionsRes = await manager.queryMenu({
      routerId,
      menuPath: "system/logging/action",
      proplist: [".id", "name", "target", "disk-file-name"],
    });
    const hasMcpDisk = actionsRes.items.some(
      (a) => String(a.name ?? "") === MCP_AUDIT_ACTION_NAME
    );

    let createdAction = false;
    let diskPrefix = "mcpaudit";

    if (!hasMcpDisk) {
      const [disksRes, filesRes] = await Promise.all([
        manager
          .queryMenu({
            routerId,
            menuPath: "disk",
            proplist: [
              ".id",
              "name",
              "slot",
              "type",
              "interface",
              "fs",
              "mounted",
              "mount-point",
              "mount-read-only",
              "disabled",
              "free",
            ],
          })
          .catch(() => ({ items: [] as Record<string, unknown>[] })),
        manager
          .queryMenu({
            routerId,
            menuPath: "file",
            proplist: [".id", "name", "type"],
            filterParams: { name: "flash" },
          })
          .catch(() => ({ items: [] as Record<string, unknown>[] })),
      ]);

      const diskTarget = selectAuditDiskTarget(disksRes.items, filesRes.items);
      diskPrefix = diskTarget.filePrefix;

      const profile = manager.registry.resolve(routerId);
      const proto = manager.resolveProtocol(profile, "auto");
      const actionParams: Record<string, unknown> = {
        target: "disk",
        name: MCP_AUDIT_ACTION_NAME,
        "disk-file-name": diskTarget.filePrefix,
        "disk-lines-per-file": diskTarget.linesPerFile,
        "disk-file-count": diskTarget.fileCount,
        "disk-stop-on-full": "no",
        comment: `${MCP_AUDIT_COMMENT_PREFIX} Dedicated disk audit log for MCP activity`,
      };

      if (proto === "rest") {
        await manager
          .getRestClient(routerId)
          .client.put("system/logging/action", actionParams);
      } else {
        await manager.runCommand({
          routerId,
          commandPath: "system/logging/action/add",
          params: actionParams,
          protocol: "api",
        });
      }
      createdAction = true;
    }

    const rulesRes = await manager.queryMenu({
      routerId,
      menuPath: "system/logging",
      proplist: [".id", "topics", "regex", "action", "comment", "disabled"],
    });

    const desiredRules = buildRouterMcpLoggingRules(username);
    const profile = manager.registry.resolve(routerId);
    const proto = manager.resolveProtocol(profile, "auto");
    let changedRules = 0;

    for (const rule of desiredRules) {
      const ownedRules = rulesRes.items.filter(
        (existing) =>
          String(existing.action ?? "") === MCP_AUDIT_ACTION_NAME &&
          String(existing.topics ?? "") === rule.topics &&
          String(existing.comment ?? "").startsWith(MCP_AUDIT_COMMENT_PREFIX)
      );
      const params = { ...rule, disabled: "false" };
      if (ownedRules.length > 0) {
        for (const existing of ownedRules) {
          if (
            existing.regex === rule.regex &&
            existing.comment === rule.comment &&
            /^(?:false|no|0)$/i.test(String(existing.disabled ?? "false"))
          ) continue;

          const id = String(existing[".id"] ?? "");
          if (!id) throw new Error("Owned MCP logging rule is missing .id");
          if (proto === "rest") {
            await manager.getRestClient(routerId).client.patch(
              `system/logging/${encodeURIComponent(id)}`,
              { regex: rule.regex, disabled: "false", comment: rule.comment }
            );
          } else {
            await manager.runCommand({
              routerId,
              commandPath: "system/logging/set",
              params: { numbers: id, regex: rule.regex, disabled: "false", comment: rule.comment },
              protocol: "api",
            });
          }
          changedRules++;
        }
        continue;
      }

      if (proto === "rest") {
        await manager
          .getRestClient(routerId)
          .client.put("system/logging", params);
      } else {
        await manager.runCommand({
          routerId,
          commandPath: "system/logging/add",
          params,
          protocol: "api",
        });
      }
      changedRules++;
    }

    if (createdAction || changedRules > 0) {
      await manager
        .runCommand({
          routerId,
          commandPath: "log/info",
          params: {
            message: `[MCP] Dedicated MCP audit log active (action=${MCP_AUDIT_ACTION_NAME}${createdAction ? `, file=${diskPrefix}` : ""})`,
          },
        })
        .catch(() => {});
    }
  }

  /**
   * Emit a compact `[MCP]` marker via RouterOS `/log/info` or `/log/warning`.
   */
  async emitRouterMarker(
    manager: RouterManager,
    opts: {
      routerId?: string;
      tool: string;
      action: string;
      target?: string;
      status: "ok" | "error";
      error?: string;
    }
  ): Promise<void> {
    if (!this.routerLogMarkers) return;

    // Markers deliberately contain metadata only, never full tool arguments.
    const safe = sanitizeAuditValue(opts) as typeof opts;
    const parts = [
      `[MCP] tool=${safe.tool}`,
      `action=${safe.action}`,
      ...(safe.target ? [`target=${safe.target}`] : []),
      `status=${safe.status}`,
      ...(safe.error ? [`err=${safe.error}`] : []),
    ];
    let message = parts.join(" ").replace(/[\r\n]+/g, " ");
    if (message.length > 240) {
      message = `${message.slice(0, 237)}...`;
    }

    const commandPath = opts.status === "ok" ? "log/info" : "log/warning";
    await manager
      .runCommand({
        routerId: opts.routerId,
        commandPath,
        params: { message },
      })
      .catch(() => {});
  }
}
