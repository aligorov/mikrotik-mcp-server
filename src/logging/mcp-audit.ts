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
  /password|secret|private[-_]?key|preshared[-_]?key|passphrase|token|api[-_]?key|credential|auth/i;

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
  action: string;
  target?: string;
  mutating: boolean;
  skipRouterProvisioning: boolean;
  skipRouterMarker: boolean;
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
 * Recursively redact credentials and cap payload size for audit entries.
 */
export function sanitizeAuditValue(
  value: unknown,
  keyName?: string,
  depth = 0
): unknown {
  if (keyName && SENSITIVE_KEY_RE.test(keyName)) {
    return "[REDACTED]";
  }
  if (value === null || value === undefined) return value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (keyName === "contents" && value.length > 160) {
      return `<${Buffer.byteLength(value, "utf8")} bytes>`;
    }
    if (value.length > MAX_STRING_LEN) {
      return `${value.slice(0, MAX_STRING_LEN)}... (${value.length} chars)`;
    }
    return value;
  }
  if (depth >= MAX_DEPTH) {
    return "[truncated]";
  }
  if (Array.isArray(value)) {
    const sliced = value
      .slice(0, MAX_ARRAY_ITEMS)
      .map((item) => sanitizeAuditValue(item, undefined, depth + 1));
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
      out[k] = sanitizeAuditValue(v, k, depth + 1);
    }
    if (entries.length > MAX_OBJECT_KEYS) {
      out._truncatedKeys = entries.length - MAX_OBJECT_KEYS;
    }
    return out;
  }
  return String(value);
}

/**
 * Classify an MCP tool invocation as read-only vs mutating and extract concise audit metadata.
 */
export function classifyToolExecution(
  toolName: string,
  rawArgs: Record<string, unknown> | undefined
): ToolClassification {
  const args = rawArgs ?? {};
  const routerId =
    typeof args.router === "string" && args.router.trim()
      ? args.router.trim()
      : undefined;

  if (toolName === "mikrotik_manage_router_profile") {
    return {
      routerId: typeof args.id === "string" ? args.id : routerId,
      action: String(args.action ?? "manage"),
      target: "gateway_profile",
      mutating: true,
      skipRouterProvisioning: true,
      skipRouterMarker: true,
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
    toolName === "mikrotik_ping" ||
    toolName === "mikrotik_traceroute" ||
    toolName === "mikrotik_monitor_traffic" ||
    toolName === "mikrotik_torch" ||
    toolName === "mikrotik_export_config"
  ) {
    return {
      routerId,
      action: toolName.replace(/^mikrotik_/, ""),
      target:
        typeof args.menu_path === "string"
          ? args.menu_path
          : typeof args.kind === "string"
            ? args.kind
            : undefined,
      mutating: false,
      skipRouterProvisioning: toolName === "mikrotik_list_routers",
      skipRouterMarker: true,
    };
  }

  if (toolName === "mikrotik_manage_files_and_backups") {
    const action = String(args.action ?? "unknown");
    const readOnlyActions = new Set([
      "list_files",
      "read_file",
      "list_scripts",
      "list_scheduler",
      "check_updates",
    ]);
    const mutating = !readOnlyActions.has(action);
    return {
      routerId,
      action,
      target: typeof args.name === "string" ? args.name : undefined,
      mutating,
      skipRouterProvisioning: false,
      skipRouterMarker:
        !mutating || action === "reboot" || action === "shutdown",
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
    const mutating = tool === "netwatch_add" || tool === "netwatch_remove";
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
    const isReadOnly =
      method === "GET" ||
      (method === "POST" &&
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
    const isReadOnly =
      cleanCmd === "print" ||
      cleanCmd.endsWith("/print") ||
      cleanCmd === "listen" ||
      cleanCmd.endsWith("/listen") ||
      cleanCmd === "console/inspect";
    return {
      routerId,
      action: cleanCmd,
      mutating: !isReadOnly,
      skipRouterProvisioning: cleanCmd.startsWith("system/logging"),
      skipRouterMarker: isReadOnly || cleanCmd.startsWith("log/"),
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

  record(entry: McpAuditEntry): void {
    this.memoryEntries.push(entry);
    if (this.memoryEntries.length > MAX_MEMORY_ENTRIES) {
      this.memoryEntries.splice(0, this.memoryEntries.length - MAX_MEMORY_ENTRIES);
    }

    if (!this.auditLogPath) return;

    try {
      if (!this.dirEnsured) {
        fs.mkdirSync(path.dirname(this.auditLogPath), {
          recursive: true,
          mode: 0o700,
        });
        this.dirEnsured = true;
      }
      this.rotateIfOversized(this.auditLogPath);
      fs.appendFileSync(this.auditLogPath, `${JSON.stringify(entry)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch (err) {
      console.error(
        `[mikrotik-mcp-server] Failed to write audit log '${this.auditLogPath}': ${err instanceof Error ? err.message : String(err)}`
      );
    }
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
          `[mikrotik-mcp-server] Audit log setup skipped for '${profile.id}': ${err instanceof Error ? err.message : String(err)}`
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
    let addedRules = 0;

    for (const rule of desiredRules) {
      const exists = rulesRes.items.some(
        (existing) =>
          String(existing.action ?? "") === MCP_AUDIT_ACTION_NAME &&
          String(existing.topics ?? "") === rule.topics &&
          String(existing.comment ?? "").startsWith(MCP_AUDIT_COMMENT_PREFIX)
      );
      if (exists) continue;

      if (proto === "rest") {
        await manager
          .getRestClient(routerId)
          .client.put("system/logging", rule);
      } else {
        await manager.runCommand({
          routerId,
          commandPath: "system/logging/add",
          params: rule,
          protocol: "api",
        });
      }
      addedRules++;
    }

    if (createdAction || addedRules > 0) {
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

    const parts = [
      `[MCP] tool=${opts.tool}`,
      `action=${opts.action}`,
      ...(opts.target ? [`target=${opts.target}`] : []),
      `status=${opts.status}`,
      ...(opts.error ? [`err=${opts.error}`] : []),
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
