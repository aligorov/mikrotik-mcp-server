import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MikroTikError } from "../clients/errors.js";
import { RouterManager, RequestedProtocol } from "../clients/router-manager.js";
import { POWER_CMD_RE } from "../logging/mcp-audit.js";
import {
  estimateSafeModeChanges,
  type SafeModeChangeEstimate,
} from "./script-validator.js";
import {
  AnyParamsRecordSchema,
  FilterRecordSchema,
  MAX_RESPONSE_BYTES,
  OrderByParamSchema,
  PaginationShape,
  ProplistParamSchema,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  resolveRouterParam,
  buildPaginatedResult,
  buildSingleResult,
  buildUrlPathWithId,
  cleanMenuPath,
  runToolSafely,
  toolErrorResult,
  toolTextResult,
  utf8Bytes,
} from "./helpers.js";

/**
 * Helper used by both export and file tools to read a chunk of a file via `/file/read`
 * (works on files > 60 KiB, avoiding the legacy `.contents` 61,439-byte limit).
 */
/**
 * Locate a file metadata record on RouterOS, checking `flash/<name>` fallback
 * when no slash is provided (for flash-partitioned RouterBOARD devices).
 */
export async function findRouterFileMeta(
  manager: RouterManager,
  opts: {
    routerId?: string;
    fileName: string;
    protocol?: "auto" | "rest" | "api";
  }
): Promise<{
  routerId: string;
  protocol: "rest" | "api";
  resolvedName: string;
  meta?: Record<string, unknown>;
}> {
  let resolvedName = opts.fileName;
  let { routerId, protocol, items } = await manager.queryMenu({
    routerId: opts.routerId,
    menuPath: "file",
    proplist: [".id", "name", "size", "type"],
    filterParams: { name: resolvedName },
    protocol: opts.protocol ?? "auto",
  });

  if (items.length === 0 && !opts.fileName.includes("/")) {
    const flashName = `flash/${opts.fileName}`;
    const flashLookup = await manager.queryMenu({
      routerId,
      menuPath: "file",
      proplist: [".id", "name", "size", "type"],
      filterParams: { name: flashName },
      protocol,
    });
    if (flashLookup.items.length > 0) {
      resolvedName = flashName;
      items = flashLookup.items;
    }
  }

  return { routerId, protocol, resolvedName, meta: items[0] };
}

export async function readRouterFileChunk(
  manager: RouterManager,
  opts: {
    routerId?: string;
    fileName: string;
    offset: number;
    chunkSize: number;
    protocol?: "auto" | "rest" | "api";
  }
): Promise<{
  routerId: string;
  protocol: "rest" | "api";
  fileSize?: number;
  offset: number;
  bytesRead: number;
  hasMore: boolean;
  nextOffset: number | null;
  data: string;
}> {
  const { routerId, protocol, resolvedName, meta } = await findRouterFileMeta(
    manager,
    opts
  );

  if (!meta) {
    throw new Error(`File '${opts.fileName}' not found on router '${routerId}'.`);
  }
  const rawSize = meta.size !== undefined ? Number(meta.size) : undefined;
  const fileSize =
    rawSize !== undefined && Number.isFinite(rawSize) ? rawSize : undefined;

  if (fileSize !== undefined && opts.offset >= fileSize) {
    return {
      routerId,
      protocol,
      fileSize,
      offset: opts.offset,
      bytesRead: 0,
      hasMore: false,
      nextOffset: null,
      data: "",
    };
  }

  const effectiveChunk =
    fileSize !== undefined
      ? Math.min(opts.chunkSize, Math.max(1, fileSize - opts.offset))
      : opts.chunkSize;

  const res = await manager.runCommand({
    routerId,
    commandPath: "file/read",
    params: {
      file: resolvedName,
      "chunk-size": String(effectiveChunk),
      offset: String(opts.offset),
    },
    protocol: opts.protocol ?? "auto",
  });

  let chunkText = "";
  if (Array.isArray(res.data) && res.data.length > 0) {
    const first = res.data[0] as Record<string, unknown>;
    chunkText = typeof first.data === "string" ? first.data : "";
  } else if (res.data && typeof res.data === "object") {
    const obj = res.data as Record<string, unknown>;
    chunkText = typeof obj.data === "string" ? obj.data : "";
  }

  const bytesRead = Buffer.byteLength(chunkText, "utf8");
  const nextPos = opts.offset + bytesRead;
  const hasMore =
    fileSize !== undefined ? nextPos < fileSize : bytesRead === effectiveChunk;

  return {
    routerId,
    protocol,
    fileSize,
    offset: opts.offset,
    bytesRead,
    hasMore,
    nextOffset: hasMore ? nextPos : null,
    data: chunkText,
  };
}

const EXPORT_MENU_ERROR_RE = /^#\s*error exporting\b.*$/gim;

/**
 * Scan `.rsc` text for RouterOS partial-export diagnostics (`#error exporting "/..."`)
 * where `/export` continued past a submenu failure and exited 0.
 */
export function extractExportMenuErrors(rsc: string): string[] {
  const matches = rsc.match(EXPORT_MENU_ERROR_RE);
  return matches ? matches.map((line) => line.trim()) : [];
}

/**
 * Export full (or submenu) RouterOS configuration as `.rsc` text by writing an ephemeral
 * file on the router, reading it in chunks via `/file/read`, and removing the temporary file.
 */
export async function exportFullRouterConfig(
  manager: RouterManager,
  opts: {
    routerId?: string;
    menuPath?: string;
    compact?: boolean;
    terse?: boolean;
    showSensitive?: boolean;
    protocol?: "auto" | "rest" | "api";
    maxTotalBytes?: number;
  }
): Promise<{
  routerId: string;
  protocol: "rest" | "api";
  rsc: string;
  truncated: boolean;
  incomplete: boolean;
  menuErrors: string[];
}> {
  const profile = manager.registry.resolve(opts.routerId);
  const proto = manager.resolveProtocol(profile, opts.protocol ?? "auto");
  const tempName = `mcp-tmp-snap-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}.rsc`;
  const exportCmd = opts.menuPath ? `${cleanMenuPath(opts.menuPath)}/export` : "export";
  const maxTotal = opts.maxTotalBytes ?? 512 * 1024;
  const exportParams: Record<string, unknown> = { file: tempName };
  if (opts.compact !== false) exportParams.compact = "";
  if (opts.terse) exportParams.terse = "";
  if (opts.showSensitive) exportParams["show-sensitive"] = "";

  await manager.runCommand({
    routerId: profile.id,
    commandPath: exportCmd,
    params: exportParams,
    protocol: proto,
    timeoutMs: 60000,
  });

  try {
    const parts: string[] = [];
    let offset = 0;
    let truncated = false;
    let expectedFileSize: number | undefined;
    const chunkSize = 24576;

    const maxChunks = Math.max(64, Math.ceil(maxTotal / chunkSize) + 2);
    for (let guard = 0; guard < maxChunks; guard++) {
      const chunk = await readRouterFileChunk(manager, {
        routerId: profile.id,
        fileName: tempName,
        offset,
        chunkSize,
        protocol: proto,
      });
      if (chunk.fileSize !== undefined) {
        expectedFileSize = chunk.fileSize;
      }
      if (chunk.data) {
        parts.push(chunk.data);
      }
      if (!chunk.hasMore || chunk.nextOffset === null || chunk.bytesRead === 0) {
        break;
      }
      offset = chunk.nextOffset;
      if (offset >= maxTotal || guard === maxChunks - 1) {
        truncated = true;
        break;
      }
    }

    const rsc = parts.join("");
    if (!truncated && expectedFileSize !== undefined && Buffer.byteLength(rsc, "utf8") < expectedFileSize) {
      truncated = true;
    }
    const menuErrors = extractExportMenuErrors(rsc);
    const incomplete = truncated || menuErrors.length > 0 || rsc.trim().length === 0;

    return {
      routerId: profile.id,
      protocol: proto,
      rsc,
      truncated,
      incomplete,
      menuErrors,
    };
  } finally {
    try {
      const found = await findRouterFileMeta(manager, {
        routerId: profile.id,
        fileName: tempName,
        protocol: proto,
      });
      if (found.meta?.[".id"]) {
        await manager.runCommand({
          routerId: profile.id,
          commandPath: "file/remove",
          params: { numbers: String(found.meta[".id"]) },
          protocol: proto,
        });
      }
    } catch {
      // Best-effort cleanup
    }
  }
}

export type SafeModeCommitStatus =
  | "committed"
  | "rolled_back"
  | "unknown"
  | "not_applicable";

const SAFE_PING_TARGET_RE = /^[a-zA-Z0-9._:-]+$/;
const TIMEOUT_OR_TRANSPORT_ERR_RE =
  /timeout|timed out|ETIMEDOUT|ECONNABORTED|ECONNRESET|EPIPE|socket hang up|RestTimeout/i;

function buildInlineVerificationLines(opts?: {
  verifyAfter?: boolean;
  verifyPing?: string;
}): string[] {
  const lines: string[] = [];
  if (opts?.verifyAfter) {
    lines.push(`:local _mcpVerifyId [/system/identity/get name]`);
  }
  if (opts?.verifyPing) {
    const target = opts.verifyPing.trim();
    if (!SAFE_PING_TARGET_RE.test(target)) {
      throw new Error(`Invalid verify_ping target '${opts.verifyPing}'.`);
    }
    lines.push(
      `:if ([/ping address="${target}" count=2] = 0) do={ :error ("Post-flight verify_ping to '${target}' failed (0 replies)") }`
    );
  }
  return lines;
}

/**
 * Wrap a script in RouterOS 7.18+ `:onerror` + `/safe-mode/take ... /safe-mode/release`.
 * When `verifyAfter` / `verifyPing` are provided, verification checks run INSIDE `:onerror`
 * strictly BEFORE `/safe-mode/release` so failed checks trigger `/safe-mode/unroll`.
 */
export function wrapScriptWithSafeMode(
  script: string,
  opts?: {
    verifyAfter?: boolean;
    verifyPing?: string;
    deferRelease?: boolean;
  }
): string {
  const verifyLines = buildInlineVerificationLines(opts);
  const bodyLines = [script, ...verifyLines];
  if (!opts?.deferRelease) {
    return `:onerror safeErr in={\n  /safe-mode/take on-error=unroll\n  ${bodyLines.join("\n  ")}\n  /safe-mode/release\n} do={\n  /safe-mode/unroll\n  :error ("Execution failed and safe-mode was unrolled: " . $safeErr)\n}`;
  }
  return `:onerror safeErr in={\n  ${script}\n} do={\n  :error ("Execution failed in safe-mode session: " . $safeErr)\n}`;
}

export interface ManagedSafeModeExecutionResult {
  router: string;
  protocol: "rest" | "api";
  ok: boolean;
  commitStatus: SafeModeCommitStatus;
  output?: unknown;
  verification?: Record<string, unknown>;
  safeModeEstimate: SafeModeChangeEstimate;
  error?: string;
}

/**
 * Shared script executor supporting managed Safe Mode sessions (verify BEFORE release on Binary API,
 * or pre-release atomic `:onerror` checks inside REST `/execute`), returning explicit commit/rollback/unknown state.
 */
export async function executeScriptWithManagedSafeMode(
  manager: RouterManager,
  opts: {
    routerId?: string;
    script: string;
    safeMode: boolean;
    asString?: boolean;
    outputFile?: string;
    verifyAfter?: boolean;
    verifyPing?: string;
    protocol?: RequestedProtocol;
    timeoutMs?: number;
  }
): Promise<ManagedSafeModeExecutionResult> {
  const profile = manager.registry.resolve(opts.routerId);
  const reqProto = opts.protocol ?? "auto";
  // When safe_mode + external checks are requested on auto and Binary API is available,
  // prefer persistent Binary API session so verification executes strictly BEFORE /safe-mode/release.
  const proto: "rest" | "api" =
    reqProto === "auto" &&
    opts.safeMode &&
    profile.api.enabled &&
    Boolean(opts.verifyAfter || opts.verifyPing)
      ? "api"
      : manager.resolveProtocol(profile, reqProto);

  const safeModeEstimate = estimateSafeModeChanges(opts.script);
  const asString = opts.asString ?? true;
  const timeoutMs = opts.timeoutMs ?? 65000;

  if (opts.outputFile) {
    const cleanFile = opts.outputFile.trim();
    if (cleanFile.includes("..") || cleanFile.includes("\0")) {
      throw new Error(`Invalid output filename '${opts.outputFile}'.`);
    }
  }

  const runDirectVerification = async (): Promise<Record<string, unknown> | undefined> => {
    if (!opts.verifyAfter && !opts.verifyPing) return undefined;
    const verification: Record<string, unknown> = {};
    if (opts.verifyAfter) {
      const idRes = await manager.queryMenu({
        routerId: profile.id,
        menuPath: "system/identity",
        proplist: ["name"],
        protocol: proto,
      });
      verification.reachable = true;
      verification.identity = idRes.items[0]?.name;
    }
    if (opts.verifyPing) {
      const pingRes = await manager.runCommand({
        routerId: profile.id,
        commandPath: "ping",
        params: { address: opts.verifyPing, count: 2 },
        protocol: proto,
        timeoutMs: 15000,
      });
      const rows = Array.isArray(pingRes.data)
        ? (pingRes.data as Record<string, unknown>[])
        : [pingRes.data as Record<string, unknown>];
      const received = rows.some(
        (r) =>
          Number(r.received ?? 0) > 0 ||
          (r.time !== undefined && String(r.status ?? "") !== "timeout")
      );
      verification.ping_target = opts.verifyPing;
      verification.ping_ok = received;
      if (!received) {
        throw new Error(
          `Post-flight verify_ping to '${opts.verifyPing}' failed (0 replies) on '${profile.id}'.`
        );
      }
    }
    return verification;
  };

  if (!opts.safeMode) {
    try {
      const params: Record<string, unknown> = { script: opts.script };
      if (asString) params["as-string"] = "";
      if (opts.outputFile) params.file = opts.outputFile.trim();

      const res = await manager.runCommand({
        routerId: profile.id,
        commandPath: "execute",
        params,
        protocol: proto,
        timeoutMs,
      });
      const retText =
        res.data && typeof res.data === "object" && !Array.isArray(res.data)
          ? String((res.data as Record<string, unknown>).ret ?? "").trim()
          : "";
      if (asString && /^(?:syntax error \(|expected end of command)/i.test(retText)) {
        return {
          router: profile.id,
          protocol: proto,
          ok: false,
          commitStatus: "not_applicable",
          safeModeEstimate,
          error: `RouterOS /execute failed: ${retText}`,
        };
      }
      const verification = await runDirectVerification();
      return {
        router: profile.id,
        protocol: proto,
        ok: true,
        commitStatus: "not_applicable",
        output: res.data,
        ...(verification ? { verification } : {}),
        safeModeEstimate,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        router: profile.id,
        protocol: proto,
        ok: false,
        commitStatus: TIMEOUT_OR_TRANSPORT_ERR_RE.test(msg) ? "unknown" : "not_applicable",
        safeModeEstimate,
        error: msg,
      };
    }
  }

  // Safe Mode over Binary API: persistent session holds safe-mode across execute + external verification BEFORE release.
  if (proto === "api") {
    let safeModeTaken = false;
    try {
      await manager.runCommand({
        routerId: profile.id,
        commandPath: "safe-mode/take",
        params: { "on-error": "unroll" },
        protocol: "api",
        timeoutMs: 15000,
      });
      safeModeTaken = true;

      const params: Record<string, unknown> = {
        script: wrapScriptWithSafeMode(opts.script, { deferRelease: true }),
      };
      if (asString) params["as-string"] = "";
      if (opts.outputFile) params.file = opts.outputFile.trim();

      const res = await manager.runCommand({
        routerId: profile.id,
        commandPath: "execute",
        params,
        protocol: "api",
        timeoutMs,
      });

      const retText =
        res.data && typeof res.data === "object" && !Array.isArray(res.data)
          ? String((res.data as Record<string, unknown>).ret ?? "").trim()
          : "";
      if (
        asString &&
        /^(?:syntax error \(|expected end of command|Execution failed in safe-mode session|Script Error:)/i.test(
          retText
        )
      ) {
        throw new Error(`RouterOS /execute failed: ${retText}`);
      }

      const verification = await runDirectVerification();

      await manager.runCommand({
        routerId: profile.id,
        commandPath: "safe-mode/release",
        protocol: "api",
        timeoutMs: 15000,
      });

      return {
        router: profile.id,
        protocol: "api",
        ok: true,
        commitStatus: "committed",
        output: res.data,
        ...(verification ? { verification } : {}),
        safeModeEstimate,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!safeModeTaken) {
        return {
          router: profile.id,
          protocol: "api",
          ok: false,
          commitStatus: TIMEOUT_OR_TRANSPORT_ERR_RE.test(msg) ? "unknown" : "not_applicable",
          safeModeEstimate,
          error: `Failed to acquire Safe Mode before execution: ${msg}`,
        };
      }
      // Failure occurred after Safe Mode take (or during verification or release):
      // Attempt explicit unroll if we did not error during /safe-mode/release timeout.
      if (msg.includes("safe-mode/release") || /while releasing/i.test(msg)) {
        return {
          router: profile.id,
          protocol: "api",
          ok: false,
          commitStatus: "unknown",
          safeModeEstimate,
          error: msg,
        };
      }
      try {
        await manager.runCommand({
          routerId: profile.id,
          commandPath: "safe-mode/unroll",
          protocol: "api",
          timeoutMs: 15000,
        });
        return {
          router: profile.id,
          protocol: "api",
          ok: false,
          commitStatus: "rolled_back",
          safeModeEstimate,
          error: msg,
        };
      } catch (unrollErr) {
        // Close socket so RouterOS auto-unrolls on TCP session loss
        manager.invalidateRouter(profile.id);
        const unrollMsg = unrollErr instanceof Error ? unrollErr.message : String(unrollErr);
        return {
          router: profile.id,
          protocol: "api",
          ok: false,
          commitStatus: "unknown",
          safeModeEstimate,
          error: `${msg} (explicit /safe-mode/unroll failed: ${unrollMsg}; Binary API socket closed to trigger session unroll)`,
        };
      }
    }
  }

  // Safe Mode over stateless REST API:
  // Embed pre-release verification INSIDE `:onerror` BEFORE `/safe-mode/release`.
  try {
    const restScript = wrapScriptWithSafeMode(opts.script, {
      verifyAfter: opts.verifyAfter,
      verifyPing: opts.verifyPing,
      deferRelease: false,
    });
    const params: Record<string, unknown> = { script: restScript };
    if (asString) params["as-string"] = "";
    if (opts.outputFile) params.file = opts.outputFile.trim();

    const res = await manager.runCommand({
      routerId: profile.id,
      commandPath: "execute",
      params,
      protocol: "rest",
      timeoutMs,
    });

    const retText =
      res.data && typeof res.data === "object" && !Array.isArray(res.data)
        ? String((res.data as Record<string, unknown>).ret ?? "").trim()
        : "";

    if (/Execution failed and safe-mode was unrolled/i.test(retText)) {
      return {
        router: profile.id,
        protocol: "rest",
        ok: false,
        commitStatus: "rolled_back",
        output: res.data,
        safeModeEstimate,
        error: retText,
      };
    }

    if (asString && /^(?:syntax error \(|expected end of command|Script Error:)/i.test(retText)) {
      return {
        router: profile.id,
        protocol: "rest",
        ok: false,
        commitStatus: "rolled_back",
        output: res.data,
        safeModeEstimate,
        error: `RouterOS /execute failed before release: ${retText}`,
      };
    }

    // External verification (after HTTP /execute already released Safe Mode if REST-only)
    let verification: Record<string, unknown> | undefined;
    try {
      verification = await runDirectVerification();
    } catch (verifyErr) {
      const vMsg = verifyErr instanceof Error ? verifyErr.message : String(verifyErr);
      return {
        router: profile.id,
        protocol: "rest",
        ok: false,
        commitStatus: "unknown",
        output: res.data,
        safeModeEstimate,
        error: `Stateless REST /execute already reached /safe-mode/release before external post-flight verification failed: ${vMsg}. Enable Binary API (api/api-ssl) for true external pre-release verification.`,
      };
    }

    return {
      router: profile.id,
      protocol: "rest",
      ok: true,
      commitStatus: "committed",
      output: res.data,
      ...(verification ? { verification } : {}),
      safeModeEstimate,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const unrolled = /Execution failed and safe-mode was unrolled/i.test(msg);
    const timedOut = TIMEOUT_OR_TRANSPORT_ERR_RE.test(msg);
    return {
      router: profile.id,
      protocol: "rest",
      ok: false,
      commitStatus: unrolled ? "rolled_back" : timedOut ? "unknown" : "unknown",
      safeModeEstimate,
      error: msg,
    };
  }
}

export function registerGenericTools(
  server: McpServer,
  manager: RouterManager,
  options?: { denyPowerActions?: boolean }
): void {
  const ConsoleInspectSchema = z
    .object({
      ...RouterParamShape,
      request: z
        .enum(["syntax", "child", "completion", "self", "error", "highlight"])
        .default("syntax")
        .describe("Introspection type: 'syntax' (args/commands), 'child' (submenus), 'completion', 'self', 'error', 'highlight'"),
      path: z
        .union([z.array(z.string().min(1)).max(30), z.string()])
        .default("")
        .describe("RouterOS menu path, e.g. 'ip/address/add' or ['ip','address','add'] (empty for root menus)"),
      input: z
        .string()
        .optional()
        .describe("Optional partial CLI string for completion/error/highlight requests"),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_console_inspect",
    {
      title: "Inspect RouterOS 7.24+ Live Command Syntax",
      description: `Query /console/inspect on a live MikroTik RouterOS 7.24+ device to discover available menus, commands, and parameter definitions.

Use this whenever you need exact parameter names, types, or newly introduced menus (e.g. ROS 7.24+ /app, /routing, /interface/wifi) on the specific router hardware and installed packages.

Args:
  - router (string, optional): Target router ID
  - request: 'syntax' | 'child' | 'completion' | 'self' | 'error' | 'highlight'
  - path: Menu path such as 'ip/firewall/filter/add' or 'app'
  - input (string, optional): Partial command input for completion/error`,
      inputSchema: ConsoleInspectSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const pathParts = Array.isArray(args.path)
          ? args.path.map((s) => s.trim()).filter(Boolean)
          : args.path
              .trim()
              .replace(/^\/+|\/+$/g, "")
              .split("/")
              .filter(Boolean);
        const commaPath = pathParts.join(",");

        const params: Record<string, unknown> = {
          request: args.request,
        };
        if (commaPath.length > 0) {
          params.path = commaPath;
        }
        if (args.input !== undefined) {
          params.input = args.input;
        }

        const res = await manager.runCommand({
          routerId: resolveRouterParam(args),
          commandPath: "console/inspect",
          params,
          protocol: args.protocol,
        });

        const items = Array.isArray(res.data)
          ? (res.data as Record<string, unknown>[])
          : res.data && typeof res.data === "object"
            ? [res.data as Record<string, unknown>]
            : [];

        return buildPaginatedResult({
          title: `Console Inspect (${args.request}: /${pathParts.join("/")})`,
          router: res.routerId,
          protocol: res.protocol,
          menu: "console/inspect",
          allItems: items,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  const RestRequestSchema = z
    .object({
      ...RouterParamShape,
      method: z
        .enum(["GET", "POST", "PUT", "PATCH", "DELETE"])
        .describe("HTTP method: GET (read), PUT (add), PATCH (set by id), DELETE (remove by id), POST (run command/print/singleton set)"),
      path: z
        .string()
        .min(1)
        .describe("Menu or item path under /rest (e.g. 'ip/address', 'ip/address/*1', 'ip/firewall/filter/print', 'ip/dns/set')"),
      query_params: FilterRecordSchema.describe(
        "URL query parameters for GET (e.g. { '.proplist': 'name,type', disabled: false })"
      ),
      body: AnyParamsRecordSchema.describe(
        "JSON body for PUT/PATCH/POST (supports '.proplist', '.query' RPN stack like ['chain=srcnat'], and ROS 7.24+ 'order-by')"
      ),
      timeout_ms: z
        .number()
        .int()
        .min(500)
        .max(65000)
        .optional()
        .describe("Optional request timeout in ms (note: ROS REST API enforces a 60s hard ceiling)"),
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_rest_request",
    {
      title: "Execute Raw RouterOS REST API Request",
      description: `Send any HTTP request directly to a MikroTik router's /rest API (RouterOS 7.24+ official REST wrapper).

HTTP Method Mapping in RouterOS REST API:
  - GET /ip/address -> list items (or GET /ip/address/*1 for one item, or GET /system/resource for singleton)
  - PUT /ip/address -> create new record (add), returns 201 Created item
  - PATCH /ip/address/*1 -> update specific record by .id or name (set)
  - DELETE /ip/address/*1 -> remove specific record
  - POST /ip/firewall/filter/print -> run print with { ".proplist": [...], ".query": ["chain=forward", "disabled=false", "#&"], "order-by": "-bytes" }
  - POST /ip/dns/set -> modify singleton settings menus (menus without .id)

Note: For list responses, pagination (limit/offset) is applied automatically.`,
      inputSchema: RestRequestSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const { profile, client } = manager.getRestClient(resolveRouterParam(args));
        const data = await client.request<unknown>({
          method: args.method,
          path: args.path,
          queryParams: args.query_params,
          body: args.body,
          timeoutMs: args.timeout_ms,
        });

        if (Array.isArray(data)) {
          return buildPaginatedResult({
            title: `REST ${args.method} /rest/${cleanMenuPath(args.path)}`,
            router: profile.id,
            protocol: "rest",
            menu: cleanMenuPath(args.path),
            allItems: data as Record<string, unknown>[],
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        return buildSingleResult({
          title: `REST ${args.method} /rest/${cleanMenuPath(args.path)}`,
          router: profile.id,
          protocol: "rest",
          data,
          responseFormat: args.response_format,
        });
      })
  );

  const ApiCommandSchema = z
    .object({
      ...RouterParamShape,
      command: z
        .string()
        .min(1)
        .describe("RouterOS Binary API command path, e.g. '/ip/address/print', '/ip/firewall/filter/add', '/system/identity/set'"),
      params: FilterRecordSchema.describe(
        "Command attributes without leading '=' (e.g. { '.id': '*1', comment: 'LAN' })"
      ),
      queries: z
        .array(z.string().min(1))
        .max(100)
        .optional()
        .describe("Binary API query words (e.g. ['?chain=forward', '?disabled=false', '?#&'])"),
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      timeout_ms: z
        .number()
        .int()
        .min(500)
        .max(120000)
        .optional()
        .describe("Command timeout in ms"),
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_api_command",
    {
      title: "Execute Raw RouterOS Binary API Sentence",
      description: `Execute any command over the native RouterOS Binary API (port 8728/8729).

Supports ROS 7.18–7.24+ !empty replies, .tag multiplexing, =.proplist=, =order-by= (7.24+),
and stack-based ? query words (?key=val, ?<, ?>, ?-, ?#&, ?#|, ?#!).
Useful when REST (www/www-ssl) is disabled or for commands that require Binary API semantics.`,
      inputSchema: ApiCommandSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const { profile, client } = manager.getBinaryClient(resolveRouterParam(args));
        const res = await client.execute({
          command: args.command,
          params: args.params,
          queries: args.queries,
          proplist: args.proplist,
          orderBy: args.order_by,
          timeoutMs: args.timeout_ms,
        });

        const cleanCmd = cleanMenuPath(args.command);
        if (res.items.length > 0 || cleanCmd === "print" || cleanCmd.endsWith("/print")) {
          return buildPaginatedResult({
            title: `Binary API ${args.command}`,
            router: profile.id,
            protocol: "api",
            menu: cleanCmd,
            allItems: res.items,
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        return buildSingleResult({
          title: `Binary API ${args.command}`,
          router: profile.id,
          protocol: "api",
          data: {
            empty: res.empty,
            doneAttributes: res.doneAttributes,
          },
          responseFormat: args.response_format,
        });
      })
  );

  const ExecuteScriptSchema = z
    .object({
      ...RouterParamShape,
      mode: z
        .enum(["inline", "saved_script"])
        .default("inline")
        .describe("'inline' runs RouterOS script source via /execute; 'saved_script' runs /system/script/run"),
      script: z
        .string()
        .min(1)
        .describe("RouterOS script text (for 'inline') or script name / .id (for 'saved_script')"),
      safe_mode: z
        .boolean()
        .default(false)
        .describe("When true: wraps inline execution in RouterOS 7.18+ /safe-mode (/safe-mode/take on-error=unroll ... /safe-mode/release) with automatic unroll on failure"),
      as_string: z
        .boolean()
        .default(true)
        .describe("When inline: capture output string synchronously (true) or fire-and-forget async job (false, bypasses 60s REST limit)"),
      file: z
        .string()
        .optional()
        .describe("Optional output filename on router when running /execute"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_execute_script",
    {
      title: "Execute RouterOS Script",
      description: `Run inline RouterOS scripting commands via /execute or trigger a saved script under /system/script.

Set as_string=false for long-running scripts (>60s) to run asynchronously without hitting the REST 60s ceiling.
Set safe_mode=true to wrap inline script execution in native RouterOS 7.18+ /safe-mode with automatic rollback on error.`,
      inputSchema: ExecuteScriptSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetRouter = resolveRouterParam(args);
        if (args.mode === "saved_script") {
          const profile = manager.registry.resolve(targetRouter);
          const proto = manager.resolveProtocol(profile, args.protocol);
          // Resolve .id from script name (or use explicit .id) so both REST and Binary API target reliably
          let scriptTarget = args.script.trim();
          const filterParams: Record<string, string> = scriptTarget.startsWith("*")
            ? { ".id": scriptTarget }
            : { name: scriptTarget };
          const found = await manager.queryMenu({
            routerId: profile.id,
            menuPath: "system/script",
            proplist: [".id", "name", ...(options?.denyPowerActions ? ["source"] : [])],
            filterParams,
            protocol: proto,
          });
          if (options?.denyPowerActions && POWER_CMD_RE.test(String(found.items[0]?.source ?? ""))) {
            return toolErrorResult(
              "Access denied: saved script contains reboot/shutdown/reset-configuration commands blocked by gateway policy (MCP_DENY_POWER_ACTIONS=true)."
            );
          }
          if (found.items[0]?.[".id"]) {
            scriptTarget = String(found.items[0][".id"]);
          }
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: "system/script/run",
            params:
              proto === "rest"
                ? { ".id": scriptTarget }
                : { number: scriptTarget },
            protocol: proto,
          });
          return buildSingleResult({
            title: `Run Saved Script '${args.script}'`,
            router: res.routerId,
            protocol: res.protocol,
            data: {
              started: true,
              target: scriptTarget,
              note: "/system/script/run executes asynchronously in RouterOS without returning stdout; use mode='inline' with as_string=true to capture output.",
              response: res.data,
            },
            responseFormat: args.response_format,
          });
        }

        if (args.safe_mode && !args.as_string) {
          throw new Error(
            "safe_mode=true requires synchronous execution (as_string=true); background async /execute returns immediately without waiting for Safe Mode commit or unroll."
          );
        }

        const execRes = await executeScriptWithManagedSafeMode(manager, {
          routerId: targetRouter,
          script: args.script,
          safeMode: args.safe_mode,
          asString: args.as_string,
          outputFile: args.file,
          protocol: args.protocol,
          timeoutMs: 65000,
        });

        if (!execRes.ok) {
          return toolErrorResult(
            `Error [router=${execRes.router}] [${execRes.protocol.toUpperCase()}] commit_status=${execRes.commitStatus}: ${execRes.error ?? "RouterOS /execute failed"}` +
              (execRes.safeModeEstimate.warning ? ` | ${execRes.safeModeEstimate.warning}` : "") +
              ` | Hint: Escape '$' inside double-quoted RouterOS strings as '\\$' and verify script syntax via mikrotik_validate_script.`
          );
        }

        const responseData =
          args.safe_mode || execRes.safeModeEstimate.warning
            ? {
                ...(execRes.output && typeof execRes.output === "object" && !Array.isArray(execRes.output)
                  ? (execRes.output as Record<string, unknown>)
                  : { result: execRes.output }),
                commit_status: execRes.commitStatus,
                safe_mode_estimate: execRes.safeModeEstimate,
              }
            : execRes.output;

        return buildSingleResult({
          title: "Execute RouterOS Script",
          router: execRes.router,
          protocol: execRes.protocol,
          data: responseData,
          responseFormat: args.response_format,
        });
      })
  );

  const SafeModeSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum(["status", "take", "release", "unroll"])
        .default("status")
        .describe("Safe mode operation: 'status' (view session), 'take' (enter safe mode with on-error=unroll), 'release' (commit changes), 'unroll' (revert changes)"),
      on_error: z
        .enum(["unroll", "abort", "ask", "release"])
        .default("unroll")
        .describe("Behavior if error occurs while in safe mode (for 'take', default 'unroll')"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_safe_mode",
    {
      title: "RouterOS 7.18+ Safe Mode Controller",
      description: `Inspect or control RouterOS 7.18+ native Safe Mode (/safe-mode).
Take safe mode sessions before making risky network or firewall changes; release to commit or unroll to revert all changes immediately.
Note: Safe Mode mutations ('take', 'release', 'unroll') are session-bound in RouterOS and require the persistent Binary API (protocol='api'; chosen automatically when protocol='auto'). For stateless REST-only routers, use mikrotik_execute_script or mikrotik_fleet_execute with safe_mode=true instead.`,
      inputSchema: SafeModeSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const targetRouter = resolveRouterParam(args);
        const profile = manager.registry.resolve(targetRouter);

        if (args.action === "status") {
          const proto = manager.resolveProtocol(profile, args.protocol);
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: "safe-mode/print",
            protocol: proto,
            readOnly: true,
          });
          return buildSingleResult({
            title: `Safe Mode Status (${profile.id})`,
            router: profile.id,
            protocol: proto,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        // RouterOS /safe-mode take/release/unroll are session-bound and require a persistent Binary API connection
        if (args.protocol === "rest" || !profile.api.enabled) {
          throw new MikroTikError(
            `mikrotik_safe_mode action='${args.action}' cannot run over stateless REST API (Safe Mode is bound to a persistent RouterOS session).`,
            {
              routerId: profile.id,
              protocol: "api",
              hint: "Enable Binary API (api/api-ssl) in the router profile and use protocol='api' (or 'auto'), or run atomic Safe Mode scripts via mikrotik_execute_script(safe_mode=true) / mikrotik_fleet_execute(safe_mode=true).",
            }
          );
        }
        const proto = "api" as const;

        if (args.action === "take") {
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: "safe-mode/take",
            params: { "on-error": args.on_error },
            protocol: proto,
          });
          return buildSingleResult({
            title: `Take Safe Mode (${profile.id})`,
            router: profile.id,
            protocol: proto,
            data: { taken: true, "on-error": args.on_error, response: res.data },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "release") {
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: "safe-mode/release",
            protocol: proto,
          });
          return buildSingleResult({
            title: `Release Safe Mode (${profile.id})`,
            router: profile.id,
            protocol: proto,
            data: { released: true, response: res.data },
            responseFormat: args.response_format,
          });
        }

        // unroll
        const res = await manager.runCommand({
          routerId: profile.id,
          commandPath: "safe-mode/unroll",
          protocol: proto,
        });
        return buildSingleResult({
          title: `Unroll Safe Mode (${profile.id})`,
          router: profile.id,
          protocol: proto,
          data: { unrolled: true, response: res.data },
          responseFormat: args.response_format,
        });
      })
  );

  const ExportConfigSchema = z
    .object({
      ...RouterParamShape,
      menu_path: z
        .string()
        .optional()
        .describe("Optional submenu to export (e.g. 'ip/firewall' or 'routing'). Omit for full router /export"),
      compact: z
        .boolean()
        .default(true)
        .describe("Omit default configuration values (default: true)"),
      terse: z
        .boolean()
        .default(false)
        .describe("Show full one-line commands without line wrapping"),
      show_sensitive: z
        .boolean()
        .default(false)
        .describe("Include secrets/passwords/private keys (requires 'sensitive' policy)"),
      offset_bytes: z
        .number()
        .int()
        .min(0)
        .default(0)
        .describe("Byte offset when reading large exports in pages"),
      max_bytes: z
        .number()
        .int()
        .min(512)
        .max(24576)
        .default(20480)
        .describe("Maximum export chunk bytes to return in one call (default 20480, max 24576)"),
      keep_file: z
        .string()
        .optional()
        .describe("If set, save to this filename and keep it on router (useful for subsequent offset_bytes paging)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_export_config",
    {
      title: "Export RouterOS Configuration (.rsc)",
      description: `Export full or partial RouterOS 7.24+ configuration as .rsc script text.

In RouterOS 7 API/REST, /export writes to a router file and must be read via /file/read
(supporting exports >60 KiB). This tool automates exporting, chunked reading, and temporary file cleanup.
For multi-page exports, pass keep_file='mcp-export.rsc' on page 1 and read subsequent pages via offset_bytes (or mikrotik_manage_files_and_backups action='read').`,
      inputSchema: ExportConfigSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const tempName =
          args.keep_file?.trim() ||
          `mcp-tmp-export-${Date.now().toString(36)}.rsc`;
        if (tempName.includes("..") || tempName.includes("\0")) {
          throw new Error(`Invalid export filename '${tempName}'.`);
        }

        const exportCmd = args.menu_path
          ? `${cleanMenuPath(args.menu_path)}/export`
          : "export";

        if (args.offset_bytes === 0 || !args.keep_file) {
          const exportParams: Record<string, unknown> = {
            file: tempName,
          };
          if (args.compact) exportParams.compact = "";
          if (args.terse) exportParams.terse = "";
          if (args.show_sensitive) exportParams["show-sensitive"] = "";

          await manager.runCommand({
            routerId: resolveRouterParam(args),
            commandPath: exportCmd,
            params: exportParams,
            protocol: args.protocol,
            timeoutMs: 60000,
          });
        }

        const chunk = await readRouterFileChunk(manager, {
          routerId: resolveRouterParam(args),
          fileName: tempName,
          offset: args.offset_bytes,
          chunkSize: args.max_bytes,
          protocol: args.protocol,
        });

        // Clean up ephemeral file when not explicitly kept
        if (!args.keep_file) {
          try {
            const found = await findRouterFileMeta(manager, {
              routerId: chunk.routerId,
              fileName: tempName,
              protocol: args.protocol,
            });
            if (found.meta?.[".id"]) {
              await manager.runCommand({
                routerId: chunk.routerId,
                commandPath: "file/remove",
                params: { numbers: String(found.meta[".id"]) },
                protocol: args.protocol,
              });
            }
          } catch {
            // Best-effort cleanup
          }
        }

        const menuErrors = extractExportMenuErrors(chunk.data);
        const partialChunkWarning =
          menuErrors.length > 0
            ? `RouterOS reported partial /export error(s): ${menuErrors.join("; ")}`
            : undefined;

        const payload = {
          router: chunk.routerId,
          protocol: chunk.protocol,
          exportCommand: `/${exportCmd}`,
          file: args.keep_file ? tempName : "(ephemeral, cleaned up)",
          total_bytes: chunk.fileSize ?? null,
          offset_bytes: chunk.offset,
          bytes_read: chunk.bytesRead,
          has_more: chunk.hasMore,
          next_offset: chunk.nextOffset,
          incomplete: menuErrors.length > 0 || chunk.hasMore,
          ...(menuErrors.length > 0 ? { menu_errors: menuErrors } : {}),
          ...(partialChunkWarning ? { warning: partialChunkWarning } : {}),
          usage_guidance:
            "Use .rsc exports for configuration comparison, audit, and cross-version migration; use an encrypted .backup (mikrotik_manage_files_and_backups action='save_backup') for full disaster recovery on the same device and RouterOS version.",
          rsc: chunk.data,
        };

        if (args.response_format === "json") {
          const serialized = JSON.stringify(payload, null, 2);
          if (utf8Bytes(serialized) <= MAX_RESPONSE_BYTES) {
            return toolTextResult(serialized);
          }
          // Trim data strictly if JSON escaping pushed above MAX_RESPONSE_BYTES
          return buildSingleResult({
            title: `RouterOS Export /${exportCmd}`,
            router: chunk.routerId,
            protocol: chunk.protocol,
            data: payload,
            responseFormat: "json",
          });
        }

        const md = [
          `# RouterOS Config Export (\`/${exportCmd}\`)`,
          `- **Router**: \`${chunk.routerId}\` | **Protocol**: \`${chunk.protocol}\``,
          `- **Bytes**: ${chunk.bytesRead} read at offset ${chunk.offset}${chunk.fileSize !== undefined ? ` / ${chunk.fileSize} total` : ""}`,
          ...(partialChunkWarning ? [`- **WARNING (Partial Export)**: ${partialChunkWarning}`] : []),
          ...(chunk.hasMore
            ? [
                `- **More data**: Pass \`keep_file="${tempName}"\` and \`offset_bytes=${chunk.nextOffset}\` (or read file \`${tempName}\`)`,
              ]
            : []),
          "",
          "```rsc",
          chunk.data,
          "```",
        ].join("\n");

        if (utf8Bytes(md) > MAX_RESPONSE_BYTES) {
          return toolErrorResult(
            `Error: Export response (${utf8Bytes(md)} bytes) exceeds the ${MAX_RESPONSE_BYTES}-byte limit. Retry with a smaller 'max_bytes'.`
          );
        }

        return toolTextResult(md);
      })
  );

  // Generic item delete/modify helper for any menu path when needed
  const ItemByIdHelperSchema = z
    .object({
      ...RouterParamShape,
      menu_path: z
        .string()
        .min(1)
        .describe("RouterOS menu path (e.g. 'ip/address', 'ip/firewall/filter')"),
      id: z
        .string()
        .min(1)
        .describe("Item .id (e.g. '*1') or unique name (e.g. 'ether1')"),
      action: z
        .enum(["get", "enable", "disable", "remove"])
        .describe("Quick item action"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_item_action",
    {
      title: "Quick Action on Any RouterOS Item",
      description: `Perform get, enable, disable, or remove on any RouterOS menu item by .id or name across REST or Binary API.`,
      inputSchema: ItemByIdHelperSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const cleanMenu = cleanMenuPath(args.menu_path);
        const profile = manager.registry.resolve(resolveRouterParam(args));
        const proto = manager.resolveProtocol(profile, args.protocol);

        if (args.action === "get") {
          if (proto === "rest") {
            const { client } = manager.getRestClient(profile.id);
            const data = await client.get(buildUrlPathWithId(cleanMenu, args.id));
            return buildSingleResult({
              title: `GET /${cleanMenu}/${args.id}`,
              router: profile.id,
              protocol: "rest",
              data,
              responseFormat: args.response_format,
            });
          }
          const queries = args.id.startsWith("*")
            ? [`?.id=${args.id}`]
            : [`?.id=${args.id}`, `?name=${args.id}`, "?#|"];
          const res = await manager.queryMenu({
            routerId: profile.id,
            menuPath: cleanMenu,
            apiQueries: queries,
            protocol: "api",
          });
          return buildSingleResult({
            title: `GET /${cleanMenu}/${args.id}`,
            router: profile.id,
            protocol: "api",
            data: res.items[0] ?? null,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "remove") {
          if (proto === "rest") {
            const { client } = manager.getRestClient(profile.id);
            const data = await client.delete(
              buildUrlPathWithId(cleanMenu, args.id)
            );
            return buildSingleResult({
              title: `Removed /${cleanMenu}/${args.id}`,
              router: profile.id,
              protocol: "rest",
              data: data || { removed: true, id: args.id },
              responseFormat: args.response_format,
            });
          }
          const res = await manager.runCommand({
            routerId: profile.id,
            commandPath: `${cleanMenu}/remove`,
            params: { numbers: args.id },
            protocol: "api",
          });
          return buildSingleResult({
            title: `Removed /${cleanMenu}/${args.id}`,
            router: profile.id,
            protocol: "api",
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        const cmd = args.action; // enable | disable
        const res = await manager.runCommand({
          routerId: profile.id,
          commandPath: `${cleanMenu}/${cmd}`,
          params: { numbers: args.id },
          protocol: proto,
        });
        return buildSingleResult({
          title: `${cmd.toUpperCase()} /${cleanMenu}/${args.id}`,
          router: profile.id,
          protocol: proto,
          data: res.data || { ok: true, id: args.id, action: cmd },
          responseFormat: args.response_format,
        });
      })
  );
}
