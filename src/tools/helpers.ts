import { z } from "zod";
import { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { MikroTikError, formatErrorForMcp } from "../clients/errors.js";

export const MAX_RESPONSE_BYTES = 32768;

export const ResponseFormatSchema = z
  .enum(["markdown", "json"])
  .default("markdown")
  .describe("Output format: 'markdown' (default, human-readable) or 'json' (machine-readable)");

export type ResponseFormat = z.infer<typeof ResponseFormatSchema>;

export const ProtocolSchema = z
  .enum(["auto", "rest", "api"])
  .default("auto")
  .describe("Transport protocol: 'auto' (profile default / REST first), 'rest' (HTTP/S /rest), or 'api' (RouterOS Binary API 8728/8729)");

export const RouterParamSchema = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe("Target router profile ID (omit to use default router; see mikrotik_list_routers)");

export const RouterParamShape = {
  router: RouterParamSchema,
  router_id: RouterParamSchema.describe("Alias for 'router'"),
  routerId: RouterParamSchema.describe("Alias for 'router'"),
};

export function resolveRouterParam(args: {
  router?: string;
  router_id?: string;
  routerId?: string;
}): string | undefined {
  return args.router ?? args.router_id ?? args.routerId;
}

export const ProplistParamSchema = z
  .union([z.array(z.string().min(1)).max(100), z.string().min(1)])
  .optional()
  .describe("Limit returned properties to save bandwidth & tokens (e.g. ['.id', 'name', 'address'] or '.id,name')");

export const AnyParamsRecordSchema = z
  .record(z.string(), z.unknown())
  .optional();

export const FilterRecordSchema = z
  .record(z.string(), z.union([z.string(), z.number(), z.boolean()]))
  .optional();

export const OrderByParamSchema = z
  .string()
  .min(1)
  .max(128)
  .optional()
  .describe("RouterOS 7.24+ print sort order (up to 3 fields, prefix '-' for descending, e.g. '-bytes,name')");

export const PaginationShape = {
  limit: z
    .number()
    .int()
    .min(1)
    .max(500)
    .default(50)
    .describe("Maximum items to return per page (1-500, default 50)"),
  offset: z
    .number()
    .int()
    .min(0)
    .default(0)
    .describe("Number of items to skip for pagination (default 0)"),
};

export interface PaginatedResponseEnvelope<T = Record<string, unknown>> {
  router: string;
  protocol: "rest" | "api";
  menu: string;
  total: number;
  count: number;
  offset: number;
  has_more: boolean;
  next_offset: number | null;
  truncated_for_size: boolean;
  items: T[];
}

export function utf8Bytes(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

export function toolErrorResult(message: string): CallToolResult {
  return {
    isError: true,
    content: [{ type: "text", text: message }],
  };
}

export function toolTextResult(
  text: string,
  structuredContent?: Record<string, unknown>
): CallToolResult {
  if (structuredContent) {
    return {
      content: [{ type: "text", text }],
      structuredContent,
    };
  }
  return {
    content: [{ type: "text", text }],
  };
}

export interface ProgressReporter {
  readonly enabled: boolean;
  report(progress: number, total?: number, message?: string): Promise<void>;
}

/**
 * Create a best-effort MCP `notifications/progress` reporter from tool handler `extra`.
 */
export function createProgressReporter(extra: unknown): ProgressReporter {
  const ctx = extra as
    | {
        _meta?: { progressToken?: string | number };
        sendNotification?: (notification: {
          method: "notifications/progress";
          params: {
            progressToken: string | number;
            progress: number;
            total?: number;
            message?: string;
          };
        }) => Promise<void>;
      }
    | undefined;
  const token = ctx?._meta?.progressToken;
  const send = ctx?.sendNotification;
  if (token === undefined || typeof send !== "function") {
    return {
      enabled: false,
      report: async () => {},
    };
  }
  return {
    enabled: true,
    report: async (progress: number, total?: number, message?: string) => {
      try {
        await send({
          method: "notifications/progress",
          params: {
            progressToken: token,
            progress,
            ...(total !== undefined ? { total } : {}),
            ...(message ? { message } : {}),
          },
        });
      } catch {
        // Best-effort: never fail a tool call because a client dropped progress streaming
      }
    },
  };
}

export async function runToolSafely(
  fn: () => Promise<CallToolResult>
): Promise<CallToolResult> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof z.ZodError) {
      const issues = err.issues
        .map((i) => `${i.path.join(".") || "input"}: ${i.message}`)
        .join("; ");
      return toolErrorResult(`Validation error: ${issues}`);
    }
    return toolErrorResult(formatErrorForMcp(err));
  }
}

function renderItemsMarkdown(
  title: string,
  envelope: PaginatedResponseEnvelope
): string {
  const lines: string[] = [
    `# ${title}`,
    `- **Router**: \`${envelope.router}\` | **Protocol**: \`${envelope.protocol}\` | **Menu**: \`/${envelope.menu}\``,
    `- **Items**: showing ${envelope.count} of ${envelope.total} (offset ${envelope.offset}${envelope.has_more ? `, next_offset=${envelope.next_offset}` : ""}${envelope.truncated_for_size ? ", page reduced to fit byte budget" : ""})`,
    "",
  ];

  if (envelope.items.length === 0) {
    lines.push("_No records returned._");
    return lines.join("\n");
  }

  for (let idx = 0; idx < envelope.items.length; idx++) {
    const item = envelope.items[idx];
    const id = item[".id"] ?? item["id"];
    const name = item["name"] ?? item["comment"] ?? item["address"] ?? item["interface"];
    const headerSuffix =
      name && id
        ? `${String(name)} (${String(id)})`
        : id
          ? String(id)
          : name
            ? String(name)
            : `#${envelope.offset + idx + 1}`;
    lines.push(`## ${headerSuffix}`);
    for (const [key, val] of Object.entries(item)) {
      if (val === undefined || val === null || val === "") continue;
      const formattedVal =
        typeof val === "object" ? JSON.stringify(val) : String(val);
      lines.push(`- **${key}**: \`${formattedVal}\``);
    }
    lines.push("");
  }

  if (envelope.has_more && envelope.next_offset !== null) {
    lines.push(
      `> More results available. Call again with \`offset=${envelope.next_offset}\`.`
    );
  }
  return lines.join("\n");
}

/**
 * Paginate items and serialize within MAX_RESPONSE_BYTES without slicing mid-JSON.
 */
export function buildPaginatedResult(opts: {
  title: string;
  router: string;
  protocol: "rest" | "api";
  menu: string;
  allItems: Record<string, unknown>[];
  limit: number;
  offset: number;
  responseFormat: ResponseFormat;
  maxBytes?: number;
}): CallToolResult {
  const maxBytes = opts.maxBytes ?? MAX_RESPONSE_BYTES;
  const total = opts.allItems.length;
  const slice = opts.allItems.slice(opts.offset, opts.offset + opts.limit);

  if (slice.length === 0) {
    const emptyEnv: PaginatedResponseEnvelope = {
      router: opts.router,
      protocol: opts.protocol,
      menu: opts.menu,
      total,
      count: 0,
      offset: opts.offset,
      has_more: false,
      next_offset: null,
      truncated_for_size: false,
      items: [],
    };
    const text =
      opts.responseFormat === "json"
        ? JSON.stringify(emptyEnv, null, 2)
        : renderItemsMarkdown(opts.title, emptyEnv);
    return toolTextResult(
      text,
      emptyEnv as unknown as Record<string, unknown>
    );
  }

  const buildEnvelope = (
    count: number,
    truncatedForSize: boolean
  ): { env: PaginatedResponseEnvelope; text: string } => {
    const subset = slice.slice(0, count);
    const nextIdx = opts.offset + subset.length;
    const hasMore = nextIdx < total;
    const env: PaginatedResponseEnvelope = {
      router: opts.router,
      protocol: opts.protocol,
      menu: opts.menu,
      total,
      count: subset.length,
      offset: opts.offset,
      has_more: hasMore,
      next_offset: hasMore ? nextIdx : null,
      truncated_for_size: truncatedForSize,
      items: subset,
    };
    const text =
      opts.responseFormat === "json"
        ? JSON.stringify(env, null, 2)
        : renderItemsMarkdown(opts.title, env);
    return { env, text };
  };

  const full = buildEnvelope(slice.length, false);
  if (utf8Bytes(full.text) <= maxBytes) {
    const structured =
      utf8Bytes(JSON.stringify(full.env)) <= maxBytes
        ? (full.env as unknown as Record<string, unknown>)
        : undefined;
    return toolTextResult(full.text, structured);
  }

  // Binary search the largest whole-item count that fits within maxBytes
  let lo = 1;
  let hi = slice.length - 1;
  let bestCount = 0;
  let bestText = "";
  let bestEnv: PaginatedResponseEnvelope | undefined;

  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = buildEnvelope(mid, true);
    if (utf8Bytes(candidate.text) <= maxBytes) {
      bestCount = mid;
      bestText = candidate.text;
      bestEnv = candidate.env;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  if (bestCount === 0) {
    return toolErrorResult(
      `Error: A single record from '/${opts.menu}' exceeds the ${maxBytes}-byte response limit. ` +
        `Retry with a narrower 'proplist' (e.g. ['.id', 'name']) or specific query filter.`
    );
  }

  const structured =
    bestEnv && utf8Bytes(JSON.stringify(bestEnv)) <= maxBytes
      ? (bestEnv as unknown as Record<string, unknown>)
      : undefined;
  return toolTextResult(bestText, structured);
}

/**
 * Render a single object or status response cleanly in Markdown or JSON, enforcing MAX_RESPONSE_BYTES.
 */
export function buildSingleResult(opts: {
  title: string;
  router: string;
  protocol: "rest" | "api" | "gateway";
  data: unknown;
  responseFormat: ResponseFormat;
  maxBytes?: number;
}): CallToolResult {
  const maxBytes = opts.maxBytes ?? MAX_RESPONSE_BYTES;
  const payload = {
    router: opts.router,
    protocol: opts.protocol,
    data: opts.data,
  };

  let text: string;
  if (opts.responseFormat === "json") {
    text = JSON.stringify(payload, null, 2);
  } else {
    const lines = [
      `# ${opts.title}`,
      `- **Router**: \`${opts.router}\` | **Protocol**: \`${opts.protocol}\``,
      "",
    ];
    if (opts.data === null || opts.data === undefined || opts.data === "") {
      lines.push("_Completed (empty response)._");
    } else if (Array.isArray(opts.data)) {
      lines.push("```json", JSON.stringify(opts.data, null, 2), "```");
    } else if (typeof opts.data === "object") {
      for (const [k, v] of Object.entries(opts.data as Record<string, unknown>)) {
        if (v === undefined || v === null || v === "") continue;
        lines.push(
          `- **${k}**: \`${typeof v === "object" ? JSON.stringify(v) : String(v)}\``
        );
      }
    } else {
      lines.push(String(opts.data));
    }
    text = lines.join("\n");
  }

  if (utf8Bytes(text) > maxBytes) {
    const totalBytes = utf8Bytes(text);
    const notice = `\n\n> [OUTPUT TRUNCATED: Response (${totalBytes} bytes) exceeded ${maxBytes}-byte budget. Truncated to fit LLM context. Use 'proplist', offset/limit pagination, or narrower command.]`;
    const noticeBytes = utf8Bytes(notice);
    const targetBytes = Math.max(0, maxBytes - noticeBytes);

    const buf = Buffer.from(text, "utf8");
    let safeEnd = targetBytes;
    while (safeEnd > 0 && (buf[safeEnd] & 0xc0) === 0x80) {
      safeEnd--;
    }
    const truncated = buf.subarray(0, safeEnd).toString("utf8");
    return toolTextResult(truncated + notice);
  }

  const serializedJson = JSON.stringify(payload);
  const structured =
    utf8Bytes(serializedJson) <= maxBytes
      ? (JSON.parse(serializedJson) as Record<string, unknown>)
      : undefined;
  return toolTextResult(text, structured);
}

/**
 * Helper to look up `.id` by item identifier or exact property match (e.g. name or comment).
 */
import { RouterManager, RequestedProtocol } from "../clients/router-manager.js";

export function cleanMenuPath(menu: string): string {
  return menu.trim().replace(/^\/+|\/+$/g, "");
}

export function buildUrlPathWithId(menu: string, id: string): string {
  const clean = cleanMenuPath(menu);
  const cleanId = id.trim().replace(/^\/+/, "");
  let decodedId = cleanId;
  try {
    decodedId = decodeURIComponent(cleanId);
  } catch {
    // Keep raw value
  }
  if (
    !cleanId ||
    cleanId === "." ||
    cleanId === ".." ||
    decodedId === "." ||
    decodedId === ".." ||
    cleanId.includes("/") ||
    decodedId.includes("/") ||
    cleanId.includes("\\") ||
    decodedId.includes("\\") ||
    cleanId.includes("?") ||
    cleanId.includes("#") ||
    cleanId.includes("\0") ||
    decodedId.includes("\0")
  ) {
    throw new Error(`Invalid RouterOS item id '${id}' for /${clean}.`);
  }
  return `${clean}/${cleanId}`;
}

export interface CrudActionInput {
  routerId?: string;
  menuPath: string;
  titlePrefix: string;
  action: "list" | "add" | "set" | "remove" | "enable" | "disable";
  singleton?: boolean;
  id?: string;
  params?: Record<string, unknown>;
  filterParams?: Record<string, string | number | boolean | undefined>;
  restQuery?: string[];
  apiQueries?: string[];
  proplist?: string[] | string;
  orderBy?: string;
  extraPrintArgs?: Record<string, unknown>;
  protocol?: RequestedProtocol;
  limit: number;
  offset: number;
  responseFormat: ResponseFormat;
}

export interface WriteReconciliationResult {
  outcome: "applied_despite_timeout" | "not_applied" | "reconcile_failed";
  menuPath: string;
  action: CrudActionInput["action"];
  observedCount: number;
  matchedItem?: Record<string, unknown>;
  safeToRetry: boolean;
  summary: string;
}

function rowMatchesParams(
  row: Record<string, unknown>,
  params: Record<string, unknown>
): boolean {
  let compared = 0;
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || typeof v === "object") continue;
    compared++;
    if (String(row[k] ?? "") !== String(v)) {
      return false;
    }
  }
  return compared > 0;
}

/**
 * Reconcile router state after an ambiguous write timeout or mid-flight reset before
 * allowing any caller to retry a non-idempotent mutation.
 */
export async function reconcileWriteAfterTimeout(
  manager: RouterManager,
  input: {
    routerId: string;
    menuPath: string;
    action: CrudActionInput["action"];
    id?: string;
    params?: Record<string, unknown>;
    singleton?: boolean;
    protocol: "rest" | "api";
  }
): Promise<WriteReconciliationResult> {
  const cleanMenu = cleanMenuPath(input.menuPath);
  try {
    if (input.action === "add") {
      const scalarFilters: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(input.params ?? {})) {
        if (
          v !== undefined &&
          v !== null &&
          (typeof v === "string" || typeof v === "number" || typeof v === "boolean")
        ) {
          scalarFilters[k] = v;
        }
      }
      const res = await manager.queryMenu({
        routerId: input.routerId,
        menuPath: cleanMenu,
        filterParams: Object.keys(scalarFilters).length > 0 ? scalarFilters : undefined,
        protocol: input.protocol,
        readOnly: true,
      });
      const matched =
        input.params && res.items.length > 0
          ? res.items.find((r) => rowMatchesParams(r, input.params!))
          : undefined;
      if (matched) {
        return {
          outcome: "applied_despite_timeout",
          menuPath: cleanMenu,
          action: input.action,
          observedCount: res.items.length,
          matchedItem: matched,
          safeToRetry: false,
          summary: `Reconciliation found matching item already exists in /${cleanMenu} (.id=${String(matched[".id"] ?? "?")}); do NOT blindly retry 'add' to avoid duplicate entries.`,
        };
      }
      return {
        outcome: "not_applied",
        menuPath: cleanMenu,
        action: input.action,
        observedCount: res.items.length,
        safeToRetry: true,
        summary: `Reconciliation did NOT find matching item in /${cleanMenu}; write does not appear to have committed.`,
      };
    }

    if (input.id) {
      const filter = input.id.startsWith("*") ? { ".id": input.id } : { name: input.id };
      const res = await manager.queryMenu({
        routerId: input.routerId,
        menuPath: cleanMenu,
        filterParams: filter,
        protocol: input.protocol,
        readOnly: true,
      });
      const row = res.items[0];
      if (input.action === "remove") {
        const absent = res.items.length === 0;
        return {
          outcome: absent ? "applied_despite_timeout" : "not_applied",
          menuPath: cleanMenu,
          action: input.action,
          observedCount: res.items.length,
          ...(row ? { matchedItem: row } : {}),
          safeToRetry: !absent,
          summary: absent
            ? `Reconciliation confirmed item '${input.id}' is absent from /${cleanMenu} (remove completed on router).`
            : `Reconciliation found item '${input.id}' still exists in /${cleanMenu}.`,
        };
      }
      if (!row) {
        return {
          outcome: "reconcile_failed",
          menuPath: cleanMenu,
          action: input.action,
          observedCount: 0,
          safeToRetry: false,
          summary: `Reconciliation could not find item '${input.id}' in /${cleanMenu} after timeout.`,
        };
      }
      const desiredParams =
        input.action === "enable"
          ? { disabled: "false" }
          : input.action === "disable"
            ? { disabled: "true" }
            : input.params ?? {};
      const matched = rowMatchesParams(row, desiredParams);
      return {
        outcome: matched ? "applied_despite_timeout" : "not_applied",
        menuPath: cleanMenu,
        action: input.action,
        observedCount: res.items.length,
        matchedItem: row,
        safeToRetry: !matched,
        summary: matched
          ? `Reconciliation confirmed /${cleanMenu} item '${input.id}' already reflects requested state; do NOT retry blindly.`
          : `Reconciliation read /${cleanMenu} item '${input.id}' and observed requested change was NOT applied yet.`,
      };
    }

    const res = await manager.queryMenu({
      routerId: input.routerId,
      menuPath: cleanMenu,
      protocol: input.protocol,
      readOnly: true,
    });
    const row = res.items[0];
    const matched = row && input.params ? rowMatchesParams(row, input.params) : false;
    return {
      outcome: matched ? "applied_despite_timeout" : "not_applied",
      menuPath: cleanMenu,
      action: input.action,
      observedCount: res.items.length,
      ...(row ? { matchedItem: row } : {}),
      safeToRetry: !matched,
      summary: matched
        ? `Reconciliation confirmed singleton /${cleanMenu} reflects requested parameters.`
        : `Reconciliation could not confirm requested change on /${cleanMenu}.`,
    };
  } catch (reconcileErr) {
    return {
      outcome: "reconcile_failed",
      menuPath: cleanMenu,
      action: input.action,
      observedCount: 0,
      safeToRetry: false,
      summary: `Post-timeout state reconciliation on /${cleanMenu} failed (${reconcileErr instanceof Error ? reconcileErr.message : String(reconcileErr)}); inspect router state manually before retrying.`,
    };
  }
}

/**
 * Shared CRUD dispatcher supporting both REST API and Binary API across any RouterOS menu.
 */
export async function executeCrudAction(
  manager: RouterManager,
  input: CrudActionInput
): Promise<CallToolResult> {
  const cleanMenu = cleanMenuPath(input.menuPath);
  const profile = manager.registry.resolve(input.routerId);
  const proto = manager.resolveProtocol(profile, input.protocol ?? "auto");

  if (input.action === "list") {
    const res = await manager.queryMenu({
      routerId: profile.id,
      menuPath: cleanMenu,
      proplist: input.proplist,
      restQuery: input.restQuery,
      apiQueries: input.apiQueries,
      filterParams: input.filterParams,
      orderBy: input.orderBy,
      extraPrintArgs: input.extraPrintArgs,
      protocol: proto,
    });
    return buildPaginatedResult({
      title: input.titlePrefix,
      router: res.routerId,
      protocol: res.protocol,
      menu: cleanMenu,
      allItems: res.items,
      limit: input.limit,
      offset: input.offset,
      responseFormat: input.responseFormat,
    });
  }

  try {
    if (input.action === "add") {
      const data =
        proto === "rest"
          ? await manager
              .getRestClient(profile.id, { account: "write" })
              .client.put(cleanMenu, input.params ?? {})
          : (
              await manager.runCommand({
                routerId: profile.id,
                commandPath: `${cleanMenu}/add`,
                params: input.params ?? {},
                protocol: "api",
              })
            ).data;
      return buildSingleResult({
        title: `${input.titlePrefix}: Added`,
        router: profile.id,
        protocol: proto,
        data,
        responseFormat: input.responseFormat,
      });
    }

    if (input.action === "set") {
      if (input.singleton) {
        const res = await manager.runCommand({
          routerId: profile.id,
          commandPath: `${cleanMenu}/set`,
          params: input.params ?? {},
          protocol: proto,
        });
        return buildSingleResult({
          title: `${input.titlePrefix}: Updated`,
          router: res.routerId,
          protocol: res.protocol,
          data: res.data,
          responseFormat: input.responseFormat,
        });
      }
      if (!input.id) {
        throw new Error(`'id' is required for action='set' on /${cleanMenu}.`);
      }
      const data =
        proto === "rest"
          ? await manager
              .getRestClient(profile.id, { account: "write" })
              .client.patch(buildUrlPathWithId(cleanMenu, input.id), input.params ?? {})
          : (
              await manager.runCommand({
                routerId: profile.id,
                commandPath: `${cleanMenu}/set`,
                params: { numbers: input.id, ...(input.params ?? {}) },
                protocol: "api",
              })
            ).data;
      return buildSingleResult({
        title: `${input.titlePrefix}: Updated (${input.id})`,
        router: profile.id,
        protocol: proto,
        data,
        responseFormat: input.responseFormat,
      });
    }

    if (!input.id) {
      throw new Error(`'id' is required for action='${input.action}' on /${cleanMenu}.`);
    }

    if (input.action === "remove") {
      const data =
        proto === "rest"
          ? await manager
              .getRestClient(profile.id, { account: "write" })
              .client.delete(buildUrlPathWithId(cleanMenu, input.id))
          : (
              await manager.runCommand({
                routerId: profile.id,
                commandPath: `${cleanMenu}/remove`,
                params: { numbers: input.id },
                protocol: "api",
              })
            ).data;
      return buildSingleResult({
        title: `${input.titlePrefix}: Removed (${input.id})`,
        router: profile.id,
        protocol: proto,
        data: data || { removed: true, id: input.id },
        responseFormat: input.responseFormat,
      });
    }

    const res = await manager.runCommand({
      routerId: profile.id,
      commandPath: `${cleanMenu}/${input.action}`,
      params: { numbers: input.id },
      protocol: proto,
    });
    return buildSingleResult({
      title: `${input.titlePrefix}: ${input.action.toUpperCase()} (${input.id})`,
      router: res.routerId,
      protocol: res.protocol,
      data: res.data || { ok: true, id: input.id, action: input.action },
      responseFormat: input.responseFormat,
    });
  } catch (err) {
    if (err instanceof MikroTikError && err.ambiguousWriteOutcome) {
      const recon = await reconcileWriteAfterTimeout(manager, {
        routerId: profile.id,
        menuPath: cleanMenu,
        action: input.action,
        id: input.id,
        params: input.params,
        singleton: input.singleton,
        protocol: proto,
      });
      throw new MikroTikError(`${err.message} | ${recon.summary}`, {
        routerId: profile.id,
        protocol: proto,
        timedOut: err.timedOut,
        ambiguousWriteOutcome: true,
        detail: `reconciliation=${recon.outcome}; safeToRetry=${recon.safeToRetry}`,
        hint: recon.safeToRetry
          ? "State check did not find the change on the router; verify connectivity and retry carefully."
          : "Do NOT automatically re-send this write without inspecting existing router state.",
        cause: err,
      });
    }
    throw err;
  }
}
