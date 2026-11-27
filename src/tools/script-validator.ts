import type { RouterManager, RequestedProtocol } from "../clients/router-manager.js";

export type ScriptValidationStatus = "valid" | "invalid" | "unknown";

export type ScriptFormat = "auto" | "inline" | "rsc";

export interface HighlightIssue {
  style: "error" | "obj-inactive" | "syntax-obsolete" | "ambiguous";
  from: number;
  to: number;
  line: number;
  column: number;
  snippet: string;
}

export interface HighlightValidationResult {
  status: ScriptValidationStatus;
  rawHighlightLength: number;
  inputLength: number;
  issues: HighlightIssue[];
  reason?: string;
}

export interface ImportDryRunResult {
  ran: boolean;
  status: ScriptValidationStatus;
  fileName?: string;
  output?: string;
  error?: string;
  reason?: string;
}

export interface SafeModeChangeEstimate {
  estimatedChanges: number;
  safeModeLimit: number;
  exceedsLimit: boolean;
  nearLimit: boolean;
  loopsDetected: boolean;
  warning?: string;
}

export interface ScriptValidationReport {
  router: string;
  protocol: "rest" | "api";
  detectedFormat: "inline" | "rsc";
  status: ScriptValidationStatus;
  valid: boolean;
  highlight: HighlightValidationResult;
  importDryRun?: ImportDryRunResult;
  safeModeEstimate: SafeModeChangeEstimate;
  reason?: string;
}

export const SAFE_MODE_MAX_CHANGES = 100;
const SAFE_MODE_WARN_THRESHOLD = 80;

const INVALID_HIGHLIGHT_STYLES = new Set<HighlightIssue["style"]>([
  "error",
  "obj-inactive",
  "syntax-obsolete",
  "ambiguous",
]);

const MENU_WITH_NO_VERB_RE = /^\/[a-zA-Z0-9/_-]+(?:\s+#.*)?$/;
const RELATIVE_CMD_START_RE = /^(?:add|set|remove|enable|disable|print|move|reset|unset)\b/;
const RSC_HEADER_RE = /^#\s*(?:\d{4}-\d{2}-\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\/\d{2}\/\d{4})\b.*\bby RouterOS\b/im;
const RSC_SYSID_RE = /^#\s*system id\s*=/im;
const MUTATION_VERB_RE = /\b(?:add|set|remove|enable|disable|move|unset|reset|comment)\b/i;
const LOOP_RE = /(?:^|[\s;{]):(?:for|foreach|while)\b/im;

/**
 * Heuristic check whether script content looks like a multi-line `.rsc` export/configuration
 * rather than a single inline RouterOS script.
 */
export function looksLikeRscScript(script: string): boolean {
  if (RSC_HEADER_RE.test(script) || RSC_SYSID_RE.test(script)) {
    return true;
  }

  const lines = script
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  if (lines.length < 2) {
    return false;
  }

  // Detect `.rsc` menu context switches such as `/ip address` followed by `add ...`
  let seenMenuHeader = false;
  for (const line of lines) {
    if (seenMenuHeader && RELATIVE_CMD_START_RE.test(line)) {
      return true;
    }
    seenMenuHeader = MENU_WITH_NO_VERB_RE.test(line);
  }

  return false;
}

/**
 * Estimate how many configuration mutations a script may trigger inside Safe Mode,
 * which RouterOS caps at 100 tracked history changes.
 */
export function estimateSafeModeChanges(script: string): SafeModeChangeEstimate {
  const lines = script
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  let estimatedChanges = 0;
  for (const line of lines) {
    if (line.startsWith(":if ") || line.startsWith(":onerror ") || line.startsWith(":local ")) {
      continue;
    }
    if (line.includes("/safe-mode/take") || line.includes("/safe-mode/release") || line.includes("/safe-mode/unroll")) {
      continue;
    }
    if (MUTATION_VERB_RE.test(line)) {
      estimatedChanges++;
    }
  }

  const loopsDetected = LOOP_RE.test(script);
  const exceedsLimit = estimatedChanges > SAFE_MODE_MAX_CHANGES;
  const nearLimit = estimatedChanges >= SAFE_MODE_WARN_THRESHOLD;

  let warning: string | undefined;
  if (exceedsLimit) {
    warning = `Estimated ${estimatedChanges} configuration mutations exceeds RouterOS Safe Mode limit (${SAFE_MODE_MAX_CHANGES} changes). Once >100 changes occur, RouterOS exits Safe Mode and leaves earlier changes unrecoverable; split into smaller batches.`;
  } else if (loopsDetected) {
    warning = `Script contains loop constructs (:for/:foreach/:while). RouterOS Safe Mode tracks at most ${SAFE_MODE_MAX_CHANGES} changes; verify loop iteration count stays well below ${SAFE_MODE_MAX_CHANGES}.`;
  } else if (nearLimit) {
    warning = `Estimated ${estimatedChanges} mutations is close to RouterOS Safe Mode limit (${SAFE_MODE_MAX_CHANGES} changes).`;
  }

  return {
    estimatedChanges,
    safeModeLimit: SAFE_MODE_MAX_CHANGES,
    exceedsLimit,
    nearLimit,
    loopsDetected,
    ...(warning ? { warning } : {}),
  };
}

function lineColumnAt(input: string, offset: number): { line: number; column: number } {
  let line = 1;
  let lastBreak = -1;
  const limit = Math.min(offset, input.length);
  for (let i = 0; i < limit; i++) {
    if (input.charCodeAt(i) === 10) {
      line++;
      lastBreak = i;
    }
  }
  return { line, column: offset - lastBreak };
}

/**
 * Parse `/console/inspect request=highlight` response strictly.
 * RouterOS `request=error` returns empty on valid AND invalid scripts in recent versions,
 * so we rely on `request=highlight` token styles and fail closed ("unknown") on empty/malformed output.
 */
export function parseHighlightResult(input: string, rawData: unknown): HighlightValidationResult {
  const rows = Array.isArray(rawData)
    ? rawData
    : rawData && typeof rawData === "object"
      ? [rawData]
      : [];

  let highlightStr = "";
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const rec = row as Record<string, unknown>;
    if (typeof rec.highlight === "string" && rec.highlight.trim().length > 0) {
      highlightStr = rec.highlight.trim();
      break;
    }
  }

  if (!highlightStr) {
    return {
      status: "unknown",
      rawHighlightLength: 0,
      inputLength: input.length,
      issues: [],
      reason:
        "RouterOS /console/inspect request=highlight returned no highlight tokens; syntax validity cannot be confirmed.",
    };
  }

  const tokens = highlightStr.split(",").map((t) => t.trim());
  const issues: HighlightIssue[] = [];

  let i = 0;
  while (i < tokens.length) {
    const style = tokens[i];
    if (INVALID_HIGHLIGHT_STYLES.has(style as HighlightIssue["style"])) {
      const start = i;
      while (i + 1 < tokens.length && tokens[i + 1] === style) {
        i++;
      }
      const end = i + 1;
      const { line, column } = lineColumnAt(input, start);
      const snippet = input.slice(start, Math.min(end, input.length)).trim() || input.slice(Math.max(0, start - 8), Math.min(input.length, end + 8)).trim();
      issues.push({
        style: style as HighlightIssue["style"],
        from: start,
        to: end,
        line,
        column,
        snippet,
      });
    }
    i++;
  }

  if (issues.length > 0) {
    return {
      status: "invalid",
      rawHighlightLength: tokens.length,
      inputLength: input.length,
      issues,
      reason: issues
        .map((iss) => `[${iss.style}] line ${iss.line}:${iss.column} near "${iss.snippet}"`)
        .join("; "),
    };
  }

  return {
    status: "valid",
    rawHighlightLength: tokens.length,
    inputLength: input.length,
    issues: [],
  };
}

function extractCommandText(data: unknown): string {
  if (typeof data === "string") return data;
  if (Array.isArray(data)) {
    return data
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          return String(rec.ret ?? rec.message ?? rec.data ?? "");
        }
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (data && typeof data === "object") {
    const rec = data as Record<string, unknown>;
    return String(rec.ret ?? rec.message ?? rec.data ?? "");
  }
  return "";
}

/**
 * Upload an ephemeral `.rsc` file, run `/import verbose=yes dry-run`, and clean up.
 * Fails closed ("unknown") whenever the router cannot confirm syntax cleanly.
 */
export async function runImportDryRun(
  manager: RouterManager,
  opts: {
    routerId: string;
    script: string;
    protocol: "rest" | "api";
  }
): Promise<ImportDryRunResult> {
  const tempName = `mcp-dryrun-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}.rsc`;
  let fileCreated = false;

  try {
    await manager.runCommand({
      routerId: opts.routerId,
      commandPath: "file/add",
      params: {
        name: tempName,
        contents: opts.script,
      },
      protocol: opts.protocol,
      timeoutMs: 30000,
    });
    fileCreated = true;

    const importRes = await manager.runCommand({
      routerId: opts.routerId,
      commandPath: "import",
      params: {
        "file-name": tempName,
        verbose: "yes",
        "dry-run": "",
      },
      protocol: opts.protocol,
      timeoutMs: 30000,
    });

    const out = extractCommandText(importRes.data).trim();
    if (/No syntax errors found in the import file/i.test(out)) {
      return {
        ran: true,
        status: "valid",
        fileName: tempName,
        output: out,
      };
    }

    if (/(?:syntax error|expected end of command|bad command name|no such item|invalid value|script error)/i.test(out)) {
      return {
        ran: true,
        status: "invalid",
        fileName: tempName,
        output: out,
        reason: `RouterOS /import verbose=yes dry-run reported syntax error: ${out}`,
      };
    }

    return {
      ran: true,
      status: "unknown",
      fileName: tempName,
      output: out,
      reason: out
        ? `RouterOS /import verbose=yes dry-run returned unrecognized output: ${out}`
        : "RouterOS /import verbose=yes dry-run returned empty output; cannot confirm .rsc validity.",
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const looksSyntaxErr = /(?:syntax error|expected end of command|bad command name)/i.test(msg);
    return {
      ran: fileCreated,
      status: looksSyntaxErr ? "invalid" : "unknown",
      fileName: tempName,
      error: msg,
      reason: looksSyntaxErr
        ? `RouterOS /import verbose=yes dry-run rejected script syntax: ${msg}`
        : `Failed to complete /import verbose=yes dry-run (${msg}); failing closed.`,
    };
  } finally {
    if (fileCreated) {
      try {
        const files = await manager.queryMenu({
          routerId: opts.routerId,
          menuPath: "file",
          proplist: [".id", "name"],
          filterParams: { name: tempName },
          protocol: opts.protocol,
        });
        const fileId = files.items[0]?.[".id"];
        if (fileId) {
          await manager.runCommand({
            routerId: opts.routerId,
            commandPath: "file/remove",
            params: { numbers: String(fileId) },
            protocol: opts.protocol,
            timeoutMs: 10000,
          });
        }
      } catch {
        // Best-effort cleanup of dry-run temp file
      }
    }
  }
}

/**
 * Shared RouterOS script validator used by both `mikrotik_validate_script` and
 * `mikrotik_fleet_execute` pre-flight validation.
 *
 * - Always runs `/console/inspect request=highlight` (never relying on broken `request=error` empty output).
 * - Runs `/import verbose=yes dry-run` when format is `'rsc'` or auto-detected as `.rsc` (unless explicitly disabled).
 * - Fails closed (`valid: false`, `status: "unknown"`) whenever either validator yields an unknown outcome.
 */
export async function validateRouterOsScript(
  manager: RouterManager,
  opts: {
    routerId?: string;
    script: string;
    rawScript?: string;
    format?: ScriptFormat;
    importDryRun?: boolean;
    protocol?: RequestedProtocol;
    preferReadAccount?: boolean;
  }
): Promise<ScriptValidationReport> {
  const profile = manager.registry.resolve(opts.routerId);
  const proto = manager.resolveProtocol(profile, opts.protocol ?? "auto");
  const scriptForDetection = opts.rawScript ?? opts.script;
  const detectedFormat: "inline" | "rsc" =
    opts.format === "rsc"
      ? "rsc"
      : opts.format === "inline"
        ? "inline"
        : looksLikeRscScript(scriptForDetection)
          ? "rsc"
          : "inline";

  const safeModeEstimate = estimateSafeModeChanges(scriptForDetection);

  // 1. Highlight inspection (read-only command)
  let highlight: HighlightValidationResult;
  try {
    const hlRes = await manager.runCommand({
      routerId: profile.id,
      commandPath: "console/inspect",
      params: {
        request: "highlight",
        input: opts.script,
      },
      protocol: proto,
      readOnly: opts.preferReadAccount ?? true,
    });
    highlight = parseHighlightResult(opts.script, hlRes.data);
  } catch (err) {
    highlight = {
      status: "unknown",
      rawHighlightLength: 0,
      inputLength: opts.script.length,
      issues: [],
      reason: `RouterOS /console/inspect request=highlight failed (${err instanceof Error ? err.message : String(err)}); failing closed.`,
    };
  }

  // 2. Optional `.rsc` import verbose=yes dry-run check
  const shouldRunImport =
    opts.importDryRun === true ||
    (detectedFormat === "rsc" && opts.importDryRun !== false);

  let importDryRun: ImportDryRunResult | undefined;
  if (shouldRunImport) {
    // Only stage `/import dry-run` when highlight didn't already confirm a hard syntax failure,
    // or run it if caller specifically asked for full `.rsc` feedback.
    importDryRun = await runImportDryRun(manager, {
      routerId: profile.id,
      script: scriptForDetection,
      protocol: proto,
    });
  }

  let status: ScriptValidationStatus = "valid";
  const reasons: string[] = [];

  if (highlight.status === "invalid" || importDryRun?.status === "invalid") {
    status = "invalid";
    if (highlight.status === "invalid" && highlight.reason) reasons.push(highlight.reason);
    if (importDryRun?.status === "invalid" && importDryRun.reason) reasons.push(importDryRun.reason);
  } else if (highlight.status === "unknown" || (importDryRun && importDryRun.status === "unknown")) {
    status = "unknown";
    if (highlight.status === "unknown" && highlight.reason) reasons.push(highlight.reason);
    if (importDryRun?.status === "unknown" && importDryRun.reason) reasons.push(importDryRun.reason);
  }

  return {
    router: profile.id,
    protocol: proto,
    detectedFormat,
    status,
    valid: status === "valid",
    highlight,
    ...(importDryRun ? { importDryRun } : {}),
    safeModeEstimate,
    ...(reasons.length > 0 ? { reason: reasons.join(" | ") } : {}),
  };
}
