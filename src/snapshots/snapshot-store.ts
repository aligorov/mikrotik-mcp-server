import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;
const DEFAULT_RETENTION = 30;
const MAX_LCS_MATRIX = 2_000_000;

export interface SnapshotMeta {
  id: string;
  routerId: string;
  createdAt: string;
  seq?: number;
  label?: string;
  menuPath?: string;
  showSensitive: boolean;
  routerVersion?: string;
  boardName?: string;
  bytes: number;
  lines: number;
  sha256: string;
  changedFromPrevious?: boolean;
  truncated?: boolean;
  incomplete?: boolean;
  menuErrors?: string[];
}

export interface SaveSnapshotInput {
  routerId: string;
  rsc: string;
  label?: string;
  menuPath?: string;
  showSensitive?: boolean;
  routerVersion?: string;
  boardName?: string;
  retention?: number;
  truncated?: boolean;
  incomplete?: boolean;
  menuErrors?: string[];
}

export interface DiffResult {
  identical: boolean;
  addedLines: number;
  removedLines: number;
  hunkCount: number;
  unifiedDiff: string;
  truncated: boolean;
}

function assertSafeSegment(value: string, label: string): string {
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.length > 128 ||
    !SAFE_SEGMENT_RE.test(trimmed)
  ) {
    throw new Error(`Invalid ${label} '${value}'.`);
  }
  return trimmed;
}

function sanitizeLabel(label?: string): string | undefined {
  if (!label) return undefined;
  const cleaned = label
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return cleaned || undefined;
}

/**
 * Strip RouterOS's volatile export timestamp banner line (e.g. `# 2026-11-22 21:00:00 by RouterOS 7.25.1`)
 * and normalize CRLF so SHA-256 and diffs only reflect real configuration changes.
 */
export function normalizeRscForDiff(rsc: string): string {
  const lines = rsc.replace(/\r\n/g, "\n").split("\n");
  if (
    lines.length > 0 &&
    /^#\s*(?:\d{4}-\d{2}-\d{2}|[a-z]{3}\/\d{2}\/\d{4})\s+\d{2}:\d{2}:\d{2}\s+by\s+RouterOS\b/i.test(
      lines[0].trim()
    )
  ) {
    lines.shift();
  }
  return lines.join("\n").trimEnd() + "\n";
}

interface DiffOp {
  type: "equal" | "add" | "del";
  line: string;
}

function computeLineOps(oldLines: string[], newLines: string[]): DiffOp[] {
  let start = 0;
  while (
    start < oldLines.length &&
    start < newLines.length &&
    oldLines[start] === newLines[start]
  ) {
    start++;
  }

  let oldEnd = oldLines.length - 1;
  let newEnd = newLines.length - 1;
  while (
    oldEnd >= start &&
    newEnd >= start &&
    oldLines[oldEnd] === newLines[newEnd]
  ) {
    oldEnd--;
    newEnd--;
  }

  const ops: DiffOp[] = [];
  for (let i = 0; i < start; i++) {
    ops.push({ type: "equal", line: oldLines[i] });
  }

  const midOld = oldLines.slice(start, oldEnd + 1);
  const midNew = newLines.slice(start, newEnd + 1);

  if (midOld.length === 0 && midNew.length === 0) {
    // identical
  } else if (midOld.length === 0) {
    for (const l of midNew) ops.push({ type: "add", line: l });
  } else if (midNew.length === 0) {
    for (const l of midOld) ops.push({ type: "del", line: l });
  } else if (midOld.length * midNew.length <= MAX_LCS_MATRIX) {
    const m = midOld.length;
    const n = midNew.length;
    const dp = new Uint32Array((m + 1) * (n + 1));
    const stride = n + 1;
    for (let i = m - 1; i >= 0; i--) {
      const rowOffset = i * stride;
      const nextRowOffset = (i + 1) * stride;
      for (let j = n - 1; j >= 0; j--) {
        if (midOld[i] === midNew[j]) {
          dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
        } else {
          const down = dp[nextRowOffset + j];
          const right = dp[rowOffset + j + 1];
          dp[rowOffset + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midOld[i] === midNew[j]) {
        ops.push({ type: "equal", line: midOld[i] });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
        ops.push({ type: "del", line: midOld[i] });
        i++;
      } else {
        ops.push({ type: "add", line: midNew[j] });
        j++;
      }
    }
    while (i < m) ops.push({ type: "del", line: midOld[i++] });
    while (j < n) ops.push({ type: "add", line: midNew[j++] });
  } else {
    // Bounded fallback for extremely large mutated exports
    const newCounts = new Map<string, number>();
    for (const l of midNew) newCounts.set(l, (newCounts.get(l) ?? 0) + 1);
    const oldCounts = new Map<string, number>();
    for (const l of midOld) oldCounts.set(l, (oldCounts.get(l) ?? 0) + 1);
    for (const l of midOld) {
      const c = newCounts.get(l) ?? 0;
      if (c > 0) {
        newCounts.set(l, c - 1);
      } else {
        ops.push({ type: "del", line: l });
      }
    }
    for (const l of midNew) {
      const c = oldCounts.get(l) ?? 0;
      if (c > 0) {
        oldCounts.set(l, c - 1);
      } else {
        ops.push({ type: "add", line: l });
      }
    }
  }

  for (let i = oldEnd + 1; i < oldLines.length; i++) {
    ops.push({ type: "equal", line: oldLines[i] });
  }
  return ops;
}

/**
 * Compute a compact unified diff between two RouterOS `.rsc` exports.
 */
export function computeUnifiedDiff(
  oldRsc: string,
  newRsc: string,
  fromLabelOrOpts?: string | { fromLabel?: string; toLabel?: string; contextLines?: number; maxOutputChars?: number },
  toLabelParam?: string,
  contextLinesParam = 3,
  maxOutputCharsParam = 22000
): DiffResult {
  let fromLabel = "from";
  let toLabel = "to";
  let contextLines = contextLinesParam;
  let maxOutputChars = maxOutputCharsParam;

  if (typeof fromLabelOrOpts === "object" && fromLabelOrOpts !== null) {
    fromLabel = fromLabelOrOpts.fromLabel ?? "from";
    toLabel = fromLabelOrOpts.toLabel ?? "to";
    if (typeof fromLabelOrOpts.contextLines === "number") contextLines = fromLabelOrOpts.contextLines;
    if (typeof fromLabelOrOpts.maxOutputChars === "number") maxOutputChars = fromLabelOrOpts.maxOutputChars;
  } else if (typeof fromLabelOrOpts === "string") {
    fromLabel = fromLabelOrOpts;
    toLabel = toLabelParam ?? "to";
  }

  const normOld = normalizeRscForDiff(oldRsc);
  const normNew = normalizeRscForDiff(newRsc);
  if (normOld === normNew) {
    return {
      identical: true,
      addedLines: 0,
      removedLines: 0,
      hunkCount: 0,
      unifiedDiff: "",
      truncated: false,
    };
  }

  const oldLines = normOld.split("\n");
  const newLines = normNew.split("\n");
  const ops = computeLineOps(oldLines, newLines);

  let addedLines = 0;
  let removedLines = 0;
  const changeIndices: number[] = [];
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx].type === "add") {
      addedLines++;
      changeIndices.push(idx);
    } else if (ops[idx].type === "del") {
      removedLines++;
      changeIndices.push(idx);
    }
  }

  // Merge nearby changes into unified diff hunks
  const ranges: Array<[number, number]> = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    if (ranges.length > 0 && start <= ranges[ranges.length - 1][1] + 1) {
      ranges[ranges.length - 1][1] = Math.max(ranges[ranges.length - 1][1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  // Precompute 1-based line numbers before each op
  const oldLineAt = new Int32Array(ops.length + 1);
  const newLineAt = new Int32Array(ops.length + 1);
  let ol = 1;
  let nl = 1;
  for (let i = 0; i < ops.length; i++) {
    oldLineAt[i] = ol;
    newLineAt[i] = nl;
    if (ops[i].type !== "add") ol++;
    if (ops[i].type !== "del") nl++;
  }
  oldLineAt[ops.length] = ol;
  newLineAt[ops.length] = nl;

  const outLines: string[] = [`--- ${fromLabel}`, `+++ ${toLabel}`];
  let truncated = false;
  let charCount = outLines.join("\n").length;

  for (const [rStart, rEnd] of ranges) {
    const oStart = oldLineAt[rStart];
    const nStart = newLineAt[rStart];
    let oLen = 0;
    let nLen = 0;
    const hunkBody: string[] = [];
    for (let i = rStart; i <= rEnd; i++) {
      const op = ops[i];
      if (op.type === "equal") {
        oLen++;
        nLen++;
        hunkBody.push(` ${op.line}`);
      } else if (op.type === "del") {
        oLen++;
        hunkBody.push(`-${op.line}`);
      } else {
        nLen++;
        hunkBody.push(`+${op.line}`);
      }
    }
    const header = `@@ -${oStart},${oLen} +${nStart},${nLen} @@`;
    const block = [header, ...hunkBody].join("\n");
    if (charCount + block.length + 1 > maxOutputChars) {
      outLines.push(
        `... (diff truncated at ${maxOutputChars} chars; total +${addedLines}/-${removedLines} lines across ${ranges.length} hunks)`
      );
      truncated = true;
      break;
    }
    outLines.push(block);
    charCount += block.length + 1;
  }

  return {
    identical: false,
    addedLines,
    removedLines,
    hunkCount: ranges.length,
    unifiedDiff: outLines.join("\n"),
    truncated,
  };
}

/**
 * Local atomic storage for RouterOS `.rsc` configuration snapshots ("Config Time-Machine").
 * Keeps snapshots on the gateway volume (e.g. `/app/data/snapshots`) instead of router NAND.
 */
export class ConfigSnapshotStore {
  readonly baseDir: string;
  readonly defaultRetention: number;
  private seqCounter = 0;

  constructor(baseDir?: string, defaultRetention: number = DEFAULT_RETENTION) {
    this.baseDir = path.resolve(
      baseDir || path.join(process.cwd(), ".mikrotik-snapshots")
    );
    this.defaultRetention = Math.max(1, Math.floor(defaultRetention));
  }

  private routerDir(routerId: string): string {
    const safeRouter = assertSafeSegment(routerId, "router ID");
    const dir = path.resolve(this.baseDir, safeRouter);
    if (!dir.startsWith(this.baseDir + path.sep) && dir !== this.baseDir) {
      throw new Error(`Invalid router snapshot path for '${routerId}'.`);
    }
    return dir;
  }

  private snapshotPaths(
    routerId: string,
    snapshotId: string
  ): { rscPath: string; metaPath: string } {
    const dir = this.routerDir(routerId);
    const safeId = assertSafeSegment(snapshotId, "snapshot ID");
    const rscPath = path.resolve(dir, `${safeId}.rsc`);
    const metaPath = path.resolve(dir, `${safeId}.meta.json`);
    if (!rscPath.startsWith(dir + path.sep)) {
      throw new Error(`Invalid snapshot path '${snapshotId}'.`);
    }
    return { rscPath, metaPath };
  }

  saveSnapshot(input: SaveSnapshotInput): SnapshotMeta {
    const safeRouter = assertSafeSegment(input.routerId, "router ID");
    const dir = this.routerDir(safeRouter);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const existing = this.listSnapshots(safeRouter);
    const now = new Date();
    const stamp = now
      .toISOString()
      .replace(/[-:]/g, "")
      .replace(/\.\d+Z$/, "Z")
      .replace("T", "-");
    const rand = crypto.randomBytes(3).toString("hex");
    const cleanLabel = sanitizeLabel(input.label);
    const id = cleanLabel ? `${stamp}-${rand}-${cleanLabel}` : `${stamp}-${rand}`;

    const normalized = normalizeRscForDiff(input.rsc);
    const sha256 = crypto
      .createHash("sha256")
      .update(normalized, "utf8")
      .digest("hex");

    const previous = existing[0];
    const maxPrevSeq = existing.reduce(
      (max, item) => Math.max(max, typeof item.seq === "number" ? item.seq : 0),
      0
    );
    const nextSeq = Math.max(this.seqCounter + 1, maxPrevSeq + 1);
    this.seqCounter = nextSeq;

    const meta: SnapshotMeta = {
      id,
      routerId: safeRouter,
      createdAt: now.toISOString(),
      seq: nextSeq,
      ...(cleanLabel ? { label: cleanLabel } : {}),
      ...(input.menuPath ? { menuPath: input.menuPath } : {}),
      showSensitive: Boolean(input.showSensitive),
      ...(input.routerVersion ? { routerVersion: input.routerVersion } : {}),
      ...(input.boardName ? { boardName: input.boardName } : {}),
      bytes: Buffer.byteLength(input.rsc, "utf8"),
      lines: input.rsc.split(/\r?\n/).length,
      sha256,
      changedFromPrevious: previous ? previous.sha256 !== sha256 : true,
      ...(input.truncated ? { truncated: true } : {}),
      ...(input.incomplete ? { incomplete: true } : {}),
      ...(input.menuErrors && input.menuErrors.length > 0 ? { menuErrors: input.menuErrors } : {}),
    };

    const { rscPath, metaPath } = this.snapshotPaths(safeRouter, id);
    const writeAtomic = (target: string, content: string) => {
      const tmp = `${target}.tmp.${process.pid}.${Date.now()}.${nextSeq}`;
      fs.writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
      fs.chmodSync(tmp, 0o600);
      fs.renameSync(tmp, target);
    };

    writeAtomic(rscPath, input.rsc);
    writeAtomic(metaPath, JSON.stringify(meta, null, 2));

    const retention = Math.max(1, input.retention ?? this.defaultRetention);
    this.pruneRouterSnapshots(safeRouter, retention);

    return meta;
  }

  private pruneRouterSnapshots(routerId: string, retention: number): void {
    const all = this.listSnapshots(routerId);
    if (all.length <= retention) return;
    for (const stale of all.slice(retention)) {
      try {
        this.deleteSnapshot(routerId, stale.id);
      } catch {
        // Ignore best-effort pruning errors
      }
    }
  }

  listSnapshots(routerId?: string): SnapshotMeta[] {
    if (!fs.existsSync(this.baseDir)) return [];
    const routers = routerId
      ? [assertSafeSegment(routerId, "router ID")]
      : fs
          .readdirSync(this.baseDir, { withFileTypes: true })
          .filter((d) => d.isDirectory() && SAFE_SEGMENT_RE.test(d.name))
          .map((d) => d.name);

    const out: SnapshotMeta[] = [];
    for (const rid of routers) {
      const dir = this.routerDir(rid);
      if (!fs.existsSync(dir)) continue;
      const files = fs
        .readdirSync(dir)
        .filter((f) => f.endsWith(".meta.json"));
      for (const f of files) {
        try {
          const parsed = JSON.parse(
            fs.readFileSync(path.join(dir, f), "utf8")
          ) as SnapshotMeta;
          if (parsed && typeof parsed.id === "string") {
            out.push(parsed);
          }
        } catch {
          // Skip unreadable metadata files
        }
      }
    }

    return out.sort((a, b) => {
      const byTime = b.createdAt.localeCompare(a.createdAt);
      if (byTime !== 0) return byTime;
      const seqA = typeof a.seq === "number" ? a.seq : -1;
      const seqB = typeof b.seq === "number" ? b.seq : -1;
      if (seqA !== seqB) return seqB - seqA;
      return b.id.localeCompare(a.id);
    });
  }

  resolveSnapshotId(routerId: string, snapshotId: string): SnapshotMeta {
    const list = this.listSnapshots(routerId);
    if (snapshotId === "latest") {
      if (list.length === 0) {
        throw new Error(`No stored snapshots found for router '${routerId}'.`);
      }
      return list[0];
    }
    if (snapshotId === "previous") {
      if (list.length < 2) {
        throw new Error(
          `Need at least 2 stored snapshots for router '${routerId}' to resolve 'previous'.`
        );
      }
      return list[1];
    }
    const found = list.find((s) => s.id === snapshotId);
    if (!found) {
      throw new Error(
        `Snapshot '${snapshotId}' not found for router '${routerId}'.`
      );
    }
    return found;
  }

  readSnapshotFull(routerId: string, snapshotId: string): { meta: SnapshotMeta; rsc: string } {
    const meta = this.resolveSnapshotId(routerId, snapshotId);
    const { rscPath } = this.snapshotPaths(routerId, meta.id);
    if (!fs.existsSync(rscPath)) {
      throw new Error(`Snapshot file missing for '${routerId}/${meta.id}'.`);
    }
    return { meta, rsc: fs.readFileSync(rscPath, "utf8") };
  }

  readSnapshotChunk(
    routerId: string,
    snapshotId: string,
    offsetBytes = 0,
    maxBytes = 20480
  ): {
    meta: SnapshotMeta;
    offset: number;
    bytesRead: number;
    totalBytes: number;
    hasMore: boolean;
    nextOffset: number | null;
    data: string;
  } {
    const { meta, rsc } = this.readSnapshotFull(routerId, snapshotId);
    const buf = Buffer.from(rsc, "utf8");
    const totalBytes = buf.length;
    if (offsetBytes >= totalBytes) {
      return {
        meta,
        offset: offsetBytes,
        bytesRead: 0,
        totalBytes,
        hasMore: false,
        nextOffset: null,
        data: "",
      };
    }
    const end = Math.min(totalBytes, offsetBytes + maxBytes);
    const slice = buf.subarray(offsetBytes, end);
    const data = slice.toString("utf8");
    const bytesRead = slice.length;
    const hasMore = end < totalBytes;
    return {
      meta,
      offset: offsetBytes,
      bytesRead,
      totalBytes,
      hasMore,
      nextOffset: hasMore ? end : null,
      data,
    };
  }

  deleteSnapshot(routerId: string, snapshotId: string): boolean {
    const meta = this.resolveSnapshotId(routerId, snapshotId);
    const { rscPath, metaPath } = this.snapshotPaths(routerId, meta.id);
    let removed = false;
    if (fs.existsSync(rscPath)) {
      fs.unlinkSync(rscPath);
      removed = true;
    }
    if (fs.existsSync(metaPath)) {
      fs.unlinkSync(metaPath);
      removed = true;
    }
    return removed;
  }
}
