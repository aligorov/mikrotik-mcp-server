import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { computeUnifiedDiff } from "../snapshots/snapshot-store.js";
import { exportFullRouterConfig } from "./generic-tools.js";
import {
  MAX_RESPONSE_BYTES,
  PaginationShape,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildPaginatedResult,
  buildSingleResult,
  createProgressReporter,
  resolveRouterParam,
  runToolSafely,
  toolErrorResult,
  toolTextResult,
  utf8Bytes,
} from "./helpers.js";

export function registerSnapshotTools(
  server: McpServer,
  manager: RouterManager
): void {
  const ConfigSnapshotsSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum(["capture", "list", "read", "diff", "delete"])
        .describe(
          "Snapshot operation: 'capture' (export & store .rsc locally), 'list', 'read', 'diff' (between snapshots or vs live router), 'delete'"
        ),
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("For action='capture': capture snapshots across multiple routers in parallel"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("For action='capture': capture all routers carrying this tag"),
      all_routers: z
        .boolean()
        .default(false)
        .describe("For 'capture' (fleet backup) or 'list' (list across all routers)"),
      label: z
        .string()
        .max(40)
        .optional()
        .describe("Optional human tag for captured snapshot (e.g. 'pre-firewall-change')"),
      menu_path: z
        .string()
        .optional()
        .describe("Optional submenu to export for capture/live-diff (omit for full router export)"),
      show_sensitive: z
        .boolean()
        .default(false)
        .describe("Include secrets in snapshot (default false — never writes passwords unless explicitly requested)"),
      snapshot_id: z
        .string()
        .optional()
        .describe("Snapshot ID (or 'latest' / 'previous') for read or delete"),
      from_snapshot: z
        .string()
        .optional()
        .describe("Base snapshot ID for action='diff' (default: 'latest')"),
      to_snapshot: z
        .string()
        .optional()
        .describe("Target snapshot ID for action='diff', or 'live' (default) to compare against the live router"),
      context_lines: z
        .number()
        .int()
        .min(0)
        .max(10)
        .default(3)
        .describe("Context lines around unified diff hunks (default 3)"),
      retention: z
        .number()
        .int()
        .min(1)
        .max(200)
        .default(30)
        .describe("Max snapshots to keep per router (oldest auto-pruned, default 30)"),
      offset_bytes: z
        .number()
        .int()
        .min(0)
        .default(0)
        .describe("Byte offset for action='read'"),
      max_bytes: z
        .number()
        .int()
        .min(512)
        .max(24576)
        .default(20480)
        .describe("Chunk size in bytes for action='read'"),
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_config_snapshots",
    {
      title: "Config Time-Machine: Local .rsc Snapshots, Fleet Backups & Diff",
      description: `Capture, browse, read, and diff RouterOS .rsc configuration snapshots stored locally on the gateway volume (/app/data/snapshots) instead of consuming router NAND flash.

Actions:
  - capture: Export & save .rsc snapshot for one router or the entire fleet ('all_routers=true' / 'routers' / 'tag') with SHA-256 change detection and automatic retention pruning.
  - list: List saved snapshots for a router (or all routers).
  - read: Read a saved snapshot ('latest', 'previous', or snapshot_id) with chunked paging.
  - diff: Compute a clean unified diff (stripping RouterOS timestamp banners) between two snapshots or between a stored snapshot (default 'latest') and the live router config ('to_snapshot="live"').
  - delete: Remove a stored snapshot.`,
      inputSchema: ConfigSnapshotsSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);

        if (args.action === "list") {
          const singleRouter = args.all_routers ? undefined : resolveRouterParam(args);
          const list = manager.snapshotStore.listSnapshots(singleRouter);
          return buildPaginatedResult({
            title: singleRouter
              ? `Config Snapshots: ${singleRouter}`
              : "All Stored Config Snapshots",
            router: singleRouter ?? "fleet",
            protocol: "rest",
            menu: "gateway/snapshots",
            allItems: list as unknown as Record<string, unknown>[],
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "read") {
          const profile = manager.registry.resolve(resolveRouterParam(args));
          const targetId = args.snapshot_id ?? "latest";
          const chunk = manager.snapshotStore.readSnapshotChunk(
            profile.id,
            targetId,
            args.offset_bytes,
            args.max_bytes
          );

          if (args.response_format === "json") {
            return buildSingleResult({
              title: `Snapshot Read: ${chunk.meta.id}`,
              router: profile.id,
              protocol: "gateway",
              data: chunk,
              responseFormat: "json",
            });
          }

          const md = [
            `# Snapshot Read: \`${chunk.meta.id}\``,
            `- **Router**: \`${profile.id}\` | **Created**: \`${chunk.meta.createdAt}\` | **SHA-256**: \`${chunk.meta.sha256.slice(0, 12)}\``,
            `- **Bytes**: ${chunk.bytesRead} at offset ${chunk.offset} / ${chunk.totalBytes}`,
            ...(chunk.hasMore ? [`- **Next offset**: \`${chunk.nextOffset}\``] : []),
            "",
            "```rsc",
            chunk.data,
            "```",
          ].join("\n");
          if (utf8Bytes(md) > MAX_RESPONSE_BYTES) {
            return toolErrorResult(
              `Snapshot chunk (${utf8Bytes(md)} bytes) exceeds ${MAX_RESPONSE_BYTES}-byte limit. Retry with smaller 'max_bytes'.`
            );
          }
          return toolTextResult(md);
        }

        if (args.action === "delete") {
          const profile = manager.registry.resolve(resolveRouterParam(args));
          if (!args.snapshot_id) {
            throw new Error("'snapshot_id' is required for action='delete'.");
          }
          const removed = manager.snapshotStore.deleteSnapshot(
            profile.id,
            args.snapshot_id
          );
          return buildSingleResult({
            title: `Deleted Snapshot '${args.snapshot_id}'`,
            router: profile.id,
            protocol: "gateway",
            data: { removed, snapshot_id: args.snapshot_id },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "diff") {
          const profile = manager.registry.resolve(resolveRouterParam(args));
          const fromId = args.from_snapshot ?? "latest";
          const toId = args.to_snapshot ?? "live";
          const fromSnap = manager.snapshotStore.readSnapshotFull(profile.id, fromId);

          let toRsc: string;
          let toLabel: string;
          let toMeta: Record<string, unknown> = { source: "live" };

          if (toId === "live") {
            const exported = await exportFullRouterConfig(manager, {
              routerId: profile.id,
              menuPath: args.menu_path ?? fromSnap.meta.menuPath,
              showSensitive: args.show_sensitive,
              protocol: args.protocol,
            });
            toRsc = exported.rsc;
            toLabel = `live:${profile.id}`;
            toMeta = {
              source: "live",
              protocol: exported.protocol,
              truncated_export: exported.truncated,
              incomplete_export: exported.incomplete,
              ...(exported.menuErrors.length > 0 ? { menu_errors: exported.menuErrors } : {}),
            };
          } else {
            const toSnap = manager.snapshotStore.readSnapshotFull(profile.id, toId);
            toRsc = toSnap.rsc;
            toLabel = `${profile.id}/${toSnap.meta.id}`;
            toMeta = {
              source: "snapshot",
              id: toSnap.meta.id,
              createdAt: toSnap.meta.createdAt,
              sha256: toSnap.meta.sha256,
            };
          }

          const diff = computeUnifiedDiff(
            fromSnap.rsc,
            toRsc,
            `${profile.id}/${fromSnap.meta.id}`,
            toLabel,
            args.context_lines
          );

          if (args.response_format === "json") {
            return buildSingleResult({
              title: `Config Diff: ${profile.id}`,
              router: profile.id,
              protocol: "gateway",
              data: {
                from: {
                  id: fromSnap.meta.id,
                  createdAt: fromSnap.meta.createdAt,
                  sha256: fromSnap.meta.sha256,
                },
                to: toMeta,
                ...diff,
              },
              responseFormat: "json",
            });
          }

          const md = [
            `# Config Diff: \`${profile.id}\``,
            `- **From**: \`${fromSnap.meta.id}\` (${fromSnap.meta.createdAt})`,
            `- **To**: \`${toLabel}\``,
            `- **Summary**: ${diff.identical ? "Identical (0 changes)" : `+${diff.addedLines} / -${diff.removedLines} lines (${diff.hunkCount} hunk(s))`}`,
            "",
            ...(diff.identical
              ? ["_No configuration differences detected._"]
              : ["```diff", diff.unifiedDiff, "```"]),
          ].join("\n");
          return toolTextResult(md, {
            router: profile.id,
            identical: diff.identical,
            addedLines: diff.addedLines,
            removedLines: diff.removedLines,
            hunkCount: diff.hunkCount,
          });
        }

        // action === "capture"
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
          targetIds = [manager.registry.resolve(resolveRouterParam(args)).id];
        }

        if (targetIds.length === 0) {
          throw new Error("No routers matched selection for snapshot capture.");
        }

        await progress.report(0, targetIds.length, "Capturing router config snapshot(s)...");
        let done = 0;

        const results = await Promise.all(
          targetIds.map(async (id) => {
            if (!manager.registry.has(id)) {
              return { router: id, status: "error", error: `Unknown router '${id}'` };
            }
            try {
              const exported = await exportFullRouterConfig(manager, {
                routerId: id,
                menuPath: args.menu_path,
                showSensitive: args.show_sensitive,
                protocol: args.protocol,
              });
              let version: string | undefined;
              let board: string | undefined;
              try {
                const res = await manager.queryMenu({
                  routerId: id,
                  menuPath: "system/resource",
                  proplist: ["version", "board-name"],
                  protocol: exported.protocol,
                });
                version = res.items[0]?.version ? String(res.items[0].version) : undefined;
                board = res.items[0]?.["board-name"]
                  ? String(res.items[0]["board-name"])
                  : undefined;
              } catch {
                // Optional metadata
              }

              const meta = manager.snapshotStore.saveSnapshot({
                routerId: id,
                rsc: exported.rsc,
                label: args.label,
                menuPath: args.menu_path,
                showSensitive: args.show_sensitive,
                routerVersion: version,
                boardName: board,
                retention: args.retention,
                truncated: exported.truncated,
                incomplete: exported.incomplete,
                menuErrors: exported.menuErrors,
              });
              done++;
              await progress.report(done, targetIds.length, `Captured ${id} (${done}/${targetIds.length})`);
              return {
                router: id,
                status: exported.incomplete ? "warning" : "ok",
                protocol: exported.protocol,
                truncated_export: exported.truncated,
                incomplete_export: exported.incomplete,
                ...(exported.menuErrors.length > 0 ? { menu_errors: exported.menuErrors } : {}),
                ...(exported.incomplete
                  ? {
                      warning:
                        "Captured export was truncated or contained '#error exporting' menu failures; inspect menu_errors before relying on this snapshot.",
                    }
                  : {}),
                snapshot: meta,
              };
            } catch (err) {
              done++;
              await progress.report(done, targetIds.length, `Failed ${id}`);
              return {
                router: id,
                status: "error",
                error: err instanceof Error ? err.message : String(err),
              };
            }
          })
        );

        const okCount = results.filter((r) => r.status === "ok" || r.status === "warning").length;
        const incompleteCount = results.filter((r) => Boolean((r as { incomplete_export?: boolean }).incomplete_export)).length;
        const isFleet = targetIds.length > 1 || args.all_routers || Boolean(args.tag);
        return buildSingleResult({
          title: isFleet
            ? `Fleet Config Snapshot Capture (${okCount}/${targetIds.length} captured${incompleteCount > 0 ? `, ${incompleteCount} incomplete` : ""})`
            : `Captured Config Snapshot: ${targetIds[0]}`,
          router: isFleet ? "fleet" : targetIds[0],
          protocol: "gateway",
          data: {
            storage_dir: manager.snapshotStore.baseDir,
            total: targetIds.length,
            succeeded: okCount,
            incomplete: incompleteCount,
            failed: targetIds.length - okCount,
            usage_guidance:
              "Use .rsc snapshots for diffing and cross-version audits; use encrypted .backup files (mikrotik_manage_files_and_backups action='save_backup') for full disaster recovery onto the same hardware and RouterOS version.",
            results: isFleet ? results : results[0],
          },
          responseFormat: args.response_format,
        });
      })
  );
}
