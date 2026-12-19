use crate::clients::{QueryMenuOptions, RequestedProtocol};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::snapshots::{compute_unified_diff, SaveSnapshotInput};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, export_full_router_config, resolve_limit_offset,
    resolve_protocol_param, resolve_router_param, run_tool_safely, tool_error_result,
    tool_text_result, CallToolResult, ExportRouterConfigOptions, PaginatedInput, ResponseFormat,
    ToolExecContext, MAX_RESPONSE_BYTES,
};
use futures_util::future::join_all;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_config_snapshots" {
        return None;
    }
    Some(run_tool_safely(|| handle(args, ctx)).await)
}

async fn handle(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let action = args.str_field("action");
    let proto = resolve_protocol_param(args);
    let show_sensitive = args.bool_field("show_sensitive");

    if action == "list" {
        let single_router = if args.bool_field("all_routers") {
            None
        } else {
            resolve_router_param(args)
        };
        let ss = std::sync::Arc::clone(&ctx.manager.snapshot_store);
        let sr_owned = single_router.clone();
        let list = tokio::task::spawn_blocking(move || ss.list_snapshots(sr_owned.as_deref()))
            .await
            .map_err(|e| AppError::msg(e.to_string()))??;
        let items: Vec<RosMap> = list
            .into_iter()
            .filter_map(|m| serde_json::to_value(m).ok().and_then(|v| v.as_object().cloned()))
            .collect();
        let (limit, offset) = resolve_limit_offset(args, 50);
        return Ok(build_paginated_result(PaginatedInput {
            title: &match single_router.as_deref() {
                Some(r) => format!("Config Snapshots: {r}"),
                None => "All Stored Config Snapshots".to_string(),
            },
            router: single_router.as_deref().unwrap_or("fleet"),
            protocol: "rest",
            menu: "gateway/snapshots",
            all_items: items,
            limit,
            offset,
            response_format: fmt,
            max_bytes: None,
        }));
    }

    if action == "read" {
        let profile = ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?;
        let target_id = args.opt_str("snapshot_id").unwrap_or("latest");
        let offset_bytes =
            usize::try_from(args.u64_field("offset_bytes").unwrap_or(0)).unwrap_or(usize::MAX);
        const MAX_SNAPSHOT_CHUNK_BYTES: usize = 256 * 1024;
        let max_bytes = usize::try_from(args.u64_field("max_bytes").unwrap_or(20_480))
            .unwrap_or(MAX_SNAPSHOT_CHUNK_BYTES)
            .clamp(1, MAX_SNAPSHOT_CHUNK_BYTES);
        let ss = std::sync::Arc::clone(&ctx.manager.snapshot_store);
        let rid = profile.id.clone();
        let tid = target_id.to_string();
        let chunk = tokio::task::spawn_blocking(move || {
            ss.read_snapshot_chunk(&rid, &tid, offset_bytes, max_bytes)
        })
        .await
        .map_err(|e| AppError::msg(e.to_string()))??;
        if ctx.access_mode == "readonly" && chunk.meta.show_sensitive {
            return Ok(tool_error_result(format!(
                "Access denied: snapshot '{}' contains sensitive secrets (showSensitive=true) and requires admin scope.",
                chunk.meta.id
            )));
        }

        if fmt == ResponseFormat::Json {
            let val = serde_json::to_value(&chunk).unwrap_or(Value::Null);
            return Ok(build_single_result(
                &format!("Snapshot Read: {}", chunk.meta.id),
                &profile.id,
                "gateway",
                val,
                ResponseFormat::Json,
                None,
            ));
        }

        let mut lines = vec![
            format!("# Snapshot Read: `{}`", chunk.meta.id),
            format!(
                "- **Router**: `{}` | **Created**: `{}` | **SHA-256**: `{}`",
                profile.id,
                chunk.meta.created_at,
                &chunk.meta.sha256[..chunk.meta.sha256.len().min(12)]
            ),
            format!(
                "- **Bytes**: {} at offset {} / {}",
                chunk.bytes_read, chunk.offset, chunk.total_bytes
            ),
        ];
        if let Some(next) = chunk.next_offset.filter(|_| chunk.has_more) {
            lines.push(format!("- **Next offset**: `{next}`"));
        }
        lines.extend([
            String::new(),
            "```rsc".to_string(),
            chunk.data,
            "```".to_string(),
        ]);
        let md = lines.join("\n");
        if md.len() > MAX_RESPONSE_BYTES {
            return Ok(tool_error_result(format!(
                "Snapshot chunk ({} bytes) exceeds {MAX_RESPONSE_BYTES}-byte limit. Retry with smaller 'max_bytes'.",
                md.len()
            )));
        }
        return Ok(tool_text_result(md, None));
    }

    if action == "delete" {
        let profile = ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?;
        let snap_id = args
            .opt_str("snapshot_id")
            .ok_or_else(|| AppError::msg("'snapshot_id' is required for action='delete'."))?;
        let ss = std::sync::Arc::clone(&ctx.manager.snapshot_store);
        let rid = profile.id.clone();
        let sid = snap_id.to_string();
        let removed = tokio::task::spawn_blocking(move || ss.delete_snapshot(&rid, &sid))
            .await
            .map_err(|e| AppError::msg(e.to_string()))??;
        return Ok(build_single_result(
            &format!("Deleted Snapshot '{snap_id}'"),
            &profile.id,
            "gateway",
            serde_json::json!({ "removed": removed, "snapshot_id": snap_id }),
            fmt,
            None,
        ));
    }

    if action == "diff" {
        let profile = ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?;
        let from_id = args.opt_str("from_snapshot").unwrap_or("latest");
        let to_id = args.opt_str("to_snapshot").unwrap_or("live");
        let context_lines = args.u64_field("context_lines").unwrap_or(3) as usize;
        let ss = std::sync::Arc::clone(&ctx.manager.snapshot_store);
        let rid = profile.id.clone();
        let fid = from_id.to_string();
        let (from_meta, from_rsc) = tokio::task::spawn_blocking(move || ss.read_snapshot_full(&rid, &fid))
            .await
            .map_err(|e| AppError::msg(e.to_string()))??;
        if ctx.access_mode == "readonly" && from_meta.show_sensitive {
            return Ok(tool_error_result(format!(
                "Access denied: snapshot '{}' contains sensitive secrets (showSensitive=true) and requires admin scope.",
                from_meta.id
            )));
        }

        let (to_rsc, to_label, to_meta) = if to_id == "live" {
            if ctx.access_mode == "readonly" && show_sensitive {
                return Ok(tool_error_result(
                    "Access denied: 'show_sensitive=true' requires admin scope.",
                ));
            }
            let exported = export_full_router_config(
                &ctx.manager,
                ExportRouterConfigOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: args
                        .opt_string("menu_path")
                        .or_else(|| from_meta.menu_path.clone()),
                    compact: Some(true),
                    terse: false,
                    show_sensitive,
                    protocol: proto,
                    max_total_bytes: None,
                },
            )
            .await?;
            let mut m = Map::new();
            m.insert("source".to_string(), Value::String("live".to_string()));
            m.insert(
                "protocol".to_string(),
                Value::String(exported.protocol.to_string()),
            );
            m.insert(
                "truncated_export".to_string(),
                Value::Bool(exported.truncated),
            );
            m.insert(
                "incomplete_export".to_string(),
                Value::Bool(exported.incomplete),
            );
            if !exported.menu_errors.is_empty() {
                m.insert(
                    "menu_errors".to_string(),
                    Value::Array(exported.menu_errors.into_iter().map(Value::String).collect()),
                );
            }
            (exported.rsc, format!("live:{}", profile.id), Value::Object(m))
        } else {
            let ss = std::sync::Arc::clone(&ctx.manager.snapshot_store);
            let rid = profile.id.clone();
            let tid = to_id.to_string();
            let (to_meta_s, tr) = tokio::task::spawn_blocking(move || ss.read_snapshot_full(&rid, &tid))
                .await
                .map_err(|e| AppError::msg(e.to_string()))??;
            if ctx.access_mode == "readonly" && to_meta_s.show_sensitive {
                return Ok(tool_error_result(format!(
                    "Access denied: snapshot '{}' contains sensitive secrets (showSensitive=true) and requires admin scope.",
                    to_meta_s.id
                )));
            }
            let lbl = format!("{}/{}", profile.id, to_meta_s.id);
            let meta_v = serde_json::json!({
                "source": "snapshot",
                "id": to_meta_s.id,
                "createdAt": to_meta_s.created_at,
                "sha256": to_meta_s.sha256,
            });
            (tr, lbl, meta_v)
        };

        let diff = compute_unified_diff(
            &from_rsc,
            &to_rsc,
            &format!("{}/{}", profile.id, from_meta.id),
            &to_label,
            context_lines,
            28_000,
        );

        if fmt == ResponseFormat::Json {
            return Ok(build_single_result(
                &format!("Config Diff: {}", profile.id),
                &profile.id,
                "gateway",
                serde_json::json!({
                    "from": {
                        "id": from_meta.id,
                        "createdAt": from_meta.created_at,
                        "sha256": from_meta.sha256,
                    },
                    "to": to_meta,
                    "identical": diff.identical,
                    "addedLines": diff.added_lines,
                    "removedLines": diff.removed_lines,
                    "hunkCount": diff.hunk_count,
                    "unifiedDiff": diff.unified_diff,
                    "truncated": diff.truncated,
                }),
                ResponseFormat::Json,
                None,
            ));
        }

        let summary_line = if diff.identical {
            "Identical (0 changes)".to_string()
        } else {
            format!(
                "+{} / -{} lines ({} hunk(s))",
                diff.added_lines, diff.removed_lines, diff.hunk_count
            )
        };
        let mut lines = vec![
            format!("# Config Diff: `{}`", profile.id),
            format!("- **From**: `{}` ({})", from_meta.id, from_meta.created_at),
            format!("- **To**: `{to_label}`"),
            format!("- **Summary**: {summary_line}"),
            String::new(),
        ];
        if diff.identical {
            lines.push("_No configuration differences detected._".to_string());
        } else {
            lines.extend([
                "```diff".to_string(),
                diff.unified_diff,
                "```".to_string(),
            ]);
        }
        let mut sc = Map::new();
        sc.insert("router".to_string(), Value::String(profile.id));
        sc.insert("identical".to_string(), Value::Bool(diff.identical));
        sc.insert("addedLines".to_string(), Value::Number(diff.added_lines.into()));
        sc.insert(
            "removedLines".to_string(),
            Value::Number(diff.removed_lines.into()),
        );
        sc.insert("hunkCount".to_string(), Value::Number(diff.hunk_count.into()));
        return Ok(tool_text_result(lines.join("\n"), Some(sc)));
    }

    // action == "capture"
    let explicit_routers = args.str_vec("routers");
    let tag_filter = args.opt_str("tag");
    let all_routers = args.bool_field("all_routers");
    let target_ids: Vec<String> = if !explicit_routers.is_empty() {
        let mut seen = HashSet::new();
        explicit_routers
            .into_iter()
            .filter(|id| seen.insert(id.clone()))
            .collect()
    } else if let Some(t) = tag_filter {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.tags.iter().any(|pt| pt == t))
            .map(|p| p.id)
            .collect()
    } else if all_routers {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .map(|p| p.id)
            .collect()
    } else {
        vec![
            ctx.manager
                .registry
                .resolve(resolve_router_param(args).as_deref())?
                .id,
        ]
    };

    if target_ids.is_empty() {
        return Err(AppError::msg(
            "No routers matched selection for snapshot capture.",
        ));
    }

    let total = target_ids.len();
    ctx.progress
        .report(0.0, Some(total as f64), Some("Capturing router config snapshot(s)..."))
        .await;
    let done = AtomicUsize::new(0);
    let label = args.opt_string("label");
    let menu_path = args.opt_string("menu_path");
    let retention = args.u64_field("retention").map(|r| r as usize);

    let futs = target_ids.iter().map(|id| {
        let id = id.clone();
        let mgr = &ctx.manager;
        let prog = &ctx.progress;
        let done_ref = &done;
        let label = label.clone();
        let menu_path = menu_path.clone();
        async move {
            if !mgr.registry.has(&id) {
                return serde_json::json!({
                    "router": id,
                    "status": "error",
                    "error": format!("Unknown router '{id}'"),
                });
            }
            match export_full_router_config(
                mgr,
                ExportRouterConfigOptions {
                    router_id: Some(id.clone()),
                    menu_path: menu_path.clone(),
                    compact: Some(true),
                    terse: false,
                    show_sensitive,
                    protocol: proto,
                    max_total_bytes: None,
                },
            )
            .await
            {
                Ok(exported) => {
                    let mut version = None;
                    let mut board = None;
                    if let Ok(res) = mgr
                        .query_menu(QueryMenuOptions {
                            router_id: Some(id.clone()),
                            menu_path: "system/resource".to_string(),
                            proplist: Some("version,board-name".to_string()),
                            protocol: RequestedProtocol::parse_opt(Some(exported.protocol)),
                            ..Default::default()
                        })
                        .await
                    {
                        if let Some(r0) = res.items.first() {
                            version = r0.opt_string("version");
                            board = r0.opt_string("board-name");
                        }
                    }

                    let ss = std::sync::Arc::clone(&mgr.snapshot_store);
                    let input = SaveSnapshotInput {
                        router_id: id.clone(),
                        rsc: exported.rsc,
                        label,
                        menu_path,
                        show_sensitive,
                        router_version: version,
                        board_name: board,
                        retention,
                        truncated: exported.truncated,
                        incomplete: exported.incomplete,
                        menu_errors: exported.menu_errors.clone(),
                    };
                    let save_res = tokio::task::spawn_blocking(move || ss.save_snapshot(input))
                        .await
                        .map_err(|e| AppError::msg(e.to_string()))
                        .and_then(|r| r);
                    let finished = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                    prog.report(
                        finished as f64,
                        Some(total as f64),
                        Some(&format!("Captured {id} ({finished}/{total})")),
                    )
                    .await;

                    match save_res {
                        Ok(meta) => {
                            let mut obj = Map::new();
                            obj.insert("router".to_string(), Value::String(id));
                            obj.insert(
                                "status".to_string(),
                                Value::String(if exported.incomplete {
                                    "warning"
                                } else {
                                    "ok"
                                }.to_string()),
                            );
                            obj.insert(
                                "protocol".to_string(),
                                Value::String(exported.protocol.to_string()),
                            );
                            obj.insert(
                                "truncated_export".to_string(),
                                Value::Bool(exported.truncated),
                            );
                            obj.insert(
                                "incomplete_export".to_string(),
                                Value::Bool(exported.incomplete),
                            );
                            if !exported.menu_errors.is_empty() {
                                obj.insert(
                                    "menu_errors".to_string(),
                                    Value::Array(
                                        exported.menu_errors.into_iter().map(Value::String).collect(),
                                    ),
                                );
                            }
                            if exported.incomplete {
                                obj.insert(
                                    "warning".to_string(),
                                    Value::String("Captured export was truncated or contained '#error exporting' menu failures; inspect menu_errors before relying on this snapshot.".to_string()),
                                );
                            }
                            obj.insert(
                                "snapshot".to_string(),
                                serde_json::to_value(meta).unwrap_or(Value::Null),
                            );
                            Value::Object(obj)
                        }
                        Err(e) => serde_json::json!({
                            "router": id,
                            "status": "error",
                            "error": e.to_string(),
                        }),
                    }
                }
                Err(err) => {
                    let finished = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                    prog.report(
                        finished as f64,
                        Some(total as f64),
                        Some(&format!("Failed {id}")),
                    )
                    .await;
                    serde_json::json!({
                        "router": id,
                        "status": "error",
                        "error": err.to_string(),
                    })
                }
            }
        }
    });

    let results = join_all(futs).await;
    let ok_count = results
        .iter()
        .filter(|r| matches!(r.get("status").and_then(Value::as_str), Some("ok" | "warning")))
        .count();
    let incomplete_count = results
        .iter()
        .filter(|r| r.get("incomplete_export").and_then(Value::as_bool) == Some(true))
        .count();
    let is_fleet = total > 1 || all_routers || tag_filter.is_some();

    let title = if is_fleet {
        let inc_sfx = if incomplete_count > 0 {
            format!(", {incomplete_count} incomplete")
        } else {
            String::new()
        };
        format!("Fleet Config Snapshot Capture ({ok_count}/{total} captured{inc_sfx})")
    } else {
        format!("Captured Config Snapshot: {}", target_ids[0])
    };

    Ok(build_single_result(
        &title,
        if is_fleet { "fleet" } else { &target_ids[0] },
        "gateway",
        serde_json::json!({
            "storage_dir": ctx.manager.snapshot_store.base_dir.to_string_lossy(),
            "total": total,
            "succeeded": ok_count,
            "incomplete": incomplete_count,
            "failed": total - ok_count,
            "usage_guidance": "Use .rsc snapshots for diffing and cross-version audits; use encrypted .backup files (mikrotik_manage_files_and_backups action='save_backup') for full disaster recovery onto the same hardware and RouterOS version.",
            "results": if is_fleet { Value::Array(results) } else { results.into_iter().next().unwrap_or(Value::Null) },
        }),
        fmt,
        None,
    ))
}
