use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterAccountRole, RunCommandOptions};
use crate::errors::AppError;
use crate::logging::{escape_posix_regex, parse_router_disk_log_lines, MCP_AUDIT_ACTION_NAME};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, build_url_path_with_id, execute_crud_action,
    find_router_file_meta, read_router_file_chunk, resolve_limit_offset, resolve_proplist_param,
    resolve_protocol_param, resolve_router_param, run_tool_safely, tool_error_result,
    tool_text_result, CallToolResult, CrudActionInput, PaginatedInput, ResponseFormat,
    ToolExecContext, MAX_RESPONSE_BYTES,
};
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

fn has_unsafe_path_chars(name: &str) -> bool {
    name.contains("..") || name.contains('\0')
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_system_info" => Some(run_tool_safely(|| handle_system_info(args, ctx)).await),
        "mikrotik_get_logs" => Some(run_tool_safely(|| handle_get_logs(args, ctx)).await),
        "mikrotik_manage_services_and_users" => {
            Some(run_tool_safely(|| handle_services_and_users(args, ctx)).await)
        }
        "mikrotik_manage_files_and_backups" => {
            Some(run_tool_safely(|| handle_files_and_backups(args, ctx)).await)
        }
        _ => None,
    }
}

async fn handle_system_info(args: &RosMap, ctx: &ToolExecContext) -> crate::errors::AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let resp_fmt = ResponseFormat::from_args(args);

    let sections: Vec<String> = match args.arr_field("sections") {
        Some(arr) if !arr.is_empty() => arr.iter().filter_map(|v| v.as_str().map(ToString::to_string)).collect(),
        Some(_) => Vec::new(),
        None => vec![
            "resource".to_string(),
            "identity".to_string(),
            "routerboard".to_string(),
            "clock".to_string(),
            "health".to_string(),
        ],
    };

    let futs = sections.into_iter().map(|sec| {
        let mgr = ctx.manager.clone();
        let pid = profile.id.clone();
        async move {
            let menu = match sec.as_str() {
                "resource" => "system/resource",
                "identity" => "system/identity",
                "routerboard" => "system/routerboard",
                "license" => "system/license",
                "clock" => "system/clock",
                "health" => "system/health",
                "packages" => "system/package",
                "updates" => "system/package/update",
                "ntp" => "system/ntp/client",
                "device_mode" => "system/device-mode",
                other => {
                    let reason = format!("Unknown system section '{other}'");
                    return (
                        sec,
                        serde_json::json!({
                            "unavailable": true,
                            "reason": reason,
                        }),
                    );
                }
            };

            let res = mgr
                .query_menu(QueryMenuOptions {
                    router_id: Some(pid),
                    menu_path: menu.to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await;

            match res {
                Ok(q) => {
                    let v = if sec == "health" || sec == "packages" {
                        Value::Array(q.items.into_iter().map(Value::Object).collect())
                    } else if let Some(first) = q.items.into_iter().next() {
                        Value::Object(first)
                    } else {
                        Value::Array(Vec::new())
                    };
                    (sec, v)
                }
                Err(e) => (
                    sec,
                    serde_json::json!({
                        "unavailable": true,
                        "reason": e.raw_message(),
                    }),
                ),
            }
        }
    });

    let mut out = Map::new();
    for (sec, val) in join_all(futs).await {
        out.insert(sec, val);
    }

    Ok(build_single_result(
        &format!("System Info: {}", profile.id),
        &profile.id,
        proto_str,
        Value::Object(out),
        resp_fmt,
        None,
    ))
}

async fn handle_get_logs(args: &RosMap, ctx: &ToolExecContext) -> crate::errors::AppResult<CallToolResult> {
    let source = args.opt_str("source").unwrap_or("router_log");
    let mcp_only = args.bool_field("mcp_only");
    let topics_contains = args.opt_str("topics_contains");
    let message_contains = args.opt_str("message_contains");
    let tail = args.bool_or("tail", true);
    let proplist = resolve_proplist_param(args);
    let order_by = args.opt_str("order_by").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    if source == "gateway_audit" {
        let target_router = resolve_router_param(args)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let entries = ctx.manager.audit_logger.query(
            target_router.as_deref(),
            mcp_only,
            None,
            message_contains,
            tail,
        );
        let items: Vec<RosMap> = entries
            .into_iter()
            .filter_map(|e| serde_json::to_value(e).ok().and_then(|v| v.as_object().cloned()))
            .collect();
        return Ok(build_paginated_result(PaginatedInput {
            title: "MCP Gateway Audit Log",
            router: target_router.as_deref().unwrap_or("all"),
            protocol: "rest",
            menu: "gateway/audit",
            all_items: items,
            limit,
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    if source == "mcp_disk_log" {
        let profile = ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));

        let mut filter = BTreeMap::new();
        filter.insert("name".to_string(), MCP_AUDIT_ACTION_NAME.to_string());
        let actions_res = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "system/logging/action".to_string(),
                proplist: Some(".id,name,disk-file-name".to_string()),
                filter_params: Some(filter),
                protocol: proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;

        let disk_prefix = actions_res
            .items
            .first()
            .and_then(|m| m.opt_string("disk-file-name"))
            .unwrap_or_else(|| "mcpaudit".to_string());
        let log_file_name = format!("{disk_prefix}.0.txt");
        let found = find_router_file_meta(&ctx.manager, Some(&profile.id), &log_file_name, proto).await?;

        let Some(meta) = found.meta else {
            let title = format!("Dedicated MCP Disk Log ({log_file_name})");
            return Ok(build_paginated_result(PaginatedInput {
                title: &title,
                router: &profile.id,
                protocol: proto_str,
                menu: &log_file_name,
                all_items: Vec::new(),
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }));
        };

        let file_size = meta.u64_field("size").unwrap_or(0) as usize;
        let tail_window = 20_480_usize;
        let start_offset = file_size.saturating_sub(tail_window);

        let chunk = read_router_file_chunk(
            &ctx.manager,
            Some(&profile.id),
            &found.resolved_name,
            start_offset,
            tail_window,
            proto,
        )
        .await?;

        let mut text = chunk.data.as_str();
        if start_offset > 0 {
            if let Some(nl) = text.find('\n') {
                text = &text[nl + 1..];
            }
        }

        let mut parsed = parse_router_disk_log_lines(text);
        if let Some(needle) = topics_contains {
            let lower = needle.to_ascii_lowercase();
            parsed.retain(|row| row.topics.to_ascii_lowercase().contains(&lower));
        }
        if let Some(needle) = message_contains {
            let lower = needle.to_ascii_lowercase();
            parsed.retain(|row| row.message.to_ascii_lowercase().contains(&lower));
        }
        if tail {
            parsed.reverse();
        }

        let items: Vec<RosMap> = parsed
            .into_iter()
            .filter_map(|r| serde_json::to_value(r).ok().and_then(|v| v.as_object().cloned()))
            .collect();

        let title = format!("Dedicated MCP Disk Log ({})", found.resolved_name);
        return Ok(build_paginated_result(PaginatedInput {
            title: &title,
            router: &profile.id,
            protocol: proto_str,
            menu: &found.resolved_name,
            all_items: items,
            limit,
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let res = ctx
        .manager
        .query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "log".to_string(),
            proplist,
            order_by: order_by.clone(),
            protocol: req_proto,
            read_only: Some(true),
            ..Default::default()
        })
        .await?;

    let mut items = res.items;
    if mcp_only {
        let user_pattern = format!(
            r"(?i)by [a-z-]+:{}(?:@|/| |$)",
            escape_posix_regex(&profile.username)
        );
        let user_rx = Regex::new(&user_pattern).ok();
        items.retain(|item| {
            let topics = item.str_field("topics").to_ascii_lowercase();
            if topics.contains("account") {
                return false;
            }
            let msg = item.str_field("message");
            msg.contains("[MCP]") || user_rx.as_ref().is_some_and(|rx| rx.is_match(msg))
        });
    }
    if let Some(needle) = topics_contains {
        let lower = needle.to_ascii_lowercase();
        items.retain(|item| item.str_field("topics").to_ascii_lowercase().contains(&lower));
    }
    if let Some(needle) = message_contains {
        let lower = needle.to_ascii_lowercase();
        items.retain(|item| item.str_field("message").to_ascii_lowercase().contains(&lower));
    }
    if tail && order_by.is_none() {
        items.reverse();
    }

    Ok(build_paginated_result(PaginatedInput {
        title: "RouterOS System Logs",
        router: &res.router_id,
        protocol: res.protocol,
        menu: "log",
        all_items: items,
        limit,
        offset,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_services_and_users(args: &RosMap, ctx: &ToolExecContext) -> crate::errors::AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args.opt_str("action").unwrap_or("list").to_string();
    let id = args.opt_str("id").map(ToString::to_string);
    let params = args.obj_field("params").cloned();
    let proplist = resolve_proplist_param(args);
    let order_by = args.opt_str("order_by").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let (menu_path, singleton) = match target {
        "service" => ("ip/service", false),
        "webserver" => ("ip/service/webserver", true),
        "user" => ("user", false),
        "user_group" => ("user/group", false),
        "user_active" => ("user/active", false),
        "certificate" => ("certificate", false),
        "identity" => ("system/identity", true),
        "clock" => ("system/clock", true),
        "ntp_client" => ("system/ntp/client", true),
        other => return Err(AppError::validation(format!("Unknown target '{other}'"))),
    };

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Manage {target}"),
            action,
            singleton,
            id,
            params,
            filter_params: None,
            rest_query: None,
            api_queries: None,
            proplist,
            order_by,
            extra_print_args: None,
            protocol: req_proto,
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn resolve_item_id_by_name(
    ctx: &ToolExecContext,
    router_id: &str,
    menu_path: &str,
    name_or_id: &str,
    proto: RequestedProtocol,
) -> crate::errors::AppResult<String> {
    if name_or_id.starts_with('*') {
        return Ok(name_or_id.to_string());
    }
    let mut filter = BTreeMap::new();
    filter.insert("name".to_string(), name_or_id.to_string());
    let found = ctx
        .manager
        .query_menu(QueryMenuOptions {
            router_id: Some(router_id.to_string()),
            menu_path: menu_path.to_string(),
            proplist: Some(".id,name".to_string()),
            filter_params: Some(filter),
            protocol: proto,
            read_only: Some(true),
            ..Default::default()
        })
        .await?;
    Ok(found
        .items
        .first()
        .and_then(|m| m.opt_string(".id"))
        .unwrap_or_else(|| name_or_id.to_string()))
}

async fn handle_files_and_backups(args: &RosMap, ctx: &ToolExecContext) -> crate::errors::AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let item_name = args.opt_str("name");
    let contents = args.get("contents").and_then(|v| v.as_str());
    let password = args.opt_str("password");
    let allow_unencrypted = args.bool_field("allow_unencrypted");
    let offset_bytes = args.u64_field("offset_bytes").unwrap_or(0) as usize;
    let chunk_size = args.u64_field("chunk_size").unwrap_or(20480).clamp(256, 24576) as usize;
    let params = args.obj_field("params").cloned();
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    match action {
        "list_files" => {
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "file".to_string(),
                    proplist: Some(".id,name,type,size,creation-time".to_string()),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            Ok(build_paginated_result(PaginatedInput {
                title: "Router Files",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "file",
                all_items: res.items,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "read_file" => {
            let fname = item_name.ok_or_else(|| AppError::msg("'name' is required for read_file."))?;
            if has_unsafe_path_chars(fname) {
                return Err(AppError::msg(format!("Invalid file name '{fname}'.")));
            }
            let chunk = read_router_file_chunk(
                &ctx.manager,
                Some(&profile.id),
                fname,
                offset_bytes,
                chunk_size,
                proto,
            )
            .await?;

            let rendered = match resp_fmt {
                ResponseFormat::Json => serde_json::to_string_pretty(&chunk).unwrap_or_default(),
                ResponseFormat::Markdown => {
                    let mut lines = vec![
                        format!("# File Read: `{fname}`"),
                        format!(
                            "- **Router**: `{}` | **Protocol**: `{}`",
                            chunk.router_id, chunk.protocol
                        ),
                        format!(
                            "- **Bytes**: {} at offset {}{}",
                            chunk.bytes_read,
                            chunk.offset,
                            chunk
                                .file_size
                                .map(|s| format!(" / {s}"))
                                .unwrap_or_default()
                        ),
                    ];
                    if chunk.has_more {
                        if let Some(next) = chunk.next_offset {
                            lines.push(format!("- **Next offset**: `{next}`"));
                        }
                    }
                    lines.push(String::new());
                    lines.push("```".to_string());
                    lines.push(chunk.data.clone());
                    lines.push("```".to_string());
                    lines.join("\n")
                }
            };

            if rendered.len() > MAX_RESPONSE_BYTES {
                return Ok(tool_error_result(format!(
                    "Error: File read output ({} bytes) exceeds the {MAX_RESPONSE_BYTES}-byte limit. Retry with a smaller 'chunk_size'.",
                    rendered.len()
                )));
            }
            Ok(tool_text_result(rendered, None))
        }
        "write_file" => {
            let fname = item_name.ok_or_else(|| AppError::msg("'name' is required for write_file."))?;
            if has_unsafe_path_chars(fname) {
                return Err(AppError::msg(format!("Invalid file name '{fname}'.")));
            }
            let existing = find_router_file_meta(&ctx.manager, Some(&profile.id), fname, proto).await?;
            let file_content = contents.unwrap_or("");
            let data = if let Some(file_id) = existing.meta.as_ref().and_then(|m| m.opt_string(".id")) {
                if proto_str == "rest" {
                    let (_, client) = ctx
                        .manager
                        .get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
                    let mut patch = Map::new();
                    patch.insert("contents".to_string(), Value::String(file_content.to_string()));
                    client
                        .patch(&build_url_path_with_id("file", &file_id)?, patch)
                        .await?
                } else {
                    let mut cmd_p = Map::new();
                    cmd_p.insert("numbers".to_string(), Value::String(file_id));
                    cmd_p.insert("contents".to_string(), Value::String(file_content.to_string()));
                    ctx.manager
                        .run_command(RunCommandOptions {
                            router_id: Some(profile.id.clone()),
                            command_path: "file/set".to_string(),
                            params: Some(cmd_p),
                            protocol: RequestedProtocol::Api,
                            ..Default::default()
                        })
                        .await?
                        .data
                }
            } else {
                let mut cmd_p = Map::new();
                cmd_p.insert("name".to_string(), Value::String(fname.to_string()));
                cmd_p.insert("contents".to_string(), Value::String(file_content.to_string()));
                ctx.manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: "file/add".to_string(),
                        params: Some(cmd_p),
                        protocol: proto,
                        ..Default::default()
                    })
                    .await?
                    .data
            };
            let out_data = if data.is_null() {
                serde_json::json!({ "ok": true, "name": fname })
            } else {
                data
            };
            Ok(build_single_result(
                &format!("Wrote File '{fname}'"),
                &profile.id,
                proto_str,
                out_data,
                resp_fmt,
                None,
            ))
        }
        "delete_file" => {
            let fname = item_name.ok_or_else(|| AppError::msg("'name' is required for delete_file."))?;
            if has_unsafe_path_chars(fname) {
                return Err(AppError::msg(format!("Invalid file name '{fname}'.")));
            }
            let existing = find_router_file_meta(&ctx.manager, Some(&profile.id), fname, proto).await?;
            let existing_id = existing.meta.as_ref().and_then(|m| m.opt_string(".id"));
            let data = if proto_str == "rest" {
                if let Some(ref tid) = existing_id {
                    let (_, client) = ctx
                        .manager
                        .get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
                    client.delete(&build_url_path_with_id("file", tid)?).await?
                } else {
                    let mut cmd_p = Map::new();
                    cmd_p.insert("numbers".to_string(), Value::String(fname.to_string()));
                    ctx.manager
                        .run_command(RunCommandOptions {
                            router_id: Some(profile.id.clone()),
                            command_path: "file/remove".to_string(),
                            params: Some(cmd_p),
                            protocol: proto,
                            ..Default::default()
                        })
                        .await?
                        .data
                }
            } else {
                let target_id = existing_id.unwrap_or_else(|| fname.to_string());
                let mut cmd_p = Map::new();
                cmd_p.insert("numbers".to_string(), Value::String(target_id));
                ctx.manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: "file/remove".to_string(),
                        params: Some(cmd_p),
                        protocol: proto,
                        ..Default::default()
                    })
                    .await?
                    .data
            };
            let out_data = if data.is_null() {
                serde_json::json!({ "removed": true, "name": fname })
            } else {
                data
            };
            Ok(build_single_result(
                &format!("Deleted File '{fname}'"),
                &profile.id,
                proto_str,
                out_data,
                resp_fmt,
                None,
            ))
        }
        "save_backup" => {
            let mut backup_params = params.unwrap_or_default();
            if let Some(n) = item_name {
                backup_params.insert("name".to_string(), Value::String(n.to_string()));
            }
            if let Some(p) = password {
                if !backup_params.contains_key("password") {
                    backup_params.insert("password".to_string(), Value::String(p.to_string()));
                }
            }
            let dont_enc_val = backup_params.get("dont-encrypt");
            let explicit_no_encrypt = allow_unencrypted
                || matches!(dont_enc_val, Some(Value::Bool(true)))
                || matches!(dont_enc_val, Some(Value::String(s)) if s.is_empty() || s.eq_ignore_ascii_case("yes"));
            let has_password = backup_params
                .get("password")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());

            if !has_password && !explicit_no_encrypt {
                return Err(AppError::msg(
                    "Refusing to create an unencrypted .backup without a password. Provide 'password' (recommended: stores binary router state with encrypted secrets/certs for same-device & same-version restore) or explicitly set allow_unencrypted=true / params['dont-encrypt']='yes'.",
                ));
            }
            if !has_password && explicit_no_encrypt && !backup_params.contains_key("dont-encrypt") {
                backup_params.insert("dont-encrypt".to_string(), Value::String("yes".to_string()));
            }

            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "system/backup/save".to_string(),
                    params: Some(backup_params),
                    protocol: proto,
                    ..Default::default()
                })
                .await?;

            let mut out = Map::new();
            out.insert("encrypted".to_string(), Value::Bool(has_password));
            if !has_password {
                out.insert(
                    "warning".to_string(),
                    Value::String(
                        "Backup saved WITHOUT encryption (dont-encrypt=yes); contains plaintext secrets/certificates."
                            .to_string(),
                    ),
                );
            }
            out.insert(
                "restore_note".to_string(),
                Value::String(
                    "Binary .backup files are intended strictly for disaster recovery on the SAME RouterBOARD/CHR model and RouterOS version. For cross-version migration or configuration comparison, use .rsc exports (mikrotik_export_config / mikrotik_config_snapshots)."
                        .to_string(),
                ),
            );
            out.insert("response".to_string(), res.data);

            Ok(build_single_result(
                if has_password {
                    "Saved Encrypted System Backup"
                } else {
                    "Saved Unencrypted System Backup"
                },
                &res.router_id,
                res.protocol,
                Value::Object(out),
                resp_fmt,
                None,
            ))
        }
        "list_scripts" => {
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "system/script".to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            Ok(build_paginated_result(PaginatedInput {
                title: "System Scripts",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "system/script",
                all_items: res.items,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "upsert_script" => {
            let sname = item_name.ok_or_else(|| AppError::msg("'name' is required for upsert_script."))?;
            let mut filter = BTreeMap::new();
            filter.insert("name".to_string(), sname.to_string());
            let existing = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "system/script".to_string(),
                    proplist: Some(".id,name".to_string()),
                    filter_params: Some(filter),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let mut payload = params.unwrap_or_default();
            payload.insert("name".to_string(), Value::String(sname.to_string()));
            if let Some(c) = contents {
                payload.insert("source".to_string(), Value::String(c.to_string()));
            }
            let existing_id = existing.items.first().and_then(|m| m.opt_string(".id"));
            let crud_action = if existing_id.is_some() { "set" } else { "add" };
            execute_crud_action(
                &ctx.manager,
                CrudActionInput {
                    router_id: Some(profile.id),
                    menu_path: "system/script".to_string(),
                    title_prefix: format!("Script '{sname}'"),
                    action: crud_action.to_string(),
                    singleton: false,
                    id: existing_id,
                    params: Some(payload),
                    filter_params: None,
                    rest_query: None,
                    api_queries: None,
                    proplist: None,
                    order_by: None,
                    extra_print_args: None,
                    protocol: proto,
                    limit,
                    offset,
                    response_format: resp_fmt,
                },
            )
            .await
        }
        "remove_script" => {
            let sname = item_name.ok_or_else(|| AppError::msg("'name' is required for remove_script."))?;
            let target_id =
                resolve_item_id_by_name(ctx, &profile.id, "system/script", sname, proto).await?;
            execute_crud_action(
                &ctx.manager,
                CrudActionInput {
                    router_id: Some(profile.id),
                    menu_path: "system/script".to_string(),
                    title_prefix: format!("Script '{sname}'"),
                    action: "remove".to_string(),
                    singleton: false,
                    id: Some(target_id),
                    params: None,
                    filter_params: None,
                    rest_query: None,
                    api_queries: None,
                    proplist: None,
                    order_by: None,
                    extra_print_args: None,
                    protocol: proto,
                    limit,
                    offset,
                    response_format: resp_fmt,
                },
            )
            .await
        }
        "list_scheduler" => {
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "system/scheduler".to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            Ok(build_paginated_result(PaginatedInput {
                title: "System Scheduler Jobs",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "system/scheduler",
                all_items: res.items,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "upsert_scheduler" => {
            let sname = item_name.ok_or_else(|| AppError::msg("'name' is required for upsert_scheduler."))?;
            let mut filter = BTreeMap::new();
            filter.insert("name".to_string(), sname.to_string());
            let existing = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "system/scheduler".to_string(),
                    proplist: Some(".id,name".to_string()),
                    filter_params: Some(filter),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let mut payload = params.unwrap_or_default();
            payload.insert("name".to_string(), Value::String(sname.to_string()));
            if let Some(c) = contents {
                payload.insert("on-event".to_string(), Value::String(c.to_string()));
            }
            let existing_id = existing.items.first().and_then(|m| m.opt_string(".id"));
            let crud_action = if existing_id.is_some() { "set" } else { "add" };
            execute_crud_action(
                &ctx.manager,
                CrudActionInput {
                    router_id: Some(profile.id),
                    menu_path: "system/scheduler".to_string(),
                    title_prefix: format!("Scheduler '{sname}'"),
                    action: crud_action.to_string(),
                    singleton: false,
                    id: existing_id,
                    params: Some(payload),
                    filter_params: None,
                    rest_query: None,
                    api_queries: None,
                    proplist: None,
                    order_by: None,
                    extra_print_args: None,
                    protocol: proto,
                    limit,
                    offset,
                    response_format: resp_fmt,
                },
            )
            .await
        }
        "remove_scheduler" => {
            let sname = item_name.ok_or_else(|| AppError::msg("'name' is required for remove_scheduler."))?;
            let target_id =
                resolve_item_id_by_name(ctx, &profile.id, "system/scheduler", sname, proto).await?;
            execute_crud_action(
                &ctx.manager,
                CrudActionInput {
                    router_id: Some(profile.id),
                    menu_path: "system/scheduler".to_string(),
                    title_prefix: format!("Scheduler '{sname}'"),
                    action: "remove".to_string(),
                    singleton: false,
                    id: Some(target_id),
                    params: None,
                    filter_params: None,
                    rest_query: None,
                    api_queries: None,
                    proplist: None,
                    order_by: None,
                    extra_print_args: None,
                    protocol: proto,
                    limit,
                    offset,
                    response_format: resp_fmt,
                },
            )
            .await
        }
        "check_updates" => {
            let mut p = Map::new();
            p.insert("once".to_string(), Value::String(String::new()));
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "system/package/update/check-for-updates".to_string(),
                    params: Some(p),
                    protocol: proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                "RouterOS Package Update Check",
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "reboot" | "shutdown" => {
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: format!("system/{action}"),
                    params: Some(Map::new()),
                    protocol: proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("System {action}"),
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        other => Err(AppError::validation(format!("Unsupported action '{other}'"))),
    }
}
