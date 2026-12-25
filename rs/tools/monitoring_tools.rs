use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, resolve_limit_offset, resolve_router_param,
    run_tool_safely, CallToolResult, PaginatedInput, ResponseFormat, ToolExecContext,
};
use serde_json::{Map, Value};

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_fleet_incidents" {
        return None;
    }
    Some(run_tool_safely(|| handle(args, ctx)).await)
}

async fn handle(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let action = args.opt_str("action").unwrap_or("list");

    match action {
        "status" => Ok(build_single_result(
            "Fleet Watcher Status",
            "fleet",
            "gateway",
            ctx.manager.fleet_watcher.get_status(),
            fmt,
            None,
        )),
        "list" => {
            let router_filter = resolve_router_param(args);
            let severity = args.opt_str("severity");
            let category = args.opt_str("category");
            let source = args.opt_str("source");
            let inc_status = args.opt_str("incident_status").unwrap_or("open");
            let (limit, offset) = resolve_limit_offset(args, 50);

            let items = ctx.manager.fleet_watcher.list_incidents(
                router_filter.as_deref(),
                severity,
                category,
                source,
                Some(inc_status),
            );
            let item_maps: Vec<RosMap> = items
                .into_iter()
                .filter_map(|c| serde_json::to_value(c).ok().and_then(|v| v.as_object().cloned()))
                .collect();

            Ok(build_paginated_result(PaginatedInput {
                title: &format!("Fleet Incidents ({inc_status})"),
                router: router_filter.as_deref().unwrap_or("fleet"),
                protocol: "rest",
                menu: "gateway/incidents",
                all_items: item_maps,
                limit,
                offset,
                response_format: fmt,
                max_bytes: None,
            }))
        }
        "check_now" => {
            let routers = args.str_vec("routers");
            let target_opt = (!routers.is_empty()).then_some(routers);
            let summary = ctx.manager.fleet_watcher.run_check_now(target_opt).await?;
            let open_inc = ctx
                .manager
                .fleet_watcher
                .list_incidents(None, None, None, None, Some("open"));
            let mut data = serde_json::to_value(&summary)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_else(Map::new);
            data.insert(
                "open_incidents".to_string(),
                serde_json::to_value(open_inc).unwrap_or(Value::Array(Vec::new())),
            );
            Ok(build_single_result(
                &format!(
                    "Fleet Health Sweep ({} router(s), {} open incident(s))",
                    summary.routers_checked, summary.open_incidents_count
                ),
                "fleet",
                "gateway",
                Value::Object(data),
                fmt,
                None,
            ))
        }
        "acknowledge" | "resolve" => {
            let inc_id = args
                .opt_str("incident_id")
                .ok_or_else(|| AppError::msg(format!("'incident_id' is required for action='{action}'.")))?;
            let next_st = if action == "acknowledge" {
                "acknowledged"
            } else {
                "resolved"
            };
            let updated = ctx
                .manager
                .fleet_watcher
                .update_incident_status(inc_id, next_st)?;
            let router = updated.router.clone();
            let val = serde_json::to_value(updated).unwrap_or(Value::Null);
            Ok(build_single_result(
                &format!("Incident {inc_id} -> {next_st}"),
                &router,
                "gateway",
                val,
                fmt,
                None,
            ))
        }
        "clear" => {
            let only_res = args.bool_or("only_resolved", true);
            let watcher = ctx.manager.fleet_watcher.clone();
            let removed = tokio::task::spawn_blocking(move || watcher.clear_incidents(only_res))
                .await.map_err(|e| AppError::msg(e.to_string()))??;
            Ok(build_single_result(
                &format!("Cleared {removed} Incident(s)"),
                "fleet",
                "gateway",
                serde_json::json!({
                    "removed": removed,
                    "only_resolved": only_res,
                }),
                fmt,
                None,
            ))
        }
        "configure" => {
            let enabled = args.get("enabled").and_then(Value::as_bool);
            let interval_sec = args.u64_field("interval_sec");
            let webhook_url = args.get("webhook_url").map(|v| match v {
                Value::Null => None,
                Value::String(s) => Some(s.clone()),
                _ => None,
            });
            let webhook_secret = args.get("webhook_secret").map(|v| match v {
                Value::Null => None,
                Value::String(s) => Some(s.clone()),
                _ => None,
            });
            ctx.manager.fleet_watcher.configure(
                enabled,
                interval_sec,
                webhook_url,
                webhook_secret,
            )?;
            Ok(build_single_result(
                "Fleet Watcher Configured",
                "fleet",
                "gateway",
                ctx.manager.fleet_watcher.get_status(),
                fmt,
                None,
            ))
        }
        other => Err(AppError::validation(format!("Unknown incidents action '{other}'"))),
    }
}
