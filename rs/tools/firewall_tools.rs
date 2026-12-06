use crate::clients::RunCommandOptions;
use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, execute_crud_action, extract_filter_map, resolve_limit_offset,
    resolve_proplist_param, resolve_protocol_param, resolve_router_param, run_tool_safely,
    CallToolResult, CrudActionInput, ResponseFormat, ToolExecContext,
};
use serde_json::{Map, Value};

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_manage_firewall" {
        return None;
    }
    Some(run_tool_safely(|| handle(args, ctx)).await)
}

async fn handle(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let family = args.opt_str("family").unwrap_or("ip");
    let table = args.str_field("table");
    let action = args.str_field("action");
    let proto = resolve_protocol_param(args);
    let router_id = resolve_router_param(args);

    let menu_path = if table == "connection-tracking" {
        format!("{family}/firewall/connection/tracking")
    } else {
        format!("{family}/firewall/{table}")
    };
    let singleton = table == "connection-tracking";

    if action == "move" {
        let id = args
            .opt_str("id")
            .ok_or_else(|| AppError::msg("'id' is required for action='move'."))?;
        let mut move_params = Map::new();
        move_params.insert("numbers".to_string(), Value::String(id.to_string()));
        if let Some(dest) = args.opt_str("destination") {
            move_params.insert("destination".to_string(), Value::String(dest.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: format!("{menu_path}/move"),
                params: Some(move_params),
                protocol: proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Moved /{menu_path} ({id})"),
            &res.router_id,
            res.protocol,
            res.data,
            fmt,
            None,
        ));
    }

    if action == "reset_counters" {
        let mut p = Map::new();
        if let Some(id) = args.opt_str("id") {
            p.insert("numbers".to_string(), Value::String(id.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: format!("{menu_path}/reset-counters"),
                params: Some(p),
                protocol: proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Reset Counters /{menu_path}"),
            &res.router_id,
            res.protocol,
            res.data,
            fmt,
            None,
        ));
    }

    let (limit, offset) = resolve_limit_offset(args, 50);
    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: menu_path.clone(),
            title_prefix: format!("Firewall /{menu_path}"),
            action: action.to_string(),
            singleton,
            id: args.opt_string("id"),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_string("order_by"),
            extra_print_args: None,
            protocol: proto,
            limit,
            offset,
            response_format: fmt,
        },
    )
    .await
}
