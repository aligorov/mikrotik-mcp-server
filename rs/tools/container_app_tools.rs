use crate::clients::RunCommandOptions;
use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, execute_crud_action, resolve_limit_offset, resolve_proplist_param,
    resolve_protocol_param, resolve_router_param, run_tool_safely, CallToolResult, CrudActionInput,
    ResponseFormat, ToolExecContext,
};
use serde_json::{Map, Value};

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_manage_containers_and_apps" {
        return None;
    }
    Some(run_tool_safely(|| handle(args, ctx)).await)
}

async fn handle(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let target = args.str_field("target");
    let action = args.opt_str("action").unwrap_or("list");
    let proto = resolve_protocol_param(args);
    let router_id = resolve_router_param(args);

    let (menu, singleton) = match target {
        "app" => ("app", false),
        "app_settings" => ("app/settings", true),
        "container" => ("container", false),
        "container_config" => ("container/config", true),
        "container_envs" => ("container/envs", false),
        "container_mounts" => ("container/mounts", false),
        "disk" => ("disk", false),
        other => return Err(AppError::validation(format!("Unknown target '{other}'"))),
    };

    if matches!(action, "start" | "stop" | "update" | "cleanup") {
        if matches!(action, "start" | "stop") && target != "container" {
            return Err(AppError::msg(format!(
                "action='{action}' is only supported for target='container'."
            )));
        }
        if matches!(action, "update" | "cleanup") && target != "app" {
            return Err(AppError::msg(format!(
                "action='{action}' is only supported for target='app'."
            )));
        }
        let id = args
            .opt_str("id")
            .ok_or_else(|| AppError::msg(format!("'id' is required for action='{action}'.")))?;
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(id.to_string()));
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: format!("{menu}/{action}"),
                params: Some(p),
                protocol: proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("{} /{menu} ({id})", action.to_ascii_uppercase()),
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
            menu_path: menu.to_string(),
            title_prefix: format!("Containers/Apps ({target})"),
            action: action.to_string(),
            singleton,
            id: args.opt_string("id"),
            params: args.obj_field("params").cloned(),
            filter_params: None,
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
