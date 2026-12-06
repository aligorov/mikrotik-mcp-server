use crate::clients::RunCommandOptions;
use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, execute_crud_action, extract_filter_map, resolve_limit_offset,
    resolve_proplist_param, resolve_protocol_param, resolve_router_param, run_tool_safely,
    CallToolResult, CrudActionInput, ResponseFormat, ToolExecContext,
};
use serde_json::Map;

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_manage_wireguard" => Some(run_tool_safely(|| manage_wireguard(args, ctx)).await),
        "mikrotik_manage_wifi" => Some(run_tool_safely(|| manage_wifi(args, ctx)).await),
        "mikrotik_manage_ppp_ipsec" => Some(run_tool_safely(|| manage_ppp_ipsec(args, ctx)).await),
        "mikrotik_manage_cloud_and_zerotier" => {
            Some(run_tool_safely(|| manage_cloud_zerotier(args, ctx)).await)
        }
        _ => None,
    }
}

async fn manage_wireguard(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args.str_field("target");
    let menu_path = if target == "interface" {
        "interface/wireguard"
    } else {
        "interface/wireguard/peers"
    };
    let (limit, offset) = resolve_limit_offset(args, 50);
    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("WireGuard ({target})"),
            action: args.str_field("action").to_string(),
            singleton: false,
            id: args.opt_string("id"),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_string("order_by"),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: ResponseFormat::from_args(args),
        },
    )
    .await
}

async fn manage_wifi(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let driver = args.opt_str("driver").unwrap_or("wifi");
    let submenu = args.opt_str("submenu").unwrap_or("root");
    let base = if driver == "wifi" {
        "interface/wifi"
    } else {
        "interface/wireless"
    };
    let menu_path = if submenu == "root" {
        base.to_string()
    } else {
        format!("{base}/{submenu}")
    };
    let singleton = driver == "wifi" && submenu == "capsman";
    let (limit, offset) = resolve_limit_offset(args, 50);

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.clone(),
            title_prefix: format!("Wi-Fi /{menu_path}"),
            action: args.str_field("action").to_string(),
            singleton,
            id: args.opt_string("id"),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_string("order_by"),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: ResponseFormat::from_args(args),
        },
    )
    .await
}

async fn manage_ppp_ipsec(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args.str_field("target");
    let (menu, singleton) = match target {
        "ppp_secret" => ("ppp/secret", false),
        "ppp_profile" => ("ppp/profile", false),
        "ppp_active" => ("ppp/active", false),
        "l2tp_server" => ("interface/l2tp-server/server", true),
        "ovpn_server" => ("interface/ovpn-server/server", true),
        "sstp_server" => ("interface/sstp-server/server", true),
        "ipsec_peer" => ("ip/ipsec/peer", false),
        "ipsec_identity" => ("ip/ipsec/identity", false),
        "ipsec_policy" => ("ip/ipsec/policy", false),
        "ipsec_active_peers" => ("ip/ipsec/active-peers", false),
        "ipsec_profile" => ("ip/ipsec/profile", false),
        "ipsec_proposal" => ("ip/ipsec/proposal", false),
        other => return Err(AppError::validation(format!("Unknown PPP/IPsec target '{other}'"))),
    };
    let (limit, offset) = resolve_limit_offset(args, 50);
    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu.to_string(),
            title_prefix: format!("VPN ({target})"),
            action: args.str_field("action").to_string(),
            singleton,
            id: args.opt_string("id"),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_string("order_by"),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: ResponseFormat::from_args(args),
        },
    )
    .await
}

async fn manage_cloud_zerotier(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let target = args.str_field("target");
    let action = args.opt_str("action").unwrap_or("list");
    let proto = resolve_protocol_param(args);
    let router_id = resolve_router_param(args);

    if action == "force_update" {
        if target != "cloud" {
            return Err(AppError::msg(
                "action='force_update' is only supported for target='cloud'.",
            ));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "ip/cloud/force-update".to_string(),
                params: Some(Map::new()),
                protocol: proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            "IP Cloud Force Update",
            &res.router_id,
            res.protocol,
            res.data,
            fmt,
            None,
        ));
    }

    let (menu, singleton) = match target {
        "cloud" => ("ip/cloud", true),
        "bth_users" => ("ip/cloud/back-to-home-users", false),
        "zerotier" => ("zerotier", false),
        "zerotier_interface" => ("zerotier/interface", false),
        "zerotier_controller" => ("zerotier/controller", false),
        "zerotier_controller_member" => ("zerotier/controller/member", false),
        other => return Err(AppError::validation(format!("Unknown cloud/ZeroTier target '{other}'"))),
    };

    let (limit, offset) = resolve_limit_offset(args, 50);
    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: menu.to_string(),
            title_prefix: format!("Cloud/ZeroTier ({target})"),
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
