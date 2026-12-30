use crate::clients::binary_client::ApiStreamOptions;
use crate::clients::{QueryMenuOptions, RequestedProtocol, RunCommandOptions};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{val_to_str, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, resolve_limit_offset, resolve_protocol_param,
    resolve_router_param, run_tool_safely, CallToolResult, PaginatedInput, ResponseFormat,
    ToolExecContext,
};
use futures_util::future::join_all;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

static SAFE_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]+$").expect("safe host re"));
static SAFE_DNS_SERVER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9.:_-]+$").expect("safe dns srv re"));

fn value_to_rows(val: Value) -> Vec<RosMap> {
    match val {
        Value::Array(arr) => arr.into_iter().filter_map(|v| v.as_object().cloned()).collect(),
        Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    }
}

fn strip_port(addr: &str) -> &str {
    if addr.is_empty() {
        return "unknown";
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            return &rest[..close];
        }
        return addr;
    }
    let mut parts = addr.split(':');
    let first = parts.next().unwrap_or(addr);
    let second = parts.next();
    if second.is_some() && parts.next().is_none() {
        first
    } else {
        addr
    }
}

fn extract_port(addr: &str) -> &str {
    if addr.is_empty() {
        return "-";
    }
    if let Some(idx) = addr.find("]:") {
        if addr.starts_with('[') {
            return &addr[idx + 2..];
        }
    }
    let mut parts = addr.split(':');
    let _first = parts.next();
    let second = parts.next();
    if let (Some(port), None) = (second, parts.next()) {
        port
    } else {
        "-"
    }
}

fn decode_lacp_flags(raw: Option<&Value>) -> Option<Value> {
    let text = raw.and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty())?;
    let s = text.to_ascii_uppercase();
    Some(serde_json::json!({
        "active": s.contains('A'),
        "short_timeout": s.contains('T'),
        "aggregatable": s.contains('G'),
        "in_sync": s.contains('S'),
        "collecting": s.contains('C'),
        "distributing": s.contains('D'),
        "defaulted": s.contains('F'),
        "expired": s.contains('E'),
    }))
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_ping" => Some(run_tool_safely(|| handle_ping(args, ctx)).await),
        "mikrotik_traceroute" => Some(run_tool_safely(|| handle_traceroute(args, ctx)).await),
        "mikrotik_monitor_traffic" => {
            Some(run_tool_safely(|| handle_monitor_traffic(args, ctx)).await)
        }
        "mikrotik_torch" => Some(run_tool_safely(|| handle_torch(args, ctx)).await),
        "mikrotik_diagnostics" => Some(run_tool_safely(|| handle_diagnostics(args, ctx)).await),
        _ => None,
    }
}

async fn handle_ping(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let address = args
        .opt_str("address")
        .ok_or_else(|| AppError::validation("'address' is required"))?;
    let count = args.u64_field("count").unwrap_or(4).clamp(1, 30);
    let interval = args.opt_str("interval");
    let size = args.u64_field("size");
    let src_address = args.opt_str("src_address");
    let interface = args.opt_str("interface");
    let routing_table = args.opt_str("routing_table");
    let vrf = args.opt_str("vrf");
    let df = args.bool_field("do_not_fragment");
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let mut params = Map::new();
    params.insert("address".to_string(), Value::String(address.to_string()));
    params.insert("count".to_string(), Value::Number(count.into()));
    if let Some(iv) = interval {
        params.insert("interval".to_string(), Value::String(iv.to_string()));
    }
    if let Some(sz) = size {
        params.insert("size".to_string(), Value::Number(sz.into()));
    }
    if let Some(sa) = src_address {
        params.insert("src-address".to_string(), Value::String(sa.to_string()));
    }
    if let Some(iface) = interface {
        params.insert("interface".to_string(), Value::String(iface.to_string()));
    }
    if let Some(rt) = routing_table {
        params.insert("routing-table".to_string(), Value::String(rt.to_string()));
    }
    if let Some(v) = vrf {
        params.insert("vrf".to_string(), Value::String(v.to_string()));
    }
    if df {
        params.insert("do-not-fragment".to_string(), Value::String(String::new()));
    }

    let estimated_ms = (count * 2000).max(15_000);
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let effective_proto = if req_proto == RequestedProtocol::Auto && estimated_ms > 55_000 && profile.api.enabled {
        RequestedProtocol::Api
    } else {
        req_proto
    };

    let res = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: resolve_router_param(args),
            command_path: "ping".to_string(),
            params: Some(params),
            protocol: effective_proto,
            timeout_ms: Some(estimated_ms),
            read_only: true,
        })
        .await?;

    let rows = value_to_rows(res.data);
    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Ping {address}"),
        router: &res.router_id,
        protocol: res.protocol,
        menu: "ping",
        all_items: rows,
        limit: 50,
        offset: 0,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_traceroute(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let address = args
        .opt_str("address")
        .ok_or_else(|| AppError::validation("'address' is required"))?;
    let count = args.u64_field("count").unwrap_or(3).clamp(1, 10);
    let max_hops = args.u64_field("max_hops").unwrap_or(30).clamp(1, 64);
    let src_address = args.opt_str("src_address");
    let interface = args.opt_str("interface");
    let routing_table = args.opt_str("routing_table");
    let vrf = args.opt_str("vrf");
    let use_dns = args.bool_field("use_dns");
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let mut params = Map::new();
    params.insert("address".to_string(), Value::String(address.to_string()));
    params.insert("count".to_string(), Value::Number(count.into()));
    params.insert("max-hops".to_string(), Value::Number(max_hops.into()));
    params.insert(
        "use-dns".to_string(),
        Value::String(if use_dns { "yes" } else { "no" }.to_string()),
    );
    if let Some(sa) = src_address {
        params.insert("src-address".to_string(), Value::String(sa.to_string()));
    }
    if let Some(iface) = interface {
        params.insert("interface".to_string(), Value::String(iface.to_string()));
    }
    if let Some(rt) = routing_table {
        params.insert("routing-table".to_string(), Value::String(rt.to_string()));
    }
    if let Some(v) = vrf {
        params.insert("vrf".to_string(), Value::String(v.to_string()));
    }

    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let effective_proto = if req_proto == RequestedProtocol::Auto && count * max_hops > 90 && profile.api.enabled {
        RequestedProtocol::Api
    } else {
        req_proto
    };

    let res = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: resolve_router_param(args),
            command_path: "tool/traceroute".to_string(),
            params: Some(params),
            protocol: effective_proto,
            timeout_ms: Some(55_000),
            read_only: true,
        })
        .await?;

    let rows = value_to_rows(res.data);
    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Traceroute {address}"),
        router: &res.router_id,
        protocol: res.protocol,
        menu: "tool/traceroute",
        all_items: rows,
        limit: 64,
        offset: 0,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_monitor_traffic(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let iface = args
        .opt_str("interface")
        .ok_or_else(|| AppError::validation("'interface' is required"))?;
    let samples = args.u64_field("samples").unwrap_or(3).clamp(1, 20) as usize;
    let duration_sec = args.u64_field("duration_sec").unwrap_or(5).clamp(1, 25);
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;

    ctx.progress
        .report(
            0.0,
            Some(samples as f64),
            Some(&format!("Monitoring traffic on '{iface}'...")),
        )
        .await;

    if proto_str == "rest" {
        let mut p = Map::new();
        p.insert("interface".to_string(), Value::String(iface.to_string()));
        p.insert("once".to_string(), Value::String(String::new()));
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "interface/monitor-traffic".to_string(),
                params: Some(p),
                protocol: RequestedProtocol::Rest,
                timeout_ms: Some(15_000),
                read_only: true,
            })
            .await?;
        let items = value_to_rows(res.data);
        ctx.progress
            .report(
                samples as f64,
                Some(samples as f64),
                Some("Traffic sample collected"),
            )
            .await;
        return Ok(build_paginated_result(PaginatedInput {
            title: &format!("Live Traffic Monitor Once ({iface})"),
            router: &profile.id,
            protocol: "rest",
            menu: "interface/monitor-traffic",
            all_items: items,
            limit: samples,
            offset: 0,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    let mut params = BTreeMap::new();
    params.insert("interface".to_string(), iface.to_string());
    let (router_id, items, _cancelled) = ctx
        .manager
        .stream_binary(
            Some(&profile.id),
            ApiStreamOptions {
                command: "/interface/monitor-traffic".to_string(),
                params: Some(params),
                queries: None,
                proplist: None,
                order_by: None,
                duration_ms: duration_sec * 1000,
                max_items: samples,
            },
        )
        .await?;

    ctx.progress
        .report(
            samples as f64,
            Some(samples as f64),
            Some(&format!("Collected {} traffic sample(s)", items.len())),
        )
        .await;

    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Live Traffic Monitor ({iface})"),
        router: &router_id,
        protocol: "api",
        menu: "interface/monitor-traffic",
        all_items: items,
        limit: samples,
        offset: 0,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_torch(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let iface = args
        .opt_str("interface")
        .ok_or_else(|| AppError::validation("'interface' is required"))?;
    let duration_sec = args.u64_field("duration_sec").unwrap_or(3).clamp(1, 15);
    let max_items = args.u64_field("max_items").unwrap_or(50).clamp(1, 200) as usize;
    let resp_fmt = ResponseFormat::from_args(args);

    let mut params = BTreeMap::new();
    params.insert("interface".to_string(), iface.to_string());
    params.insert(
        "src-address".to_string(),
        args.opt_str("src_address").unwrap_or("0.0.0.0/0").to_string(),
    );
    params.insert(
        "dst-address".to_string(),
        args.opt_str("dst_address").unwrap_or("0.0.0.0/0").to_string(),
    );
    if let Some(p) = args.opt_str("port") {
        params.insert("port".to_string(), p.to_string());
    }
    if let Some(pf) = args.opt_str("protocol_filter") {
        params.insert("protocol".to_string(), pf.to_string());
    }
    if let Some(ip_p) = args.opt_str("ip_protocol") {
        params.insert("ip-protocol".to_string(), ip_p.to_string());
    }

    ctx.progress
        .report(
            0.0,
            Some(duration_sec as f64),
            Some(&format!("Running /tool/torch on '{iface}' ({duration_sec}s)...")),
        )
        .await;

    let (router_id, items, _cancelled) = ctx
        .manager
        .stream_binary(
            resolve_router_param(args).as_deref(),
            ApiStreamOptions {
                command: "/tool/torch".to_string(),
                params: Some(params),
                queries: None,
                proplist: None,
                order_by: None,
                duration_ms: duration_sec * 1000,
                max_items,
            },
        )
        .await?;

    ctx.progress
        .report(
            duration_sec as f64,
            Some(duration_sec as f64),
            Some(&format!("Torch capture complete ({} flow(s))", items.len())),
        )
        .await;

    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Torch Capture ({iface})"),
        router: &router_id,
        protocol: "api",
        menu: "tool/torch",
        all_items: items,
        limit: max_items,
        offset: 0,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_diagnostics(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let tool = args
        .opt_str("tool")
        .ok_or_else(|| AppError::validation("'tool' is required"))?;
    let target = args.opt_str("target");
    let params_arg = args.obj_field("params");
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);
    let router_id = resolve_router_param(args);

    match tool {
        "neighbors" => {
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "ip/neighbor".to_string(),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            Ok(build_paginated_result(PaginatedInput {
                title: "Discovered Neighbors (MNDP/LLDP/CDP)",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "ip/neighbor",
                all_items: res.items,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "netwatch_list" => {
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "tool/netwatch".to_string(),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            Ok(build_paginated_result(PaginatedInput {
                title: "Netwatch Probes",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "tool/netwatch",
                all_items: res.items,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "netwatch_add" => {
            let mut p = Map::new();
            if let Some(t) = target {
                p.insert("host".to_string(), Value::String(t.to_string()));
            }
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "tool/netwatch/add".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                "Added Netwatch Probe",
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "netwatch_set" => {
            let tid = target.ok_or_else(|| AppError::msg("'target' (.id) is required for netwatch_set."))?;
            let mut p = Map::new();
            p.insert("numbers".to_string(), Value::String(tid.to_string()));
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "tool/netwatch/set".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Updated Netwatch Probe {tid}"),
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "netwatch_remove" | "netwatch_enable" | "netwatch_disable" => {
            let tid = target.ok_or_else(|| {
                AppError::msg(format!("'target' (.id) is required for {tool}."))
            })?;
            let (verb, prefix) = match tool {
                "netwatch_remove" => ("remove", "Removed"),
                "netwatch_enable" => ("enable", "Enabled"),
                _ => ("disable", "Disabled"),
            };
            let mut p = Map::new();
            p.insert("numbers".to_string(), Value::String(tid.to_string()));
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: format!("tool/netwatch/{verb}"),
                    params: Some(p),
                    protocol: req_proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("{prefix} Netwatch Probe {tid}"),
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "dns_lookup" => {
            let raw_target = target.ok_or_else(|| {
                AppError::msg("'target' (hostname) is required for dns_lookup.")
            })?;
            let host = raw_target.trim();
            if !SAFE_HOST_RE.is_match(host) {
                return Err(AppError::msg(format!(
                    "Invalid hostname '{host}': only [a-zA-Z0-9._-] characters are permitted."
                )));
            }
            let raw_server = params_arg.and_then(|m| m.opt_string("server"));
            if let Some(ref srv) = raw_server {
                if !SAFE_DNS_SERVER_RE.is_match(srv) {
                    return Err(AppError::msg(format!(
                        "Invalid DNS server parameter '{srv}'."
                    )));
                }
            }
            let resolve_expr = match &raw_server {
                Some(srv) => format!(":put [:resolve \"{host}\" server={srv}]"),
                None => format!(":put [:resolve \"{host}\"]"),
            };
            let mut p = Map::new();
            p.insert("script".to_string(), Value::String(resolve_expr));
            p.insert("as-string".to_string(), Value::String(String::new()));
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "execute".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    read_only: true,
                    ..Default::default()
                })
                .await?;
            let mut data = Map::new();
            data.insert("query".to_string(), Value::String(host.to_string()));
            if let Some(srv) = raw_server {
                data.insert("server".to_string(), Value::String(srv));
            }
            data.insert("result".to_string(), res.data);
            Ok(build_single_result(
                &format!("DNS Lookup: {host}"),
                &res.router_id,
                res.protocol,
                Value::Object(data),
                resp_fmt,
                None,
            ))
        }
        "ip_scan" => {
            let mut p = Map::new();
            p.insert("duration".to_string(), Value::String("3s".to_string()));
            if let Some(t) = target {
                p.insert("interface".to_string(), Value::String(t.to_string()));
            }
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "tool/ip-scan".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    timeout_ms: Some(25_000),
                    read_only: true,
                })
                .await?;
            let rows = value_to_rows(res.data);
            Ok(build_paginated_result(PaginatedInput {
                title: "IP Scan Results",
                router: &res.router_id,
                protocol: res.protocol,
                menu: "tool/ip-scan",
                all_items: rows,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "mac_scan" => {
            let iface = target.ok_or_else(|| {
                AppError::msg("'target' (interface) is required for mac_scan.")
            })?;
            let mut p = Map::new();
            p.insert("interface".to_string(), Value::String(iface.to_string()));
            p.insert("duration".to_string(), Value::String("3s".to_string()));
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "tool/mac-scan".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    timeout_ms: Some(25_000),
                    read_only: true,
                })
                .await?;
            let rows = value_to_rows(res.data);
            Ok(build_paginated_result(PaginatedInput {
                title: &format!("MAC Scan ({iface})"),
                router: &res.router_id,
                protocol: res.protocol,
                menu: "tool/mac-scan",
                all_items: rows,
                limit,
                offset,
                response_format: resp_fmt,
                max_bytes: None,
            }))
        }
        "cable_test" => {
            let iface = target.ok_or_else(|| {
                AppError::msg("'target' (ethernet interface) is required for cable_test.")
            })?;
            let mut p = Map::new();
            p.insert("numbers".to_string(), Value::String(iface.to_string()));
            p.insert("once".to_string(), Value::String(String::new()));
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "interface/ethernet/cable-test".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Cable Test ({iface})"),
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "sfp_ddm" => {
            let numbers = if let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) {
                t.to_string()
            } else {
                let eth_res = ctx
                    .manager
                    .query_menu(QueryMenuOptions {
                        router_id: router_id.clone(),
                        menu_path: "interface/ethernet".to_string(),
                        proplist: Some(".id,name,disabled".to_string()),
                        protocol: req_proto,
                        read_only: Some(true),
                        ..Default::default()
                    })
                    .await?;
                eth_res
                    .items
                    .iter()
                    .filter(|i| !i.bool_field("disabled"))
                    .filter_map(|i| i.opt_string("name").or_else(|| i.opt_string(".id")))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            if numbers.is_empty() {
                return Err(AppError::msg(
                    "No active Ethernet/SFP interfaces found to monitor.",
                ));
            }
            let mut p = Map::new();
            p.insert("numbers".to_string(), Value::String(numbers));
            p.insert("once".to_string(), Value::String(String::new()));
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "interface/ethernet/monitor".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    read_only: true,
                    ..Default::default()
                })
                .await?;
            let rows = value_to_rows(res.data);
            let mut warnings = Vec::new();
            for row in &rows {
                let if_name = row.opt_str("name").unwrap_or("port");
                if let Some(temp) = row.f64_field("sfp-temperature") {
                    if temp >= 70.0 {
                        warnings.push(format!("{if_name}: High SFP temperature ({temp}°C)"));
                    }
                }
                if let Some(rx_p) = row.f64_field("sfp-rx-power") {
                    if rx_p < -20.0 {
                        warnings.push(format!(
                            "{if_name}: Weak SFP Rx optical power ({rx_p} dBm)"
                        ));
                    }
                }
                if row.bool_field("sfp-rx-loss") {
                    warnings.push(format!("{if_name}: SFP Rx Loss of Signal (LOS)"));
                }
            }
            let mut out = Map::new();
            out.insert(
                "interfaces".to_string(),
                Value::Array(rows.into_iter().map(Value::Object).collect()),
            );
            if !warnings.is_empty() {
                out.insert(
                    "warnings".to_string(),
                    Value::Array(warnings.into_iter().map(Value::String).collect()),
                );
            }
            Ok(build_single_result(
                &format!(
                    "Ethernet & SFP DDM Telemetry ({})",
                    target.unwrap_or("all active")
                ),
                &res.router_id,
                res.protocol,
                Value::Object(out),
                resp_fmt,
                None,
            ))
        }
        "poe_status" => {
            let poe_list = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "interface/ethernet/poe".to_string(),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let target_names = target
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    poe_list
                        .items
                        .iter()
                        .filter_map(|i| i.opt_string("name").or_else(|| i.opt_string(".id")))
                        .collect::<Vec<_>>()
                        .join(",")
                });
            let live_monitor = if target_names.is_empty() {
                Value::Array(Vec::new())
            } else {
                let mut p = Map::new();
                p.insert("numbers".to_string(), Value::String(target_names));
                p.insert("once".to_string(), Value::String(String::new()));
                match ctx
                    .manager
                    .run_command(RunCommandOptions {
                        router_id: Some(poe_list.router_id.clone()),
                        command_path: "interface/ethernet/poe/monitor".to_string(),
                        params: Some(p),
                        protocol: RequestedProtocol::parse_opt(Some(poe_list.protocol)),
                        read_only: true,
                        ..Default::default()
                    })
                    .await
                {
                    Ok(mon) => mon.data,
                    Err(_) => serde_json::json!({ "unavailable": "PoE monitor not supported on this board" }),
                }
            };
            Ok(build_single_result(
                &format!("PoE-Out Status ({})", target.unwrap_or("all")),
                &poe_list.router_id,
                poe_list.protocol,
                serde_json::json!({
                    "config": poe_list.items,
                    "live_monitor": live_monitor,
                }),
                resp_fmt,
                None,
            ))
        }
        "poe_set" => {
            let iface = target.ok_or_else(|| {
                AppError::msg("'target' (ethernet interface) is required for poe_set.")
            })?;
            let mut p = Map::new();
            p.insert("numbers".to_string(), Value::String(iface.to_string()));
            if let Some(extra) = params_arg {
                for (k, v) in extra {
                    p.insert(k.clone(), v.clone());
                }
            }
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id,
                    command_path: "interface/ethernet/poe/set".to_string(),
                    params: Some(p),
                    protocol: req_proto,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Updated PoE Settings ({iface})"),
                &res.router_id,
                res.protocol,
                res.data,
                resp_fmt,
                None,
            ))
        }
        "cpu_profile" => {
            let duration_sec = params_arg
                .and_then(|m| m.u64_field("duration_sec"))
                .unwrap_or(3)
                .clamp(1, 10);
            ctx.progress
                .report(
                    0.0,
                    Some(duration_sec as f64),
                    Some(&format!("Profiling CPU for {duration_sec}s...")),
                )
                .await;
            let mut stream_params = BTreeMap::new();
            if let Some(cpu_val) = params_arg.and_then(|m| m.get("cpu")).filter(|v| !v.is_null()) {
                stream_params.insert("cpu".to_string(), val_to_str(cpu_val));
            }
            let (rid, items, _cancelled) = ctx
                .manager
                .stream_binary(
                    router_id.as_deref(),
                    ApiStreamOptions {
                        command: "/tool/profile".to_string(),
                        params: (!stream_params.is_empty()).then_some(stream_params),
                        queries: None,
                        proplist: None,
                        order_by: None,
                        duration_ms: duration_sec * 1000,
                        max_items: 400,
                    },
                )
                .await?;
            ctx.progress
                .report(
                    duration_sec as f64,
                    Some(duration_sec as f64),
                    Some("Aggregating CPU profile..."),
                )
                .await;

            #[derive(Default)]
            struct ProcAcc {
                samples: usize,
                sum: f64,
                max: f64,
            }
            let mut by_proc: HashMap<String, ProcAcc> = HashMap::new();
            for row in &items {
                let proc_name = row.opt_str("name").unwrap_or("unknown").to_string();
                let usage_raw = row.str_field("usage").trim_end_matches('%').trim();
                let Ok(usage) = usage_raw.parse::<f64>() else {
                    continue;
                };
                if !usage.is_finite() {
                    continue;
                }
                let entry = by_proc.entry(proc_name).or_default();
                entry.samples += 1;
                entry.sum += usage;
                if usage > entry.max {
                    entry.max = usage;
                }
            }

            #[derive(Serialize)]
            struct CpuConsumer {
                name: String,
                avg_cpu_pct: f64,
                max_cpu_pct: f64,
                samples: usize,
            }
            let mut ranked: Vec<CpuConsumer> = by_proc
                .into_iter()
                .map(|(n, st)| CpuConsumer {
                    name: n,
                    avg_cpu_pct: ((st.sum / st.samples as f64) * 100.0).round() / 100.0,
                    max_cpu_pct: (st.max * 100.0).round() / 100.0,
                    samples: st.samples,
                })
                .collect();
            ranked.sort_by(|a, b| {
                b.avg_cpu_pct
                    .partial_cmp(&a.avg_cpu_pct)
                    .unwrap_or(Ordering::Equal)
            });
            ranked.truncate(25);

            Ok(build_single_result(
                &format!("CPU Profiler ({duration_sec}s, {} samples)", items.len()),
                &rid,
                "api",
                serde_json::json!({
                    "duration_sec": duration_sec,
                    "total_samples": items.len(),
                    "top_consumers": ranked,
                }),
                resp_fmt,
                None,
            ))
        }
        "top_connections" => {
            let family = if params_arg
                .and_then(|m| m.opt_str("family"))
                .is_some_and(|s| s.eq_ignore_ascii_case("ipv6"))
            {
                "ipv6"
            } else {
                "ip"
            };
            let top_n = params_arg
                .and_then(|m| m.u64_field("top_n"))
                .unwrap_or(15)
                .clamp(5, 50) as usize;
            let res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: format!("{family}/firewall/connection"),
                    proplist: Some("protocol,src-address,dst-address,orig-bytes,repl-bytes,orig-packets,repl-packets,connection-mark,fasttrack".to_string()),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;

            let mut by_src: HashMap<String, (usize, u64)> = HashMap::new();
            let mut by_svc: HashMap<String, (usize, u64)> = HashMap::new();
            #[derive(Serialize)]
            struct FlowRow {
                protocol: String,
                src: String,
                dst: String,
                total_bytes: u64,
                fasttrack: bool,
            }
            let mut flows: Vec<FlowRow> = Vec::with_capacity(res.items.len());
            let mut total_bytes = 0_u64;
            let mut fasttrack_count = 0_usize;

            for c in &res.items {
                let proto_s = c.opt_str("protocol").unwrap_or("unknown").to_string();
                let src_raw = c.str_field("src-address").to_string();
                let dst_raw = c.str_field("dst-address").to_string();
                let ob = c.u64_field("orig-bytes").unwrap_or(0);
                let rb = c.u64_field("repl-bytes").unwrap_or(0);
                let bytes = ob.saturating_add(rb);
                let ft = c.bool_field("fasttrack");
                total_bytes = total_bytes.saturating_add(bytes);
                if ft {
                    fasttrack_count += 1;
                }

                let src_ip = strip_port(&src_raw).to_string();
                let s_ent = by_src.entry(src_ip).or_insert((0, 0));
                s_ent.0 += 1;
                s_ent.1 = s_ent.1.saturating_add(bytes);

                let dst_port = extract_port(&dst_raw);
                let svc_key = format!("{proto_s}/{dst_port}");
                let svc_ent = by_svc.entry(svc_key).or_insert((0, 0));
                svc_ent.0 += 1;
                svc_ent.1 = svc_ent.1.saturating_add(bytes);

                flows.push(FlowRow {
                    protocol: proto_s,
                    src: src_raw,
                    dst: dst_raw,
                    total_bytes: bytes,
                    fasttrack: ft,
                });
            }

            flows.sort_by_key(|f| std::cmp::Reverse(f.total_bytes));
            flows.truncate(top_n);

            #[derive(Serialize)]
            struct SrcStat {
                src_ip: String,
                connections: usize,
                bytes: u64,
            }
            let mut top_src_bytes: Vec<SrcStat> = by_src
                .iter()
                .map(|(k, &(c, b))| SrcStat {
                    src_ip: k.clone(),
                    connections: c,
                    bytes: b,
                })
                .collect();
            top_src_bytes.sort_by_key(|s| std::cmp::Reverse(s.bytes));
            top_src_bytes.truncate(top_n);

            let mut top_src_cnt: Vec<SrcStat> = by_src
                .into_iter()
                .map(|(k, (c, b))| SrcStat {
                    src_ip: k,
                    connections: c,
                    bytes: b,
                })
                .collect();
            top_src_cnt.sort_by_key(|s| std::cmp::Reverse(s.connections));
            top_src_cnt.truncate(top_n);

            #[derive(Serialize)]
            struct SvcStat {
                service: String,
                connections: usize,
                bytes: u64,
            }
            let mut top_svc: Vec<SvcStat> = by_svc
                .into_iter()
                .map(|(k, (c, b))| SvcStat {
                    service: k,
                    connections: c,
                    bytes: b,
                })
                .collect();
            top_svc.sort_by_key(|s| std::cmp::Reverse(s.bytes));
            top_svc.truncate(top_n);

            Ok(build_single_result(
                &format!(
                    "Top Firewall Connections ({}, {} active)",
                    family.to_ascii_uppercase(),
                    res.items.len()
                ),
                &res.router_id,
                res.protocol,
                serde_json::json!({
                    "family": family,
                    "total_connections": res.items.len(),
                    "fasttrack_connections": fasttrack_count,
                    "total_bytes": total_bytes,
                    "top_flows_by_bytes": flows,
                    "top_sources_by_bytes": top_src_bytes,
                    "top_sources_by_conn_count": top_src_cnt,
                    "top_services": top_svc,
                }),
                resp_fmt,
                None,
            ))
        }
        "switch_info" => {
            let (chips, ports) = tokio::try_join!(
                ctx.manager.query_menu(QueryMenuOptions {
                    router_id: router_id.clone(),
                    menu_path: "interface/ethernet/switch".to_string(),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                }),
                ctx.manager.query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "interface/ethernet/switch/port".to_string(),
                    proplist: Some(".id,name,switch,l3-hw-offloading,vlan-mode,default-vlan-id".to_string()),
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                }),
            )?;
            Ok(build_single_result(
                "Switch Chips & L3HW Offloading",
                &chips.router_id,
                chips.protocol,
                serde_json::json!({
                    "switches": chips.items,
                    "ports": ports.items,
                }),
                resp_fmt,
                None,
            ))
        }
        "stp_status" => {
            let br_filter = target.map(|t| {
                let mut m = BTreeMap::new();
                m.insert("name".to_string(), t.to_string());
                m
            });
            let port_filter = target.map(|t| {
                let mut m = BTreeMap::new();
                m.insert("bridge".to_string(), t.to_string());
                m
            });
            let (bridges_res, ports_res) = tokio::try_join!(
                ctx.manager.query_menu(QueryMenuOptions {
                    router_id: router_id.clone(),
                    menu_path: "interface/bridge".to_string(),
                    filter_params: br_filter,
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                }),
                ctx.manager.query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "interface/bridge/port".to_string(),
                    filter_params: port_filter,
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                }),
            )?;
            let proto = RequestedProtocol::parse_opt(Some(bridges_res.protocol));

            let br_futs = bridges_res.items.iter().map(|b| {
                let br_name = b
                    .opt_string("name")
                    .or_else(|| b.opt_string(".id"))
                    .unwrap_or_else(|| "bridge".to_string());
                let rid = bridges_res.router_id.clone();
                let b_clone = b.clone();
                async move {
                    let mut p = Map::new();
                    p.insert("numbers".to_string(), Value::String(br_name.clone()));
                    p.insert("once".to_string(), Value::String(String::new()));
                    match ctx
                        .manager
                        .run_command(RunCommandOptions {
                            router_id: Some(rid),
                            command_path: "interface/bridge/monitor".to_string(),
                            params: Some(p),
                            protocol: proto,
                            timeout_ms: Some(15_000),
                            read_only: true,
                        })
                        .await
                    {
                        Ok(mon) => {
                            let row = value_to_rows(mon.data).into_iter().next().unwrap_or_default();
                            serde_json::json!({
                                "bridge": br_name,
                                "config": b_clone,
                                "monitor": row,
                            })
                        }
                        Err(e) => serde_json::json!({
                            "bridge": br_name,
                            "config": b_clone,
                            "monitor_error": e.raw_message(),
                        }),
                    }
                }
            });
            let bridge_monitors = join_all(br_futs).await;

            let port_ids: Vec<String> = ports_res
                .items
                .iter()
                .filter_map(|p| p.opt_string("interface").or_else(|| p.opt_string(".id")))
                .collect();
            let mut port_mon_map: HashMap<String, RosMap> = HashMap::new();
            let mut port_monitor_error: Option<String> = None;

            if !port_ids.is_empty() {
                let mut p = Map::new();
                p.insert("numbers".to_string(), Value::String(port_ids.join(",")));
                p.insert("once".to_string(), Value::String(String::new()));
                match ctx
                    .manager
                    .run_command(RunCommandOptions {
                        router_id: Some(ports_res.router_id.clone()),
                        command_path: "interface/bridge/port/monitor".to_string(),
                        params: Some(p),
                        protocol: proto,
                        timeout_ms: Some(15_000),
                        read_only: true,
                    })
                    .await
                {
                    Ok(pm) => {
                        for (idx, row) in value_to_rows(pm.data).into_iter().enumerate() {
                            let key = row
                                .opt_string("interface")
                                .or_else(|| row.opt_string(".id"))
                                .or_else(|| port_ids.get(idx).cloned())
                                .unwrap_or_else(|| idx.to_string());
                            port_mon_map.insert(key, row);
                        }
                    }
                    Err(e) => port_monitor_error = Some(e.raw_message().to_string()),
                }
            }

            let port_details: Vec<RosMap> = ports_res
                .items
                .into_iter()
                .map(|mut p| {
                    let iface = p.str_field("interface");
                    let mon = if !iface.is_empty() {
                        port_mon_map.get(iface)
                    } else {
                        None
                    }
                    .or_else(|| {
                        let pid = p.str_field(".id");
                        (!pid.is_empty()).then(|| port_mon_map.get(pid)).flatten()
                    });
                    if let Some(m) = mon {
                        p.insert("stp_monitor".to_string(), Value::Object(m.clone()));
                    }
                    p
                })
                .collect();

            let mut out = Map::new();
            out.insert("bridges".to_string(), Value::Array(bridge_monitors));
            out.insert(
                "ports".to_string(),
                Value::Array(port_details.into_iter().map(Value::Object).collect()),
            );
            if let Some(pme) = port_monitor_error {
                out.insert("port_monitor_error".to_string(), Value::String(pme));
            }
            Ok(build_single_result(
                &format!(
                    "STP Bridge & Port Roles ({} bridge(s), {} port(s))",
                    bridges_res.items.len(),
                    out["ports"].as_array().map(Vec::len).unwrap_or(0)
                ),
                &bridges_res.router_id,
                bridges_res.protocol,
                Value::Object(out),
                resp_fmt,
                None,
            ))
        }
        "lacp_status" => {
            let filter = target.map(|t| {
                let mut m = BTreeMap::new();
                m.insert("name".to_string(), t.to_string());
                m
            });
            let bonds_res = ctx
                .manager
                .query_menu(QueryMenuOptions {
                    router_id,
                    menu_path: "interface/bonding".to_string(),
                    filter_params: filter,
                    protocol: req_proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let proto = RequestedProtocol::parse_opt(Some(bonds_res.protocol));

            let bond_futs = bonds_res.items.iter().map(|bond| {
                let bond_name = bond
                    .opt_string("name")
                    .or_else(|| bond.opt_string(".id"))
                    .unwrap_or_else(|| "bonding".to_string());
                let rid = bonds_res.router_id.clone();
                let b_clone = bond.clone();
                async move {
                    let mut p = Map::new();
                    p.insert("bond".to_string(), Value::String(bond_name.clone()));
                    p.insert("once".to_string(), Value::String(String::new()));
                    match ctx
                        .manager
                        .run_command(RunCommandOptions {
                            router_id: Some(rid),
                            command_path: "interface/bonding/monitor-slaves".to_string(),
                            params: Some(p),
                            protocol: proto,
                            timeout_ms: Some(15_000),
                            read_only: true,
                        })
                        .await
                    {
                        Ok(mon) => {
                            let slaves: Vec<RosMap> = value_to_rows(mon.data)
                                .into_iter()
                                .map(|mut row| {
                                    if let Some(df) = decode_lacp_flags(
                                        row.get("partner-flags").or_else(|| row.get("flags")),
                                    ) {
                                        row.insert("decoded_flags".to_string(), df);
                                    }
                                    row
                                })
                                .collect();
                            serde_json::json!({
                                "bond": bond_name,
                                "mode": b_clone.get("mode"),
                                "running": b_clone.get("running"),
                                "lacp_rate": b_clone.get("lacp-rate"),
                                "config": b_clone,
                                "slaves": slaves,
                            })
                        }
                        Err(e) => serde_json::json!({
                            "bond": bond_name,
                            "mode": b_clone.get("mode"),
                            "running": b_clone.get("running"),
                            "config": b_clone,
                            "monitor_error": e.raw_message(),
                        }),
                    }
                }
            });

            let bond_details = join_all(bond_futs).await;
            Ok(build_single_result(
                &format!("LACP / Bonding Status ({} bond(s))", bond_details.len()),
                &bonds_res.router_id,
                bonds_res.protocol,
                serde_json::json!({ "bonds": bond_details }),
                resp_fmt,
                None,
            ))
        }
        other => Err(AppError::validation(format!(
            "Unsupported diagnostics tool '{other}'"
        ))),
    }
}
