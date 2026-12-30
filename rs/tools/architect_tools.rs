use crate::clients::binary_client::ApiStreamOptions;
use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager};
use crate::errors::AppError;
use crate::logging::McpAuditEntry;
use crate::ros_val::{now_iso, val_to_str, RosMap, RosMapExt};
use crate::snapshots::SaveSnapshotInput;
use crate::tools::generic_tools::{
    execute_script_with_managed_safe_mode, wrap_script_with_safe_mode, ManagedSafeModeOptions,
    SafeModeCommitStatus, SafeModeWrapOptions,
};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, execute_crud_action, export_full_router_config,
    resolve_limit_offset, resolve_protocol_param, resolve_router_param, run_tool_safely,
    tool_error_result, tool_text_result, CallToolResult, CrudActionInput, ExportRouterConfigOptions,
    PaginatedInput, ResponseFormat, ToolExecContext, MAX_RESPONSE_BYTES,
};
use crate::tools::script_validator::{validate_router_os_script, ValidateScriptInput};
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

static IP_MASK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b").expect("ip mask re"));
static MAC_MASK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b").expect("mac mask re"));
static TEMPLATE_VAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}").expect("template var re"));

async fn safe_section_query(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    proplist: &str,
    protocol: RequestedProtocol,
) -> Result<Vec<RosMap>, String> {
    manager
        .query_menu(QueryMenuOptions {
            router_id: Some(router_id.to_string()),
            menu_path: menu_path.to_string(),
            proplist: Some(proplist.to_string()),
            protocol,
            read_only: Some(true),
            ..Default::default()
        })
        .await
        .map(|r| r.items)
        .map_err(|e| e.raw_message().to_string())
}

fn section_result_to_value(res: &Result<Vec<RosMap>, String>, first_only: bool) -> Value {
    match res {
        Ok(items) => {
            if first_only {
                items
                    .first()
                    .cloned()
                    .map(Value::Object)
                    .unwrap_or(Value::Null)
            } else {
                Value::Array(items.iter().cloned().map(Value::Object).collect())
            }
        }
        Err(err) => serde_json::json!({ "unavailable": err }),
    }
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_router_snapshot" => {
            Some(run_tool_safely(|| handle_router_snapshot(args, ctx)).await)
        }
        "mikrotik_fleet_overview" => {
            Some(run_tool_safely(|| handle_fleet_overview(args, ctx)).await)
        }
        "mikrotik_validate_script" => {
            Some(run_tool_safely(|| handle_validate_script(args, ctx)).await)
        }
        "mikrotik_watch_logs" => Some(run_tool_safely(|| handle_watch_logs(args, ctx)).await),
        "mikrotik_analyze_logs" => Some(run_tool_safely(|| handle_analyze_logs(args, ctx)).await),
        "mikrotik_manage_logging" => {
            Some(run_tool_safely(|| handle_manage_logging(args, ctx)).await)
        }
        "mikrotik_compare_routers" => {
            Some(run_tool_safely(|| handle_compare_routers(args, ctx)).await)
        }
        "mikrotik_fleet_execute" => {
            Some(run_tool_safely(|| handle_fleet_execute(args, ctx)).await)
        }
        _ => None,
    }
}

async fn handle_router_snapshot(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let include_fw = args.bool_or("include_firewall_rules", true);
    let include_routing = args.bool_or("include_routing", true);
    let include_vpn_wifi = args.bool_or("include_vpn_wifi", true);
    let include_recent_errors = args.u64_field("include_recent_errors").unwrap_or(15).min(50) as usize;
    let resp_fmt = ResponseFormat::from_args(args);

    let (
        identity,
        resource,
        interfaces,
        ip_addresses,
        ipv6_addresses,
        bridges,
        bridge_vlans,
        dns,
        dhcp_servers,
        scripts,
        schedulers,
        logs,
    ) = tokio::join!(
        safe_section_query(&ctx.manager, &profile.id, "system/identity", "name", proto),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "system/resource",
            "version,board-name,architecture-name,uptime,cpu-load,free-memory,total-memory,free-hdd-space,total-hdd-space,write-sect-since-reboot,write-sect-total,bad-blocks",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "interface",
            ".id,name,type,running,disabled,mtu,comment",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "ip/address",
            ".id,address,network,interface,disabled,dynamic,comment",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "ipv6/address",
            ".id,address,interface,disabled,dynamic,comment",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "interface/bridge",
            ".id,name,vlan-filtering,disabled,comment",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "interface/bridge/vlan",
            ".id,bridge,vlan-ids,tagged,untagged,disabled",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "ip/dns",
            "servers,allow-remote-requests,use-doh-server",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "ip/dhcp-server",
            ".id,name,interface,address-pool,disabled",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "system/script",
            ".id,name,policy,run-count,last-started,comment",
            proto
        ),
        safe_section_query(
            &ctx.manager,
            &profile.id,
            "system/scheduler",
            ".id,name,interval,next-run,disabled,on-event,comment",
            proto
        ),
        async {
            if include_recent_errors > 0 {
                safe_section_query(&ctx.manager, &profile.id, "log", ".id,time,topics,message", proto)
                    .await
            } else {
                Ok(Vec::new())
            }
        }
    );

    let res_obj = resource.as_ref().ok().and_then(|v| v.first());
    let mut storage_health = Value::Null;
    if let Some(r0) = res_obj {
        if let (Some(free_b), Some(total_b)) =
            (r0.f64_field("free-hdd-space"), r0.f64_field("total-hdd-space"))
        {
            let free_mb = (free_b / (1024.0 * 1024.0) * 10.0).round() / 10.0;
            let total_mb = (total_b / (1024.0 * 1024.0) * 10.0).round() / 10.0;
            let percent_free = if total_b > 0.0 {
                ((free_b / total_b) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let bad_blocks = r0.f64_field("bad-blocks").unwrap_or(0.0);
            let write_sect_total = r0.f64_field("write-sect-total").unwrap_or(0.0);
            let mut warnings = Vec::new();
            if percent_free < 15.0 {
                warnings.push(format!(
                    "Low internal storage: {percent_free}% ({free_mb} MB free of {total_mb} MB)."
                ));
            }
            if bad_blocks > 0.0 {
                warnings.push(format!("Detected {bad_blocks}% bad blocks on NAND flash."));
            }
            if write_sect_total > 10_000_000.0 {
                warnings.push(format!(
                    "High NAND sector write count ({write_sect_total}). Ensure container data is mounted on external storage."
                ));
            }
            let mut sh = Map::new();
            sh.insert("free_hdd_mb".to_string(), serde_json::json!(free_mb));
            sh.insert("total_hdd_mb".to_string(), serde_json::json!(total_mb));
            sh.insert("percent_free".to_string(), serde_json::json!(percent_free));
            sh.insert("write_sect_total".to_string(), serde_json::json!(write_sect_total));
            sh.insert("bad_blocks".to_string(), serde_json::json!(bad_blocks));
            if !warnings.is_empty() {
                sh.insert(
                    "warnings".to_string(),
                    Value::Array(warnings.into_iter().map(Value::String).collect()),
                );
            }
            storage_health = Value::Object(sh);
        }
    }

    let mut snapshot = Map::new();
    snapshot.insert("identity".to_string(), section_result_to_value(&identity, true));
    snapshot.insert("resource".to_string(), section_result_to_value(&resource, true));
    if !storage_health.is_null() {
        snapshot.insert("storage_health".to_string(), storage_health);
    }
    snapshot.insert("interfaces".to_string(), section_result_to_value(&interfaces, false));
    snapshot.insert("ip_addresses".to_string(), section_result_to_value(&ip_addresses, false));
    snapshot.insert(
        "ipv6_addresses".to_string(),
        section_result_to_value(&ipv6_addresses, false),
    );
    snapshot.insert("bridges".to_string(), section_result_to_value(&bridges, false));
    snapshot.insert("bridge_vlans".to_string(), section_result_to_value(&bridge_vlans, false));
    snapshot.insert("dns".to_string(), section_result_to_value(&dns, true));
    snapshot.insert("dhcp_servers".to_string(), section_result_to_value(&dhcp_servers, false));
    snapshot.insert("scripts".to_string(), section_result_to_value(&scripts, false));
    snapshot.insert("schedulers".to_string(), section_result_to_value(&schedulers, false));

    let mut routing_tables_val = Value::Null;
    let mut routing_rules_val = Value::Null;
    let mut routing_bgp_val = Value::Null;
    let mut routing_ospf_val = Value::Null;
    let mut routes_len: Option<usize> = None;

    if include_routing {
        let (routes, tables, rules, bgp, ospf) = tokio::join!(
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/route",
                ".id,dst-address,gateway,routing-table,distance,active,disabled,comment",
                proto
            ),
            safe_section_query(&ctx.manager, &profile.id, "routing/table", ".id,name,fib,disabled", proto),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "routing/rule",
                ".id,src-address,dst-address,action,table,disabled,comment",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "routing/bgp/session",
                ".id,name,remote.address,remote.as,established,uptime",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "routing/ospf/neighbor",
                ".id,instance,address,router-id,state,adjacency",
                proto
            ),
        );
        routes_len = routes.as_ref().ok().map(Vec::len);
        routing_tables_val = section_result_to_value(&tables, false);
        routing_rules_val = section_result_to_value(&rules, false);
        routing_bgp_val = section_result_to_value(&bgp, false);
        routing_ospf_val = section_result_to_value(&ospf, false);
        snapshot.insert(
            "routing".to_string(),
            serde_json::json!({
                "routes": section_result_to_value(&routes, false),
                "tables": routing_tables_val,
                "rules": routing_rules_val,
                "bgp_sessions": routing_bgp_val,
                "ospf_neighbors": routing_ospf_val,
            }),
        );
    }

    let mut fw_filter_total: Option<usize> = None;
    let mut fw_nat_total: Option<usize> = None;
    let mut fw_addr_list_names = Value::Null;
    if include_fw {
        let (filter, nat, mangle, address_lists) = tokio::join!(
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/firewall/filter",
                ".id,chain,action,protocol,dst-port,in-interface-list,out-interface-list,src-address-list,disabled,comment",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/firewall/nat",
                ".id,chain,action,out-interface-list,src-address,dst-address,dst-port,to-addresses,to-ports,disabled,comment",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/firewall/mangle",
                ".id,chain,action,new-routing-mark,new-packet-mark,disabled,comment",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/firewall/address-list",
                ".id,list,address,disabled,comment",
                proto
            ),
        );

        fw_filter_total = filter.as_ref().ok().map(Vec::len);
        fw_nat_total = nat.as_ref().ok().map(Vec::len);
        let filter_slice = match &filter {
            Ok(v) => Value::Array(v.iter().take(40).cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        let nat_slice = match &nat {
            Ok(v) => Value::Array(v.iter().take(30).cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        let mangle_slice = match &mangle {
            Ok(v) => Value::Array(v.iter().take(20).cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        fw_addr_list_names = match &address_lists {
            Ok(v) => {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for a in v {
                    if let Some(l) = a.opt_str("list") {
                        if seen.insert(l.to_string()) {
                            out.push(Value::String(l.to_string()));
                        }
                    }
                }
                Value::Array(out)
            }
            Err(e) => serde_json::json!({ "unavailable": e }),
        };

        let mut fw_obj = Map::new();
        fw_obj.insert("filter".to_string(), filter_slice);
        if let Some(ft) = fw_filter_total {
            fw_obj.insert("filter_total".to_string(), Value::Number(ft.into()));
        }
        fw_obj.insert("nat".to_string(), nat_slice);
        if let Some(nt) = fw_nat_total {
            fw_obj.insert("nat_total".to_string(), Value::Number(nt.into()));
        }
        fw_obj.insert("mangle".to_string(), mangle_slice);
        fw_obj.insert("address_list_names".to_string(), fw_addr_list_names.clone());
        snapshot.insert("firewall".to_string(), Value::Object(fw_obj));
    }

    if include_vpn_wifi {
        let (wg, wg_peers, wifi, vrrp, conn_tracking) = tokio::join!(
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "interface/wireguard",
                ".id,name,listen-port,public-key,disabled,comment",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "interface/wireguard/peers",
                ".id,interface,name,public-key,allowed-address,endpoint-address,endpoint-port,last-handshake,disabled",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "interface/wifi",
                ".id,name,configuration.ssid,disabled,running",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "interface/vrrp",
                ".id,name,interface,vrid,priority,version,v3-checksum-as-v2,group-authority,sync-connection-tracking,connection-tracking-mode,connection-tracking-port,remote-address,preemption-mode,on-master,on-backup,running,disabled",
                proto
            ),
            safe_section_query(
                &ctx.manager,
                &profile.id,
                "ip/firewall/connection/tracking",
                "enabled,active-ipv4,max-entries",
                proto
            ),
        );
        snapshot.insert(
            "vpn_wifi_ha".to_string(),
            serde_json::json!({
                "wireguard": section_result_to_value(&wg, false),
                "wireguard_peers": section_result_to_value(&wg_peers, false),
                "wifi": section_result_to_value(&wifi, false),
                "vrrp": section_result_to_value(&vrrp, false),
                "connection_tracking": section_result_to_value(&conn_tracking, true),
            }),
        );
    }

    if include_recent_errors > 0 {
        if let Ok(log_entries) = logs {
            let mut problems: Vec<Value> = log_entries
                .into_iter()
                .filter(|e| {
                    let t = e.str_field("topics").to_ascii_lowercase();
                    t.contains("error") || t.contains("critical") || t.contains("warning")
                })
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .take(include_recent_errors)
                .map(Value::Object)
                .collect();
            let _ = &mut problems; // already reversed newest-first slice
            snapshot.insert("recent_problem_logs".to_string(), Value::Array(problems));
        }
    }

    let format_payload = |snap: &RosMap| -> String {
        match resp_fmt {
            ResponseFormat::Json => serde_json::to_string_pretty(&serde_json::json!({
                "router": profile.id,
                "protocol": proto_str,
                "data": snap,
            }))
            .unwrap_or_default(),
            ResponseFormat::Markdown => [
                format!("# Router Snapshot: `{}`", profile.id),
                format!("- **Protocol**: `{proto_str}`"),
                String::new(),
                "```json".to_string(),
                serde_json::to_string_pretty(snap).unwrap_or_default(),
                "```".to_string(),
            ]
            .join("\n"),
        }
    };

    let mut output_text = format_payload(&snapshot);
    if output_text.len() > MAX_RESPONSE_BYTES {
        let mut compact = snapshot.clone();
        if include_fw {
            let mut fw_c = Map::new();
            fw_c.insert(
                "note".to_string(),
                Value::String("Truncated for snapshot byte budget; query mikrotik_manage_firewall for full rules".to_string()),
            );
            if let Some(ft) = fw_filter_total {
                fw_c.insert("filter_total".to_string(), Value::Number(ft.into()));
            }
            if let Some(nt) = fw_nat_total {
                fw_c.insert("nat_total".to_string(), Value::Number(nt.into()));
            }
            fw_c.insert("address_list_names".to_string(), fw_addr_list_names);
            compact.insert("firewall".to_string(), Value::Object(fw_c));
        }
        if include_routing {
            let mut rt_c = Map::new();
            if let Some(rc) = routes_len {
                rt_c.insert("routes_count".to_string(), Value::Number(rc.into()));
            }
            rt_c.insert("tables".to_string(), routing_tables_val);
            rt_c.insert("rules".to_string(), routing_rules_val);
            rt_c.insert("bgp_sessions".to_string(), routing_bgp_val);
            rt_c.insert("ospf_neighbors".to_string(), routing_ospf_val);
            compact.insert("routing".to_string(), Value::Object(rt_c));
        }
        output_text = format_payload(&compact);
    }

    if output_text.len() > MAX_RESPONSE_BYTES {
        let mut min_data = Map::new();
        min_data.insert(
            "identity".to_string(),
            snapshot.get("identity").cloned().unwrap_or(Value::Null),
        );
        min_data.insert(
            "resource".to_string(),
            snapshot.get("resource").cloned().unwrap_or(Value::Null),
        );
        if let Ok(ifaces) = &interfaces {
            min_data.insert("interfaces_count".to_string(), Value::Number(ifaces.len().into()));
        }
        min_data.insert(
            "ip_addresses".to_string(),
            snapshot.get("ip_addresses").cloned().unwrap_or(Value::Null),
        );
        if let Some(rpl) = snapshot.get("recent_problem_logs") {
            min_data.insert("recent_problem_logs".to_string(), rpl.clone());
        }
        min_data.insert(
            "note".to_string(),
            Value::String("Router config is very large; use mikrotik_export_config or domain tools with pagination.".to_string()),
        );
        return Ok(build_single_result(
            &format!("Router Snapshot: {}", profile.id),
            &profile.id,
            proto_str,
            Value::Object(min_data),
            resp_fmt,
            None,
        ));
    }

    Ok(tool_text_result(output_text, None))
}

async fn handle_fleet_overview(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let explicit_routers = args.str_vec("routers");
    let tag_filter = args.opt_str("tag");
    let include_interconnects = args.bool_or("include_interconnects", true);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let mut unknown_entries: Vec<RosMap> = Vec::new();
    let targets = if !explicit_routers.is_empty() {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for id in explicit_routers {
            if !seen.insert(id.clone()) {
                continue;
            }
            if ctx.manager.registry.has(&id) {
                if let Ok(p) = ctx.manager.registry.resolve(Some(&id)) {
                    list.push(p);
                }
            } else {
                let mut m = Map::new();
                m.insert("id".to_string(), Value::String(id.clone()));
                m.insert("reachable".to_string(), Value::Bool(false));
                m.insert(
                    "error".to_string(),
                    Value::String(format!("Unknown router profile '{id}'")),
                );
                unknown_entries.push(m);
            }
        }
        list
    } else if let Some(tag) = tag_filter {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.tags.iter().any(|t| t == tag))
            .collect()
    } else {
        ctx.manager.registry.list()
    };

    let futs = targets.into_iter().map(|profile| {
        let mgr = ctx.manager.clone();
        async move {
            let proto_str = match mgr.resolve_protocol(&profile, req_proto) {
                Ok(p) => p,
                Err(e) => {
                    let mut m = Map::new();
                    m.insert("id".to_string(), Value::String(profile.id));
                    m.insert("host".to_string(), Value::String(profile.host));
                    m.insert(
                        "tags".to_string(),
                        Value::Array(profile.tags.into_iter().map(Value::String).collect()),
                    );
                    m.insert("reachable".to_string(), Value::Bool(false));
                    m.insert("error".to_string(), Value::String(e.raw_message().to_string()));
                    return m;
                }
            };
            let proto = RequestedProtocol::parse_opt(Some(proto_str));
            let (identity, resource) = tokio::join!(
                safe_section_query(&mgr, &profile.id, "system/identity", "name", proto),
                safe_section_query(
                    &mgr,
                    &profile.id,
                    "system/resource",
                    "version,board-name,uptime,cpu-load,free-memory,total-memory",
                    proto
                ),
            );

            if let (Err(id_err), Err(res_err)) = (&identity, &resource) {
                let mut m = Map::new();
                m.insert("id".to_string(), Value::String(profile.id));
                m.insert("host".to_string(), Value::String(profile.host));
                m.insert(
                    "tags".to_string(),
                    Value::Array(profile.tags.into_iter().map(Value::String).collect()),
                );
                m.insert("reachable".to_string(), Value::Bool(false));
                m.insert("protocol".to_string(), Value::String(proto_str.to_string()));
                m.insert(
                    "error".to_string(),
                    Value::String(if res_err.is_empty() {
                        id_err.clone()
                    } else {
                        res_err.clone()
                    }),
                );
                return m;
            }

            let logs = safe_section_query(&mgr, &profile.id, "log", "time,topics,message", proto).await;
            let (recent_err_count, recent_errors): (Option<usize>, Vec<Value>) = match &logs {
                Ok(entries) => {
                    let errs: Vec<&RosMap> = entries
                        .iter()
                        .filter(|l| {
                            let t = l.str_field("topics").to_ascii_lowercase();
                            t.contains("error") || t.contains("critical")
                        })
                        .collect();
                    let cnt = errs.len();
                    let top5 = errs.into_iter().rev().take(5).cloned().map(Value::Object).collect();
                    (Some(cnt), top5)
                }
                Err(_) => (None, Vec::new()),
            };

            let mut entry = Map::new();
            entry.insert("id".to_string(), Value::String(profile.id.clone()));
            entry.insert("host".to_string(), Value::String(profile.host.clone()));
            entry.insert(
                "tags".to_string(),
                Value::Array(profile.tags.into_iter().map(Value::String).collect()),
            );
            entry.insert("reachable".to_string(), Value::Bool(true));
            entry.insert("protocol".to_string(), Value::String(proto_str.to_string()));
            if let Ok(ids) = &identity {
                if let Some(name) = ids.first().and_then(|m| m.get("name")) {
                    entry.insert("identity".to_string(), name.clone());
                }
            }
            entry.insert("resource".to_string(), section_result_to_value(&resource, true));
            if let Some(cnt) = recent_err_count {
                entry.insert("recent_error_count".to_string(), Value::Number(cnt.into()));
            }
            entry.insert("recent_errors".to_string(), Value::Array(recent_errors));

            if include_interconnects {
                let (addrs, wg, wg_peers, bgp, ospf) = tokio::join!(
                    safe_section_query(&mgr, &profile.id, "ip/address", "address,interface,disabled", proto),
                    safe_section_query(
                        &mgr,
                        &profile.id,
                        "interface/wireguard",
                        "name,listen-port,public-key,disabled",
                        proto
                    ),
                    safe_section_query(
                        &mgr,
                        &profile.id,
                        "interface/wireguard/peers",
                        "interface,name,public-key,allowed-address,endpoint-address,last-handshake",
                        proto
                    ),
                    safe_section_query(
                        &mgr,
                        &profile.id,
                        "routing/bgp/session",
                        "name,remote.address,remote.as,established",
                        proto
                    ),
                    safe_section_query(&mgr, &profile.id, "routing/ospf/neighbor", "address,router-id,state", proto),
                );
                entry.insert(
                    "interconnects".to_string(),
                    serde_json::json!({
                        "ip_addresses": section_result_to_value(&addrs, false),
                        "wireguard": section_result_to_value(&wg, false),
                        "wireguard_peers": section_result_to_value(&wg_peers, false),
                        "bgp_sessions": section_result_to_value(&bgp, false),
                        "ospf_neighbors": section_result_to_value(&ospf, false),
                    }),
                );
            }

            entry
        }
    });

    let mut all_items = join_all(futs).await;
    all_items.extend(unknown_entries);

    Ok(build_paginated_result(PaginatedInput {
        title: "Multi-Router Fleet Overview",
        router: "fleet",
        protocol: "rest",
        menu: "fleet",
        all_items,
        limit,
        offset,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_validate_script(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let target_router = resolve_router_param(args);
    let script = args
        .get("script")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("'script' is required"))?;
    let format = args.opt_str("format").unwrap_or("auto");
    let import_dry_run = args.get("import_dry_run").and_then(|v| v.as_bool());
    let include_highlight = args.bool_field("include_highlight");
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let report = validate_router_os_script(
        &ctx.manager,
        ValidateScriptInput {
            router_id: target_router.as_deref(),
            script,
            raw_script: None,
            format,
            import_dry_run,
            protocol: req_proto,
            prefer_read_account: true,
            allow_import_dry_run: matches!(ctx.access_mode.as_str(), "admin" | "operator"),
        },
    )
    .await?;

    let mut data = Map::new();
    data.insert("valid".to_string(), Value::Bool(report.valid));
    data.insert("status".to_string(), Value::String(report.status.clone()));
    data.insert(
        "detected_format".to_string(),
        Value::String(report.detected_format.clone()),
    );
    data.insert(
        "errors".to_string(),
        serde_json::to_value(&report.highlight.issues).unwrap_or(Value::Array(Vec::new())),
    );
    if let Some(ref reason) = report.reason {
        data.insert("reason".to_string(), Value::String(reason.clone()));
    }
    if include_highlight {
        data.insert(
            "highlight".to_string(),
            serde_json::to_value(&report.highlight).unwrap_or(Value::Null),
        );
    }
    if let Some(ref dry) = report.import_dry_run {
        data.insert(
            "import_dry_run".to_string(),
            serde_json::to_value(dry).unwrap_or(Value::Null),
        );
    }
    data.insert(
        "safe_mode_estimate".to_string(),
        serde_json::to_value(&report.safe_mode_estimate).unwrap_or(Value::Null),
    );

    Ok(build_single_result(
        &format!(
            "RouterOS Script Syntax Validation ({})",
            report.status.to_ascii_uppercase()
        ),
        &report.router,
        &report.protocol,
        Value::Object(data),
        resp_fmt,
        None,
    ))
}

async fn handle_watch_logs(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let duration_sec = args.u64_field("duration_sec").unwrap_or(5).clamp(1, 20);
    let max_items = args.u64_field("max_items").unwrap_or(50).clamp(1, 200) as usize;
    let topics_contains = args.opt_str("topics_contains");
    let resp_fmt = ResponseFormat::from_args(args);

    ctx.progress
        .report(
            0.0,
            Some(duration_sec as f64),
            Some(&format!(
                "Listening for live RouterOS logs ({duration_sec}s)..."
            )),
        )
        .await;

    let (router_id, mut items, _cancelled) = ctx
        .manager
        .stream_binary(
            resolve_router_param(args).as_deref(),
            ApiStreamOptions {
                command: "/log/listen".to_string(),
                params: None,
                queries: None,
                proplist: None,
                order_by: None,
                duration_ms: duration_sec * 1000,
                max_items,
            },
        )
        .await?;

    if let Some(needle) = topics_contains {
        let lower = needle.to_ascii_lowercase();
        items.retain(|item| item.str_field("topics").to_ascii_lowercase().contains(&lower));
    }

    ctx.progress
        .report(
            duration_sec as f64,
            Some(duration_sec as f64),
            Some(&format!("Collected {} live log event(s)", items.len())),
        )
        .await;

    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Live Log Stream ({duration_sec}s)"),
        router: &router_id,
        protocol: "api",
        menu: "log/listen",
        all_items: items,
        limit: max_items,
        offset: 0,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_analyze_logs(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let all_routers = args.bool_field("all_routers");
    let topics_filter: Vec<String> = args
        .str_vec("topics")
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let tail_per_router = args.u64_field("tail_per_router").unwrap_or(300).clamp(10, 1000) as usize;
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let target_profiles = if all_routers {
        ctx.manager.registry.list()
    } else {
        vec![ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?]
    };
    let single_id = target_profiles
        .first()
        .map(|p| p.id.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let futs = target_profiles.into_iter().map(|profile| {
        let mgr = ctx.manager.clone();
        let wanted = topics_filter.clone();
        async move {
            let outcome: crate::errors::AppResult<Value> = async {
                let proto_str = mgr.resolve_protocol(&profile, req_proto)?;
                let res = mgr
                    .query_menu(QueryMenuOptions {
                        router_id: Some(profile.id.clone()),
                        menu_path: "log".to_string(),
                        proplist: Some(".id,time,topics,message".to_string()),
                        protocol: req_proto,
                        read_only: Some(true),
                        ..Default::default()
                    })
                    .await?;

                let skip_cnt = res.items.len().saturating_sub(tail_per_router);
                let mut slice: Vec<RosMap> = res.items.into_iter().skip(skip_cnt).collect();
                if !wanted.is_empty() {
                    slice.retain(|entry| {
                        let t = entry.str_field("topics").to_ascii_lowercase();
                        wanted.iter().any(|w| t.contains(w))
                    });
                }

                let mut topic_counts: BTreeMap<String, usize> = BTreeMap::new();
                struct PatEntry {
                    count: usize,
                    topics: String,
                    last_time: String,
                    sample: String,
                }
                let mut pattern_counts: HashMap<String, PatEntry> = HashMap::new();

                for entry in &slice {
                    let topics_str = entry.str_field("topics");
                    let msg = entry.str_field("message");
                    let time = entry.str_field("time");
                    for tok in topics_str.split(',') {
                        let trimmed = tok.trim();
                        if !trimmed.is_empty() {
                            *topic_counts.entry(trimmed.to_string()).or_insert(0) += 1;
                        }
                    }
                    let step1 = IP_MASK_RE.replace_all(msg, "<IP>");
                    let normalized = MAC_MASK_RE.replace_all(&step1, "<MAC>").into_owned();
                    if let Some(prev) = pattern_counts.get_mut(&normalized) {
                        prev.count += 1;
                        prev.last_time = time.to_string();
                        prev.sample = msg.to_string();
                    } else {
                        pattern_counts.insert(
                            normalized,
                            PatEntry {
                                count: 1,
                                topics: topics_str.to_string(),
                                last_time: time.to_string(),
                                sample: msg.to_string(),
                            },
                        );
                    }
                }

                let mut patterns: Vec<PatEntry> = pattern_counts.into_values().collect();
                patterns.sort_by_key(|p| std::cmp::Reverse(p.count));
                let top_patterns: Vec<Value> = patterns
                    .into_iter()
                    .take(15)
                    .map(|p| {
                        serde_json::json!({
                            "count": p.count,
                            "topics": p.topics,
                            "lastTime": p.last_time,
                            "sample": p.sample,
                        })
                    })
                    .collect();

                let errs: Vec<Value> = slice
                    .iter()
                    .filter(|e| {
                        let t = e.str_field("topics").to_ascii_lowercase();
                        t.contains("error") || t.contains("critical") || t.contains("warning")
                    })
                    .rev()
                    .take(15)
                    .cloned()
                    .map(Value::Object)
                    .collect();

                Ok(serde_json::json!({
                    "router": profile.id,
                    "protocol": proto_str,
                    "inspected_entries": slice.len(),
                    "topic_counts": topic_counts,
                    "top_patterns": top_patterns,
                    "recent_warnings_and_errors": errs,
                }))
            }
            .await;

            match outcome {
                Ok(v) => v,
                Err(e) => serde_json::json!({
                    "router": profile.id,
                    "error": e.raw_message(),
                }),
            }
        }
    });

    let reports = join_all(futs).await;
    Ok(build_single_result(
        &if all_routers {
            "Fleet Log Analysis & Triage".to_string()
        } else {
            format!("Log Analysis: {single_id}")
        },
        if all_routers { "fleet" } else { &single_id },
        "gateway",
        Value::Array(reports),
        resp_fmt,
        None,
    ))
}

async fn handle_manage_logging(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?
        .to_string();
    let menu_path = match target {
        "rules" => "system/logging",
        "actions" => "system/logging/action",
        other => return Err(AppError::validation(format!("Unknown logging target '{other}'"))),
    };
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Logging ({target})"),
            action,
            singleton: false,
            id: args.opt_str("id").map(ToString::to_string),
            params: args.obj_field("params").cloned(),
            filter_params: None,
            rest_query: None,
            api_queries: None,
            proplist: None,
            order_by: None,
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

fn canonical_compare_item(item: &RosMap) -> String {
    let mut keys: Vec<&String> = item.keys().filter(|k| k.as_str() != ".id").collect();
    keys.sort();
    let pairs: Vec<(&String, Value)> = keys
        .into_iter()
        .map(|k| {
            let v = item
                .get(k)
                .cloned()
                .unwrap_or_else(|| Value::String(String::new()));
            (k, v)
        })
        .collect();
    serde_json::to_string(&pairs).unwrap_or_default()
}

fn diff_set<F>(
    a: &Result<Vec<RosMap>, String>,
    b: &Result<Vec<RosMap>, String>,
    key_fn: F,
    compare_order: bool,
) -> Value
where
    F: Fn(&RosMap) -> String,
{
    let (Ok(a_items), Ok(b_items)) = (a, b) else {
        let a_val = match a {
            Ok(v) => Value::Array(v.iter().cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        let b_val = match b {
            Ok(v) => Value::Array(v.iter().cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        return serde_json::json!({ "primary": a_val, "secondary": b_val });
    };

    let group_by_key = |items: &[RosMap]| -> HashMap<String, Vec<String>> {
        let mut groups: HashMap<String, Vec<String>> = HashMap::new();
        for item in items {
            groups
                .entry(key_fn(item))
                .or_default()
                .push(canonical_compare_item(item));
        }
        groups
    };

    let map_a = group_by_key(a_items);
    let map_b = group_by_key(b_items);
    let all_keys: BTreeSet<&String> = map_a.keys().chain(map_b.keys()).collect();

    let mut only_in_primary = Vec::new();
    let mut only_in_secondary = Vec::new();
    let mut differing_fields = Vec::new();
    let append_keys = |target: &mut Vec<String>, key: &str, count: usize| {
        for _ in 0..count {
            if target.len() >= 30 {
                break;
            }
            target.push(key.to_string());
        }
    };

    for key in all_keys {
        let fp_a = map_a.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let fp_b = map_b.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let mut rem_b: HashMap<&str, usize> = HashMap::new();
        for fp in fp_b {
            *rem_b.entry(fp.as_str()).or_insert(0) += 1;
        }
        let mut un_a = 0_usize;
        let mut un_b = fp_b.len();
        for fp in fp_a {
            if let Some(c) = rem_b.get_mut(fp.as_str()) {
                if *c > 0 {
                    *c -= 1;
                    un_b -= 1;
                    continue;
                }
            }
            un_a += 1;
        }
        let diff_count = un_a.min(un_b);
        append_keys(&mut differing_fields, key, diff_count);
        append_keys(&mut only_in_primary, key, un_a - diff_count);
        append_keys(&mut only_in_secondary, key, un_b - diff_count);
    }

    let mut out = Map::new();
    out.insert("primary_count".to_string(), Value::Number(a_items.len().into()));
    out.insert("secondary_count".to_string(), Value::Number(b_items.len().into()));
    out.insert(
        "only_in_primary".to_string(),
        Value::Array(only_in_primary.into_iter().map(Value::String).collect()),
    );
    out.insert(
        "only_in_secondary".to_string(),
        Value::Array(only_in_secondary.into_iter().map(Value::String).collect()),
    );
    out.insert(
        "differing_fields".to_string(),
        Value::Array(differing_fields.into_iter().map(Value::String).collect()),
    );
    if compare_order {
        let order_match = a_items.len() == b_items.len()
            && a_items
                .iter()
                .zip(b_items.iter())
                .all(|(x, y)| canonical_compare_item(x) == canonical_compare_item(y));
        out.insert("order_match".to_string(), Value::Bool(order_match));
    }
    Value::Object(out)
}

async fn handle_compare_routers(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let p1_id = args
        .opt_str("primary_router")
        .ok_or_else(|| AppError::validation("'primary_router' is required"))?;
    let p2_id = args
        .opt_str("secondary_router")
        .ok_or_else(|| AppError::validation("'secondary_router' is required"))?;
    let p1 = ctx.manager.registry.resolve(Some(p1_id))?;
    let p2 = ctx.manager.registry.resolve(Some(p2_id))?;
    let req_proto = resolve_protocol_param(args);
    let proto1 = RequestedProtocol::parse_opt(Some(ctx.manager.resolve_protocol(&p1, req_proto)?));
    let proto2 = RequestedProtocol::parse_opt(Some(ctx.manager.resolve_protocol(&p2, req_proto)?));
    let resp_fmt = ResponseFormat::from_args(args);

    let sections: Vec<String> = match args.arr_field("sections") {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        None => vec![
            "system",
            "vrrp",
            "ip_addresses",
            "routes",
            "firewall_filter",
            "firewall_nat",
            "address_lists",
            "dhcp",
            "dns_static",
            "scripts",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    };
    let sec_set: BTreeSet<&str> = sections.iter().map(String::as_str).collect();

    let sys_fut = async {
        if !sec_set.contains("system") {
            return None;
        }
        let (r1, r2, p1_pkg, p2_pkg) = tokio::join!(
            safe_section_query(&ctx.manager, &p1.id, "system/resource", "version,board-name,architecture-name", proto1),
            safe_section_query(&ctx.manager, &p2.id, "system/resource", "version,board-name,architecture-name", proto2),
            safe_section_query(&ctx.manager, &p1.id, "system/package", "name,version,disabled", proto1),
            safe_section_query(&ctx.manager, &p2.id, "system/package", "name,version,disabled", proto2),
        );
        let v1 = r1.as_ref().ok().and_then(|v| v.first()).and_then(|m| m.opt_string("version"));
        let v2 = r2.as_ref().ok().and_then(|v| v.first()).and_then(|m| m.opt_string("version"));
        Some(serde_json::json!({
            "primary": section_result_to_value(&r1, true),
            "secondary": section_result_to_value(&r2, true),
            "version_match": v1.is_some() && v1 == v2,
            "packages_diff": diff_set(&p1_pkg, &p2_pkg, |x| format!("{}:{}", x.str_field("name"), x.str_field("version")), false),
        }))
    };

    let vrrp_fut = async {
        if !sec_set.contains("vrrp") {
            return None;
        }
        let vrrp_props = "name,interface,vrid,priority,version,v3-checksum-as-v2,group-authority,sync-connection-tracking,connection-tracking-mode,connection-tracking-port,remote-address,preemption-mode,on-master,on-backup,running,disabled";
        let (v1, v2, ct1, ct2) = tokio::join!(
            safe_section_query(&ctx.manager, &p1.id, "interface/vrrp", vrrp_props, proto1),
            safe_section_query(&ctx.manager, &p2.id, "interface/vrrp", vrrp_props, proto2),
            safe_section_query(&ctx.manager, &p1.id, "ip/firewall/connection/tracking", "enabled,active-ipv4", proto1),
            safe_section_query(&ctx.manager, &p2.id, "ip/firewall/connection/tracking", "enabled,active-ipv4", proto2),
        );
        Some(serde_json::json!({
            "primary_vrrp": section_result_to_value(&v1, false),
            "secondary_vrrp": section_result_to_value(&v2, false),
            "primary_connection_tracking": section_result_to_value(&ct1, true),
            "secondary_connection_tracking": section_result_to_value(&ct2, true),
        }))
    };

    let simple_defs: Vec<(&str, &str, &str)> = vec![
        ("interfaces", "interface", "name,type,mtu,disabled"),
        ("ip_addresses", "ip/address", "address,interface,disabled"),
        ("routes", "ip/route", "dst-address,gateway,routing-table,distance,disabled"),
        ("firewall_filter", "ip/firewall/filter", "chain,action,protocol,dst-port,src-address,dst-address,in-interface-list,out-interface-list,disabled,comment"),
        ("firewall_nat", "ip/firewall/nat", "chain,action,out-interface-list,dst-port,to-addresses,to-ports,disabled,comment"),
        ("address_lists", "ip/firewall/address-list", "list,address,disabled"),
        ("dhcp", "ip/dhcp-server", "name,interface,address-pool,disabled"),
        ("dns_static", "ip/dns/static", "name,address,type,disabled"),
        ("wireguard", "interface/wireguard", "name,listen-port,disabled"),
        ("scripts", "system/script", "name,policy,source"),
        ("scheduler", "system/scheduler", "name,interval,on-event,disabled"),
    ];

    let simple_futs = simple_defs.into_iter().filter(|(sec, _, _)| sec_set.contains(sec)).map(|(sec, menu, proplist)| {
        let mgr = ctx.manager.clone();
        let id1 = p1.id.clone();
        let id2 = p2.id.clone();
        async move {
            let (a, b) = tokio::join!(
                safe_section_query(&mgr, &id1, menu, proplist, proto1),
                safe_section_query(&mgr, &id2, menu, proplist, proto2),
            );
            let order_sens = sec == "firewall_filter" || sec == "firewall_nat";
            let d = diff_set(
                &a,
                &b,
                |x| match sec {
                    "interfaces" => format!("{} ({})", x.str_field("name"), x.str_field("type")),
                    "ip_addresses" => format!("{} @ {}", x.str_field("address"), x.str_field("interface")),
                    "routes" => format!(
                        "{}:{}->{}",
                        x.opt_str("routing-table").unwrap_or("main"),
                        x.str_field("dst-address"),
                        x.str_field("gateway")
                    ),
                    "firewall_filter" => format!(
                        "{}|{}|{}|{}|{}",
                        x.str_field("chain"),
                        x.str_field("action"),
                        x.str_field("protocol"),
                        x.str_field("dst-port"),
                        x.str_field("comment")
                    ),
                    "firewall_nat" => format!(
                        "{}|{}|{}|{}|{}",
                        x.str_field("chain"),
                        x.str_field("action"),
                        x.str_field("dst-port"),
                        x.str_field("to-addresses"),
                        x.str_field("comment")
                    ),
                    "address_lists" => format!("{}:{}", x.str_field("list"), x.str_field("address")),
                    "dhcp" => format!(
                        "{}@{}:{}",
                        x.str_field("name"),
                        x.str_field("interface"),
                        x.str_field("address-pool")
                    ),
                    "dns_static" => format!("{}->{}", x.str_field("name"), x.str_field("address")),
                    "wireguard" => format!("{}:{}", x.str_field("name"), x.string_val("listen-port")),
                    "scripts" => {
                        let mut hasher = Sha256::new();
                        hasher.update(x.str_field("source").as_bytes());
                        let hex = hex::encode(hasher.finalize());
                        format!("{} (sha256:{})", x.str_field("name"), &hex[..12])
                    }
                    "scheduler" => format!(
                        "{}@{}:{}",
                        x.str_field("name"),
                        x.str_field("interval"),
                        x.str_field("on-event")
                    ),
                    _ => String::new(),
                },
                order_sens,
            );
            (sec.to_string(), d)
        }
    });

    let (sys_val, vrrp_val, simple_results) = tokio::join!(sys_fut, vrrp_fut, join_all(simple_futs));
    let mut checks = Map::new();
    if let Some(sv) = sys_val {
        checks.insert("system".to_string(), sv);
    }
    if let Some(vv) = vrrp_val {
        checks.insert("vrrp".to_string(), vv);
    }
    for (sec, d) in simple_results {
        checks.insert(sec, d);
    }

    let report = serde_json::json!({
        "primary_router": p1.id,
        "secondary_router": p2.id,
        "checks": checks,
    });

    Ok(build_single_result(
        &format!("Cluster Comparison: {} vs {}", p1.id, p2.id),
        &format!("{} <-> {}", p1.id, p2.id),
        "gateway",
        report,
        resp_fmt,
        None,
    ))
}

async fn handle_fleet_execute(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let shared_script = args.get("script").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let per_router_scripts = args.obj_field("per_router_scripts");
    if shared_script.is_none() && per_router_scripts.is_none_or(|m| m.is_empty()) {
        return Err(AppError::msg("Provide 'script' and/or 'per_router_scripts'."));
    }

    let explicit_routers = args.str_vec("routers");
    let tag_filter = args.opt_str("tag");
    let all_routers = args.bool_field("all_routers");
    let per_router_vars = args.obj_field("per_router_vars");
    let canary_router = args.opt_str("canary_router").map(ToString::to_string);
    let snapshot_before = args.bool_field("snapshot_before");
    let verify_after = args.bool_field("verify_after");
    let verify_ping = args.opt_str("verify_ping").map(ToString::to_string);
    let validate_first = args.bool_or("validate_first", true);
    let script_format = args.opt_str("script_format").unwrap_or("auto");
    let import_dry_run = args.get("import_dry_run").and_then(|v| v.as_bool());
    let dry_run = args.bool_field("dry_run");
    if ctx.deny_power_actions && !dry_run {
        return Err(AppError::msg("Fleet script execution is disabled by denyPowerActions."));
    }
    let safe_mode = args.bool_or("safe_mode", true);
    let execution_mode = args.opt_str("execution_mode").unwrap_or("parallel");
    let stop_on_error = args.bool_field("stop_on_error");
    let as_string = args.bool_or("as_string", true);
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let target_ids: Vec<String> = if !explicit_routers.is_empty() {
        let mut seen = BTreeSet::new();
        explicit_routers
            .into_iter()
            .filter(|id| seen.insert(id.clone()))
            .collect()
    } else if let Some(prs) = per_router_scripts.filter(|m| !m.is_empty() && tag_filter.is_none() && !all_routers) {
        prs.keys().cloned().collect()
    } else if let Some(tag) = tag_filter {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.tags.iter().any(|t| t == tag))
            .map(|p| p.id)
            .collect()
    } else if all_routers {
        ctx.manager.registry.list().into_iter().map(|p| p.id).collect()
    } else {
        return Err(AppError::msg(
            "Explicit target selection required: specify 'routers', 'per_router_scripts', 'tag', or 'all_routers=true'.",
        ));
    };

    if target_ids.is_empty() {
        return Err(AppError::msg("No target routers matched the provided selection."));
    }

    let missing: Vec<&str> = target_ids
        .iter()
        .filter(|id| !ctx.manager.registry.has(id))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        let available: Vec<String> = ctx
            .manager
            .registry
            .list()
            .into_iter()
            .map(|p| p.id)
            .collect();
        return Err(AppError::msg(format!(
            "Unknown target router(s): {}. Available: {}",
            missing.join(", "),
            if available.is_empty() {
                "none".to_string()
            } else {
                available.join(", ")
            }
        )));
    }

    if let Some(ref canary) = canary_router {
        if !target_ids.contains(canary) {
            return Err(AppError::msg(format!(
                "canary_router '{canary}' must be included in the target routers ({}).",
                target_ids.join(", ")
            )));
        }
    }

    if !as_string && (safe_mode || canary_router.is_some()) {
        return Err(AppError::msg(
            "as_string=false (fire-and-forget async /execute) cannot be combined with safe_mode=true or canary_router because RouterOS returns immediately before script completion or rollback.",
        ));
    }

    struct PlanItem {
        profile: crate::config::RouterProfile,
        script: String,
        final_script: String,
    }

    let mut plan = Vec::with_capacity(target_ids.len());
    for id in &target_ids {
        let raw_script = per_router_scripts
            .and_then(|m| m.get(id))
            .and_then(|v| v.as_str())
            .or(shared_script)
            .ok_or_else(|| {
                AppError::msg(format!(
                    "No script specified for router '{id}' (not in 'per_router_scripts' and no shared 'script' fallback)."
                ))
            })?;
        let profile = ctx.manager.registry.resolve(Some(id))?;
        let vars = per_router_vars.and_then(|m| m.get(id)).and_then(Value::as_object);

        let mut render_err: Option<String> = None;
        let script = TEMPLATE_VAR_RE
            .replace_all(raw_script, |caps: &regex::Captures<'_>| {
                let key = &caps[1];
                if key == "router.id" {
                    return profile.id.clone();
                }
                if key == "router.host" {
                    return profile.host.clone();
                }
                if key == "router.tags" {
                    return profile.tags.join(",");
                }
                if let Some(var_key) = key.strip_prefix("vars.") {
                    if let Some(v) = vars.and_then(|vm| vm.get(var_key)) {
                        return val_to_str(v);
                    }
                    render_err = Some(format!(
                        "Unresolved template variable '{{{{{key}}}}}' for router '{}'. Provide it in 'per_router_vars.{}.{var_key}'.",
                        profile.id, profile.id
                    ));
                    return caps[0].to_string();
                }
                caps[0].to_string()
            })
            .into_owned();

        if let Some(err) = render_err {
            return Err(AppError::msg(err));
        }
        let final_script = if safe_mode {
            wrap_script_with_safe_mode(
                &script,
                &SafeModeWrapOptions {
                    verify_after,
                    verify_ping: verify_ping.clone(),
                    defer_release: false,
                },
            )?
        } else {
            script.clone()
        };
        plan.push(PlanItem {
            profile,
            script,
            final_script,
        });
    }

    let total_steps = (plan.len() * usize::from(validate_first || dry_run)
        + if snapshot_before && !dry_run {
            plan.len()
        } else {
            0
        }
        + if dry_run { 0 } else { plan.len() }) as f64;
    let progress_counter = Arc::new(AtomicUsize::new(0));

    if validate_first || dry_run {
        ctx.progress
            .report(
                0.0,
                Some(total_steps),
                Some("Phase 1: Validating syntax across targets..."),
            )
            .await;

        let check_futs = plan.iter().map(|item| {
            let cnt_ref = Arc::clone(&progress_counter);
            async move {
                let res = validate_router_os_script(
                    &ctx.manager,
                    ValidateScriptInput {
                        router_id: Some(&item.profile.id),
                        script: &item.final_script,
                        raw_script: Some(&item.script),
                        format: script_format,
                        import_dry_run,
                        protocol: req_proto,
                        prefer_read_account: true,
                        allow_import_dry_run: ctx.access_mode != "readonly",
                    },
                )
                .await;
                let cur = cnt_ref.fetch_add(1, Ordering::Relaxed) + 1;
                match res {
                    Ok(report) => {
                        ctx.progress
                            .report(
                                cur as f64,
                                Some(total_steps),
                                Some(&format!("Validated {} ({})", item.profile.id, report.status)),
                            )
                            .await;
                        let mut obj = Map::new();
                        obj.insert("router".to_string(), Value::String(item.profile.id.clone()));
                        obj.insert("valid".to_string(), Value::Bool(report.valid));
                        obj.insert("status".to_string(), Value::String(report.status));
                        obj.insert(
                            "detected_format".to_string(),
                            Value::String(report.detected_format),
                        );
                        obj.insert(
                            "errors".to_string(),
                            serde_json::to_value(&report.highlight.issues)
                                .unwrap_or(Value::Array(Vec::new())),
                        );
                        obj.insert(
                            "safe_mode_estimate".to_string(),
                            serde_json::to_value(&report.safe_mode_estimate).unwrap_or(Value::Null),
                        );
                        if let Some(dry) = report.import_dry_run {
                            obj.insert(
                                "import_dry_run".to_string(),
                                serde_json::to_value(dry).unwrap_or(Value::Null),
                            );
                        }
                        if let Some(reason) = report.reason {
                            obj.insert("error".to_string(), Value::String(reason));
                        }
                        obj
                    }
                    Err(e) => {
                        ctx.progress
                            .report(
                                cur as f64,
                                Some(total_steps),
                                Some(&format!("Validation error on {}", item.profile.id)),
                            )
                            .await;
                        serde_json::json!({
                            "router": item.profile.id,
                            "valid": false,
                            "status": "unknown",
                            "detected_format": "inline",
                            "errors": [],
                            "error": e.raw_message(),
                        })
                        .as_object()
                        .cloned()
                        .unwrap()
                    }
                }
            }
        });

        let validation_results = join_all(check_futs).await;
        let all_valid = validation_results
            .iter()
            .all(|v| v.bool_field("valid") && v.str_field("status") == "valid");

        if dry_run {
            let valid_count = validation_results
                .iter()
                .filter(|v| v.bool_field("valid"))
                .count();
            return Ok(build_single_result(
                &format!(
                    "Fleet Dry-Run Validation ({valid_count}/{} valid)",
                    validation_results.len()
                ),
                "fleet",
                "gateway",
                serde_json::json!({
                    "dry_run": true,
                    "validation_passed": all_valid,
                    "total": validation_results.len(),
                    "validation": validation_results,
                }),
                resp_fmt,
                None,
            ));
        }

        if !all_valid {
            let failed_list: Vec<String> = validation_results
                .iter()
                .filter(|v| !v.bool_field("valid") || v.str_field("status") != "valid")
                .map(|v| {
                    let detail = v
                        .opt_string("error")
                        .unwrap_or_else(|| {
                            serde_json::to_string(
                                v.get("errors").unwrap_or(&Value::Array(Vec::new())),
                            )
                            .unwrap_or_default()
                        });
                    format!(
                        "{} [{}]: {detail}",
                        v.str_field("router"),
                        v.str_field("status")
                    )
                })
                .collect();
            return Ok(tool_error_result(format!(
                "Pre-flight validation failed — aborted fleet execution with ZERO routers modified. Details: {}",
                failed_list.join("; ")
            )));
        }
    }

    let mut pre_snapshots: BTreeMap<String, String> = BTreeMap::new();
    if snapshot_before {
        let cur = progress_counter.load(Ordering::Relaxed);
        ctx.progress
            .report(
                cur as f64,
                Some(total_steps),
                Some("Capturing pre-change config snapshots..."),
            )
            .await;

        let snap_futs = plan.iter().map(|item| {
            let cnt_ref = Arc::clone(&progress_counter);
            async move {
                let exported = export_full_router_config(
                    &ctx.manager,
                    ExportRouterConfigOptions {
                        router_id: Some(item.profile.id.clone()),
                        protocol: req_proto,
                        ..Default::default()
                    },
                )
                .await?;
                let meta = ctx.manager.snapshot_store.save_snapshot(SaveSnapshotInput {
                    router_id: item.profile.id.clone(),
                    rsc: exported.rsc,
                    label: Some("pre-fleet-execute".to_string()),
                    menu_path: None,
                    show_sensitive: false,
                    router_version: None,
                    board_name: None,
                    retention: None,
                    truncated: exported.truncated,
                    incomplete: exported.incomplete,
                    menu_errors: exported.menu_errors.clone(),
                })?;
                let cur = cnt_ref.fetch_add(1, Ordering::Relaxed) + 1;
                ctx.progress
                    .report(
                        cur as f64,
                        Some(total_steps),
                        Some(&format!("Snapshotted {}", item.profile.id)),
                    )
                    .await;
                Ok::<_, AppError>((
                    item.profile.id.clone(),
                    meta.id,
                    exported.truncated,
                    exported.incomplete,
                    exported.menu_errors,
                ))
            }
        });

        let snap_results = futures_util::future::try_join_all(snap_futs).await?;
        let mut bad_details = Vec::new();
        for (rid, sid, trunc, inc, menu_errs) in snap_results {
            pre_snapshots.insert(rid.clone(), sid.clone());
            if trunc || inc {
                let mut reasons = Vec::new();
                if trunc {
                    reasons.push("truncated".to_string());
                }
                if !menu_errs.is_empty() {
                    reasons.push(menu_errs.join(", "));
                }
                if reasons.is_empty() {
                    reasons.push("empty/incomplete".to_string());
                }
                bad_details.push(format!("{rid} (snapshot {sid}: {})", reasons.join("; ")));
            }
        }
        if !bad_details.is_empty() {
            return Ok(tool_error_result(format!(
                "Pre-change snapshot verification failed (incomplete or truncated export) — aborted fleet execution with ZERO routers modified. Details: {}",
                bad_details.join("; ")
            )));
        }
    }

    let pre_snap_ref = &pre_snapshots;
    let run_single_target = |item: &PlanItem| {
        let mgr = ctx.manager.clone();
        let cnt_ref = Arc::clone(&progress_counter);
        let verify_ping_c = verify_ping.clone();
        let pid = item.profile.id.clone();
        let item_script = item.script.clone();
        async move {
            let started = Instant::now();
            mgr.with_router_lock(&pid, || async {
                mgr.audit_logger
                    .ensure_router_audit_logging(&mgr, Some(&pid))
                    .await;

                let exec_res = execute_script_with_managed_safe_mode(
                    &mgr,
                    ManagedSafeModeOptions {
                        router_id: Some(pid.clone()),
                        script: item_script.clone(),
                        safe_mode,
                        as_string: Some(as_string),
                        output_file: None,
                        verify_after,
                        verify_ping: verify_ping_c,
                        protocol: req_proto,
                        timeout_ms: Some(65_000),
                    },
                )
                .await;

                let dur_ms = started.elapsed().as_millis() as u64;
                let (status_str, commit_status, error_text, result_map) = match exec_res {
                    Ok(er) => {
                        let cstat = er.commit_status;
                        let mut m = Map::new();
                        m.insert("router".to_string(), Value::String(pid.clone()));
                        m.insert("protocol".to_string(), Value::String(er.protocol.to_string()));
                        m.insert(
                            "commit_status".to_string(),
                            Value::String(cstat.as_str().to_string()),
                        );
                        m.insert("durationMs".to_string(), Value::Number(dur_ms.into()));
                        m.insert("safe_mode".to_string(), Value::Bool(safe_mode));
                        m.insert(
                            "safe_mode_estimate".to_string(),
                            serde_json::to_value(&er.safe_mode_estimate).unwrap_or(Value::Null),
                        );
                        if let Some(ps) = pre_snap_ref.get(&pid) {
                            m.insert("pre_snapshot_id".to_string(), Value::String(ps.clone()));
                        }
                        if !er.ok {
                            let err = er.error.unwrap_or_else(|| "Execution failed".to_string());
                            m.insert("status".to_string(), Value::String("error".to_string()));
                            if let Some(out) = er.output {
                                m.insert("output".to_string(), out);
                            }
                            m.insert("error".to_string(), Value::String(err.clone()));
                            let cur = cnt_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            ctx.progress
                                .report(
                                    cur as f64,
                                    Some(total_steps),
                                    Some(&format!("Failed on {pid} ({})", cstat.as_str())),
                                )
                                .await;
                            ("error", cstat, Some(err), m)
                        } else {
                            m.insert("status".to_string(), Value::String("ok".to_string()));
                            if let Some(v) = er.verification {
                                m.insert("verification".to_string(), Value::Object(v));
                            }
                            m.insert(
                                "output".to_string(),
                                er.output.unwrap_or(Value::Null),
                            );
                            let cur = cnt_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            ctx.progress
                                .report(
                                    cur as f64,
                                    Some(total_steps),
                                    Some(&format!("Applied on {pid}")),
                                )
                                .await;
                            ("ok", cstat, None, m)
                        }
                    }
                    Err(e) => {
                        let cstat = if safe_mode {
                            SafeModeCommitStatus::Unknown
                        } else {
                            SafeModeCommitStatus::NotApplicable
                        };
                        let err = e.raw_message().to_string();
                        let mut m = Map::new();
                        m.insert("router".to_string(), Value::String(pid.clone()));
                        m.insert("status".to_string(), Value::String("error".to_string()));
                        m.insert(
                            "commit_status".to_string(),
                            Value::String(cstat.as_str().to_string()),
                        );
                        m.insert("durationMs".to_string(), Value::Number(dur_ms.into()));
                        m.insert("safe_mode".to_string(), Value::Bool(safe_mode));
                        if let Some(ps) = pre_snap_ref.get(&pid) {
                            m.insert("pre_snapshot_id".to_string(), Value::String(ps.clone()));
                        }
                        m.insert("error".to_string(), Value::String(err.clone()));
                        let cur = cnt_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        ctx.progress
                            .report(
                                cur as f64,
                                Some(total_steps),
                                Some(&format!("Failed on {pid}")),
                            )
                            .await;
                        ("error", cstat, Some(err), m)
                    }
                };

                let mut audit_args = Map::new();
                audit_args.insert("router".to_string(), Value::String(pid.clone()));
                audit_args.insert("script".to_string(), Value::String(item_script.clone()));
                audit_args.insert("safe_mode".to_string(), Value::Bool(safe_mode));

                let entry = mgr.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(pid.clone()),
                    protocol: Some(req_proto.as_str().to_string()),
                    tool: "mikrotik_fleet_execute".to_string(),
                    action: format!("fleet_execute:{execution_mode}"),
                    target: Some(if safe_mode {
                        format!("safe_mode:{}", commit_status.as_str())
                    } else {
                        "inline".to_string()
                    }),
                    mutating: true,
                    status: status_str.to_string(),
                    duration_ms: dur_ms,
                    args: Some(audit_args),
                    error: error_text,
                }).await;

                mgr.audit_logger
                    .emit_router_marker(
                        &mgr,
                        crate::logging::RouterLogMarker {
                            router_id: Some(&pid),
                            tool: &entry.tool,
                            action: &entry.action,
                            target: entry.target.as_deref(),
                            status: status_str,
                            error: entry.error.as_deref(),
                        },
                    )
                    .await;

                result_map
            })
            .await
        }
    };

    let mut execution_results: Vec<RosMap> = Vec::new();
    let mut remaining_refs: Vec<&PlanItem> = plan.iter().collect();
    let mut canary_aborted = false;
    let mut canary_outcome: Option<RosMap> = None;

    if let Some(ref canary_id) = canary_router {
        let canary_item = plan
            .iter()
            .find(|p| &p.profile.id == canary_id)
            .expect("canary verified in target_ids");
        remaining_refs = plan.iter().filter(|p| &p.profile.id != canary_id).collect();
        let cur = progress_counter.load(Ordering::Relaxed);
        ctx.progress
            .report(
                cur as f64,
                Some(total_steps),
                Some(&format!("Canary: executing on {}...", canary_item.profile.id)),
            )
            .await;
        let mut canary_res = run_single_target(canary_item).await;
        canary_res.insert("canary".to_string(), Value::Bool(true));
        let cstat_str = canary_res
            .opt_string("commit_status")
            .unwrap_or_else(|| {
                if safe_mode {
                    "unknown".to_string()
                } else {
                    "not_applicable".to_string()
                }
            });
        let mut co = Map::new();
        co.insert("router".to_string(), Value::String(canary_id.clone()));
        co.insert(
            "status".to_string(),
            Value::String(canary_res.str_field("status").to_string()),
        );
        co.insert("commit_status".to_string(), Value::String(cstat_str.clone()));
        if let Some(err) = canary_res.get("error").cloned() {
            co.insert("error".to_string(), err);
        }
        let failed = canary_res.str_field("status") != "ok";
        canary_outcome = Some(co);
        execution_results.push(canary_res);

        if failed {
            canary_aborted = true;
            for item in &remaining_refs {
                execution_results.push(
                    serde_json::json!({
                        "router": item.profile.id,
                        "status": "skipped",
                        "commit_status": "not_applicable",
                        "reason": format!("Skipped because canary_router '{canary_id}' failed (canary commit_status={cstat_str})"),
                    })
                    .as_object()
                    .cloned()
                    .unwrap(),
                );
            }
        }
    }

    if !canary_aborted && !remaining_refs.is_empty() {
        if execution_mode == "parallel" {
            let futs = remaining_refs.into_iter().map(run_single_target);
            execution_results.extend(join_all(futs).await);
        } else {
            let mut stopped = false;
            for item in remaining_refs {
                if stopped {
                    execution_results.push(
                        serde_json::json!({
                            "router": item.profile.id,
                            "status": "skipped",
                            "reason": "Skipped due to stop_on_error after prior router failure",
                        })
                        .as_object()
                        .cloned()
                        .unwrap(),
                    );
                    continue;
                }
                let res = run_single_target(item).await;
                let err = res.str_field("status") == "error";
                execution_results.push(res);
                if stop_on_error && err {
                    stopped = true;
                }
            }
        }
    }

    let succeeded = execution_results
        .iter()
        .filter(|r| r.str_field("status") == "ok")
        .count();
    let failed = execution_results
        .iter()
        .filter(|r| r.str_field("status") == "error")
        .count();
    let skipped = execution_results
        .iter()
        .filter(|r| r.str_field("status") == "skipped")
        .count();

    let title = format!(
        "Fleet Execution ({succeeded}/{} succeeded{}{}{})",
        plan.len(),
        if failed > 0 {
            format!(", {failed} failed")
        } else {
            String::new()
        },
        if skipped > 0 {
            format!(", {skipped} skipped")
        } else {
            String::new()
        },
        if canary_aborted {
            " — canary aborted"
        } else {
            ""
        }
    );

    let mut data = Map::new();
    data.insert(
        "execution_mode".to_string(),
        Value::String(execution_mode.to_string()),
    );
    data.insert("safe_mode".to_string(), Value::Bool(safe_mode));
    data.insert("validated_before_run".to_string(), Value::Bool(validate_first));
    if let Some(cr) = canary_router {
        data.insert("canary_router".to_string(), Value::String(cr));
        data.insert("canary_aborted".to_string(), Value::Bool(canary_aborted));
        if let Some(co) = canary_outcome {
            data.insert("canary_outcome".to_string(), Value::Object(co));
        }
    }
    if snapshot_before {
        let ps_map: Map<String, Value> = pre_snapshots
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        data.insert("pre_snapshots".to_string(), Value::Object(ps_map));
    }
    data.insert("total".to_string(), Value::Number(plan.len().into()));
    data.insert("succeeded".to_string(), Value::Number(succeeded.into()));
    data.insert("failed".to_string(), Value::Number(failed.into()));
    data.insert("skipped".to_string(), Value::Number(skipped.into()));
    data.insert(
        "results".to_string(),
        Value::Array(execution_results.into_iter().map(Value::Object).collect()),
    );

    Ok(build_single_result(
        &title,
        "fleet",
        "gateway",
        Value::Object(data),
        resp_fmt,
        None,
    ))
}
