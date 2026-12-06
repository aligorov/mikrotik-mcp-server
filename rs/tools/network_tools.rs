use crate::clients::{QueryMenuOptions, RunCommandOptions};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, execute_crud_action, extract_filter_map,
    resolve_limit_offset, resolve_proplist_param, resolve_protocol_param, resolve_router_param,
    run_tool_safely, CallToolResult, CrudActionInput, PaginatedInput, ResponseFormat,
    ToolExecContext,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy)]
pub struct ParsedCidr {
    pub family: u8,
    pub value: u128,
    pub prefix_len: u8,
}

pub fn parse_ip_or_cidr(raw: &str) -> Option<ParsedCidr> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    let (addr_part, prefix_part) = match clean.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (clean, None),
    };
    let no_zone = addr_part.split('%').next().unwrap_or(addr_part);
    match no_zone.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let prefix_len = match prefix_part {
                Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                    let n: u8 = p.parse().ok()?;
                    if n > 32 {
                        return None;
                    }
                    n
                }
                Some(_) => return None,
                None => 32,
            };
            Some(ParsedCidr {
                family: 4,
                value: u32::from(v4) as u128,
                prefix_len,
            })
        }
        IpAddr::V6(v6) => {
            let prefix_len = match prefix_part {
                Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                    let n: u8 = p.parse().ok()?;
                    if n > 128 {
                        return None;
                    }
                    n
                }
                Some(_) => return None,
                None => 128,
            };
            Some(ParsedCidr {
                family: 6,
                value: u128::from(v6),
                prefix_len,
            })
        }
    }
}

fn cidr_matches_query(route_dst_raw: &str, query: ParsedCidr) -> bool {
    let Some(rc) = parse_ip_or_cidr(route_dst_raw) else {
        return false;
    };
    if rc.family != query.family {
        return false;
    }
    let max_bits = if query.family == 4 { 32 } else { 128 };
    let min_prefix = rc.prefix_len.min(query.prefix_len);
    if min_prefix == 0 {
        return true;
    }
    let shift = (max_bits - min_prefix) as u32;
    (rc.value >> shift) == (query.value >> shift)
}

pub fn _unused_ip_imports_guard(_a: Ipv4Addr, _b: Ipv6Addr) {}

#[derive(Debug, Clone, Serialize)]
struct EcmpGroup {
    dst_address: String,
    routing_table: String,
    next_hop_count: usize,
    immediate_gws: Vec<String>,
    gateways: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ActualNextHop {
    dst_address: String,
    routing_table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf_interface: Option<String>,
    immediate_gw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    belongs_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    distance: Option<Value>,
    ecmp: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteDiagnosticSummary {
    pub total_examined: usize,
    pub matched_count: usize,
    pub active_routes: Vec<RosMap>,
    ecmp_groups: Vec<EcmpGroup>,
    pub filtered_routes: Vec<RosMap>,
    pub unreachable_routes: Vec<RosMap>,
    pub candidate_inactive_routes: Vec<RosMap>,
    actual_next_hops: Vec<ActualNextHop>,
}

pub fn analyze_routing_routes(
    rows: &[RosMap],
    prefix: Option<&str>,
    routing_table: Option<&str>,
    vrf_interface: Option<&str>,
    include_filtered: bool,
    include_inactive: bool,
) -> AppResult<RouteDiagnosticSummary> {
    let query_cidr = match prefix {
        Some(p) => Some(parse_ip_or_cidr(p).ok_or_else(|| {
            AppError::msg(format!("Invalid IP/CIDR prefix '{p}'."))
        })?),
        None => None,
    };

    let mut matched: Vec<RosMap> = rows
        .iter()
        .filter(|r| {
            if let Some(rt_filter) = routing_table {
                let rt = r.str_field("routing-table");
                let vrf = r.str_field("vrf-interface");
                if rt != rt_filter && vrf != rt_filter {
                    return false;
                }
            }
            if let Some(vrf_filter) = vrf_interface {
                if r.str_field("vrf-interface") != vrf_filter {
                    return false;
                }
            }
            if let Some(qc) = query_cidr {
                return cidr_matches_query(r.str_field("dst-address"), qc);
            }
            true
        })
        .cloned()
        .collect();

    matched.sort_by(|a, b| {
        let pa = parse_ip_or_cidr(a.str_field("dst-address"))
            .map(|c| c.prefix_len as i32)
            .unwrap_or(-1);
        let pb = parse_ip_or_cidr(b.str_field("dst-address"))
            .map(|c| c.prefix_len as i32)
            .unwrap_or(-1);
        if pb != pa {
            return pb.cmp(&pa);
        }
        let aa = usize::from(a.bool_field("active"));
        let ab = usize::from(b.bool_field("active"));
        if ab != aa {
            return ab.cmp(&aa);
        }
        let da = a.f64_field("distance").unwrap_or(999.0);
        let db = b.f64_field("distance").unwrap_or(999.0);
        da.partial_cmp(&db).unwrap_or(Ordering::Equal)
    });

    let mut active_routes = Vec::new();
    let mut filtered_routes = Vec::new();
    let mut unreachable_routes = Vec::new();
    let mut candidate_inactive_routes = Vec::new();

    for r in &matched {
        let active = r.bool_field("active");
        let filtered = r.bool_field("filtered")
            || r.str_field("contribution").eq_ignore_ascii_case("filtered");
        let unreachable = r.bool_field("unreachable")
            || (!active
                && !filtered
                && !r.bool_field("disabled")
                && !r.bool_field("blackhole")
                && r.opt_str("immediate-gw").is_none());

        if active {
            active_routes.push(r.clone());
        } else if filtered {
            if include_filtered {
                filtered_routes.push(r.clone());
            }
        } else if unreachable {
            if include_inactive {
                unreachable_routes.push(r.clone());
            }
        } else if include_inactive {
            candidate_inactive_routes.push(r.clone());
        }
    }

    struct EcmpAcc {
        dst_address: String,
        routing_table: String,
        immediate_gws: BTreeSet<String>,
        gateways: BTreeSet<String>,
        rows: usize,
    }
    let mut ecmp_map: HashMap<String, EcmpAcc> = HashMap::new();
    let mut insertion_order = Vec::new();

    for r in &active_routes {
        let dst = r.str_field("dst-address").to_string();
        let rt = r
            .opt_string("routing-table")
            .unwrap_or_else(|| "main".to_string());
        let key = format!("{rt}|{dst}");
        if !ecmp_map.contains_key(&key) {
            insertion_order.push(key.clone());
        }
        let entry = ecmp_map.entry(key).or_insert_with(|| EcmpAcc {
            dst_address: dst,
            routing_table: rt,
            immediate_gws: BTreeSet::new(),
            gateways: BTreeSet::new(),
            rows: 0,
        });
        entry.rows += 1;
        for hop in r
            .str_field("immediate-gw")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry.immediate_gws.insert(hop.to_string());
        }
        for g in r
            .str_field("gateway")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            entry.gateways.insert(g.to_string());
        }
    }

    let mut ecmp_keys = BTreeSet::new();
    let mut ecmp_groups = Vec::new();
    for key in insertion_order {
        if let Some(e) = ecmp_map.get(&key) {
            if e.rows > 1 || e.immediate_gws.len() > 1 {
                ecmp_keys.insert(key);
                ecmp_groups.push(EcmpGroup {
                    dst_address: e.dst_address.clone(),
                    routing_table: e.routing_table.clone(),
                    next_hop_count: e.rows.max(e.immediate_gws.len()),
                    immediate_gws: e.immediate_gws.iter().cloned().collect(),
                    gateways: e.gateways.iter().cloned().collect(),
                });
            }
        }
    }

    let actual_next_hops = active_routes
        .iter()
        .map(|r| {
            let dst = r.str_field("dst-address").to_string();
            let rt = r
                .opt_string("routing-table")
                .unwrap_or_else(|| "main".to_string());
            let ecmp = r.bool_field("ecmp") || ecmp_keys.contains(&format!("{rt}|{dst}"));
            ActualNextHop {
                dst_address: dst,
                routing_table: rt,
                vrf_interface: r.opt_string("vrf-interface"),
                immediate_gw: r.str_field("immediate-gw").to_string(),
                gateway: r.opt_string("gateway"),
                belongs_to: r.opt_string("belongs-to"),
                distance: r.get("distance").cloned(),
                ecmp,
            }
        })
        .collect();

    Ok(RouteDiagnosticSummary {
        total_examined: rows.len(),
        matched_count: matched.len(),
        active_routes,
        ecmp_groups,
        filtered_routes,
        unreachable_routes,
        candidate_inactive_routes,
        actual_next_hops,
    })
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_list_interfaces" => {
            Some(run_tool_safely(|| handle_list_interfaces(args, ctx)).await)
        }
        "mikrotik_manage_interface" => {
            Some(run_tool_safely(|| handle_manage_interface(args, ctx)).await)
        }
        "mikrotik_manage_ip" => Some(run_tool_safely(|| handle_manage_ip(args, ctx)).await),
        "mikrotik_manage_routing" => {
            Some(run_tool_safely(|| handle_manage_routing(args, ctx)).await)
        }
        "mikrotik_diagnose_route" => {
            Some(run_tool_safely(|| handle_diagnose_route(args, ctx)).await)
        }
        "mikrotik_manage_dhcp_dns" => {
            Some(run_tool_safely(|| handle_manage_dhcp_dns(args, ctx)).await)
        }
        "mikrotik_manage_queues" => {
            Some(run_tool_safely(|| handle_manage_queues(args, ctx)).await)
        }
        _ => None,
    }
}

async fn handle_list_interfaces(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let kind = args.opt_str("kind").unwrap_or("all");
    let stats = args.bool_field("stats");
    let running_only = args.bool_field("running_only");
    let type_filter = args.opt_str("type_filter");
    let proplist = resolve_proplist_param(args);
    let order_by = args.opt_str("order_by").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let menu_path = match kind {
        "all" => "interface",
        "ethernet" => "interface/ethernet",
        "bridge" => "interface/bridge",
        "vlan" => "interface/vlan",
        "bonding" => "interface/bonding",
        "veth" => "interface/veth",
        "wireguard" => "interface/wireguard",
        "vrrp" => "interface/vrrp",
        "lte" => "interface/lte",
        "pppoe-client" => "interface/pppoe-client",
        "list" => "interface/list",
        "list-member" => "interface/list/member",
        other => return Err(AppError::validation(format!("Unknown interface kind '{other}'"))),
    };

    let mut filter_params = BTreeMap::new();
    if running_only {
        filter_params.insert("running".to_string(), "true".to_string());
    }
    if kind == "all" {
        if let Some(tf) = type_filter {
            filter_params.insert("type".to_string(), tf.to_string());
        }
    }

    let extra_print_args = if stats {
        let mut m = Map::new();
        m.insert("stats".to_string(), Value::String(String::new()));
        Some(m)
    } else {
        None
    };

    let res = ctx
        .manager
        .query_menu(QueryMenuOptions {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            proplist,
            filter_params: (!filter_params.is_empty()).then_some(filter_params),
            order_by,
            extra_print_args,
            protocol: req_proto,
            read_only: Some(true),
            ..Default::default()
        })
        .await?;

    Ok(build_paginated_result(PaginatedInput {
        title: &format!("Interfaces (/{menu_path})"),
        router: &res.router_id,
        protocol: res.protocol,
        menu: menu_path,
        all_items: res.items,
        limit,
        offset,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_manage_interface(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let id = args.opt_str("id").map(ToString::to_string);
    let params = args.obj_field("params").cloned();
    let proplist = resolve_proplist_param(args);
    let order_by = args.opt_str("order_by").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let menu_path = match target {
        "interface" => "interface",
        "ethernet" => "interface/ethernet",
        "vlan" => "interface/vlan",
        "bridge" => "interface/bridge",
        "bridge_port" => "interface/bridge/port",
        "bridge_vlan" => "interface/bridge/vlan",
        "bonding" => "interface/bonding",
        "veth" => "interface/veth",
        "vrrp" => "interface/vrrp",
        "list" => "interface/list",
        "list_member" => "interface/list/member",
        "pppoe_client" => "interface/pppoe-client",
        other => return Err(AppError::validation(format!("Unknown interface target '{other}'"))),
    };

    if action == "reset_counters" {
        let mut p = Map::new();
        if let Some(ref tid) = id {
            p.insert("numbers".to_string(), Value::String(tid.clone()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: resolve_router_param(args),
                command_path: format!("{menu_path}/reset-counters"),
                params: Some(p),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Reset Counters /{menu_path}"),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Manage {target}"),
            action: action.to_string(),
            singleton: false,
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

async fn handle_manage_ip(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let menu_path = match target {
        "ip_address" => "ip/address",
        "ipv6_address" => "ipv6/address",
        "arp" => "ip/arp",
        "ipv6_neighbor" => "ipv6/neighbor",
        "ip_pool" => "ip/pool",
        "ipv6_pool" => "ipv6/pool",
        "vrf" => "ip/vrf",
        other => return Err(AppError::validation(format!("Unknown IP target '{other}'"))),
    };
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Manage {target}"),
            action: action.to_string(),
            singleton: false,
            id: args.opt_str("id").map(ToString::to_string),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn handle_manage_routing(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    if target == "routing_route" && action != "list" {
        return Err(AppError::msg(
            "/routing/route is the unified read-only RIB view and only supports action='list'. To configure static routes, target 'ip_route' or 'ipv6_route'.",
        ));
    }
    let menu_path = match target {
        "routing_route" => "routing/route",
        "ip_route" => "ip/route",
        "ipv6_route" => "ipv6/route",
        "routing_table" => "routing/table",
        "routing_rule" => "routing/rule",
        "bgp_connection" => "routing/bgp/connection",
        "bgp_session" => "routing/bgp/session",
        "bgp_template" => "routing/bgp/template",
        "ospf_instance" => "routing/ospf/instance",
        "ospf_area" => "routing/ospf/area",
        "ospf_interface_template" => "routing/ospf/interface-template",
        "ospf_neighbor" => "routing/ospf/neighbor",
        "bfd_session" => "routing/bfd/session",
        "routing_filter_rule" => "routing/filter/rule",
        other => return Err(AppError::validation(format!("Unknown routing target '{other}'"))),
    };
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Routing ({target})"),
            action: action.to_string(),
            singleton: false,
            id: args.opt_str("id").map(ToString::to_string),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn handle_diagnose_route(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let prefix = args.opt_str("prefix");
    let routing_table = args.opt_str("routing_table");
    let vrf_interface = args.opt_str("vrf_interface");
    let afi = args.opt_str("afi").unwrap_or("all");
    let include_filtered = args.bool_or("include_filtered", true);
    let include_inactive = args.bool_or("include_inactive", true);
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let mut filter_params = BTreeMap::new();
    if afi != "all" {
        filter_params.insert("afi".to_string(), afi.to_string());
    }

    let res = ctx
        .manager
        .query_menu(QueryMenuOptions {
            router_id: resolve_router_param(args),
            menu_path: "routing/route".to_string(),
            proplist: Some(".id,dst-address,gateway,immediate-gw,routing-table,vrf-interface,afi,belongs-to,contribution,distance,scope,target-scope,active,filtered,unreachable,disabled,static,connect,bgp,ospf,ecmp,blackhole,hw-offloaded".to_string()),
            filter_params: (!filter_params.is_empty()).then_some(filter_params),
            protocol: req_proto,
            read_only: Some(true),
            ..Default::default()
        })
        .await?;

    let summary = analyze_routing_routes(
        &res.items,
        prefix,
        routing_table,
        vrf_interface,
        include_filtered,
        include_inactive,
    )?;

    let title = format!(
        "Route Diagnostics{}{}",
        prefix.map(|p| format!(" ({p})")).unwrap_or_default(),
        routing_table
            .map(|r| format!(" [{r}]"))
            .unwrap_or_default()
    );
    let data = serde_json::to_value(&summary)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let mut full = Map::new();
    full.insert(
        "query".to_string(),
        serde_json::json!({
            "prefix": prefix,
            "routing_table": routing_table,
            "vrf_interface": vrf_interface,
            "afi": afi,
        }),
    );
    for (k, v) in data {
        full.insert(k, v);
    }

    Ok(build_single_result(
        &title,
        &res.router_id,
        res.protocol,
        Value::Object(full),
        resp_fmt,
        None,
    ))
}

async fn handle_manage_dhcp_dns(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);
    let (limit, offset) = resolve_limit_offset(args, 100);

    if action == "flush_dns_cache" {
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: resolve_router_param(args),
                command_path: "ip/dns/cache/flush".to_string(),
                params: Some(Map::new()),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            "Flushed DNS Cache",
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    if action == "make_static_lease" {
        let id = args
            .opt_str("id")
            .ok_or_else(|| AppError::msg("'id' (.id of dynamic lease) is required for make_static_lease."))?;
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(id.to_string()));
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: resolve_router_param(args),
                command_path: "ip/dhcp-server/lease/make-static".to_string(),
                params: Some(p),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Converted Lease {id} to Static"),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    let (menu_path, singleton) = match target {
        "dhcp_server" => ("ip/dhcp-server", false),
        "dhcp_lease" => ("ip/dhcp-server/lease", false),
        "dhcp_network" => ("ip/dhcp-server/network", false),
        "dhcp_client" => ("ip/dhcp-client", false),
        "dhcp_relay" => ("ip/dhcp-relay", false),
        "dns_settings" => ("ip/dns", true),
        "dns_static" => ("ip/dns/static", false),
        "dns_cache" => ("ip/dns/cache", false),
        "dns_adlist" => ("ip/dns/adlist", false),
        other => return Err(AppError::validation(format!("Unknown DHCP/DNS target '{other}'"))),
    };

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("DHCP/DNS ({target})"),
            action: action.to_string(),
            singleton,
            id: args.opt_str("id").map(ToString::to_string),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: req_proto,
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn handle_manage_queues(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args
        .opt_str("target")
        .ok_or_else(|| AppError::validation("'target' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let menu_path = match target {
        "queue_type" => "queue/type",
        "queue_tree" => "queue/tree",
        "queue_simple" => "queue/simple",
        "queue_interface" => "queue/interface",
        other => return Err(AppError::validation(format!("Unknown queue target '{other}'"))),
    };
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id: resolve_router_param(args),
            menu_path: menu_path.to_string(),
            title_prefix: format!("Manage {target}"),
            action: action.to_string(),
            singleton: false,
            id: args.opt_str("id").map(ToString::to_string),
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: resolve_protocol_param(args),
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}
