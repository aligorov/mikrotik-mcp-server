use crate::clients::{
    QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager, RunCommandOptions,
};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{parse_router_os_duration_sec, RosMap, RosMapExt};
use crate::server::ip_filter::{match_cidr, parse_ip};
use crate::tools::helpers::{
    build_single_result, build_url_path_with_id, resolve_protocol_param, resolve_router_param,
    run_tool_safely, CallToolResult, ResponseFormat, ToolExecContext,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use url::Url;

const SURICATA_DROP_LIST: &str = "Suricata_Drop";
const SURICATA_IOC_LIST: &str = "Suricata_IOC_Drop";
const SURICATA_QUARANTINE_LIST: &str = "Suricata_Quarantine";
const MANAGED_LISTS: [&str; 3] = [
    SURICATA_DROP_LIST,
    SURICATA_IOC_LIST,
    SURICATA_QUARANTINE_LIST,
];

const RAW_SUBCHAIN: &str = "mcp-ids-raw";
const IDS_COMMENT_PREFIX: &str = "[MCP-IDS]";
const MAX_BAN_TIMEOUT_SEC: u64 = 7 * 86_400;

#[derive(Debug, Clone)]
pub struct IdsGuardrailInput {
    pub router_id: String,
    pub action: String,
    pub target_ip: String,
    pub protocol: RequestedProtocol,
    pub proto_hint: Option<String>,
    pub flow_established: bool,
    pub crowdsec_verified: bool,
    pub allow_stateless_udp: bool,
}

#[derive(Debug, Clone)]
pub struct TopologyGuardrailEvaluation {
    pub allowed: bool,
    pub family: &'static str,
    pub target_ip: String,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub internal_subnets: Vec<String>,
    pub is_internal_target: bool,
    pub l3hw_active: bool,
}

fn strip_ip_and_mask(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_raw, mask_opt) = match trimmed.split_once('/') {
        Some((ip, m)) => (ip.trim(), Some(m.trim())),
        None => (trimmed, None),
    };
    let parsed = parse_ip(ip_raw)?;
    if let Some(m) = mask_opt {
        if !m.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let bits: u8 = m.parse().ok()?;
        let full_bits = if parsed.version == 4 { 32 } else { 128 };
        if bits != full_bits {
            return None;
        }
    }
    let canonical = if parsed.version == 4 {
        std::net::Ipv4Addr::from(parsed.value as u32).to_string()
    } else {
        std::net::Ipv6Addr::from(parsed.value).to_string()
    };
    Some(canonical)
}

fn extract_connection_host_ip(endpoint: Option<&Value>) -> Option<String> {
    let raw = endpoint?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            if close > 0 {
                return Some(rest[..close].to_string());
            }
        }
    }
    if let Some(last_colon) = raw.rfind(':') {
        let before = &raw[..last_colon];
        let after = &raw[last_colon + 1..];
        if !after.is_empty() && after.chars().all(|c| c.is_ascii_digit()) && parse_ip(before).is_some()
        {
            return Some(before.to_string());
        }
    }
    parse_ip(raw).map(|_| raw.to_string())
}

fn extract_ip_candidates_from_string(raw: Option<&Value>) -> Vec<String> {
    let Some(text) = raw.and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if t.to_ascii_lowercase().starts_with("http://")
            || t.to_ascii_lowercase().starts_with("https://")
        {
            if let Ok(u) = Url::parse(t) {
                if let Some(h) = u.host_str() {
                    let clean = h.trim_start_matches('[').trim_end_matches(']');
                    if parse_ip(clean).is_some() {
                        out.push(clean.to_string());
                    }
                    continue;
                }
            }
        }
        let no_port = extract_connection_host_ip(Some(&Value::String(t.to_string())))
            .unwrap_or_else(|| t.split('/').next().unwrap_or("").to_string());
        if parse_ip(&no_port).is_some() {
            out.push(no_port);
        }
    }
    out
}

fn is_special_reserved_ip(ip: &str, version: u8) -> bool {
    if version == 4 {
        match_cidr(ip, "0.0.0.0/8")
            || match_cidr(ip, "127.0.0.0/8")
            || match_cidr(ip, "169.254.0.0/16")
            || match_cidr(ip, "224.0.0.0/4")
            || match_cidr(ip, "240.0.0.0/4")
    } else {
        match_cidr(ip, "::/128")
            || match_cidr(ip, "::1/128")
            || match_cidr(ip, "fe80::/10")
            || match_cidr(ip, "ff00::/8")
    }
}

fn is_rfc1918_or_ula(ip: &str, version: u8) -> bool {
    if version == 4 {
        match_cidr(ip, "10.0.0.0/8")
            || match_cidr(ip, "172.16.0.0/12")
            || match_cidr(ip, "192.168.0.0/16")
            || match_cidr(ip, "100.64.0.0/10")
    } else {
        match_cidr(ip, "fc00::/7")
    }
}

fn is_host_only_cidr_rule(rule: &str) -> bool {
    let Some((host_part, bits_str)) = rule.split_once('/') else {
        return true;
    };
    let Ok(bits) = bits_str.trim().parse::<u8>() else {
        return false;
    };
    let Some(parsed) = parse_ip(host_part.trim()) else {
        return false;
    };
    if parsed.version == 4 {
        bits == 32
    } else {
        bits == 128
    }
}

fn is_menu_unsupported_error(err: &AppError) -> bool {
    let Some(mk) = err.as_mikrotik() else {
        return false;
    };
    if mk.status_code == Some(404) {
        return true;
    }
    let lower = mk.message.to_ascii_lowercase();
    lower.contains("no such command")
        || lower.contains("unknown command")
        || lower.contains("menu path or item .id does not exist")
}

struct StrictQueryOpts<'a> {
    router_id: &'a str,
    menu_path: &'a str,
    proplist: Option<&'a str>,
    protocol: RequestedProtocol,
    rest_query: Option<Vec<String>>,
    api_queries: Option<Vec<String>>,
    timeout_ms: Option<u64>,
}

async fn query_strict(
    manager: &RouterManager,
    opts: StrictQueryOpts<'_>,
) -> AppResult<Vec<RosMap>> {
    let res = manager
        .query_menu(QueryMenuOptions {
            router_id: Some(opts.router_id.to_string()),
            menu_path: opts.menu_path.to_string(),
            proplist: opts.proplist.map(ToString::to_string),
            rest_query: opts.rest_query,
            api_queries: opts.api_queries,
            protocol: opts.protocol,
            timeout_ms: opts.timeout_ms,
            read_only: Some(true),
            ..Default::default()
        })
        .await?;
    Ok(res.items)
}

async fn query_optional_menu(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    proplist: Option<&str>,
    protocol: RequestedProtocol,
) -> AppResult<Vec<RosMap>> {
    match query_strict(
        manager,
        StrictQueryOpts {
            router_id,
            menu_path,
            proplist,
            protocol,
            rest_query: None,
            api_queries: None,
            timeout_ms: None,
        },
    )
    .await
    {
        Ok(items) => Ok(items),
        Err(err) if is_menu_unsupported_error(&err) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

async fn query_address_list_targeted(
    manager: &RouterManager,
    router_id: &str,
    family: &str,
    list_names: &[&str],
    proplist: &str,
    protocol: RequestedProtocol,
) -> AppResult<Vec<RosMap>> {
    let mut rest_query: Vec<String> = list_names.iter().map(|n| format!("list={n}")).collect();
    let mut api_queries: Vec<String> = list_names.iter().map(|n| format!("?list={n}")).collect();
    for _ in 0..list_names.len().saturating_sub(1) {
        rest_query.push("#|".to_string());
        api_queries.push("?#|".to_string());
    }
    query_strict(
        manager,
        StrictQueryOpts {
            router_id,
            menu_path: &format!("{family}/firewall/address-list"),
            proplist: Some(proplist),
            protocol,
            rest_query: Some(rest_query),
            api_queries: Some(api_queries),
            timeout_ms: Some(60_000),
        },
    )
    .await
}

async fn query_safe(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    proplist: &str,
    protocol: RequestedProtocol,
) -> Vec<RosMap> {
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
        .unwrap_or_default()
}

async fn crud_add(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    params: RosMap,
    proto_str: &str,
) -> AppResult<Value> {
    if proto_str == "rest" {
        let (_, client) = manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
        client.put(menu_path, params).await
    } else {
        Ok(manager
            .run_command(RunCommandOptions {
                router_id: Some(router_id.to_string()),
                command_path: format!("{menu_path}/add"),
                params: Some(params),
                protocol: RequestedProtocol::Api,
                ..Default::default()
            })
            .await?
            .data)
    }
}

async fn crud_set_by_id(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    id: &str,
    params: RosMap,
    proto_str: &str,
) -> AppResult<Value> {
    if proto_str == "rest" {
        let (_, client) = manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
        client
            .patch(&build_url_path_with_id(menu_path, id)?, params)
            .await
    } else {
        let mut p = params;
        p.insert("numbers".to_string(), Value::String(id.to_string()));
        Ok(manager
            .run_command(RunCommandOptions {
                router_id: Some(router_id.to_string()),
                command_path: format!("{menu_path}/set"),
                params: Some(p),
                protocol: RequestedProtocol::Api,
                ..Default::default()
            })
            .await?
            .data)
    }
}

async fn crud_remove_by_id(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    id: &str,
    proto_str: &str,
) -> AppResult<Value> {
    if proto_str == "rest" {
        let (_, client) = manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
        client.delete(&build_url_path_with_id(menu_path, id)?).await
    } else {
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(id.to_string()));
        Ok(manager
            .run_command(RunCommandOptions {
                router_id: Some(router_id.to_string()),
                command_path: format!("{menu_path}/remove"),
                params: Some(p),
                protocol: RequestedProtocol::Api,
                ..Default::default()
            })
            .await?
            .data)
    }
}

pub async fn evaluate_ids_guardrails(
    manager: &RouterManager,
    input: IdsGuardrailInput,
) -> AppResult<TopologyGuardrailEvaluation> {
    let target_ip = strip_ip_and_mask(&input.target_ip).ok_or_else(|| {
        AppError::msg(format!(
            "Invalid target_ip '{}': specify a single valid IPv4 or IPv6 host address.",
            input.target_ip
        ))
    })?;
    let parsed = parse_ip(&target_ip)
        .ok_or_else(|| AppError::msg(format!("Invalid target_ip '{}'.", input.target_ip)))?;
    let family: &'static str = if parsed.version == 4 { "ip" } else { "ipv6" };

    let label0 = format!("{family}/firewall/address-list (My_IP, BF_Allowlist)");
    let label1 = format!("{family}/address");
    let addr_menu = format!("{family}/address");
    let check_labels = [
        label0.as_str(),
        label1.as_str(),
        "interface/list/member",
        "interface/wireguard/peers",
        "routing/bgp/session",
        "routing/ospf/neighbor",
        "ip/dns",
        "ip/dns/forwarders",
        "interface/ethernet/switch",
    ];

    let (r0, r1, r2, r3, r4, r5, r6, r7, r8) = tokio::join!(
        query_address_list_targeted(
            manager,
            &input.router_id,
            family,
            &["My_IP", "BF_Allowlist"],
            ".id,list,address,disabled,dynamic",
            input.protocol,
        ),
        query_strict(
            manager,
            StrictQueryOpts {
                router_id: &input.router_id,
                menu_path: &addr_menu,
                proplist: Some("address,network,interface,disabled"),
                protocol: input.protocol,
                rest_query: None,
                api_queries: None,
                timeout_ms: None,
            },
        ),
        query_strict(
            manager,
            StrictQueryOpts {
                router_id: &input.router_id,
                menu_path: "interface/list/member",
                proplist: Some("list,interface,disabled"),
                protocol: input.protocol,
                rest_query: None,
                api_queries: None,
                timeout_ms: None,
            },
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "interface/wireguard/peers",
            Some("name,endpoint-address,disabled"),
            input.protocol,
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "routing/bgp/session",
            Some("name,remote.address,established"),
            input.protocol,
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "routing/ospf/neighbor",
            Some("address,state"),
            input.protocol,
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "ip/dns",
            Some("servers,dynamic-servers,use-doh-server"),
            input.protocol,
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "ip/dns/forwarders",
            Some("name,dns-servers,doh-servers,disabled"),
            input.protocol,
        ),
        query_optional_menu(
            manager,
            &input.router_id,
            "interface/ethernet/switch",
            Some("name,type,l3-hw-offloading"),
            input.protocol,
        ),
    );

    let mut reasons = Vec::new();
    let mut warnings = Vec::new();

    let mut unwrap_rows = |idx: usize, res: AppResult<Vec<RosMap>>| -> Vec<RosMap> {
        match res {
            Ok(v) => v,
            Err(e) => {
                reasons.push(format!(
                    "Topology guardrail fail-closed: failed to verify {} ({}); refusing automated remediation.",
                    check_labels[idx],
                    e.raw_message()
                ));
                Vec::new()
            }
        }
    };

    let addr_lists = unwrap_rows(0, r0);
    let router_addrs = unwrap_rows(1, r1);
    let if_list_members = unwrap_rows(2, r2);
    let wg_peers = unwrap_rows(3, r3);
    let bgp_sessions = unwrap_rows(4, r4);
    let ospf_neighbors = unwrap_rows(5, r5);
    let dns_singleton = unwrap_rows(6, r6);
    let dns_forwarders = unwrap_rows(7, r7);
    let switches = unwrap_rows(8, r8);

    if is_special_reserved_ip(&target_ip, parsed.version) {
        reasons.push(format!(
            "Target IP '{target_ip}' is a loopback, link-local, unspecified, or multicast address."
        ));
    }

    let is_udp_alert = input
        .proto_hint
        .as_deref()
        .is_some_and(|p| p.trim().eq_ignore_ascii_case("udp") || p.trim() == "17");
    if is_udp_alert && !input.flow_established && !input.crowdsec_verified && !input.allow_stateless_udp
    {
        reasons.push(
            "Anti-spoofing guardrail: stateless UDP alert cannot trigger automated blocking without flow_established=true, crowdsec_verified=true, or explicit allow_stateless_udp=true.".to_string(),
        );
    }

    let mut wan_ifaces = BTreeSet::new();
    for m in &if_list_members {
        if !m.bool_field("disabled") && m.str_field("list").eq_ignore_ascii_case("wan") {
            wan_ifaces.insert(m.str_field("interface").to_string());
        }
    }

    let mut internal_subnets = Vec::new();
    for a in &router_addrs {
        if a.bool_field("disabled") {
            continue;
        }
        let raw_addr = a.str_field("address").trim();
        let iface = a.str_field("interface");
        let ip_part = raw_addr.split('/').next().unwrap_or("").trim();
        if !ip_part.is_empty() && parse_ip(ip_part).is_some() && match_cidr(&target_ip, ip_part) {
            reasons.push(format!(
                "Topology guardrail: target '{target_ip}' is one of router '{}'s own interface IPs ({iface}: {raw_addr}).",
                input.router_id
            ));
        }
        if !wan_ifaces.contains(iface) && raw_addr.contains('/') {
            if let Some(prefix_str) = raw_addr.split('/').nth(1) {
                if let Ok(prefix_len) = prefix_str.trim().parse::<u32>() {
                    let net_base = a
                        .opt_str("network")
                        .unwrap_or(ip_part);
                    if !net_base.is_empty() && prefix_len > 0 {
                        let cidr = format!("{net_base}/{prefix_len}");
                        if !internal_subnets.contains(&cidr) {
                            internal_subnets.push(cidr);
                        }
                    }
                }
            }
        }
    }

    for entry in &addr_lists {
        if entry.bool_field("disabled") {
            continue;
        }
        let list_name = entry.str_field("list");
        let rule_addr = entry.str_field("address").trim();
        if rule_addr.is_empty() {
            continue;
        }
        if list_name == "My_IP" && match_cidr(&target_ip, rule_addr) {
            reasons.push(format!(
                "Topology guardrail: '{target_ip}' is protected by address-list 'My_IP' ({rule_addr})."
            ));
        } else if list_name == "BF_Allowlist" && match_cidr(&target_ip, rule_addr) {
            if input.action == "quarantine_internal" {
                if is_host_only_cidr_rule(rule_addr) {
                    reasons.push(format!(
                        "Topology guardrail: '{target_ip}' is explicitly host-exempted in 'BF_Allowlist' ({rule_addr})."
                    ));
                }
            } else {
                reasons.push(format!(
                    "Topology guardrail: '{target_ip}' matches 'BF_Allowlist' ({rule_addr}); use 'quarantine_internal' if quarantining an internal LAN host."
                ));
            }
        }
    }

    for peer in &wg_peers {
        if peer.bool_field("disabled") {
            continue;
        }
        let ep = peer.str_field("endpoint-address").trim();
        if !ep.is_empty() && parse_ip(ep).is_some() && match_cidr(&target_ip, ep) {
            reasons.push(format!(
                "Topology guardrail: '{target_ip}' is a configured WireGuard peer endpoint ({}).",
                peer.opt_str("name").unwrap_or("wg-peer")
            ));
        }
    }

    for bgp in &bgp_sessions {
        let remote = bgp
            .str_field("remote.address")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if !remote.is_empty() && parse_ip(remote).is_some() && match_cidr(&target_ip, remote) {
            reasons.push(format!(
                "Topology guardrail: '{target_ip}' is a BGP session peer ({}).",
                bgp.opt_str("name").unwrap_or(remote)
            ));
        }
    }

    for ospf in &ospf_neighbors {
        let n_addr = ospf
            .str_field("address")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if !n_addr.is_empty() && parse_ip(n_addr).is_some() && match_cidr(&target_ip, n_addr) {
            reasons.push(format!(
                "Topology guardrail: '{target_ip}' is an active OSPF neighbor."
            ));
        }
    }

    let mut protected_dns_ips = BTreeSet::new();
    for d in &dns_singleton {
        for k in ["servers", "dynamic-servers", "use-doh-server"] {
            protected_dns_ips.extend(extract_ip_candidates_from_string(d.get(k)));
        }
    }
    for fw in &dns_forwarders {
        if fw.bool_field("disabled") {
            continue;
        }
        for k in ["dns-servers", "doh-servers"] {
            protected_dns_ips.extend(extract_ip_candidates_from_string(fw.get(k)));
        }
    }
    for dns_ip in protected_dns_ips {
        if match_cidr(&target_ip, &dns_ip) {
            reasons.push(format!(
                "Topology guardrail: '{target_ip}' is a configured router DNS/DoH server."
            ));
        }
    }

    let matches_router_lan = internal_subnets
        .iter()
        .any(|cidr| match_cidr(&target_ip, cidr));
    let is_internal_target = matches_router_lan || is_rfc1918_or_ula(&target_ip, parsed.version);

    if input.action == "quarantine_internal" && !is_internal_target {
        let sub_list = if internal_subnets.is_empty() {
            "RFC1918/ULA".to_string()
        } else {
            internal_subnets.join(", ")
        };
        reasons.push(format!(
            "Direction guardrail: '{target_ip}' does not belong to router internal subnets ({sub_list}); use action='ban_external' or 'block_ioc' for external IPs."
        ));
    }
    if (input.action == "ban_external" || input.action == "block_ioc") && is_internal_target {
        reasons.push(format!(
            "Direction guardrail: '{target_ip}' is an internal/private address; use action='quarantine_internal' ({SURICATA_QUARANTINE_LIST}) instead of '{}'.",
            input.action
        ));
    }

    let l3hw_active = switches.iter().any(|s| s.bool_field("l3-hw-offloading"));
    if l3hw_active && input.action == "quarantine_internal" {
        warnings.push(
            "Stateless L3HW offloading is enabled on switch hardware; inter-VLAN ASIC-routed traffic may bypass software forward filter quarantine unless blocked by switch ACL or excluding the VLAN from L3HW.".to_string(),
        );
    }

    Ok(TopologyGuardrailEvaluation {
        allowed: reasons.is_empty(),
        family,
        target_ip,
        reasons,
        warnings,
        internal_subnets,
        is_internal_target,
        l3hw_active,
    })
}

async fn provision_static_guard_rules(
    manager: &RouterManager,
    router_id: &str,
    family: &str,
    proto: RequestedProtocol,
    proto_str: &str,
    dry_run: bool,
) -> AppResult<Value> {
    let raw_menu = format!("{family}/firewall/raw");
    let filter_menu = format!("{family}/firewall/filter");
    let (raw_rules, filter_rules, if_lists) = tokio::try_join!(
        query_strict(
            manager,
            StrictQueryOpts {
                router_id,
                menu_path: &raw_menu,
                proplist: Some(".id,chain,action,src-address-list,dst-address-list,jump-target,comment,disabled,invalid"),
                protocol: proto,
                rest_query: None,
                api_queries: None,
                timeout_ms: None,
            },
        ),
        query_strict(
            manager,
            StrictQueryOpts {
                router_id,
                menu_path: &filter_menu,
                proplist: Some(".id,chain,action,src-address-list,in-interface-list,out-interface-list,comment,disabled,invalid"),
                protocol: proto,
                rest_query: None,
                api_queries: None,
                timeout_ms: None,
            },
        ),
        query_strict(
            manager,
            StrictQueryOpts {
                router_id,
                menu_path: "interface/list",
                proplist: Some("name"),
                protocol: proto,
                rest_query: None,
                api_queries: None,
                timeout_ms: None,
            },
        ),
    )?;

    let list_names: BTreeSet<&str> = if_lists.iter().map(|l| l.str_field("name")).collect();
    let missing_if_lists: Vec<&str> = ["LAN", "WAN"]
        .into_iter()
        .filter(|name| !list_names.contains(name))
        .collect();
    let mut warnings = Vec::new();
    if !missing_if_lists.is_empty() {
        warnings.push(format!(
            "Router '{router_id}' is missing interface list(s): {}. Forward quarantine rule assumes LAN/WAN interface lists exist.",
            missing_if_lists.join(", ")
        ));
    }

    let raw_specs: Vec<(String, Value)> = vec![
        (
            format!("{IDS_COMMENT_PREFIX} Exempt My_IP"),
            serde_json::json!({
                "chain": RAW_SUBCHAIN,
                "src-address-list": "My_IP",
                "action": "return",
                "comment": format!("{IDS_COMMENT_PREFIX} Exempt My_IP"),
            }),
        ),
        (
            format!("{IDS_COMMENT_PREFIX} Drop confirmed C2/IOC egress"),
            serde_json::json!({
                "chain": RAW_SUBCHAIN,
                "dst-address-list": SURICATA_IOC_LIST,
                "action": "drop",
                "log": "yes",
                "log-prefix": "SURICATA_IOC_DROP",
                "comment": format!("{IDS_COMMENT_PREFIX} Drop confirmed C2/IOC egress"),
            }),
        ),
        (
            format!("{IDS_COMMENT_PREFIX} Exempt BF_Allowlist"),
            serde_json::json!({
                "chain": RAW_SUBCHAIN,
                "src-address-list": "BF_Allowlist",
                "action": "return",
                "comment": format!("{IDS_COMMENT_PREFIX} Exempt BF_Allowlist"),
            }),
        ),
        (
            format!("{IDS_COMMENT_PREFIX} Drop confirmed external attackers"),
            serde_json::json!({
                "chain": RAW_SUBCHAIN,
                "src-address-list": SURICATA_DROP_LIST,
                "action": "drop",
                "log": "yes",
                "log-prefix": "SURICATA_DROP",
                "comment": format!("{IDS_COMMENT_PREFIX} Drop confirmed external attackers"),
            }),
        ),
    ];

    let mut planned: Vec<(String, RosMap)> = Vec::new();
    let active = |r: &RosMap| !r.bool_field("disabled") && !r.bool_field("invalid");
    let mut inactive = Vec::new();
    for (key, val) in raw_specs {
        let matching = |r: &RosMap| r.str_field("chain") == RAW_SUBCHAIN && r.str_field("comment") == key;
        if raw_rules.iter().any(|r| {
            matching(r) && active(r) && ["action", "src-address-list", "dst-address-list"]
                .iter().all(|field| r.opt_str(field) == val.get(*field).and_then(Value::as_str))
        }) {
            continue;
        }
        if raw_rules.iter().any(matching) {
            inactive.push(key);
        }
        if let Some(m) = val.as_object() {
            planned.push((raw_menu.clone(), m.clone()));
        }
    }

    let jump = |r: &RosMap| {
        r.str_field("chain") == "prerouting"
            && r.str_field("action") == "jump"
            && r.str_field("jump-target") == RAW_SUBCHAIN
    };
    if !raw_rules.iter().any(|r| jump(r) && active(r)) {
        if raw_rules.iter().any(jump) {
            inactive.push("prerouting jump".to_string());
        }
        let mut p = Map::new();
        p.insert("chain".to_string(), Value::String("prerouting".to_string()));
        p.insert("action".to_string(), Value::String("jump".to_string()));
        p.insert(
            "jump-target".to_string(),
            Value::String(RAW_SUBCHAIN.to_string()),
        );
        if let Some(first_pre_id) = raw_rules
            .iter()
            .find(|r| r.str_field("chain") == "prerouting")
            .and_then(|r| r.opt_string(".id"))
        {
            p.insert("place-before".to_string(), Value::String(first_pre_id));
        }
        p.insert(
            "comment".to_string(),
            Value::String(format!(
                "{IDS_COMMENT_PREFIX} Jump to Suricata/CrowdSec RAW guard"
            )),
        );
        planned.push((format!("{family}/firewall/raw"), p));
    }

    let quarantine = |r: &RosMap| {
        r.str_field("chain") == "forward"
            && r.str_field("src-address-list") == SURICATA_QUARANTINE_LIST
            && r.str_field("action") == "drop"
    };
    let quarantine_exists = filter_rules.iter().any(|r| quarantine(r) && active(r));
    if !quarantine_exists && filter_rules.iter().any(quarantine) {
        inactive.push(SURICATA_QUARANTINE_LIST.to_string());
    }
    if !quarantine_exists && missing_if_lists.is_empty() {
        let fasttrack_anchor = filter_rules
            .iter()
            .find(|r| {
                r.str_field("chain") == "forward"
                    && r.str_field("action") == "fasttrack-connection"
                    && !r.bool_field("disabled")
            })
            .or_else(|| {
                filter_rules.iter().find(|r| {
                    r.str_field("chain") == "forward"
                        && r.str_field("action") == "fasttrack-connection"
                })
            });
        let mut p = Map::new();
        p.insert("chain".to_string(), Value::String("forward".to_string()));
        p.insert("in-interface-list".to_string(), Value::String("LAN".to_string()));
        p.insert("out-interface-list".to_string(), Value::String("WAN".to_string()));
        p.insert(
            "src-address-list".to_string(),
            Value::String(SURICATA_QUARANTINE_LIST.to_string()),
        );
        p.insert("action".to_string(), Value::String("drop".to_string()));
        p.insert("log".to_string(), Value::String("yes".to_string()));
        p.insert(
            "log-prefix".to_string(),
            Value::String("SURICATA_QUARANTINE".to_string()),
        );
        if let Some(anchor_id) = fasttrack_anchor.and_then(|r| r.opt_string(".id")) {
            p.insert("place-before".to_string(), Value::String(anchor_id));
        }
        p.insert(
            "comment".to_string(),
            Value::String(format!("{IDS_COMMENT_PREFIX} Quarantine compromised LAN hosts")),
        );
        planned.push((format!("{family}/firewall/filter"), p));
    }

    if !inactive.is_empty() {
        let message = format!("Review disabled, invalid or mismatched IDS rules before provisioning: {}", inactive.join(", "));
        if !dry_run {
            // Do not duplicate a disabled exemption after a live drop rule, or
            // silently re-enable a rule the operator may have disabled intentionally.
            return Err(AppError::validation(message));
        }
        warnings.push(message);
    }
    if !dry_run {
        for (table, params) in &planned {
            crud_add(manager, router_id, table, params.clone(), proto_str).await?;
        }
    }

    let planned_json: Vec<Value> = planned
        .iter()
        .map(|(t, p)| serde_json::json!({ "table": t, "params": p }))
        .collect();
    let mut out = Map::new();
    out.insert(
        "action".to_string(),
        Value::String("provision_rules".to_string()),
    );
    out.insert("family".to_string(), Value::String(family.to_string()));
    out.insert("dry_run".to_string(), Value::Bool(dry_run));
    out.insert("already_present".to_string(), Value::Bool(planned.is_empty() && quarantine_exists));
    out.insert(
        "rules_added".to_string(),
        Value::Number(if dry_run { 0 } else { planned.len() }.into()),
    );
    out.insert("planned_rules".to_string(), Value::Array(planned_json));
    if !warnings.is_empty() {
        out.insert(
            "warnings".to_string(),
            Value::Array(warnings.into_iter().map(Value::String).collect()),
        );
    }
    Ok(Value::Object(out))
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_ids_remediate" {
        return None;
    }

    Some(
        run_tool_safely(|| async {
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
            let family_arg = args.opt_str("family").unwrap_or("ip");
            let dry_run = args.bool_field("dry_run");
            let resp_fmt = ResponseFormat::from_args(args);

            if action == "provision_rules" {
                let prov_res = provision_static_guard_rules(
                    &ctx.manager,
                    &profile.id,
                    family_arg,
                    proto,
                    proto_str,
                    dry_run,
                )
                .await?;
                let title = if dry_run {
                    format!("IDS Guard Rules Dry-Run ({})", profile.id)
                } else {
                    format!("IDS Guard Rules Provisioned ({})", profile.id)
                };
                return Ok(build_single_result(
                    &title,
                    &profile.id,
                    proto_str,
                    prov_res,
                    resp_fmt,
                    None,
                ));
            }

            let target_ip_raw = args.opt_str("target_ip").ok_or_else(|| {
                AppError::msg(format!("'target_ip' is required for action='{action}'."))
            })?;

            if action == "unban" || action == "release_quarantine" {
                let norm_ip = strip_ip_and_mask(target_ip_raw)
                    .ok_or_else(|| AppError::msg(format!("Invalid target_ip '{target_ip_raw}'.")))?;
                let parsed = parse_ip(&norm_ip)
                    .ok_or_else(|| AppError::msg(format!("Invalid target_ip '{target_ip_raw}'.")))?;
                let family = if parsed.version == 4 { "ip" } else { "ipv6" };
                let target_lists: Vec<&str> = if action == "release_quarantine" {
                    vec![SURICATA_QUARANTINE_LIST]
                } else {
                    MANAGED_LISTS.to_vec()
                };

                let addr_lists = query_address_list_targeted(
                    &ctx.manager,
                    &profile.id,
                    family,
                    &target_lists,
                    ".id,list,address",
                    proto,
                )
                .await?;
                let matched: Vec<RosMap> = addr_lists
                    .into_iter()
                    .filter(|e| {
                        let ln = e.str_field("list");
                        let addr = e.str_field("address").split('/').next().unwrap_or("").trim();
                        target_lists.contains(&ln) && addr == norm_ip
                    })
                    .collect();

                if !dry_run {
                    for entry in &matched {
                        if let Some(id) = entry.opt_string(".id") {
                            crud_remove_by_id(
                                &ctx.manager,
                                &profile.id,
                                &format!("{family}/firewall/address-list"),
                                &id,
                                proto_str,
                            )
                            .await?;
                        }
                    }
                    if let Some(inc_id) = args.opt_str("incident_id") {
                        if ctx.manager.fleet_watcher.get_incident(inc_id).is_some() {
                            let _ = ctx.manager.fleet_watcher.update_incident_remediation(
                                inc_id,
                                "resolved",
                                None,
                                None,
                                Some("resolved"),
                            );
                        }
                    }
                }

                let removed_entries: Vec<Value> = matched
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "id": m.get(".id"),
                            "list": m.get("list"),
                            "address": m.get("address"),
                        })
                    })
                    .collect();
                let title = if dry_run {
                    format!("Dry-Run {action}: {norm_ip}")
                } else {
                    format!("{action}: {norm_ip} ({} removed)", matched.len())
                };
                return Ok(build_single_result(
                    &title,
                    &profile.id,
                    proto_str,
                    serde_json::json!({
                        "action": action,
                        "target_ip": norm_ip,
                        "dry_run": dry_run,
                        "removed_entries": removed_entries,
                    }),
                    resp_fmt,
                    None,
                ));
            }

            let timeout_str = args.opt_str("timeout").unwrap_or("1h");
            let timeout_val = Value::String(timeout_str.to_string());
            let timeout_sec = parse_router_os_duration_sec(Some(&timeout_val));
            if timeout_sec.is_none_or(|s| s < 5.0 || s > MAX_BAN_TIMEOUT_SEC as f64) {
                return Err(AppError::msg(format!(
                    "Invalid timeout '{timeout_str}': must be between 5s and 7d (e.g. '15m', '1h', '4h', '1d') to keep entries strictly in RAM without NAND writes."
                )));
            }
            let timeout_sec = timeout_sec.unwrap().round() as u64;

            let eval = evaluate_ids_guardrails(
                &ctx.manager,
                IdsGuardrailInput {
                    router_id: profile.id.clone(),
                    action: action.to_string(),
                    target_ip: target_ip_raw.to_string(),
                    protocol: proto,
                    proto_hint: args.opt_str("proto_hint").map(ToString::to_string),
                    flow_established: args.bool_field("flow_established"),
                    crowdsec_verified: args.bool_field("crowdsec_verified"),
                    allow_stateless_udp: args.bool_field("allow_stateless_udp"),
                },
            )
            .await?;

            if !eval.allowed {
                return Err(AppError::msg(format!(
                    "IDS Remediation blocked by guardrails for '{}': {}",
                    eval.target_ip,
                    eval.reasons.join(" | ")
                )));
            }

            let target_list = match action {
                "ban_external" => SURICATA_DROP_LIST,
                "block_ioc" => SURICATA_IOC_LIST,
                _ => SURICATA_QUARANTINE_LIST,
            };

            let incident_id = args.opt_str("incident_id");
            let reason_clipped: String = args
                .opt_str("reason")
                .map(|r| r.chars().take(120).collect())
                .unwrap_or_else(|| action.to_string());
            let inc_part = incident_id.map(|id| format!("{id} ")).unwrap_or_default();
            let comment = format!("{IDS_COMMENT_PREFIX} {inc_part}{reason_clipped}").trim().to_string();

            let conns = query_safe(
                &ctx.manager,
                &profile.id,
                &format!("{}/firewall/connection", eval.family),
                ".id,src-address,dst-address,reply-src-address,reply-dst-address,fasttrack,tcp-state",
                proto,
            )
            .await;

            let mut matched_conn_ids = Vec::new();
            for c in &conns {
                let cid = c.str_field(".id");
                if cid.is_empty() {
                    continue;
                }
                let hit = [
                    "src-address",
                    "dst-address",
                    "reply-src-address",
                    "reply-dst-address",
                ]
                .into_iter()
                .any(|k| {
                    extract_connection_host_ip(c.get(k))
                        .as_deref()
                        .is_some_and(|ip| ip == eval.target_ip)
                });
                if hit {
                    matched_conn_ids.push(cid.to_string());
                }
            }

            let mut lan_context: Option<Value> = None;
            if action == "quarantine_internal" && eval.family == "ip" {
                let (arp_rows, lease_rows) = tokio::join!(
                    query_safe(&ctx.manager, &profile.id, "ip/arp", "address,mac-address,interface", proto),
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "ip/dhcp-server/lease",
                        "address,mac-address,host-name,server,status",
                        proto
                    ),
                );
                let arp = arp_rows
                    .into_iter()
                    .find(|r| r.str_field("address") == eval.target_ip);
                let lease = lease_rows
                    .into_iter()
                    .find(|r| r.str_field("address") == eval.target_ip);
                if arp.is_some() || lease.is_some() {
                    let mut ctx_map = Map::new();
                    if let Some(a) = arp {
                        ctx_map.insert("arp".to_string(), Value::Object(a));
                    }
                    if let Some(l) = lease {
                        ctx_map.insert("dhcp_lease".to_string(), Value::Object(l));
                    }
                    lan_context = Some(Value::Object(ctx_map));
                }
            }

            if dry_run {
                let mut d = Map::new();
                d.insert("dry_run".to_string(), Value::Bool(true));
                d.insert("action".to_string(), Value::String(action.to_string()));
                d.insert("family".to_string(), Value::String(eval.family.to_string()));
                d.insert("target_ip".to_string(), Value::String(eval.target_ip.clone()));
                d.insert("target_list".to_string(), Value::String(target_list.to_string()));
                d.insert("timeout".to_string(), Value::String(timeout_str.to_string()));
                d.insert("guardrails_passed".to_string(), Value::Bool(true));
                d.insert(
                    "matched_connections_to_kill".to_string(),
                    Value::Number(matched_conn_ids.len().into()),
                );
                d.insert(
                    "matched_connection_ids".to_string(),
                    Value::Array(
                        matched_conn_ids
                            .iter()
                            .take(50)
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                d.insert(
                    "warnings".to_string(),
                    Value::Array(eval.warnings.into_iter().map(Value::String).collect()),
                );
                if let Some(lc) = lan_context {
                    d.insert("lan_context".to_string(), lc);
                }
                return Ok(build_single_result(
                    &format!("IDS Remediation Dry-Run: {action} {}", eval.target_ip),
                    &profile.id,
                    proto_str,
                    Value::Object(d),
                    resp_fmt,
                    None,
                ));
            }

            let existing_lists = query_address_list_targeted(
                &ctx.manager,
                &profile.id,
                eval.family,
                &[target_list],
                ".id,list,address",
                proto,
            )
            .await?;
            let existing_entry = existing_lists.into_iter().find(|e| {
                e.str_field("list") == target_list
                    && e.str_field("address").split('/').next().unwrap_or("").trim()
                        == eval.target_ip
            });

            let menu_list = format!("{}/firewall/address-list", eval.family);
            let (list_op, list_result) = if let Some(eid) =
                existing_entry.as_ref().and_then(|e| e.opt_string(".id"))
            {
                let mut patch = Map::new();
                patch.insert("timeout".to_string(), Value::String(timeout_str.to_string()));
                patch.insert("comment".to_string(), Value::String(comment));
                let res =
                    crud_set_by_id(&ctx.manager, &profile.id, &menu_list, &eid, patch, proto_str)
                        .await?;
                ("updated", res)
            } else {
                let mut add_p = Map::new();
                add_p.insert("list".to_string(), Value::String(target_list.to_string()));
                add_p.insert("address".to_string(), Value::String(eval.target_ip.clone()));
                add_p.insert("timeout".to_string(), Value::String(timeout_str.to_string()));
                add_p.insert("comment".to_string(), Value::String(comment));
                let res = crud_add(&ctx.manager, &profile.id, &menu_list, add_p, proto_str).await?;
                ("added", res)
            };

            let mut connections_removed = 0_usize;
            let mut failed_connection_removals = 0_usize;
            for batch in matched_conn_ids.chunks(50) {
                let mut rm = Map::new();
                rm.insert("numbers".to_string(), Value::String(batch.join(",")));
                let batch_res = ctx
                    .manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: format!("{}/firewall/connection/remove", eval.family),
                        params: Some(rm),
                        protocol: proto,
                        ..Default::default()
                    })
                    .await;
                if batch_res.is_ok() {
                    connections_removed += batch.len();
                } else {
                    for cid in batch {
                        let mut single = Map::new();
                        single.insert("numbers".to_string(), Value::String(cid.clone()));
                        match ctx
                            .manager
                            .run_command(RunCommandOptions {
                                router_id: Some(profile.id.clone()),
                                command_path: format!("{}/firewall/connection/remove", eval.family),
                                params: Some(single),
                                protocol: proto,
                                ..Default::default()
                            })
                            .await
                        {
                            Ok(_) => connections_removed += 1,
                            Err(e) => {
                                let lower = e.to_string().to_ascii_lowercase();
                                if !lower.contains("no such item") {
                                    failed_connection_removals += 1;
                                }
                            }
                        }
                    }
                }
            }

            let ban_expires_at = format!("{:.3}", Timestamp::now() + SignedDuration::from_secs(timeout_sec as i64));
            if let Some(inc_id) = incident_id {
                if ctx.manager.fleet_watcher.get_incident(inc_id).is_some() {
                    let _ = ctx.manager.fleet_watcher.update_incident_remediation(
                        inc_id,
                        "quarantined",
                        Some(target_list.to_string()),
                        Some(ban_expires_at.clone()),
                        Some("acknowledged"),
                    );
                }
            }

            let mut out = Map::new();
            out.insert("action".to_string(), Value::String(action.to_string()));
            out.insert("family".to_string(), Value::String(eval.family.to_string()));
            out.insert("target_ip".to_string(), Value::String(eval.target_ip.clone()));
            out.insert("target_list".to_string(), Value::String(target_list.to_string()));
            out.insert("address_list_op".to_string(), Value::String(list_op.to_string()));
            out.insert("timeout".to_string(), Value::String(timeout_str.to_string()));
            out.insert("ban_expires_at".to_string(), Value::String(ban_expires_at));
            out.insert(
                "connections_killed".to_string(),
                Value::Number(connections_removed.into()),
            );
            if failed_connection_removals > 0 {
                out.insert(
                    "failed_connection_removals".to_string(),
                    Value::Number(failed_connection_removals.into()),
                );
            }
            out.insert("list_entry".to_string(), list_result);
            out.insert(
                "warnings".to_string(),
                Value::Array(eval.warnings.into_iter().map(Value::String).collect()),
            );
            if let Some(lc) = lan_context {
                out.insert("lan_context".to_string(), lc);
            }

            Ok(build_single_result(
                &format!(
                    "IDS Remediated: {} -> {target_list} ({timeout_str})",
                    eval.target_ip
                ),
                &profile.id,
                proto_str,
                Value::Object(out),
                resp_fmt,
                None,
            ))
        })
        .await,
    )
}
