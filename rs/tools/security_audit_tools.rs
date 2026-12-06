use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{now_iso, parse_router_os_duration_sec, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, resolve_protocol_param, resolve_router_param, run_tool_safely,
    CallToolResult, ProgressReporter, ResponseFormat, ToolExecContext,
};
use futures_util::future::join_all;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

static GLOBAL_V6_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[23][0-9a-f]{0,3}:").expect("global v6 re"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl AuditSeverity {
    pub fn parse_opt(raw: Option<&str>) -> Self {
        match raw.unwrap_or("info").trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 4,
            Self::High => 3,
            Self::Medium => 2,
            Self::Low => 1,
            Self::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub severity: AuditSeverity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouterAuditReport {
    pub router: String,
    pub host: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    pub score: i64,
    pub counts: SeverityCounts,
    pub findings: Vec<AuditFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetAuditReport {
    pub audited_at: String,
    pub routers_total: usize,
    pub routers_reachable: usize,
    pub average_score: u64,
    pub fleet_findings: Vec<AuditFinding>,
    pub routers: Vec<RouterAuditReport>,
}

fn parse_comma_tokens(val: Option<&Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    crate::ros_val::val_to_str(v)
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn is_broad_wan_drop_rule(r: &RosMap, chain: &str) -> bool {
    if r.str_field("chain") != chain {
        return false;
    }
    let action = r.str_field("action");
    if action != "drop" && action != "reject" {
        return false;
    }

    let conn_states = parse_comma_tokens(r.get("connection-state"));
    if !conn_states.is_empty() && !conn_states.iter().any(|s| s == "new") {
        return false;
    }

    let nat_state = r.str_field("connection-nat-state").trim().to_ascii_lowercase();
    if !nat_state.is_empty() && !nat_state.starts_with('!') {
        return false;
    }

    if r.opt_str("protocol").is_some() {
        return false;
    }
    if r.opt_str("src-port").is_some() || r.opt_str("dst-port").is_some() {
        return false;
    }

    let src_addr = r.str_field("src-address").trim();
    if !src_addr.is_empty()
        && src_addr != "0.0.0.0/0"
        && src_addr != "::/0"
        && !src_addr.starts_with('!')
    {
        return false;
    }
    let dst_addr = r.str_field("dst-address").trim();
    if !dst_addr.is_empty()
        && dst_addr != "0.0.0.0/0"
        && dst_addr != "::/0"
        && !dst_addr.starts_with('!')
    {
        return false;
    }

    let src_list = r.str_field("src-address-list").trim();
    if !src_list.is_empty() && !src_list.starts_with('!') {
        return false;
    }
    let dst_list = r.str_field("dst-address-list").trim();
    if !dst_list.is_empty() && !dst_list.starts_with('!') {
        return false;
    }

    let in_if_list = r.str_field("in-interface-list").trim().to_ascii_lowercase();
    if !in_if_list.is_empty()
        && in_if_list != "all"
        && !in_if_list.starts_with('!')
        && !in_if_list.contains("wan")
    {
        return false;
    }
    let in_if = r.str_field("in-interface").trim().to_ascii_lowercase();
    if in_if_list.is_empty()
        && !in_if.is_empty()
        && (in_if == "lo" || in_if.starts_with("bridge") || in_if.starts_with("lan"))
    {
        return false;
    }

    if chain == "forward" {
        let out_if_list = r.str_field("out-interface-list").trim().to_ascii_lowercase();
        if !out_if_list.is_empty() && out_if_list.contains("wan") && !in_if_list.contains("wan") {
            return false;
        }
    }

    true
}

fn is_broad_wan_input_accept_rule(r: &RosMap) -> bool {
    if r.str_field("chain") != "input" || r.str_field("action") != "accept" {
        return false;
    }
    let conn_states = parse_comma_tokens(r.get("connection-state"));
    if !conn_states.is_empty() && !conn_states.iter().any(|s| s == "new") {
        return false;
    }
    if r.opt_str("protocol").is_some()
        || r.opt_str("src-port").is_some()
        || r.opt_str("dst-port").is_some()
        || r.opt_str("src-address").is_some()
        || r.opt_str("dst-address").is_some()
        || r.opt_str("src-address-list").is_some()
        || r.opt_str("dst-address-list").is_some()
    {
        return false;
    }
    let in_if = r.str_field("in-interface").trim().to_ascii_lowercase();
    if !in_if.is_empty() && !in_if.starts_with('!') && !in_if.contains("wan") {
        return false;
    }
    let in_if_list = r.str_field("in-interface-list").trim().to_ascii_lowercase();
    if !in_if_list.is_empty()
        && in_if_list != "all"
        && !in_if_list.starts_with('!')
        && !in_if_list.contains("wan")
    {
        return false;
    }
    true
}

fn has_explicit_wan_dns_drop(active_filter: &[&RosMap]) -> bool {
    let mut drops_udp53 = false;
    let mut drops_tcp53 = false;
    for r in active_filter {
        if r.str_field("chain") != "input" {
            continue;
        }
        let action = r.str_field("action");
        if action != "drop" && action != "reject" {
            continue;
        }
        let conn_states = parse_comma_tokens(r.get("connection-state"));
        if !conn_states.is_empty() && !conn_states.iter().any(|s| s == "new") {
            continue;
        }
        let in_if_list = r.str_field("in-interface-list").trim().to_ascii_lowercase();
        if !in_if_list.is_empty()
            && in_if_list != "all"
            && !in_if_list.starts_with('!')
            && !in_if_list.contains("wan")
        {
            continue;
        }
        if r.opt_str("src-address").is_some() || r.opt_str("src-address-list").is_some() {
            continue;
        }
        let ports = parse_comma_tokens(r.get("dst-port"));
        if !ports.iter().any(|p| p == "53") {
            continue;
        }
        let proto = r.str_field("protocol").trim().to_ascii_lowercase();
        if proto.is_empty() {
            drops_udp53 = true;
            drops_tcp53 = true;
        } else if proto == "udp" {
            drops_udp53 = true;
        } else if proto == "tcp" {
            drops_tcp53 = true;
        }
    }
    drops_udp53 && drops_tcp53
}

async fn query_safe(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    proplist: Option<&str>,
    protocol: RequestedProtocol,
) -> Option<Vec<RosMap>> {
    manager
        .query_menu(QueryMenuOptions {
            router_id: Some(router_id.to_string()),
            menu_path: menu_path.to_string(),
            proplist: proplist.map(ToString::to_string),
            protocol,
            read_only: Some(true),
            ..Default::default()
        })
        .await
        .ok()
        .map(|r| r.items)
}

async fn run_security_audit_impl(
    manager: &RouterManager,
    router_ids: Vec<String>,
    protocol: RequestedProtocol,
    min_severity: AuditSeverity,
    progress: Option<&ProgressReporter>,
) -> AppResult<FleetAuditReport> {
    let min_rank = min_severity.rank();
    let total = router_ids.len();
    let completed = Arc::new(AtomicUsize::new(0));

    let futs = router_ids.into_iter().map(|id| {
        let completed_ref = Arc::clone(&completed);
        async move {
            if !manager.registry.has(&id) {
                return RouterAuditReport {
                    router: id.clone(),
                    host: "unknown".to_string(),
                    reachable: false,
                    protocol: None,
                    identity: None,
                    version: None,
                    board: None,
                    score: 0,
                    counts: SeverityCounts::default(),
                    findings: Vec::new(),
                    error: Some(format!("Unknown router profile '{id}'")),
                };
            }

            let profile = match manager.registry.resolve(Some(&id)) {
                Ok(p) => p,
                Err(e) => {
                    return RouterAuditReport {
                        router: id,
                        host: "unknown".to_string(),
                        reachable: false,
                        protocol: None,
                        identity: None,
                        version: None,
                        board: None,
                        score: 0,
                        counts: SeverityCounts::default(),
                        findings: Vec::new(),
                        error: Some(e.raw_message().to_string()),
                    };
                }
            };

            let proto_str = match manager.resolve_protocol(&profile, protocol) {
                Ok(p) => p,
                Err(e) => {
                    return RouterAuditReport {
                        router: profile.id,
                        host: profile.host,
                        reachable: false,
                        protocol: None,
                        identity: None,
                        version: None,
                        board: None,
                        score: 0,
                        counts: SeverityCounts::default(),
                        findings: Vec::new(),
                        error: Some(e.raw_message().to_string()),
                    };
                }
            };
            let proto = RequestedProtocol::parse_opt(Some(proto_str));

            let (identity, resource) = tokio::join!(
                query_safe(manager, &profile.id, "system/identity", Some("name"), proto),
                query_safe(
                    manager,
                    &profile.id,
                    "system/resource",
                    Some("version,board-name,cpu-load,free-memory,total-memory,free-hdd-space,total-hdd-space,write-sect-total,bad-blocks"),
                    proto
                ),
            );

            let Some(res_items) = resource.filter(|v| !v.is_empty()) else {
                let c = completed_ref.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(p) = progress {
                    p.report(
                        c as f64,
                        Some(total as f64),
                        Some(&format!("Audited {} ({c}/{total})", profile.id)),
                    )
                    .await;
                }
                return RouterAuditReport {
                    router: profile.id,
                    host: profile.host.clone(),
                    reachable: false,
                    protocol: Some(proto_str),
                    identity: None,
                    version: None,
                    board: None,
                    score: 0,
                    counts: SeverityCounts {
                        critical: 1,
                        ..Default::default()
                    },
                    findings: vec![AuditFinding {
                        id: "connectivity-unreachable".to_string(),
                        severity: AuditSeverity::Critical,
                        category: "connectivity".to_string(),
                        title: "Router unreachable during audit".to_string(),
                        detail: format!("Could not reach {} via {proto_str}.", profile.host),
                        remediation: "Verify network route, firewall input rules, and API/REST service status.".to_string(),
                    }],
                    error: Some(format!("Unreachable via {proto_str}")),
                };
            };

            let (
                (services, webserver, filter_rules, mangle_rules, queues_simple, queues_tree, ipsec_policies, dns, routerboard),
                (mac_server, mac_winbox, neighbor_settings, upnp, proxy, socks, certs, vrrp, conn_track),
                (wg_peers, users, ssh_config, btest, smb, snmp_cfg, snmp_communities, ipv6_addresses, ipv6_filter),
            ) = tokio::join!(
                async {
                    tokio::join!(
                        query_safe(manager, &profile.id, "ip/service", Some("name,port,address,disabled"), proto),
                        query_safe(manager, &profile.id, "ip/service/webserver", None, proto),
                        query_safe(
                            manager,
                            &profile.id,
                            "ip/firewall/filter",
                            Some("chain,action,in-interface-list,in-interface,out-interface-list,out-interface,protocol,src-port,dst-port,src-address,dst-address,src-address-list,dst-address-list,connection-state,connection-nat-state,disabled,comment"),
                            proto
                        ),
                        query_safe(manager, &profile.id, "ip/firewall/mangle", Some("chain,action,disabled"), proto),
                        query_safe(manager, &profile.id, "queue/simple", Some("name,disabled"), proto),
                        query_safe(manager, &profile.id, "queue/tree", Some("name,disabled"), proto),
                        query_safe(manager, &profile.id, "ip/ipsec/policy", Some("dst-address,disabled,template"), proto),
                        query_safe(manager, &profile.id, "ip/dns", Some("allow-remote-requests,servers,use-doh-server"), proto),
                        query_safe(manager, &profile.id, "system/routerboard", Some("current-firmware,upgrade-firmware,model"), proto),
                    )
                },
                async {
                    tokio::join!(
                        query_safe(manager, &profile.id, "tool/mac-server", Some("allowed-interface-list"), proto),
                        query_safe(manager, &profile.id, "tool/mac-server/mac-winbox", Some("allowed-interface-list"), proto),
                        query_safe(manager, &profile.id, "ip/neighbor/discovery-settings", Some("discover-interface-list"), proto),
                        query_safe(manager, &profile.id, "ip/upnp", Some("enabled"), proto),
                        query_safe(manager, &profile.id, "ip/proxy", Some("enabled"), proto),
                        query_safe(manager, &profile.id, "ip/socks", Some("enabled"), proto),
                        query_safe(manager, &profile.id, "certificate", Some("name,expired,invalid-after,days-left"), proto),
                        query_safe(manager, &profile.id, "interface/vrrp", Some("name,sync-connection-tracking,disabled"), proto),
                        query_safe(manager, &profile.id, "ip/firewall/connection/tracking", Some("enabled"), proto),
                    )
                },
                async {
                    tokio::join!(
                        query_safe(manager, &profile.id, "interface/wireguard/peers", Some("name,interface,last-handshake,disabled"), proto),
                        query_safe(manager, &profile.id, "user", Some("name,group,address,disabled"), proto),
                        query_safe(manager, &profile.id, "ip/ssh", Some("strong-crypto,always-allow-password-login,forwarding-enabled"), proto),
                        query_safe(manager, &profile.id, "tool/bandwidth-server", Some("enabled,authenticate"), proto),
                        query_safe(manager, &profile.id, "ip/smb", Some("enabled"), proto),
                        query_safe(manager, &profile.id, "snmp", Some("enabled"), proto),
                        query_safe(manager, &profile.id, "snmp/community", Some("name,addresses,write-access,disabled"), proto),
                        query_safe(manager, &profile.id, "ipv6/address", Some("address,global,disabled"), proto),
                        query_safe(
                            manager,
                            &profile.id,
                            "ipv6/firewall/filter",
                            Some("chain,action,in-interface-list,in-interface,out-interface-list,out-interface,protocol,src-port,dst-port,src-address,dst-address,src-address-list,dst-address-list,connection-state,disabled"),
                            proto
                        ),
                    )
                }
            );

            let mut findings: Vec<AuditFinding> = Vec::new();

            // 1. Management services
            if let Some(svcs) = &services {
                for svc in svcs {
                    if svc.bool_field("disabled") {
                        continue;
                    }
                    let sname = svc.str_field("name").to_ascii_lowercase();
                    let addr = svc.str_field("address").trim();
                    let port_str = svc.opt_string("port").unwrap_or_else(|| "?".to_string());
                    if sname == "telnet" || sname == "ftp" {
                        findings.push(AuditFinding {
                            id: format!("service-insecure-{sname}"),
                            severity: AuditSeverity::Critical,
                            category: "services".to_string(),
                            title: format!("Insecure legacy service '{sname}' is enabled"),
                            detail: format!("Service '{sname}' (port {port_str}) transmits credentials in cleartext."),
                            remediation: format!("/ip/service/disable {sname}"),
                        });
                    } else if (sname == "www" || sname == "api") && addr.is_empty() {
                        findings.push(AuditFinding {
                            id: format!("service-plaintext-unrestricted-{sname}"),
                            severity: AuditSeverity::High,
                            category: "services".to_string(),
                            title: format!("Plaintext service '{sname}' has no IP address restriction"),
                            detail: format!("'{sname}' (port {port_str}) is enabled with empty 'address' allowlist."),
                            remediation: format!("/ip/service/set {sname} address=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12 (or switch to {sname}-ssl)"),
                        });
                    } else if matches!(sname.as_str(), "winbox" | "ssh" | "www-ssl" | "api-ssl") && addr.is_empty() {
                        findings.push(AuditFinding {
                            id: format!("service-unrestricted-{sname}"),
                            severity: AuditSeverity::Medium,
                            category: "services".to_string(),
                            title: format!("Management service '{sname}' has no 'address' allowlist"),
                            detail: format!("'{sname}' (port {port_str}) accepts connections from any source IP allowed by firewall."),
                            remediation: format!("/ip/service/set {sname} address=<mgmt-subnet>"),
                        });
                    }
                }
            }

            // 2. Webserver REST plain
            if webserver
                .as_ref()
                .and_then(|v| v.first())
                .is_some_and(|w| w.bool_field("rest-plain"))
            {
                findings.push(AuditFinding {
                    id: "webserver-rest-plain".to_string(),
                    severity: AuditSeverity::Low,
                    category: "services".to_string(),
                    title: "Plaintext REST API (rest-plain) is enabled".to_string(),
                    detail: "/ip/service/webserver has rest-plain=yes; ensure www is restricted to management/container subnets.".to_string(),
                    remediation: "Prefer www-ssl (rest-secure=yes) and restrict /ip/service/www address.".to_string(),
                });
            }

            // 3. Firewall filter checks
            let active_filter: Vec<&RosMap> = filter_rules
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|r| !r.bool_field("disabled"))
                .collect();
            let input_rules: Vec<&RosMap> = active_filter
                .iter()
                .copied()
                .filter(|r| r.str_field("chain") == "input")
                .collect();
            let first_broad_input_drop_idx = input_rules
                .iter()
                .position(|r| is_broad_wan_drop_rule(r, "input"));
            let first_broad_input_accept_idx = input_rules
                .iter()
                .position(|r| is_broad_wan_input_accept_rule(r));
            let has_input_drop = first_broad_input_drop_idx.is_some();
            let has_premature_input_accept = match (first_broad_input_accept_idx, first_broad_input_drop_idx) {
                (Some(acc), None) => {
                    let _ = acc;
                    true
                }
                (Some(acc), Some(drop)) => acc < drop,
                _ => false,
            };
            let has_forward_drop = active_filter
                .iter()
                .any(|r| is_broad_wan_drop_rule(r, "forward"));

            if filter_rules.is_some() && active_filter.is_empty() {
                findings.push(AuditFinding {
                    id: "firewall-empty".to_string(),
                    severity: AuditSeverity::Critical,
                    category: "firewall".to_string(),
                    title: "No active IPv4 firewall filter rules configured".to_string(),
                    detail: "/ip/firewall/filter contains zero enabled rules — router accepts all input and forwarded traffic.".to_string(),
                    remediation: "Configure stateful established/related accept rules and drop invalid + non-LAN input/forward traffic.".to_string(),
                });
            } else if filter_rules.is_some() {
                if !has_input_drop {
                    findings.push(AuditFinding {
                        id: "firewall-no-input-drop".to_string(),
                        severity: AuditSeverity::Critical,
                        category: "firewall".to_string(),
                        title: "Missing catch-all WAN drop/reject rule in 'input' chain".to_string(),
                        detail: "No broad enabled drop/reject rule covering new WAN connections found in /ip/firewall/filter chain=input (narrow rules like connection-state=invalid do not block WAN traffic).".to_string(),
                        remediation: "Add a final 'chain=input in-interface-list=!LAN action=drop' (verify management access first with Safe Mode!).".to_string(),
                    });
                } else if has_premature_input_accept {
                    findings.push(AuditFinding {
                        id: "firewall-input-accept-before-drop".to_string(),
                        severity: AuditSeverity::Critical,
                        category: "firewall".to_string(),
                        title: "Unrestricted 'accept' rule precedes WAN drop rule in 'input' chain".to_string(),
                        detail: "An enabled broad 'chain=input action=accept' rule appears before the catch-all WAN drop rule, rendering subsequent drop rules ineffective.".to_string(),
                        remediation: "Scope the accept rule (e.g. in-interface-list=LAN or connection-state=established,related,untracked) or move it below WAN drops.".to_string(),
                    });
                }
                if !has_forward_drop {
                    findings.push(AuditFinding {
                        id: "firewall-no-forward-drop".to_string(),
                        severity: AuditSeverity::High,
                        category: "firewall".to_string(),
                        title: "Missing catch-all WAN drop/reject rule in 'forward' chain".to_string(),
                        detail: "No broad enabled WAN drop/reject rule found in /ip/firewall/filter chain=forward.".to_string(),
                        remediation: "Add 'chain=forward connection-state=new connection-nat-state=!dstnat in-interface-list=WAN action=drop'.".to_string(),
                    });
                }
            }

            // 3b. IPv6 firewall filter check
            let has_global_v6 = ipv6_addresses.as_deref().unwrap_or(&[]).iter().any(|a| {
                !a.bool_field("disabled")
                    && (a.bool_field("global")
                        || GLOBAL_V6_PREFIX_RE.is_match(a.str_field("address").trim()))
            });
            if has_global_v6 {
                if let Some(v6_rules) = &ipv6_filter {
                    let active_v6: Vec<&RosMap> = v6_rules
                        .iter()
                        .filter(|r| !r.bool_field("disabled"))
                        .collect();
                    let has_v6_in = active_v6.iter().any(|r| is_broad_wan_drop_rule(r, "input"));
                    let has_v6_fwd = active_v6.iter().any(|r| is_broad_wan_drop_rule(r, "forward"));
                    if !has_v6_in || !has_v6_fwd {
                        let mut missing_chains = Vec::new();
                        if !has_v6_in {
                            missing_chains.push("input");
                        }
                        if !has_v6_fwd {
                            missing_chains.push("forward");
                        }
                        let mc_str = missing_chains.join(", ");
                        findings.push(AuditFinding {
                            id: "ipv6-firewall-missing-drop".to_string(),
                            severity: AuditSeverity::High,
                            category: "firewall".to_string(),
                            title: format!("Global IPv6 enabled without broad drop rule in /ipv6/firewall/filter ({mc_str})"),
                            detail: format!("Router has active global IPv6 unicast address(es), but /ipv6/firewall/filter lacks a catch-all WAN drop rule in: {mc_str}."),
                            remediation: "Add stateful established,related,untracked + ICMPv6 accept rules and drop non-LAN input/forward traffic in /ipv6/firewall/filter.".to_string(),
                        });
                    }
                }
            }

            // 4. FastTrack vs QoS / Mangle / IPsec
            if active_filter
                .iter()
                .any(|r| r.str_field("action") == "fasttrack-connection")
            {
                let active_simple = queues_simple
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|q| !q.bool_field("disabled"))
                    .count();
                let active_tree = queues_tree
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|q| !q.bool_field("disabled"))
                    .count();
                let active_mangle = mangle_rules
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|m| !m.bool_field("disabled"))
                    .count();
                let active_ipsec = ipsec_policies
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|p| !p.bool_field("disabled") && !p.bool_field("template"))
                    .count();
                let mut conflicts = Vec::new();
                if active_simple > 0 {
                    conflicts.push(format!("{active_simple} simple queue(s)"));
                }
                if active_tree > 0 {
                    conflicts.push(format!("{active_tree} queue tree(s)"));
                }
                if active_mangle > 0 {
                    conflicts.push(format!("{active_mangle} mangle rule(s)"));
                }
                if active_ipsec > 0 {
                    conflicts.push(format!("{active_ipsec} IPsec policy(ies)"));
                }
                if !conflicts.is_empty() {
                    findings.push(AuditFinding {
                        id: "firewall-fasttrack-conflict".to_string(),
                        severity: AuditSeverity::Medium,
                        category: "firewall".to_string(),
                        title: "FastTrack enabled alongside QoS/Mangle/IPsec".to_string(),
                        detail: format!(
                            "FastTrack bypasses queues, mangle, and IPsec unless explicitly excluded. Active: {}.",
                            conflicts.join(", ")
                        ),
                        remediation: "Restrict fasttrack rule (e.g. connection-mark=no-mark, ipsec-policy=out,none) or disable fasttrack for shaped/PBR flows.".to_string(),
                    });
                }
            }

            // 5. DNS open resolver
            if dns
                .as_ref()
                .and_then(|v| v.first())
                .is_some_and(|d| d.bool_field("allow-remote-requests"))
            {
                let dns_wan_protected = (has_input_drop && !has_premature_input_accept)
                    || has_explicit_wan_dns_drop(&active_filter);
                if !dns_wan_protected {
                    findings.push(AuditFinding {
                        id: "dns-open-resolver".to_string(),
                        severity: AuditSeverity::Critical,
                        category: "dns".to_string(),
                        title: "Potential Open DNS Resolver on WAN".to_string(),
                        detail: "allow-remote-requests=yes while firewall input chain does not drop new WAN traffic to UDP/TCP port 53.".to_string(),
                        remediation: "Drop UDP/TCP port 53 from WAN (or add 'chain=input in-interface-list=!LAN action=drop') in /ip/firewall/filter.".to_string(),
                    });
                } else {
                    findings.push(AuditFinding {
                        id: "dns-remote-requests-info".to_string(),
                        severity: AuditSeverity::Info,
                        category: "dns".to_string(),
                        title: "DNS allow-remote-requests is enabled".to_string(),
                        detail: "Ensure WAN input traffic to UDP/TCP 53 remains dropped by firewall filter rules.".to_string(),
                        remediation: "Verify input chain drops non-LAN DNS queries.".to_string(),
                    });
                }
            }

            // 6. Users, SSH, BTest, SMB, SNMP, L2, UPnP, Proxy, SOCKS
            for u in users.as_deref().unwrap_or(&[]) {
                if u.bool_field("disabled") {
                    continue;
                }
                let uname = u.str_field("name").trim().to_ascii_lowercase();
                let ugroup = u.str_field("group").trim().to_ascii_lowercase();
                let uaddr = u.str_field("address").trim();
                if uname == "admin" && ugroup == "full" && uaddr.is_empty() {
                    findings.push(AuditFinding {
                        id: "user-default-admin-unrestricted".to_string(),
                        severity: AuditSeverity::Medium,
                        category: "users".to_string(),
                        title: "Default 'admin' user is enabled with 'full' group and no IP restriction".to_string(),
                        detail: "Active account 'admin' (group=full) is a primary target for automated credential stuffing.".to_string(),
                        remediation: "Create a named admin user, restrict 'address=<mgmt-subnet>', and disable or remove 'admin'.".to_string(),
                    });
                }
            }

            let ssh_enabled = services.as_deref().unwrap_or(&[]).iter().any(|s| {
                s.str_field("name").eq_ignore_ascii_case("ssh") && !s.bool_field("disabled")
            });
            if ssh_enabled {
                if let Some(ssh0) = ssh_config.as_ref().and_then(|v| v.first()) {
                    if ssh0.contains_key("strong-crypto") && !ssh0.bool_field("strong-crypto") {
                        findings.push(AuditFinding {
                            id: "ssh-weak-crypto".to_string(),
                            severity: AuditSeverity::Low,
                            category: "services".to_string(),
                            title: "SSH strong-crypto is disabled".to_string(),
                            detail: "/ip/ssh has strong-crypto=no while SSH service is enabled.".to_string(),
                            remediation: "/ip/ssh/set strong-crypto=yes".to_string(),
                        });
                    }
                }
            }

            if let Some(bt0) = btest.as_ref().and_then(|v| v.first()) {
                if bt0.bool_field("enabled") {
                    let no_auth = bt0.contains_key("authenticate") && !bt0.bool_field("authenticate");
                    findings.push(AuditFinding {
                        id: if no_auth {
                            "service-btest-unauthenticated"
                        } else {
                            "service-btest-enabled"
                        }
                        .to_string(),
                        severity: if no_auth {
                            AuditSeverity::High
                        } else {
                            AuditSeverity::Medium
                        },
                        category: "hardening".to_string(),
                        title: if no_auth {
                            "Bandwidth-Test server enabled WITHOUT authentication"
                        } else {
                            "Bandwidth-Test server is enabled"
                        }
                        .to_string(),
                        detail: if no_auth {
                            "/tool/bandwidth-server has enabled=yes and authenticate=no (allows unauthenticated traffic amplification/CPU exhaustion)."
                        } else {
                            "/tool/bandwidth-server is enabled (port 2000)."
                        }
                        .to_string(),
                        remediation: "/tool/bandwidth-server/set enabled=no authenticate=yes".to_string(),
                    });
                }
            }

            if smb.as_ref().and_then(|v| v.first()).is_some_and(|s| s.bool_field("enabled")) {
                findings.push(AuditFinding {
                    id: "service-smb-enabled".to_string(),
                    severity: AuditSeverity::Medium,
                    category: "hardening".to_string(),
                    title: "RouterOS SMB file sharing is enabled".to_string(),
                    detail: "/ip/smb has enabled=yes.".to_string(),
                    remediation: "/ip/smb/set enabled=no (unless explicitly required on isolated LAN)".to_string(),
                });
            }

            if snmp_cfg.as_ref().and_then(|v| v.first()).is_some_and(|s| s.bool_field("enabled")) {
                let active_comm: Vec<&RosMap> = snmp_communities
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|c| !c.bool_field("disabled"))
                    .collect();
                if active_comm.iter().any(|c| c.bool_field("write-access")) {
                    findings.push(AuditFinding {
                        id: "snmp-write-enabled".to_string(),
                        severity: AuditSeverity::High,
                        category: "services".to_string(),
                        title: "SNMP community has write-access enabled".to_string(),
                        detail: "SNMP write-access=yes allows remote configuration changes over SNMP.".to_string(),
                        remediation: "/snmp/community/set [find write-access=yes] write-access=no".to_string(),
                    });
                }
                let open_public = active_comm.iter().any(|c| {
                    if c.str_field("name") != "public" {
                        return false;
                    }
                    let addrs = c.str_field("addresses").trim();
                    addrs.is_empty() || addrs == "0.0.0.0/0" || addrs == "::/0"
                });
                if open_public {
                    findings.push(AuditFinding {
                        id: "snmp-default-public".to_string(),
                        severity: AuditSeverity::Medium,
                        category: "services".to_string(),
                        title: "SNMP enabled with unrestricted default 'public' community".to_string(),
                        detail: "Community 'public' has no source subnet restriction ('addresses' is empty or 0.0.0.0/0).".to_string(),
                        remediation: "Rename 'public' community or restrict '/snmp/community/set public addresses=<nms-ip>/32' (prefer SNMPv3).".to_string(),
                    });
                }
            }

            if mac_server
                .as_ref()
                .and_then(|v| v.first())
                .is_some_and(|m| m.str_field("allowed-interface-list").eq_ignore_ascii_case("all"))
            {
                findings.push(AuditFinding {
                    id: "l2-mac-server-all".to_string(),
                    severity: AuditSeverity::Medium,
                    category: "hardening".to_string(),
                    title: "MAC-Telnet server allowed on all interfaces".to_string(),
                    detail: "/tool/mac-server allowed-interface-list is 'all'.".to_string(),
                    remediation: "/tool/mac-server/set allowed-interface-list=LAN (or none)".to_string(),
                });
            }
            if mac_winbox
                .as_ref()
                .and_then(|v| v.first())
                .is_some_and(|m| m.str_field("allowed-interface-list").eq_ignore_ascii_case("all"))
            {
                findings.push(AuditFinding {
                    id: "l2-mac-winbox-all".to_string(),
                    severity: AuditSeverity::Medium,
                    category: "hardening".to_string(),
                    title: "MAC-WinBox allowed on all interfaces".to_string(),
                    detail: "/tool/mac-server/mac-winbox allowed-interface-list is 'all'.".to_string(),
                    remediation: "/tool/mac-server/mac-winbox/set allowed-interface-list=LAN".to_string(),
                });
            }
            if neighbor_settings
                .as_ref()
                .and_then(|v| v.first())
                .is_some_and(|m| m.str_field("discover-interface-list").eq_ignore_ascii_case("all"))
            {
                findings.push(AuditFinding {
                    id: "l2-mndp-all".to_string(),
                    severity: AuditSeverity::Low,
                    category: "hardening".to_string(),
                    title: "Neighbor discovery (MNDP/LLDP/CDP) enabled on all interfaces".to_string(),
                    detail: "Broadcasts board model, version, and identity on WAN interfaces.".to_string(),
                    remediation: "/ip/neighbor/discovery-settings/set discover-interface-list=LAN".to_string(),
                });
            }
            if upnp.as_ref().and_then(|v| v.first()).is_some_and(|u| u.bool_field("enabled")) {
                findings.push(AuditFinding {
                    id: "service-upnp-enabled".to_string(),
                    severity: AuditSeverity::Medium,
                    category: "hardening".to_string(),
                    title: "UPnP is enabled".to_string(),
                    detail: "LAN clients can dynamically open inbound NAT pinholes without administrator approval.".to_string(),
                    remediation: "/ip/upnp/set enabled=no".to_string(),
                });
            }
            if proxy.as_ref().and_then(|v| v.first()).is_some_and(|p| p.bool_field("enabled")) {
                findings.push(AuditFinding {
                    id: "service-http-proxy-enabled".to_string(),
                    severity: AuditSeverity::High,
                    category: "hardening".to_string(),
                    title: "RouterOS HTTP Proxy is enabled".to_string(),
                    detail: "Misconfigured /ip/proxy can become an open proxy.".to_string(),
                    remediation: "/ip/proxy/set enabled=no (unless explicitly required and firewalled)".to_string(),
                });
            }
            if socks.as_ref().and_then(|v| v.first()).is_some_and(|s| s.bool_field("enabled")) {
                findings.push(AuditFinding {
                    id: "service-socks-enabled".to_string(),
                    severity: AuditSeverity::High,
                    category: "hardening".to_string(),
                    title: "RouterOS SOCKS Proxy is enabled".to_string(),
                    detail: "SOCKS proxy is enabled under /ip/socks.".to_string(),
                    remediation: "/ip/socks/set enabled=no (unless explicitly required and firewalled)".to_string(),
                });
            }

            // 7. Firmware & Storage / Resource health
            if let Some(rb0) = routerboard.as_ref().and_then(|v| v.first()) {
                if let (Some(cf), Some(uf)) = (rb0.opt_string("current-firmware"), rb0.opt_string("upgrade-firmware")) {
                    if cf != uf {
                        findings.push(AuditFinding {
                            id: "firmware-upgrade-pending".to_string(),
                            severity: AuditSeverity::Medium,
                            category: "system".to_string(),
                            title: "RouterBOARD firmware out of date".to_string(),
                            detail: format!("current-firmware={cf} vs upgrade-firmware={uf}."),
                            remediation: "Run '/system/routerboard/upgrade' followed by a scheduled reboot.".to_string(),
                        });
                    }
                }
            }

            let res0 = &res_items[0];
            let free_hdd = res0.f64_field("free-hdd-space").unwrap_or(0.0);
            let total_hdd = res0.f64_field("total-hdd-space").unwrap_or(0.0);
            let bad_blocks = res0.f64_field("bad-blocks").unwrap_or(0.0);
            let write_sect_total = res0.u64_field("write-sect-total").unwrap_or(0);
            if total_hdd > 0.0 {
                let pct = (free_hdd / total_hdd) * 100.0;
                let free_mib = free_hdd / (1024.0 * 1024.0);
                let total_mib = total_hdd / (1024.0 * 1024.0);
                if pct < 8.0 {
                    findings.push(AuditFinding {
                        id: "storage-critical-low".to_string(),
                        severity: AuditSeverity::Critical,
                        category: "storage".to_string(),
                        title: format!("Critically low internal storage ({pct:.1}% free)"),
                        detail: format!("{free_mib:.1} MiB free of {total_mib:.1} MiB."),
                        remediation: "Clean old backups/files and move container volumes/logs to external USB/NVMe storage.".to_string(),
                    });
                } else if pct < 15.0 {
                    findings.push(AuditFinding {
                        id: "storage-low".to_string(),
                        severity: AuditSeverity::High,
                        category: "storage".to_string(),
                        title: format!("Low internal storage ({pct:.1}% free)"),
                        detail: format!("{free_mib:.1} MiB free of {total_mib:.1} MiB."),
                        remediation: "Remove unused packages/files or relocate container mounts.".to_string(),
                    });
                }
            }
            if bad_blocks > 0.0 {
                findings.push(AuditFinding {
                    id: "storage-bad-blocks".to_string(),
                    severity: AuditSeverity::Critical,
                    category: "storage".to_string(),
                    title: format!("NAND flash reports {bad_blocks}% bad blocks"),
                    detail: "Hardware flash degradation detected.".to_string(),
                    remediation: "Maintain off-router config snapshots/backups and plan hardware replacement if growing.".to_string(),
                });
            }
            if write_sect_total > 10_000_000 {
                findings.push(AuditFinding {
                    id: "storage-nand-wear".to_string(),
                    severity: AuditSeverity::Medium,
                    category: "storage".to_string(),
                    title: format!("High NAND sector write count ({write_sect_total})"),
                    detail: "Heavy writes to internal flash accelerate wear.".to_string(),
                    remediation: "Ensure container data, logs (mcpdisk), and graphs use external storage or RAM.".to_string(),
                });
            }

            // 8. Certificates
            for cert in certs.as_deref().unwrap_or(&[]) {
                let cname = cert.opt_str("name").unwrap_or("unnamed");
                let inv_after = cert.opt_str("invalid-after").unwrap_or("unknown");
                if cert.bool_field("expired") {
                    findings.push(AuditFinding {
                        id: format!("cert-expired-{cname}"),
                        severity: AuditSeverity::High,
                        category: "certificates".to_string(),
                        title: format!("Certificate '{cname}' is expired"),
                        detail: format!("invalid-after={inv_after}."),
                        remediation: "Renew or remove expired certificate under /certificate.".to_string(),
                    });
                } else if let Some(days) = cert.f64_field("days-left") {
                    if (0.0..=30.0).contains(&days) {
                        findings.push(AuditFinding {
                            id: format!("cert-expiring-{cname}"),
                            severity: AuditSeverity::Medium,
                            category: "certificates".to_string(),
                            title: format!("Certificate '{cname}' expires in {days} day(s)"),
                            detail: format!("invalid-after={inv_after}."),
                            remediation: "Renew certificate before expiration to avoid TLS/API/VPN outage.".to_string(),
                        });
                    }
                }
            }

            // 9. VRRP HA integrity
            let active_vrrp: Vec<&RosMap> = vrrp
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|v| !v.bool_field("disabled"))
                .collect();
            let sync_vrrp: Vec<&RosMap> = active_vrrp
                .iter()
                .copied()
                .filter(|v| v.bool_field("sync-connection-tracking"))
                .collect();
            if sync_vrrp.len() > 1 {
                let names: Vec<&str> = sync_vrrp
                    .iter()
                    .map(|v| v.opt_str("name").unwrap_or("?"))
                    .collect();
                findings.push(AuditFinding {
                    id: "vrrp-multiple-conntrack-sync".to_string(),
                    severity: AuditSeverity::High,
                    category: "ha".to_string(),
                    title: format!("Multiple VRRP interfaces have sync-connection-tracking=yes ({})", sync_vrrp.len()),
                    detail: format!(
                        "Interfaces: {}. MikroTik requires sync-connection-tracking=yes on ONLY ONE lead group-authority VRRP interface.",
                        names.join(", ")
                    ),
                    remediation: "Keep sync-connection-tracking=yes only on the group-authority=self VRRP interface.".to_string(),
                });
            }
            if !sync_vrrp.is_empty() {
                if let Some(ct_en) = conn_track
                    .as_ref()
                    .and_then(|v| v.first())
                    .and_then(|c| c.opt_string("enabled"))
                {
                    if !ct_en.eq_ignore_ascii_case("yes") && !ct_en.eq_ignore_ascii_case("true") {
                        findings.push(AuditFinding {
                            id: "vrrp-conntrack-not-forced".to_string(),
                            severity: AuditSeverity::High,
                            category: "ha".to_string(),
                            title: format!("Connection tracking is '{ct_en}' with VRRP conntrack sync enabled"),
                            detail: "An idle backup node with enabled=auto may deactivate connection tracking.".to_string(),
                            remediation: "/ip/firewall/connection/tracking/set enabled=yes".to_string(),
                        });
                    }
                }
            }

            // 10. WireGuard stale peers
            let stale_peers: Vec<&RosMap> = wg_peers
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|p| {
                    if p.bool_field("disabled") {
                        return false;
                    }
                    let age = parse_router_os_duration_sec(p.get("last-handshake"));
                    age.is_none_or(|a| a > 600.0)
                })
                .collect();
            if !stale_peers.is_empty() {
                let peers_summary: Vec<String> = stale_peers
                    .iter()
                    .take(8)
                    .map(|p| {
                        let pn = p
                            .opt_str("name")
                            .or_else(|| p.opt_str("interface"))
                            .unwrap_or("peer");
                        let hs = p.opt_str("last-handshake").unwrap_or("never");
                        format!("{pn}({hs})")
                    })
                    .collect();
                findings.push(AuditFinding {
                    id: "wireguard-stale-peers".to_string(),
                    severity: AuditSeverity::Low,
                    category: "vpn".to_string(),
                    title: format!("{} enabled WireGuard peer(s) have stale/missing handshake (>10m)", stale_peers.len()),
                    detail: format!("Peers: {}", peers_summary.join(", ")),
                    remediation: "Verify endpoint reachability, UDP listen-port firewall rules, and persistent-keepalive.".to_string(),
                });
            }

            let mut counts = SeverityCounts::default();
            for f in &findings {
                match f.severity {
                    AuditSeverity::Critical => counts.critical += 1,
                    AuditSeverity::High => counts.high += 1,
                    AuditSeverity::Medium => counts.medium += 1,
                    AuditSeverity::Low => counts.low += 1,
                    AuditSeverity::Info => counts.info += 1,
                }
            }
            let penalty = (counts.critical * 25
                + counts.high * 12
                + counts.medium * 5
                + counts.low * 2) as i64;
            let score = (100 - penalty).max(0);

            let mut visible_findings: Vec<AuditFinding> = findings
                .into_iter()
                .filter(|f| f.severity.rank() >= min_rank)
                .collect();
            visible_findings.sort_by(|a, b| b.severity.rank().cmp(&a.severity.rank()));

            let c = completed_ref.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(p) = progress {
                p.report(
                    c as f64,
                    Some(total as f64),
                    Some(&format!("Audited {} ({c}/{total})", profile.id)),
                )
                .await;
            }

            RouterAuditReport {
                router: profile.id,
                host: profile.host,
                reachable: true,
                protocol: Some(proto_str),
                identity: identity
                    .as_ref()
                    .and_then(|v| v.first())
                    .and_then(|m| m.opt_string("name")),
                version: res0.opt_string("version"),
                board: res0.opt_string("board-name"),
                score,
                counts,
                findings: visible_findings,
                error: None,
            }
        }
    });

    let router_reports = join_all(futs).await;
    let reachable: Vec<&RouterAuditReport> =
        router_reports.iter().filter(|r| r.reachable).collect();
    let mut fleet_findings: Vec<AuditFinding> = Vec::new();

    if reachable.len() >= 2 {
        let mut versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in &reachable {
            let v = r
                .version
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            versions.entry(v).or_default().push(r.router.clone());
        }
        if versions.len() > 1 {
            let summary: Vec<String> = versions
                .iter()
                .map(|(v, rids)| format!("{v}: [{}]", rids.join(", ")))
                .collect();
            fleet_findings.push(AuditFinding {
                id: "fleet-version-skew".to_string(),
                severity: AuditSeverity::Medium,
                category: "fleet".to_string(),
                title: format!(
                    "RouterOS version skew detected across fleet ({} distinct versions)",
                    versions.len()
                ),
                detail: summary.join("; "),
                remediation: "Align RouterOS versions across VRRP/HA pairs and fleet nodes via mikrotik_fleet_updates.".to_string(),
            });
        }
    }

    let avg_score = if !reachable.is_empty() {
        let sum: i64 = reachable.iter().map(|r| r.score).sum();
        ((sum as f64) / (reachable.len() as f64)).round().max(0.0) as u64
    } else {
        0
    };

    Ok(FleetAuditReport {
        audited_at: now_iso(),
        routers_total: router_reports.len(),
        routers_reachable: reachable.len(),
        average_score: avg_score,
        fleet_findings: fleet_findings
            .into_iter()
            .filter(|f| f.severity.rank() >= min_rank)
            .collect(),
        routers: router_reports,
    })
}

pub async fn run_security_audit(
    manager: &RouterManager,
    router_ids: Vec<String>,
    protocol: RequestedProtocol,
    progress: Option<&ProgressReporter>,
) -> AppResult<Value> {
    let report =
        run_security_audit_impl(manager, router_ids, protocol, AuditSeverity::Info, progress)
            .await?;
    Ok(serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({})))
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_security_audit" {
        return None;
    }

    Some(
        run_tool_safely(|| async {
            let explicit_routers = args.str_vec("routers");
            let tag_filter = args.opt_str("tag");
            let all_routers = args.bool_field("all_routers");
            let min_sev = AuditSeverity::parse_opt(args.opt_str("min_severity"));
            let req_proto = resolve_protocol_param(args);
            let resp_fmt = ResponseFormat::from_args(args);

            let target_ids: Vec<String> = if !explicit_routers.is_empty() {
                let mut seen = BTreeSet::new();
                explicit_routers
                    .into_iter()
                    .filter(|id| seen.insert(id.clone()))
                    .collect()
            } else if let Some(tag) = tag_filter {
                ctx.manager
                    .registry
                    .list()
                    .into_iter()
                    .filter(|p| p.tags.iter().any(|t| t == tag))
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
                let single = ctx
                    .manager
                    .registry
                    .resolve(resolve_router_param(args).as_deref())?;
                vec![single.id]
            };

            if target_ids.is_empty() {
                return Err(AppError::msg(
                    "No routers matched selection for security audit.",
                ));
            }

            ctx.progress
                .report(0.0, Some(target_ids.len() as f64), Some("Starting security audit..."))
                .await;

            let report = run_security_audit_impl(
                &ctx.manager,
                target_ids.clone(),
                req_proto,
                min_sev,
                Some(&ctx.progress),
            )
            .await?;

            let is_fleet = target_ids.len() > 1 || all_routers || tag_filter.is_some();
            let title = if is_fleet {
                format!(
                    "Fleet Security Audit (avg score: {}/100 across {}/{})",
                    report.average_score, report.routers_reachable, report.routers_total
                )
            } else {
                let s = report.routers.first().map(|r| r.score).unwrap_or(0);
                format!("Security Audit: {} (score: {s}/100)", target_ids[0])
            };

            Ok(build_single_result(
                &title,
                if is_fleet { "fleet" } else { &target_ids[0] },
                "gateway",
                serde_json::to_value(report).unwrap_or(Value::Null),
                resp_fmt,
                None,
            ))
        })
        .await,
    )
}
