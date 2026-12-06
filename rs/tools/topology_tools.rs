use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager};
use crate::errors::AppResult;
use crate::ros_val::{now_iso, parse_router_os_duration_sec, val_to_str, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, resolve_protocol_param, run_tool_safely, tool_text_result, CallToolResult,
    ProgressReporter, ResponseFormat, ToolExecContext,
};
use futures_util::future::join_all;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

static SANITIZE_MERMAID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-zA-Z0-9_]").expect("mermaid id re"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeKind {
    ManagedRouter,
    ExternalPeer,
    Wan,
    Bridge,
    Vlan,
    NetworkDevice,
    Container,
    Port,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyGroup {
    Wan,
    Router,
    Bridge,
    Vlan,
    Device,
    Container,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnmpNodeInfo {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub community_configured: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_formatted: String,
    pub tx_formatted: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub kind: TopologyNodeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subnets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<TopologyGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snmp: Option<SnmpNodeInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficStats>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEdgeKind {
    Wireguard,
    Vrrp,
    Bgp,
    Ospf,
    L2Neighbor,
    Wan,
    Bridge,
    Vlan,
    Port,
    Container,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
    pub kind: TopologyEdgeKind,
    pub label: String,
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetTopologyReport {
    pub generated_at: String,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub issues: Vec<String>,
    pub mermaid: String,
}

fn strip_cidr(raw: Option<&Value>) -> Option<String> {
    let val = raw?;
    if val.is_null() {
        return None;
    }
    let s = val_to_str(val).trim().to_string();
    if s.is_empty() {
        return None;
    }
    let bare = s.split('/').next().unwrap_or(&s).trim();
    (!bare.is_empty()).then(|| bare.to_string())
}

fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0_usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

fn mermaid_id(raw: &str) -> String {
    format!("n_{}", SANITIZE_MERMAID_RE.replace_all(raw, "_"))
}

fn escape_mermaid_label(raw: &str) -> String {
    raw.replace('"', "'").replace(['\r', '\n'], " ")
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

struct CollectedRouter {
    id: String,
    host: String,
    reachable: bool,
    identity: Option<String>,
    board: Option<String>,
    version: Option<String>,
    ips: HashSet<String>,
    subnets: Vec<String>,
    addrs: Vec<RosMap>,
    ifaces: Vec<RosMap>,
    bridges: Vec<RosMap>,
    bridge_ports: Vec<RosMap>,
    vlans: Vec<RosMap>,
    routes: Vec<RosMap>,
    containers: Vec<RosMap>,
    wg_ifaces: Vec<RosMap>,
    wg_peers: Vec<RosMap>,
    vrrp: Vec<RosMap>,
    bgp: Vec<RosMap>,
    ospf: Vec<RosMap>,
    neighbors: Vec<RosMap>,
    snmp: Vec<RosMap>,
    snmp_community: Vec<RosMap>,
}

async fn build_fleet_topology_impl(
    manager: &RouterManager,
    router_ids: Option<&[String]>,
    tag: Option<&str>,
    include_external: bool,
    include_infrastructure: bool,
    protocol: RequestedProtocol,
    progress: Option<&ProgressReporter>,
) -> AppResult<FleetTopologyReport> {
    let profiles = if let Some(ids) = router_ids.filter(|s| !s.is_empty()) {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for id in ids {
            if seen.insert(id.clone()) && manager.registry.has(id) {
                if let Ok(p) = manager.registry.resolve(Some(id)) {
                    list.push(p);
                }
            }
        }
        list
    } else if let Some(t) = tag {
        manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.tags.iter().any(|x| x == t))
            .collect()
    } else {
        manager.registry.list()
    };

    let total = profiles.len();
    let done = Arc::new(AtomicUsize::new(0));

    let futs = profiles.into_iter().map(|profile| {
        let done_ref = Arc::clone(&done);
        async move {
            let empty_collected = || CollectedRouter {
                id: profile.id.clone(),
                host: profile.host.clone(),
                reachable: false,
                identity: None,
                board: None,
                version: None,
                ips: [profile.host.clone()].into_iter().collect(),
                subnets: Vec::new(),
                addrs: Vec::new(),
                ifaces: Vec::new(),
                bridges: Vec::new(),
                bridge_ports: Vec::new(),
                vlans: Vec::new(),
                routes: Vec::new(),
                containers: Vec::new(),
                wg_ifaces: Vec::new(),
                wg_peers: Vec::new(),
                vrrp: Vec::new(),
                bgp: Vec::new(),
                ospf: Vec::new(),
                neighbors: Vec::new(),
                snmp: Vec::new(),
                snmp_community: Vec::new(),
            };

            let Ok(proto_str) = manager.resolve_protocol(&profile, protocol) else {
                let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(p) = progress {
                    p.report(
                        d as f64,
                        Some(total as f64),
                        Some(&format!("Collected links from {}", profile.id)),
                    )
                    .await;
                }
                return empty_collected();
            };
            let proto = RequestedProtocol::parse_opt(Some(proto_str));

            let (identity, resource) = tokio::join!(
                query_safe(manager, &profile.id, "system/identity", "name", proto),
                query_safe(manager, &profile.id, "system/resource", "version,board-name", proto),
            );
            if identity.is_empty() && resource.is_empty() {
                let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some(p) = progress {
                    p.report(
                        d as f64,
                        Some(total as f64),
                        Some(&format!("Collected links from {}", profile.id)),
                    )
                    .await;
                }
                return empty_collected();
            }

            let (
                (addrs, ifaces, bridges, bridge_ports, vlans, routes, neighbors, containers),
                (wg_ifaces, wg_peers, vrrp, bgp, ospf, snmp, snmp_community),
            ) = tokio::join!(
                async {
                    tokio::join!(
                        query_safe(manager, &profile.id, "ip/address", "address,network,interface,disabled", proto),
                        query_safe(manager, &profile.id, "interface", "name,type,running,comment,disabled,rx-byte,tx-byte,mac-address,actual-mtu", proto),
                        query_safe(manager, &profile.id, "interface/bridge", "name,disabled", proto),
                        query_safe(manager, &profile.id, "interface/bridge/port", "interface,bridge,pvid,disabled", proto),
                        query_safe(manager, &profile.id, "interface/vlan", "name,vlan-id,interface,comment,disabled", proto),
                        query_safe(manager, &profile.id, "ip/route", "dst-address,gateway,immediate-gw,routing-table,active,disabled", proto),
                        query_safe(manager, &profile.id, "ip/neighbor", "interface,identity,address,address4,board,platform,mac-address", proto),
                        query_safe(manager, &profile.id, "container", "name,interface,status,comment", proto),
                    )
                },
                async {
                    tokio::join!(
                        query_safe(manager, &profile.id, "interface/wireguard", "name,listen-port,public-key,disabled", proto),
                        query_safe(manager, &profile.id, "interface/wireguard/peers", "name,interface,public-key,endpoint-address,allowed-address,last-handshake,disabled", proto),
                        query_safe(manager, &profile.id, "interface/vrrp", "name,interface,vrid,priority,remote-address,sync-connection-tracking,running,disabled", proto),
                        query_safe(manager, &profile.id, "routing/bgp/session", "name,remote.address,remote.as,established", proto),
                        query_safe(manager, &profile.id, "routing/ospf/neighbor", "address,router-id,state", proto),
                        query_safe(manager, &profile.id, "snmp", "enabled,trap-community,trap-version,engine-id", proto),
                        query_safe(manager, &profile.id, "snmp/community", "name,addresses,read-access,write-access", proto),
                    )
                }
            );

            let mut ips = HashSet::from([profile.host.clone()]);
            let mut subnets = Vec::new();
            for a in &addrs {
                if a.bool_field("disabled") {
                    continue;
                }
                if let Some(ip) = strip_cidr(a.get("address")) {
                    ips.insert(ip);
                }
                if let Some(addr_str) = a.opt_string("address") {
                    subnets.push(addr_str);
                }
            }
            subnets.truncate(16);

            let d = done_ref.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(p) = progress {
                p.report(
                    d as f64,
                    Some(total as f64),
                    Some(&format!("Collected links from {}", profile.id)),
                )
                .await;
            }

            CollectedRouter {
                id: profile.id,
                host: profile.host,
                reachable: true,
                identity: identity.first().and_then(|m| m.opt_string("name")),
                board: resource.first().and_then(|m| m.opt_string("board-name")),
                version: resource.first().and_then(|m| m.opt_string("version")),
                ips,
                subnets,
                addrs,
                ifaces,
                bridges,
                bridge_ports,
                vlans,
                routes,
                containers,
                wg_ifaces,
                wg_peers,
                vrrp,
                bgp,
                ospf,
                neighbors,
                snmp,
                snmp_community,
            }
        }
    });

    let collected = join_all(futs).await;

    let mut ip_to_router: HashMap<String, String> = HashMap::new();
    let mut wg_pubkey_to_router: HashMap<String, (String, String)> = HashMap::new();
    let mut identity_to_router: HashMap<String, String> = HashMap::new();

    for r in &collected {
        for ip in &r.ips {
            ip_to_router.insert(ip.clone(), r.id.clone());
        }
        if let Some(ref ident) = r.identity {
            identity_to_router.insert(ident.to_ascii_lowercase(), r.id.clone());
        }
        for wg in &r.wg_ifaces {
            if let Some(pk) = wg.opt_string("public-key") {
                wg_pubkey_to_router.insert(
                    pk,
                    (
                        r.id.clone(),
                        wg.opt_string("name").unwrap_or_else(|| "wg".to_string()),
                    ),
                );
            }
        }
    }

    let mut nodes_order: Vec<String> = Vec::new();
    let mut nodes_map: HashMap<String, TopologyNode> = HashMap::new();
    let mut edges: Vec<TopologyEdge> = Vec::new();
    let mut edge_dedup: HashSet<String> = HashSet::new();
    let mut issues: Vec<String> = Vec::new();

    let mut insert_node = |node: TopologyNode| {
        if !nodes_map.contains_key(&node.id) {
            nodes_order.push(node.id.clone());
        }
        nodes_map.insert(node.id.clone(), node);
    };

    let mut add_edge = |edge: TopologyEdge, bidirectional: bool| {
        let pair = if bidirectional {
            let mut ab = [edge.from.as_str(), edge.to.as_str()];
            ab.sort();
            format!("{}<->{}", ab[0], ab[1])
        } else {
            format!("{}->{}", edge.from, edge.to)
        };
        let kind_str = serde_json::to_string(&edge.kind).unwrap_or_default();
        let key = format!("{kind_str}:{pair}:{}", edge.label);
        if edge_dedup.insert(key) {
            edges.push(edge);
        }
    };

    for r in &collected {
        if !r.reachable {
            insert_node(TopologyNode {
                id: r.id.clone(),
                label: r.id.clone(),
                kind: TopologyNodeKind::ManagedRouter,
                host: Some(r.host.clone()),
                identity: None,
                board: None,
                version: None,
                reachable: false,
                subnets: None,
                group: Some(TopologyGroup::Router),
                tier: Some(1),
                sub: None,
                detail: Some("Unreachable / Offline".to_string()),
                snmp: None,
                traffic: None,
            });
            issues.push(format!("Router '{}' ({}) is unreachable.", r.id, r.host));
            continue;
        }

        let snmp0 = r.snmp.first();
        let snmp_active = snmp0.is_some_and(|s| s.bool_field("enabled"));
        let snmp_comm = r
            .snmp_community
            .first()
            .and_then(|c| c.opt_string("name"))
            .or_else(|| snmp0.and_then(|s| s.opt_string("trap-community")));
        let snmp_ver = snmp0.and_then(|s| s.opt_string("trap-version"));
        let snmp_engine = snmp0.and_then(|s| s.opt_string("engine-id"));

        let router_label = match &r.identity {
            Some(ident) if ident != &r.id => format!("{ident} ({})", r.id),
            Some(ident) => ident.clone(),
            None => r.id.clone(),
        };
        let mut detail_parts = Vec::new();
        if let Some(ref b) = r.board {
            detail_parts.push(b.clone());
        }
        if let Some(ref v) = r.version {
            detail_parts.push(v.clone());
        }
        if snmp_active {
            detail_parts.push(format!(
                "SNMP v{}",
                snmp_ver.as_deref().unwrap_or("2c")
            ));
        }

        insert_node(TopologyNode {
            id: r.id.clone(),
            label: router_label,
            kind: TopologyNodeKind::ManagedRouter,
            host: Some(r.host.clone()),
            identity: r.identity.clone(),
            board: r.board.clone(),
            version: r.version.clone(),
            reachable: true,
            subnets: Some(r.subnets.clone()),
            group: Some(TopologyGroup::Router),
            tier: Some(1),
            sub: None,
            detail: Some(if detail_parts.is_empty() {
                r.host.clone()
            } else {
                detail_parts.join(" • ")
            }),
            snmp: Some(SnmpNodeInfo {
                enabled: snmp_active,
                community_configured: Some(snmp_comm.is_some()),
                version: snmp_ver,
                engine_id: snmp_engine,
            }),
            traffic: None,
        });

        let mut iface_map: HashMap<&str, &RosMap> = HashMap::new();
        for i in &r.ifaces {
            if let Some(n) = i.opt_str("name") {
                iface_map.insert(n, i);
            }
        }
        let mut addr_by_iface: BTreeMap<String, String> = BTreeMap::new();
        for a in &r.addrs {
            if !a.bool_field("disabled") {
                if let (Some(ifn), Some(addr)) = (a.opt_string("interface"), a.opt_string("address"))
                {
                    addr_by_iface.insert(ifn, addr);
                }
            }
        }

        if include_infrastructure {
            for rt in &r.routes {
                let is_main = rt
                    .opt_str("routing-table")
                    .is_none_or(|t| t == "main");
                if rt.str_field("dst-address") == "0.0.0.0/0"
                    && rt.bool_field("active")
                    && !rt.bool_field("disabled")
                    && is_main
                {
                    let raw_gw = rt.str_field("gateway");
                    let gw_ip = strip_cidr(rt.get("gateway")).unwrap_or_else(|| raw_gw.to_string());
                    let imm = rt.str_field("immediate-gw");
                    let mut iface_name = imm
                        .split_once('%')
                        .map(|(_, after)| after)
                        .unwrap_or(imm)
                        .to_string();
                    if iface_name.is_empty() {
                        iface_name = raw_gw.to_string();
                    }
                    let iface_obj = iface_map.get(iface_name.as_str()).copied();
                    let comm = iface_obj.and_then(|o| o.opt_string("comment")).unwrap_or_default();
                    let clean_gw = SANITIZE_MERMAID_RE.replace_all(&gw_ip, "_");
                    let wan_id = format!(
                        "wan_{}_{}",
                        r.id,
                        if clean_gw.is_empty() {
                            "default"
                        } else {
                            clean_gw.as_ref()
                        }
                    );
                    let rx_b = iface_obj.and_then(|o| o.u64_field("rx-byte")).unwrap_or(0);
                    let tx_b = iface_obj.and_then(|o| o.u64_field("tx-byte")).unwrap_or(0);
                    let traffic = (rx_b > 0 || tx_b > 0).then(|| TrafficStats {
                        rx_bytes: rx_b,
                        tx_bytes: tx_b,
                        rx_formatted: format_bytes(rx_b),
                        tx_formatted: format_bytes(tx_b),
                    });

                    let comm_part = if comm.is_empty() {
                        String::new()
                    } else {
                        format!(" [{comm}]")
                    };
                    let tr_node_part = traffic
                        .as_ref()
                        .map(|t| format!(" • {} Rx / {} Tx", t.rx_formatted, t.tx_formatted))
                        .unwrap_or_default();
                    let tr_edge_part = traffic
                        .as_ref()
                        .map(|t| format!(" ({} Rx / {} Tx)", t.rx_formatted, t.tx_formatted))
                        .unwrap_or_default();

                    insert_node(TopologyNode {
                        id: wan_id.clone(),
                        label: format!(
                            "Internet / ISP ({})",
                            if gw_ip.is_empty() { "Default" } else { &gw_ip }
                        ),
                        kind: TopologyNodeKind::Wan,
                        host: None,
                        identity: None,
                        board: None,
                        version: None,
                        reachable: true,
                        subnets: None,
                        group: Some(TopologyGroup::Wan),
                        tier: Some(0),
                        sub: None,
                        detail: Some(format!("via {iface_name}{comm_part}{tr_node_part}")),
                        snmp: None,
                        traffic: traffic.clone(),
                    });
                    add_edge(
                        TopologyEdge {
                            from: wan_id,
                            to: r.id.clone(),
                            kind: TopologyEdgeKind::Wan,
                            label: format!("{iface_name}{comm_part}{tr_edge_part}").trim().to_string(),
                            healthy: true,
                            detail: None,
                            traffic,
                        },
                        false,
                    );
                }
            }
        }

        // 3. WireGuard Tunnels
        for peer in &r.wg_peers {
            if peer.bool_field("disabled") {
                continue;
            }
            let pub_key = peer.str_field("public-key");
            let ep_ip = strip_cidr(peer.get("endpoint-address"));
            let peer_name = peer.opt_string("name");
            let last_hs = peer.opt_str("last-handshake").unwrap_or("never");
            let age_sec = parse_router_os_duration_sec(peer.get("last-handshake"));
            let healthy = age_sec.is_some_and(|s| s <= 600.0);
            let peer_match = if !pub_key.is_empty() {
                wg_pubkey_to_router.get(pub_key).map(|x| x.0.clone())
            } else {
                None
            }
            .or_else(|| ep_ip.as_ref().and_then(|ip| ip_to_router.get(ip).cloned()));

            let iface_str = peer.str_field("interface");
            let lbl = format!(
                "WG {iface_str}{}",
                if healthy { "" } else { " (stale)" }
            )
            .trim()
            .to_string();

            if let Some(ref pm) = peer_match {
                if pm != &r.id {
                    add_edge(
                        TopologyEdge {
                            from: r.id.clone(),
                            to: pm.clone(),
                            kind: TopologyEdgeKind::Wireguard,
                            label: lbl,
                            healthy,
                            detail: Some(format!("last-handshake={last_hs}")),
                            traffic: None,
                        },
                        true,
                    );
                    if !healthy {
                        issues.push(format!(
                            "WireGuard link {} <-> {pm} ({}) has stale handshake ({last_hs}).",
                            r.id,
                            if iface_str.is_empty() { "wg" } else { iface_str }
                        ));
                    }
                    continue;
                }
            }
            if include_external && (ep_ip.is_some() || peer_name.is_some()) {
                let raw_id_seed = peer_name
                    .as_deref()
                    .or(ep_ip.as_deref())
                    .unwrap_or("peer");
                let ext_id = format!(
                    "ext_wg_{}",
                    SANITIZE_MERMAID_RE.replace_all(raw_id_seed, "_")
                );
                insert_node(TopologyNode {
                    id: ext_id.clone(),
                    label: format!(
                        "WireGuard: {}",
                        peer_name
                            .as_deref()
                            .or(ep_ip.as_deref())
                            .unwrap_or("peer")
                    ),
                    kind: TopologyNodeKind::ExternalPeer,
                    host: ep_ip.clone(),
                    identity: None,
                    board: None,
                    version: None,
                    reachable: healthy,
                    subnets: None,
                    group: Some(TopologyGroup::Wan),
                    tier: Some(0),
                    sub: None,
                    detail: Some(format!(
                        "Endpoint: {} • Handshake: {last_hs}",
                        ep_ip.as_deref().unwrap_or("dynamic")
                    )),
                    snmp: None,
                    traffic: None,
                });
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: ext_id,
                        kind: TopologyEdgeKind::Wireguard,
                        label: lbl,
                        healthy,
                        detail: Some(format!("last-handshake={last_hs}")),
                        traffic: None,
                    },
                    false,
                );
            }
        }

        // 4. BGP Sessions
        for s in &r.bgp {
            let Some(remote_ip) = strip_cidr(s.get("remote.address")) else {
                continue;
            };
            let established = s.bool_field("established");
            let remote_as = s.opt_string("remote.as").unwrap_or_else(|| "?".to_string());
            if let Some(target_id) = ip_to_router.get(&remote_ip).filter(|t| *t != &r.id) {
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: target_id.clone(),
                        kind: TopologyEdgeKind::Bgp,
                        label: format!(
                            "BGP AS{remote_as}{}",
                            if established { "" } else { " (DOWN)" }
                        ),
                        healthy: established,
                        detail: None,
                        traffic: None,
                    },
                    true,
                );
            } else if include_external {
                let ext_id = format!(
                    "ext_bgp_{}",
                    SANITIZE_MERMAID_RE.replace_all(&remote_ip, "_")
                );
                insert_node(TopologyNode {
                    id: ext_id.clone(),
                    label: format!("BGP {remote_ip} (AS{remote_as})"),
                    kind: TopologyNodeKind::ExternalPeer,
                    host: Some(remote_ip.clone()),
                    identity: None,
                    board: None,
                    version: None,
                    reachable: established,
                    subnets: None,
                    group: Some(TopologyGroup::Wan),
                    tier: Some(0),
                    sub: None,
                    detail: Some(format!("AS{remote_as}")),
                    snmp: None,
                    traffic: None,
                });
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: ext_id,
                        kind: TopologyEdgeKind::Bgp,
                        label: format!("BGP{}", if established { "" } else { " (DOWN)" }),
                        healthy: established,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }
            if !established {
                issues.push(format!(
                    "BGP session on '{}' to {remote_ip} is DOWN.",
                    r.id
                ));
            }
        }

        // 5. OSPF Neighbors
        for o in &r.ospf {
            let Some(peer_ip) = strip_cidr(o.get("address")) else {
                continue;
            };
            let state = o.str_field("state");
            let healthy = state.to_ascii_lowercase().starts_with("full");
            let state_disp = if state.is_empty() { "?" } else { state };
            if let Some(target_id) = ip_to_router.get(&peer_ip).filter(|t| *t != &r.id) {
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: target_id.clone(),
                        kind: TopologyEdgeKind::Ospf,
                        label: format!("OSPF ({state_disp})"),
                        healthy,
                        detail: None,
                        traffic: None,
                    },
                    true,
                );
            } else if include_external {
                let ext_id = format!(
                    "ext_ospf_{}",
                    SANITIZE_MERMAID_RE.replace_all(&peer_ip, "_")
                );
                let router_id_disp = o.opt_str("router-id").unwrap_or(&peer_ip);
                insert_node(TopologyNode {
                    id: ext_id.clone(),
                    label: format!("OSPF {router_id_disp}"),
                    kind: TopologyNodeKind::ExternalPeer,
                    host: Some(peer_ip.clone()),
                    identity: None,
                    board: None,
                    version: None,
                    reachable: healthy,
                    subnets: None,
                    group: Some(TopologyGroup::Wan),
                    tier: Some(0),
                    sub: None,
                    detail: Some(format!("State: {state_disp}")),
                    snmp: None,
                    traffic: None,
                });
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: ext_id,
                        kind: TopologyEdgeKind::Ospf,
                        label: format!("OSPF ({state_disp})"),
                        healthy,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }
            if !healthy {
                issues.push(format!(
                    "OSPF neighbor {peer_ip} on '{}' is in state '{state}'.",
                    r.id
                ));
            }
        }

        // 6. VRRP Links
        for v in &r.vrrp {
            if v.bool_field("disabled") {
                continue;
            }
            let vrid = v.string_val("vrid");
            let remote_ip = strip_cidr(v.get("remote-address"));
            let mut peer_router_id = remote_ip
                .as_ref()
                .and_then(|ip| ip_to_router.get(ip).cloned());
            if peer_router_id.is_none() && !vrid.is_empty() {
                peer_router_id = collected
                    .iter()
                    .find(|c| {
                        c.id != r.id
                            && c.vrrp.iter().any(|ov| {
                                !ov.bool_field("disabled") && ov.string_val("vrid") == vrid
                            })
                    })
                    .map(|c| c.id.clone());
            }
            if let Some(peer_id) = peer_router_id.filter(|p| p != &r.id) {
                let role = if v.bool_field("running") { "M" } else { "B" };
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: peer_id,
                        kind: TopologyEdgeKind::Vrrp,
                        label: format!(
                            "VRRP vrid={vrid}{}",
                            if v.bool_field("sync-connection-tracking") {
                                " +conntrack"
                            } else {
                                ""
                            }
                        ),
                        healthy: true,
                        detail: Some(format!("{}:{role}", r.id)),
                        traffic: None,
                    },
                    true,
                );
            }
        }

        // 7. Bridges & VLANs
        if include_infrastructure {
            for b in &r.bridges {
                if b.bool_field("disabled") {
                    continue;
                }
                let b_name = b.str_field("name");
                let br_id = format!("br_{}_{}", r.id, b_name);
                let sub = addr_by_iface.get(b_name).cloned();
                let b_comm = iface_map
                    .get(b_name)
                    .and_then(|o| o.opt_string("comment"))
                    .unwrap_or_default();
                let comm_part = if b_comm.is_empty() {
                    String::new()
                } else {
                    format!(" [{b_comm}]")
                };
                insert_node(TopologyNode {
                    id: br_id.clone(),
                    label: format!("Bridge: {b_name}{comm_part}"),
                    kind: TopologyNodeKind::Bridge,
                    host: None,
                    identity: None,
                    board: None,
                    version: None,
                    reachable: true,
                    subnets: None,
                    group: Some(TopologyGroup::Bridge),
                    tier: Some(2),
                    sub: None,
                    detail: Some(sub.unwrap_or_else(|| "Layer 2 Bridge".to_string())),
                    snmp: None,
                    traffic: None,
                });
                add_edge(
                    TopologyEdge {
                        from: r.id.clone(),
                        to: br_id,
                        kind: TopologyEdgeKind::Bridge,
                        label: "bridge".to_string(),
                        healthy: true,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }

            for v in &r.vlans {
                if v.bool_field("disabled") {
                    continue;
                }
                let v_name = v.str_field("name");
                let vlan_id = v.string_val("vlan-id");
                let parent_iface = v.str_field("interface");
                let v_comm = v.opt_string("comment").unwrap_or_default();
                let sub = addr_by_iface.get(v_name);
                let vid = format!("vlan_{}_{}", r.id, v_name);
                let comm_part = if v_comm.is_empty() {
                    String::new()
                } else {
                    format!(" [{v_comm}]")
                };
                insert_node(TopologyNode {
                    id: vid.clone(),
                    label: format!("{v_name}{comm_part}"),
                    kind: TopologyNodeKind::Vlan,
                    host: None,
                    identity: None,
                    board: None,
                    version: None,
                    reachable: true,
                    subnets: None,
                    group: Some(TopologyGroup::Vlan),
                    tier: Some(2),
                    sub: None,
                    detail: Some(format!(
                        "ID {vlan_id}{}",
                        sub.map(|s| format!(" • {s}")).unwrap_or_default()
                    )),
                    snmp: None,
                    traffic: None,
                });
                let edge_from = r
                    .bridges
                    .iter()
                    .find(|b| b.str_field("name") == parent_iface)
                    .map(|b| format!("br_{}_{}", r.id, b.str_field("name")))
                    .unwrap_or_else(|| r.id.clone());
                add_edge(
                    TopologyEdge {
                        from: edge_from,
                        to: vid,
                        kind: TopologyEdgeKind::Vlan,
                        label: format!("VLAN {vlan_id}"),
                        healthy: true,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }
        }

        // 8. L2 Neighbors
        let mut neighbor_ports = HashSet::new();
        for n in &r.neighbors {
            let n_ident = n.opt_str("identity").unwrap_or("Device");
            let n_board = n.opt_str("board").unwrap_or("");
            let n_plat = n.opt_str("platform").unwrap_or("");
            let n_addr = strip_cidr(n.get("address4").or_else(|| n.get("address")));
            let port_name = n
                .str_field("interface")
                .split(',')
                .next()
                .unwrap_or("")
                .trim();
            if !port_name.is_empty() {
                neighbor_ports.insert(port_name.to_string());
            }
            let port_comm = iface_map
                .get(port_name)
                .and_then(|o| o.opt_string("comment"))
                .unwrap_or_default();
            let comm_part = if port_comm.is_empty() {
                String::new()
            } else {
                format!(" [{port_comm}]")
            };

            let matched_router = n_addr
                .as_ref()
                .and_then(|ip| ip_to_router.get(ip).cloned())
                .or_else(|| identity_to_router.get(&n_ident.to_ascii_lowercase()).cloned());

            if let Some(ref mr) = matched_router {
                if mr != &r.id {
                    add_edge(
                        TopologyEdge {
                            from: r.id.clone(),
                            to: mr.clone(),
                            kind: TopologyEdgeKind::L2Neighbor,
                            label: format!("L2 {port_name}{comm_part}").trim().to_string(),
                            healthy: true,
                            detail: None,
                            traffic: None,
                        },
                        true,
                    );
                    continue;
                }
            }
            if include_infrastructure {
                let dev_id = format!(
                    "dev_{}_{}",
                    r.id,
                    SANITIZE_MERMAID_RE.replace_all(n_ident, "_")
                );
                let mut desc_parts = Vec::new();
                if !n_board.is_empty() {
                    desc_parts.push(n_board);
                }
                if !n_plat.is_empty() {
                    desc_parts.push(n_plat);
                }
                let desc = desc_parts.join(" • ");
                insert_node(TopologyNode {
                    id: dev_id.clone(),
                    label: format!(
                        "{n_ident}{}",
                        if desc.is_empty() {
                            String::new()
                        } else {
                            format!(" ({desc})")
                        }
                    ),
                    kind: TopologyNodeKind::NetworkDevice,
                    host: None,
                    identity: None,
                    board: None,
                    version: None,
                    reachable: true,
                    subnets: None,
                    group: Some(TopologyGroup::Device),
                    tier: Some(3),
                    sub: None,
                    detail: Some(format!(
                        "{}Port: {port_name}{comm_part}",
                        n_addr.as_ref().map(|a| format!("{a} • ")).unwrap_or_default()
                    )),
                    snmp: None,
                    traffic: None,
                });
                let edge_from = r
                    .bridge_ports
                    .iter()
                    .find(|bp| bp.str_field("interface") == port_name)
                    .map(|bp| format!("br_{}_{}", r.id, bp.str_field("bridge")))
                    .unwrap_or_else(|| r.id.clone());
                add_edge(
                    TopologyEdge {
                        from: edge_from,
                        to: dev_id,
                        kind: TopologyEdgeKind::L2Neighbor,
                        label: format!("{port_name}{comm_part}").trim().to_string(),
                        healthy: true,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }
        }

        // 9. Physical Ports + 10. Containers
        if include_infrastructure {
            for p in &r.ifaces {
                let p_name = p.str_field("name");
                let p_comm = p.opt_str("comment").unwrap_or("");
                let p_type = p.str_field("type");
                if p_type == "ether"
                    && !p_comm.is_empty()
                    && !neighbor_ports.contains(p_name)
                    && !p_comm.eq_ignore_ascii_case("ISP")
                {
                    let is_running = p.bool_field("running");
                    let port_id = format!("port_{}_{}", r.id, p_name);
                    let rx_b = p.u64_field("rx-byte").unwrap_or(0);
                    let tx_b = p.u64_field("tx-byte").unwrap_or(0);
                    let traffic = (rx_b > 0 || tx_b > 0).then(|| TrafficStats {
                        rx_bytes: rx_b,
                        tx_bytes: tx_b,
                        rx_formatted: format_bytes(rx_b),
                        tx_formatted: format_bytes(tx_b),
                    });

                    insert_node(TopologyNode {
                        id: port_id.clone(),
                        label: format!("{p_name} [{p_comm}]"),
                        kind: TopologyNodeKind::Port,
                        host: None,
                        identity: None,
                        board: None,
                        version: None,
                        reachable: is_running,
                        subnets: None,
                        group: Some(TopologyGroup::Device),
                        tier: Some(3),
                        sub: None,
                        detail: Some(format!(
                            "{}{}",
                            if is_running { "Link UP" } else { "Link DOWN" },
                            traffic
                                .as_ref()
                                .map(|t| format!(" • {} Rx / {} Tx", t.rx_formatted, t.tx_formatted))
                                .unwrap_or_default()
                        )),
                        snmp: None,
                        traffic: traffic.clone(),
                    });
                    let edge_from = r
                        .bridge_ports
                        .iter()
                        .find(|bp| bp.str_field("interface") == p_name)
                        .map(|bp| format!("br_{}_{}", r.id, bp.str_field("bridge")))
                        .unwrap_or_else(|| r.id.clone());
                    add_edge(
                        TopologyEdge {
                            from: edge_from,
                            to: port_id,
                            kind: TopologyEdgeKind::Port,
                            label: format!(
                                "{p_name}{}",
                                traffic
                                    .as_ref()
                                    .map(|t| format!(" ({} / {})", t.rx_formatted, t.tx_formatted))
                                    .unwrap_or_default()
                            ),
                            healthy: is_running,
                            detail: None,
                            traffic,
                        },
                        false,
                    );
                }
            }

            for c in &r.containers {
                let c_name = c.opt_str("name").unwrap_or("container");
                let c_iface = c.str_field("interface");
                let cid = format!(
                    "cnt_{}_{}",
                    r.id,
                    SANITIZE_MERMAID_RE.replace_all(c_name, "_")
                );
                insert_node(TopologyNode {
                    id: cid.clone(),
                    label: format!("App: {c_name}"),
                    kind: TopologyNodeKind::Container,
                    host: None,
                    identity: None,
                    board: None,
                    version: None,
                    reachable: true,
                    subnets: None,
                    group: Some(TopologyGroup::Container),
                    tier: Some(4),
                    sub: None,
                    detail: Some(c_iface.to_string()),
                    snmp: None,
                    traffic: None,
                });
                let edge_from = r
                    .bridge_ports
                    .iter()
                    .find(|bp| bp.str_field("interface") == c_iface)
                    .map(|bp| format!("br_{}_{}", r.id, bp.str_field("bridge")))
                    .unwrap_or_else(|| r.id.clone());
                add_edge(
                    TopologyEdge {
                        from: edge_from,
                        to: cid,
                        kind: TopologyEdgeKind::Container,
                        label: "veth".to_string(),
                        healthy: true,
                        detail: None,
                        traffic: None,
                    },
                    false,
                );
            }
        }
    }

    let nodes: Vec<TopologyNode> = nodes_order
        .into_iter()
        .filter_map(|id| nodes_map.remove(&id))
        .collect();

    let mut mermaid_lines = vec!["flowchart TD".to_string()];
    let emit_node = |node: &TopologyNode| -> String {
        let mid = mermaid_id(&node.id);
        let meta = node
            .detail
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|d| format!(" — {d}"))
            .unwrap_or_default();
        let status_icon = if node.reachable { "" } else { " [OFFLINE]" };
        let safe_label = escape_mermaid_label(&format!("{}{meta}{status_icon}", node.label));
        match node.kind {
            TopologyNodeKind::Wan | TopologyNodeKind::ExternalPeer => {
                format!("    {mid}([\"{safe_label}\"])")
            }
            TopologyNodeKind::Container => format!("    {mid}[/\"{safe_label}\"/]"),
            _ => format!("    {mid}[\"{safe_label}\"]"),
        }
    };

    let wan_nodes: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|n| n.group == Some(TopologyGroup::Wan))
        .collect();
    let core_nodes: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|n| n.group == Some(TopologyGroup::Router))
        .collect();
    let bridge_nodes: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|n| matches!(n.group, Some(TopologyGroup::Bridge | TopologyGroup::Vlan)))
        .collect();
    let dev_nodes: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|n| n.group == Some(TopologyGroup::Device))
        .collect();
    let cnt_nodes: Vec<&TopologyNode> = nodes
        .iter()
        .filter(|n| n.group == Some(TopologyGroup::Container))
        .collect();
    let other_nodes: Vec<&TopologyNode> = nodes.iter().filter(|n| n.group.is_none()).collect();

    if !wan_nodes.is_empty() {
        mermaid_lines.push("  subgraph WAN [\"Внешние сети и туннели (WAN & VPN)\"]".to_string());
        for n in wan_nodes {
            mermaid_lines.push(emit_node(n));
        }
        mermaid_lines.push("  end".to_string());
    }
    if !core_nodes.is_empty() {
        mermaid_lines.push("  subgraph Core [\"Маршрутизатор(ы)\"]".to_string());
        for n in core_nodes {
            mermaid_lines.push(emit_node(n));
        }
        mermaid_lines.push("  end".to_string());
    }
    if !bridge_nodes.is_empty() {
        mermaid_lines.push("  subgraph Bridges [\"Мосты и VLAN\"]".to_string());
        for n in bridge_nodes {
            mermaid_lines.push(emit_node(n));
        }
        mermaid_lines.push("  end".to_string());
    }
    if !dev_nodes.is_empty() {
        mermaid_lines.push(
            "  subgraph Infrastructure [\"Сетевое оборудование (L2 Neighbors & Ports)\"]"
                .to_string(),
        );
        for n in dev_nodes {
            mermaid_lines.push(emit_node(n));
        }
        mermaid_lines.push("  end".to_string());
    }
    if !cnt_nodes.is_empty() {
        mermaid_lines.push("  subgraph Containers [\"Контейнеры\"]".to_string());
        for n in cnt_nodes {
            mermaid_lines.push(emit_node(n));
        }
        mermaid_lines.push("  end".to_string());
    }
    for n in other_nodes {
        let s = emit_node(n);
        mermaid_lines.push(s.strip_prefix("  ").unwrap_or(&s).to_string());
    }

    for edge in &edges {
        let from_id = mermaid_id(&edge.from);
        let to_id = mermaid_id(&edge.to);
        let lbl = escape_mermaid_label(&edge.label);
        let arrow = if edge.healthy {
            if matches!(edge.kind, TopologyEdgeKind::Vrrp | TopologyEdgeKind::Bridge) {
                format!("<==>|\"{lbl}\"|")
            } else {
                format!("---|\"{lbl}\"|")
            }
        } else {
            format!("-.-x|\"{lbl}\"|")
        };
        mermaid_lines.push(format!("  {from_id} {arrow} {to_id}"));
    }

    Ok(FleetTopologyReport {
        generated_at: now_iso(),
        nodes,
        edges,
        issues,
        mermaid: mermaid_lines.join("\n"),
    })
}

pub async fn build_fleet_topology(
    manager: &RouterManager,
    router_ids: Option<&[String]>,
    protocol: RequestedProtocol,
    progress: Option<&ProgressReporter>,
) -> AppResult<Value> {
    let report =
        build_fleet_topology_impl(manager, router_ids, None, true, true, protocol, progress)
            .await?;
    Ok(serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({})))
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_topology_map" {
        return None;
    }

    Some(
        run_tool_safely(|| async {
            let routers_vec = args.str_vec("routers");
            let router_ids = (!routers_vec.is_empty()).then_some(routers_vec.as_slice());
            let tag = args.opt_str("tag");
            let include_external = args.bool_or("include_external", true);
            let include_infrastructure = args.bool_or("include_infrastructure", true);
            let req_proto = resolve_protocol_param(args);
            let resp_fmt = ResponseFormat::from_args(args);

            let total = router_ids
                .map(|s| s.len())
                .unwrap_or_else(|| ctx.manager.registry.list().len()) as f64;
            ctx.progress
                .report(0.0, Some(total), Some("Mapping network topology..."))
                .await;

            let report = build_fleet_topology_impl(
                &ctx.manager,
                router_ids,
                tag,
                include_external,
                include_infrastructure,
                req_proto,
                Some(&ctx.progress),
            )
            .await?;

            if resp_fmt == ResponseFormat::Json {
                return Ok(build_single_result(
                    "Fleet Network Topology",
                    "fleet",
                    "gateway",
                    serde_json::to_value(&report).unwrap_or(Value::Null),
                    ResponseFormat::Json,
                    None,
                ));
            }

            let router_cnt = report
                .nodes
                .iter()
                .filter(|n| n.kind == TopologyNodeKind::ManagedRouter)
                .count();
            let dev_cnt = report
                .nodes
                .iter()
                .filter(|n| n.kind == TopologyNodeKind::NetworkDevice)
                .count();
            let cnt_cnt = report
                .nodes
                .iter()
                .filter(|n| n.kind == TopologyNodeKind::Container)
                .count();

            let mut lines = vec![
                "# Network Topology Map".to_string(),
                format!(
                    "- **Nodes**: {} ({router_cnt} router, {dev_cnt} devices, {cnt_cnt} containers) | **Links**: {} | **Issues**: {}",
                    report.nodes.len(),
                    report.edges.len(),
                    report.issues.len()
                ),
                String::new(),
                "```mermaid".to_string(),
                report.mermaid.clone(),
                "```".to_string(),
            ];
            if !report.issues.is_empty() {
                lines.push(String::new());
                lines.push("## Detected Link / Node Issues".to_string());
                for issue in &report.issues {
                    lines.push(format!("- {issue}"));
                }
            }
            let sc = serde_json::to_value(&report)
                .ok()
                .and_then(|v| v.as_object().cloned());
            Ok(tool_text_result(lines.join("\n"), sc))
        })
        .await,
    )
}
