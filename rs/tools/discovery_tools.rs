use crate::clients::binary_client::{ApiCommandOptions, RouterOsBinaryClient};
use crate::clients::rest_client::RouterOsRestClient;
use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager};
use crate::config::RouterProfile;
use crate::ros_val::{val_to_str, RosMap, RosMapExt};
use crate::tools::gateway_tools::persist_registry;
use crate::tools::helpers::{
    build_single_result, resolve_protocol_param, resolve_router_param, run_tool_safely,
    CallToolResult, ResponseFormat, ToolExecContext,
};
use futures_util::future::join_all;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Instant;

static SANITIZE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").expect("sanitize id re"));
static LIKELY_BOARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:RB|CCR|CRS|hAP|hEX|cAP|wAP|L009|CHR|Audience|Chateau)")
        .expect("likely board re")
});
static DHCP_MIKROTIK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)mikrotik|routeros|rb\d|ccr|crs|hap|hex|cap").expect("dhcp mt re")
});

#[derive(Debug, Clone, Serialize)]
struct ProbeOutcome {
    reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    board: Option<String>,
    #[serde(rename = "latencyMs")]
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DiscoveredCandidate {
    ip: String,
    sources: Vec<String>,
    discovered_via: Vec<String>,
    likely_mikrotik: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    board: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    already_registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    existing_router_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<ProbeOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registered_id: Option<String>,
}

fn is_private_or_local_ip(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
                || o[0] == 127
        }
        Ok(IpAddr::V6(_)) => {
            let lower = ip.to_ascii_lowercase();
            lower == "::1"
                || lower.starts_with("fc")
                || lower.starts_with("fd")
                || lower.starts_with("fe80:")
        }
        Err(_) => false,
    }
}

fn sanitize_id_candidate(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let replaced = SANITIZE_ID_RE.replace_all(&lower, "-");
    let trimmed = replaced.trim_matches('-');
    let clipped: String = trimmed.chars().take(60).collect();
    if clipped.is_empty() {
        "mikrotik".to_string()
    } else {
        clipped
    }
}

fn extract_clean_ip(raw: Option<&Value>) -> Option<String> {
    let val = raw?;
    if val.is_null() {
        return None;
    }
    let mut text = val_to_str(val).trim().to_string();
    if text.is_empty() {
        return None;
    }
    if let Some((before_slash, _)) = text.split_once('/') {
        text = before_slash.trim().to_string();
    }
    if text.starts_with('[') {
        if let Some(end) = text.find(']') {
            text = text[1..end].to_string();
        }
    }
    if text.parse::<IpAddr>().is_ok() {
        Some(text)
    } else {
        None
    }
}

async fn probe_candidate(
    ip: &str,
    seed: &RouterProfile,
    username: &str,
    password: &str,
    root_ca_pem: Option<&str>,
) -> ProbeOutcome {
    let started = Instant::now();
    let mut rest = seed.rest.clone();
    rest.timeout_ms = rest.timeout_ms.min(6000);
    let mut api = seed.api.clone();
    api.timeout_ms = api.timeout_ms.min(6000);

    let temp_profile = RouterProfile {
        id: format!("probe-{}", sanitize_id_candidate(ip)),
        host: ip.to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: seed.transport_preference,
        username: username.to_string(),
        password: password.to_string(),
        read_username: None,
        read_password: None,
        rest,
        api,
    };

    if temp_profile.rest.enabled {
        match RouterOsRestClient::with_root_ca(temp_profile.clone(), root_ca_pem) {
            Ok(client) => {
                let (id_res, res_res) = tokio::join!(
                    client.get("system/identity", None, None),
                    client.get("system/resource", None, None),
                );
                client.close();
                match (id_res, res_res) {
                    (Ok(id_val), Ok(res_val)) => {
                        let identity = id_val
                            .as_object()
                            .and_then(|o| o.opt_string("name"));
                        let version = res_val
                            .as_object()
                            .and_then(|o| o.opt_string("version"));
                        let board = res_val
                            .as_object()
                            .and_then(|o| o.opt_string("board-name"));
                        return ProbeOutcome {
                            reachable: true,
                            protocol: Some("rest"),
                            identity,
                            version,
                            board,
                            latency_ms: started.elapsed().as_millis() as u64,
                            error: None,
                        };
                    }
                    (id_res, res_res) => {
                        if !temp_profile.api.enabled {
                            let err = id_res
                                .err()
                                .or_else(|| res_res.err())
                                .map(|e| e.raw_message().to_string())
                                .unwrap_or_else(|| "REST probe failed".to_string());
                            return ProbeOutcome {
                                reachable: false,
                                protocol: None,
                                identity: None,
                                version: None,
                                board: None,
                                latency_ms: started.elapsed().as_millis() as u64,
                                error: Some(err),
                            };
                        }
                    }
                }
            }
            Err(e) => {
                if !temp_profile.api.enabled {
                    return ProbeOutcome {
                        reachable: false,
                        protocol: None,
                        identity: None,
                        version: None,
                        board: None,
                        latency_ms: started.elapsed().as_millis() as u64,
                        error: Some(e.raw_message().to_string()),
                    };
                }
            }
        }
    }

    if temp_profile.api.enabled {
        let bin = RouterOsBinaryClient::with_root_ca(
            temp_profile,
            root_ca_pem.map(str::to_string),
        );
        let (id_res, res_res) = tokio::join!(
            bin.execute(ApiCommandOptions {
                command: "/system/identity/print".to_string(),
                timeout_ms: Some(6000),
                ..Default::default()
            }),
            bin.execute(ApiCommandOptions {
                command: "/system/resource/print".to_string(),
                timeout_ms: Some(6000),
                ..Default::default()
            }),
        );
        bin.close().await;
        return match (id_res, res_res) {
            (Ok(id_out), Ok(res_out)) => ProbeOutcome {
                reachable: true,
                protocol: Some("api"),
                identity: id_out.items.first().and_then(|m| m.get("name").cloned()),
                version: res_out.items.first().and_then(|m| m.get("version").cloned()),
                board: res_out.items.first().and_then(|m| m.get("board-name").cloned()),
                latency_ms: started.elapsed().as_millis() as u64,
                error: None,
            },
            (id_res, res_res) => {
                let err = id_res
                    .err()
                    .or_else(|| res_res.err())
                    .map(|e| e.raw_message().to_string())
                    .unwrap_or_else(|| "Binary API probe failed".to_string());
                ProbeOutcome {
                    reachable: false,
                    protocol: None,
                    identity: None,
                    version: None,
                    board: None,
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: Some(err),
                }
            }
        };
    }

    ProbeOutcome {
        reachable: false,
        protocol: None,
        identity: None,
        version: None,
        board: None,
        latency_ms: started.elapsed().as_millis() as u64,
        error: Some("Both REST and Binary API disabled in seed profile".to_string()),
    }
}

async fn safe_query(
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

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    if name != "mikrotik_discover_routers" {
        return None;
    }

    Some(
        run_tool_safely(|| async {
            let all_routers = args.bool_field("all_routers");
            let include_dhcp = args.bool_field("include_dhcp");
            let probe = args.bool_field("probe");
            let allow_public_probe = args.bool_field("allow_public_probe");
            let auto_register = args.bool_field("auto_register");
            let persist = args.bool_field("persist");
            let req_proto = resolve_protocol_param(args);
            let resp_fmt = ResponseFormat::from_args(args);
            let override_username = args.opt_str("username").map(ToString::to_string);
            let override_password = args.opt_str("password").map(ToString::to_string);
            let extra_tags = args.str_vec("tags");

            let seeds = if all_routers {
                ctx.manager.registry.list()
            } else {
                vec![ctx
                    .manager
                    .registry
                    .resolve(resolve_router_param(args).as_deref())?]
            };

            if seeds.is_empty() {
                return Err(crate::errors::AppError::msg(
                    "No seed router configured to run discovery from.",
                ));
            }

            let mut existing_by_host: HashMap<String, String> = HashMap::new();
            for p in ctx.manager.registry.list() {
                existing_by_host.insert(p.host.to_ascii_lowercase(), p.id);
            }

            let total_steps = (seeds.len() + 1) as f64;
            ctx.progress
                .report(0.0, Some(total_steps), Some("Scanning seed router(s)..."))
                .await;

            let scan_futures = seeds.iter().map(|seed| async move {
                let proto_str = ctx
                    .manager
                    .resolve_protocol(seed, req_proto)
                    .unwrap_or("rest");
                let proto = RequestedProtocol::parse_opt(Some(proto_str));
                let (own_addrs, neighbors, wg_peers, ospf, bgp, leases) = tokio::join!(
                    safe_query(&ctx.manager, &seed.id, "ip/address", "address", proto),
                    safe_query(
                        &ctx.manager,
                        &seed.id,
                        "ip/neighbor",
                        "address,address4,identity,platform,board,version,mac-address,interface",
                        proto
                    ),
                    safe_query(
                        &ctx.manager,
                        &seed.id,
                        "interface/wireguard/peers",
                        "name,endpoint-address,allowed-address,interface",
                        proto
                    ),
                    safe_query(
                        &ctx.manager,
                        &seed.id,
                        "routing/ospf/neighbor",
                        "address,router-id",
                        proto
                    ),
                    safe_query(
                        &ctx.manager,
                        &seed.id,
                        "routing/bgp/session",
                        "remote.address,name",
                        proto
                    ),
                    async {
                        if include_dhcp {
                            safe_query(
                                &ctx.manager,
                                &seed.id,
                                "ip/dhcp-server/lease",
                                "address,host-name,mac-address,comment",
                                proto,
                            )
                            .await
                        } else {
                            Vec::new()
                        }
                    }
                );
                (seed, own_addrs, neighbors, wg_peers, ospf, bgp, leases)
            });

            let scan_results = join_all(scan_futures).await;

            let mut local_ips: HashSet<String> = HashSet::new();
            let mut candidates: BTreeMap<String, DiscoveredCandidate> = BTreeMap::new();
            let mut insertion_order: Vec<String> = Vec::new();

            let mut add_candidate = |ip: String,
                                     seed_id: &str,
                                     source: &str,
                                     likely_mt: bool,
                                     identity: Option<String>,
                                     board: Option<String>,
                                     version: Option<String>,
                                     platform: Option<String>,
                                     mac: Option<String>,
                                     interface: Option<String>| {
                if let Some(existing) = candidates.get_mut(&ip) {
                    if !existing.sources.iter().any(|s| s == source) {
                        existing.sources.push(source.to_string());
                    }
                    if !existing.discovered_via.iter().any(|s| s == seed_id) {
                        existing.discovered_via.push(seed_id.to_string());
                    }
                    existing.likely_mikrotik = existing.likely_mikrotik || likely_mt;
                    if existing.identity.is_none() {
                        existing.identity = identity;
                    }
                    if existing.board.is_none() {
                        existing.board = board;
                    }
                    if existing.version.is_none() {
                        existing.version = version;
                    }
                    if existing.platform.is_none() {
                        existing.platform = platform;
                    }
                    if existing.mac.is_none() {
                        existing.mac = mac;
                    }
                    if existing.interface.is_none() {
                        existing.interface = interface;
                    }
                    return;
                }
                let existing_router_id = existing_by_host.get(&ip.to_ascii_lowercase()).cloned();
                let already_registered = existing_router_id.is_some();
                insertion_order.push(ip.clone());
                candidates.insert(
                    ip.clone(),
                    DiscoveredCandidate {
                        ip,
                        sources: vec![source.to_string()],
                        discovered_via: vec![seed_id.to_string()],
                        likely_mikrotik: likely_mt,
                        identity,
                        board,
                        version,
                        platform,
                        mac,
                        interface,
                        already_registered,
                        existing_router_id,
                        probe: None,
                        registered_id: None,
                    },
                );
            };

            for (seed, own_addrs, neighbors, wg_peers, ospf, bgp, leases) in scan_results {
                for a in own_addrs {
                    if let Some(ip) = extract_clean_ip(a.get("address")) {
                        local_ips.insert(ip);
                    }
                }
                local_ips.insert(seed.host.clone());

                for n in neighbors {
                    let ip = match extract_clean_ip(n.get("address4").or_else(|| n.get("address"))) {
                        Some(ip) => ip,
                        None => continue,
                    };
                    let platform = n.opt_string("platform");
                    let board = n.opt_string("board");
                    let version = n.opt_string("version");
                    let likely_mt = platform
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains("mikrotik"))
                        || board.as_deref().is_some_and(|b| LIKELY_BOARD_RE.is_match(b));
                    add_candidate(
                        ip,
                        &seed.id,
                        "neighbor",
                        likely_mt,
                        n.opt_string("identity"),
                        board,
                        version,
                        platform,
                        n.opt_string("mac-address"),
                        n.opt_string("interface"),
                    );
                }

                for p in wg_peers {
                    if let Some(ep) = extract_clean_ip(p.get("endpoint-address")) {
                        add_candidate(
                            ep,
                            &seed.id,
                            "wireguard_endpoint",
                            true,
                            p.opt_string("name"),
                            None,
                            None,
                            None,
                            None,
                            p.opt_string("interface"),
                        );
                    }
                    let allowed = p.str_field("allowed-address");
                    for cidr in allowed.split(',') {
                        let trimmed = cidr.trim();
                        if trimmed.ends_with("/32") {
                            if let Some(peer_ip) = extract_clean_ip(Some(&Value::String(trimmed.to_string()))) {
                                add_candidate(
                                    peer_ip,
                                    &seed.id,
                                    "wireguard_allowed_host",
                                    true,
                                    p.opt_string("name"),
                                    None,
                                    None,
                                    None,
                                    None,
                                    p.opt_string("interface"),
                                );
                            }
                        }
                    }
                }

                for o in ospf {
                    if let Some(ip) = extract_clean_ip(o.get("address")) {
                        add_candidate(ip, &seed.id, "ospf", true, None, None, None, None, None, None);
                    }
                }

                for b in bgp {
                    if let Some(ip) = extract_clean_ip(b.get("remote.address")) {
                        add_candidate(
                            ip,
                            &seed.id,
                            "bgp",
                            true,
                            b.opt_string("name"),
                            None,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                }

                for l in leases {
                    let hn = l.str_field("host-name");
                    let cm = l.str_field("comment");
                    let hay = format!("{hn} {cm}");
                    if DHCP_MIKROTIK_RE.is_match(&hay) {
                        if let Some(ip) = extract_clean_ip(l.get("address")) {
                            add_candidate(
                                ip,
                                &seed.id,
                                "dhcp_lease",
                                true,
                                (!hn.is_empty()).then(|| hn.to_string()),
                                None,
                                None,
                                None,
                                l.opt_string("mac-address"),
                                None,
                            );
                        }
                    }
                }
            }

            for own in &local_ips {
                candidates.remove(own);
            }

            let mut candidate_list: Vec<DiscoveredCandidate> = insertion_order
                .into_iter()
                .filter_map(|ip| candidates.remove(&ip))
                .collect();

            let should_probe = probe || auto_register;
            let primary_seed = &seeds[0];

            if should_probe {
                let probe_indices: Vec<usize> = candidate_list
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| {
                        if c.already_registered {
                            return false;
                        }
                        if !allow_public_probe && !is_private_or_local_ip(&c.ip) {
                            return false;
                        }
                        c.likely_mikrotik || c.sources.iter().any(|s| s == "neighbor")
                    })
                    .map(|(i, _)| i)
                    .collect();

                ctx.progress
                    .report(
                        1.0,
                        Some(total_steps),
                        Some(&format!("Probing {} candidate(s)...", probe_indices.len())),
                    )
                    .await;

                let default_root_ca = ctx.manager.default_root_ca();
                let probe_futures = probe_indices.iter().map(|&idx| {
                    let c = &candidate_list[idx];
                    let seed_profile = c
                        .discovered_via
                        .first()
                        .and_then(|sid| ctx.manager.registry.resolve(Some(sid)).ok())
                        .unwrap_or_else(|| primary_seed.clone());
                    let cand_user = override_username
                        .as_deref()
                        .unwrap_or(&seed_profile.username)
                        .to_string();
                    let cand_pass = override_password
                        .as_deref()
                        .unwrap_or(&seed_profile.password)
                        .to_string();
                    let ip = c.ip.clone();
                    let root_ca = default_root_ca.clone();
                    async move {
                        (
                            idx,
                            probe_candidate(
                                &ip,
                                &seed_profile,
                                &cand_user,
                                &cand_pass,
                                root_ca.as_deref(),
                            )
                            .await,
                        )
                    }
                });

                for (idx, outcome) in join_all(probe_futures).await {
                    let c = &mut candidate_list[idx];
                    if outcome.reachable {
                        c.likely_mikrotik = true;
                        if outcome.identity.is_some() {
                            c.identity = outcome.identity.clone();
                        }
                        if outcome.version.is_some() {
                            c.version = outcome.version.clone();
                        }
                        if outcome.board.is_some() {
                            c.board = outcome.board.clone();
                        }
                    }
                    c.probe = Some(outcome);
                }
            }

            let mut newly_registered = Vec::new();
            let mut persisted_path: Option<String> = None;

            if auto_register {
                for c in &mut candidate_list {
                    if c.already_registered || !c.probe.as_ref().is_some_and(|p| p.reachable) {
                        continue;
                    }
                    let seed_profile = c
                        .discovered_via
                        .first()
                        .and_then(|sid| ctx.manager.registry.resolve(Some(sid)).ok())
                        .unwrap_or_else(|| primary_seed.clone());
                    let cand_user = override_username
                        .as_deref()
                        .unwrap_or(&seed_profile.username)
                        .to_string();
                    let cand_pass = override_password
                        .as_deref()
                        .unwrap_or(&seed_profile.password)
                        .to_string();
                    let base_id = sanitize_id_candidate(
                        c.identity
                            .as_deref()
                            .unwrap_or(&format!("router-{}", c.ip)),
                    );
                    let mut final_id = base_id.clone();
                    let mut suffix = 2_u32;
                    while ctx.manager.registry.has(&final_id) {
                        final_id = format!("{base_id}-{suffix}");
                        suffix += 1;
                    }

                    let mut tags = vec!["discovered".to_string()];
                    for t in &extra_tags {
                        if !tags.contains(t) {
                            tags.push(t.clone());
                        }
                    }

                    let desc = format!(
                        "Auto-discovered via {} ({} {})",
                        c.sources.join(", "),
                        c.board.as_deref().unwrap_or("MikroTik"),
                        c.version.as_deref().unwrap_or("")
                    )
                    .trim()
                    .to_string();

                    let new_profile = RouterProfile {
                        id: final_id.clone(),
                        host: c.ip.clone(),
                        description: Some(desc),
                        tags,
                        transport_preference: seed_profile.transport_preference,
                        username: cand_user,
                        password: cand_pass,
                        read_username: None,
                        read_password: None,
                        rest: seed_profile.rest.clone(),
                        api: seed_profile.api.clone(),
                    };

                    ctx.manager.registry.upsert(new_profile, false)?;
                    c.registered_id = Some(final_id.clone());
                    newly_registered.push(final_id);
                }

                if !newly_registered.is_empty() && persist {
                    persisted_path = Some(persist_registry(&ctx.manager)?);
                }
            }

            ctx.progress
                .report(total_steps, Some(total_steps), Some("Discovery complete"))
                .await;

            let new_candidates = candidate_list.iter().filter(|c| !c.already_registered).count();
            let reg_suffix = if !newly_registered.is_empty() {
                format!(", {} registered", newly_registered.len())
            } else {
                String::new()
            };
            let title = format!(
                "Router Discovery ({} candidate(s){reg_suffix})",
                candidate_list.len()
            );

            let mut data = Map::new();
            data.insert(
                "scanned_seeds".to_string(),
                Value::Array(seeds.iter().map(|s| Value::String(s.id.clone())).collect()),
            );
            data.insert(
                "total_candidates".to_string(),
                Value::Number(candidate_list.len().into()),
            );
            data.insert(
                "new_candidates".to_string(),
                Value::Number(new_candidates.into()),
            );
            data.insert("probed".to_string(), Value::Bool(should_probe));
            data.insert(
                "registered".to_string(),
                Value::Array(
                    newly_registered
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            );
            if let Some(pp) = persisted_path {
                data.insert("persisted".to_string(), Value::Bool(true));
                data.insert("persist_path".to_string(), Value::String(pp));
            }
            data.insert(
                "candidates".to_string(),
                serde_json::to_value(&candidate_list).unwrap_or(Value::Array(Vec::new())),
            );

            Ok(build_single_result(
                &title,
                if all_routers { "fleet" } else { &primary_seed.id },
                "gateway",
                Value::Object(data),
                resp_fmt,
                None,
            ))
        })
        .await,
    )
}
