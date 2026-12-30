use crate::clients::{QueryMenuOptions, RequestedProtocol, RunCommandOptions};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{val_to_str, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, execute_crud_action, extract_filter_map,
    resolve_limit_offset, resolve_proplist_param, resolve_protocol_param, resolve_router_param,
    run_tool_safely, CallToolResult, CrudActionInput, PaginatedInput, ResponseFormat,
    ToolExecContext,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

fn split_csv(val: Option<&Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    val_to_str(v)
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_vlan_ids_spec(spec: Option<&Value>) -> Vec<u16> {
    let mut out = BTreeSet::new();
    for part in split_csv(spec) {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start >= 1 && end <= 4094 && start <= end && end - start <= 512 {
                    for v in start..=end {
                        out.insert(v);
                    }
                }
            }
            continue;
        }
        if part.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(v) = part.parse::<u16>() {
                if (1..=4094).contains(&v) {
                    out.insert(v);
                }
            }
        }
    }
    out.into_iter().collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeVlanFinding {
    pub severity: &'static str,
    pub code: &'static str,
    pub bridge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
struct VlanMatrixRow {
    bridge: String,
    vlan_id: u16,
    configured_tagged: Vec<String>,
    configured_untagged: Vec<String>,
    current_tagged: Vec<String>,
    current_untagged: Vec<String>,
    pvid_ports: Vec<String>,
    svi_interfaces: Vec<String>,
    cpu_bridge_reachable: bool,
}

#[derive(Debug, Clone, Serialize)]
struct HwInactiveEntry {
    bridge: String,
    interface: String,
    hw_configured: bool,
    hw_offload_active: bool,
}

#[derive(Default)]
pub struct BridgeVlanFilter<'a> {
    pub vlan_id: Option<u16>,
    pub mac: Option<&'a str>,
    pub interface: Option<&'a str>,
    pub fdb_limit: Option<usize>,
}

pub fn analyze_bridge_vlan_topology(
    bridges: &[RosMap],
    ports: &[RosMap],
    bridge_vlans: &[RosMap],
    vlan_interfaces: &[RosMap],
    fdb_hosts: &[RosMap],
    filter: BridgeVlanFilter<'_>,
) -> Value {
    let BridgeVlanFilter {
        vlan_id: filter_vlan_id,
        mac: filter_mac,
        interface: filter_interface,
        fdb_limit,
    } = filter;
    let mut findings: Vec<BridgeVlanFinding> = Vec::new();
    let mut bridge_order = Vec::new();
    let mut bridge_map: HashMap<String, &RosMap> = HashMap::new();

    for b in bridges {
        if b.bool_field("disabled") {
            continue;
        }
        let name = b.str_field("name").to_string();
        if !name.is_empty() {
            if !bridge_map.contains_key(&name) {
                bridge_order.push(name.clone());
            }
            bridge_map.insert(name, b);
        }
    }

    let active_ports: Vec<&RosMap> = ports.iter().filter(|p| !p.bool_field("disabled")).collect();
    let active_bridge_vlans: Vec<&RosMap> = bridge_vlans
        .iter()
        .filter(|v| !v.bool_field("disabled"))
        .collect();
    let active_svis: Vec<&RosMap> = vlan_interfaces
        .iter()
        .filter(|v| !v.bool_field("disabled"))
        .collect();

    struct VlanCell {
        bridge: String,
        vlan_id: u16,
        configured_tagged: BTreeSet<String>,
        configured_untagged: BTreeSet<String>,
        current_tagged: BTreeSet<String>,
        current_untagged: BTreeSet<String>,
        pvid_ports: BTreeSet<String>,
        svi_interfaces: BTreeSet<String>,
        has_explicit_row: bool,
    }
    fn get_cell<'a>(
        cells: &'a mut BTreeMap<(String, u16), VlanCell>,
        br: &str,
        vid: u16,
    ) -> &'a mut VlanCell {
        cells
            .entry((br.to_string(), vid))
            .or_insert_with(|| VlanCell {
                bridge: br.to_string(),
                vlan_id: vid,
                configured_tagged: BTreeSet::new(),
                configured_untagged: BTreeSet::new(),
                current_tagged: BTreeSet::new(),
                current_untagged: BTreeSet::new(),
                pvid_ports: BTreeSet::new(),
                svi_interfaces: BTreeSet::new(),
                has_explicit_row: false,
            })
    }
    let mut cells: BTreeMap<(String, u16), VlanCell> = BTreeMap::new();

    for bv in &active_bridge_vlans {
        let br = bv.str_field("bridge");
        if br.is_empty() {
            continue;
        }
        let vids = parse_vlan_ids_spec(bv.get("vlan-ids"));
        let tagged = split_csv(bv.get("tagged"));
        let untagged = split_csv(bv.get("untagged"));
        let cur_tagged = split_csv(bv.get("current-tagged"));
        let cur_untagged = split_csv(bv.get("current-untagged"));
        let is_dynamic = bv.bool_field("dynamic");
        for vid in vids {
            let c = get_cell(&mut cells, br, vid);
            if !is_dynamic {
                c.has_explicit_row = true;
            }
            c.configured_tagged.extend(tagged.iter().cloned());
            c.configured_untagged.extend(untagged.iter().cloned());
            c.current_tagged.extend(cur_tagged.iter().cloned());
            c.current_untagged.extend(cur_untagged.iter().cloned());
        }
    }

    let mut hw_inactive = Vec::new();
    let mut hw_active_count = 0_usize;

    for p in &active_ports {
        let br = p.str_field("bridge");
        let iface = p.str_field("interface");
        if br.is_empty() || iface.is_empty() {
            continue;
        }
        let pvid = p
            .opt_string("pvid")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1);
        let frame_types = p.opt_str("frame-types").unwrap_or("admit-all");
        if pvid >= 1 && frame_types != "admit-only-vlan-tagged" {
            get_cell(&mut cells, br, pvid).pvid_ports.insert(iface.to_string());
        }

        let hw_configured = p.bool_or("hw", true);
        let hw_offload = p.bool_field("hw-offload");
        if hw_offload {
            hw_active_count += 1;
        } else {
            hw_inactive.push(HwInactiveEntry {
                bridge: br.to_string(),
                interface: iface.to_string(),
                hw_configured,
                hw_offload_active: false,
            });
            if hw_configured && !p.bool_field("inactive") {
                findings.push(BridgeVlanFinding {
                    severity: "low",
                    code: "bridge-port-hw-offload-inactive",
                    bridge: br.to_string(),
                    vlan_id: None,
                    interface: Some(iface.to_string()),
                    detail: format!(
                        "Bridge port '{iface}' on '{br}' has hw=yes configured, but active switch hardware offload is false."
                    ),
                    remediation: "Check if multiple bridges share one switch chip or if software bridge features (horizon/igmp/dhcp-snooping on unsupported ASIC) disabled L2HW.".to_string(),
                });
            }
        }

        if let Some(br_obj) = bridge_map.get(br) {
            if br_obj.bool_field("vlan-filtering")
                && p.get("ingress-filtering").is_some_and(|v| !v.is_null())
                && !p.bool_field("ingress-filtering")
            {
                findings.push(BridgeVlanFinding {
                    severity: "low",
                    code: "bridge-port-ingress-filtering-disabled",
                    bridge: br.to_string(),
                    vlan_id: None,
                    interface: Some(iface.to_string()),
                    detail: format!(
                        "Bridge port '{iface}' on VLAN-filtered bridge '{br}' has ingress-filtering=no, permitting frames with unauthorized VLAN tags on ingress."
                    ),
                    remediation: format!(
                        "/interface/bridge/port/set [find where bridge=\"{br}\" interface=\"{iface}\"] ingress-filtering=yes"
                    ),
                });
            }
        }
    }

    for svi in &active_svis {
        let parent = svi.str_field("interface");
        let vid = svi.opt_string("vlan-id").and_then(|s| s.parse::<u16>().ok());
        let svi_name = svi.str_field("name");
        if let Some(vid_num) = vid {
            if bridge_map.contains_key(parent) && !svi_name.is_empty() {
                get_cell(&mut cells, parent, vid_num)
                    .svi_interfaces
                    .insert(svi_name.to_string());
            }
        }
    }

    for br_name in &bridge_order {
        let br_obj = bridge_map[br_name];
        let vlan_filtering = br_obj.bool_field("vlan-filtering");
        let bridge_pvid = br_obj
            .opt_string("pvid")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1);
        let br_frame_types = br_obj.opt_str("frame-types").unwrap_or("admit-all");

        let br_has_explicit_vlans = active_bridge_vlans
            .iter()
            .any(|v| v.str_field("bridge") == br_name && !v.bool_field("dynamic"));
        let br_has_custom_pvid = active_ports.iter().any(|p| {
            p.str_field("bridge") == br_name
                && p.opt_string("pvid")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(1)
                    != 1
        });

        if !vlan_filtering && (br_has_explicit_vlans || br_has_custom_pvid) {
            findings.push(BridgeVlanFinding {
                severity: "medium",
                code: "bridge-vlan-filtering-disabled",
                bridge: br_name.clone(),
                vlan_id: None,
                interface: None,
                detail: format!(
                    "Bridge '{br_name}' defines /interface/bridge/vlan entries or non-default port PVIDs, but vlan-filtering=no — VLAN tags and PVID isolation are NOT enforced."
                ),
                remediation: format!(
                    "Verify management CPU port membership first, then enable in Safe Mode: /interface/bridge/set \"{br_name}\" vlan-filtering=yes"
                ),
            });
        }

        for cell in cells.values().filter(|c| &c.bridge == br_name) {
            let cpu_tagged = cell.configured_tagged.contains(br_name)
                || cell.current_tagged.contains(br_name)
                || (bridge_pvid == cell.vlan_id && br_frame_types != "admit-only-vlan-tagged");

            if vlan_filtering && !cell.svi_interfaces.is_empty() && !cpu_tagged {
                let svis: Vec<String> = cell.svi_interfaces.iter().cloned().collect();
                let remediation = if cell.has_explicit_row {
                    format!(
                        "/interface/bridge/vlan/set [find where bridge=\"{br_name}\" vlan-ids~\"(^|,){}(,|$)\"] tagged=([get [find where bridge=\"{br_name}\" vlan-ids~\"(^|,){}(,|$)\"] tagged], \"{br_name}\")",
                        cell.vlan_id, cell.vlan_id
                    )
                } else {
                    format!(
                        "/interface/bridge/vlan/add bridge=\"{br_name}\" vlan-ids={} tagged=\"{br_name}\"",
                        cell.vlan_id
                    )
                };
                findings.push(BridgeVlanFinding {
                    severity: "high",
                    code: "svi-missing-bridge-cpu-tagged",
                    bridge: br_name.clone(),
                    vlan_id: Some(cell.vlan_id),
                    interface: None,
                    detail: format!(
                        "L3 VLAN interface(s) [{}] sit on bridge '{br_name}' (vlan-id={}), but '{br_name}' itself is NOT in tagged= of /interface/bridge/vlan — CPU L3 traffic for VLAN {} is blackholed!",
                        svis.join(", "),
                        cell.vlan_id,
                        cell.vlan_id
                    ),
                    remediation,
                });
            }

            if vlan_filtering && !cell.pvid_ports.is_empty() && cell.has_explicit_row {
                for p_name in &cell.pvid_ports {
                    let admitted = cell.configured_untagged.contains(p_name)
                        || cell.current_untagged.contains(p_name)
                        || cell.configured_tagged.contains(p_name);
                    if !admitted && !cell.current_untagged.is_empty() {
                        findings.push(BridgeVlanFinding {
                            severity: "medium",
                            code: "port-pvid-unlisted-in-vlan-row",
                            bridge: br_name.clone(),
                            vlan_id: Some(cell.vlan_id),
                            interface: Some(p_name.clone()),
                            detail: format!(
                                "Port '{p_name}' has pvid={}, but is absent from current/configured untagged membership of VLAN {} on '{br_name}'.",
                                cell.vlan_id, cell.vlan_id
                            ),
                            remediation: format!(
                                "Verify frame-types on '{p_name}' or add '{p_name}' to untagged= of VLAN {} on '{br_name}'.",
                                cell.vlan_id
                            ),
                        });
                    }
                }
            }
        }
    }

    let mut vlan_matrix: Vec<VlanMatrixRow> = cells
        .into_values()
        .map(|c| {
            let br_obj = bridge_map.get(&c.bridge);
            let bridge_pvid = br_obj
                .and_then(|b| b.opt_string("pvid"))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1);
            let vf = br_obj.is_some_and(|b| b.bool_field("vlan-filtering"));
            let cpu_reachable = !vf
                || c.configured_tagged.contains(&c.bridge)
                || c.current_tagged.contains(&c.bridge)
                || bridge_pvid == c.vlan_id;
            VlanMatrixRow {
                bridge: c.bridge,
                vlan_id: c.vlan_id,
                configured_tagged: c.configured_tagged.into_iter().collect(),
                configured_untagged: c.configured_untagged.into_iter().collect(),
                current_tagged: c.current_tagged.into_iter().collect(),
                current_untagged: c.current_untagged.into_iter().collect(),
                pvid_ports: c.pvid_ports.into_iter().collect(),
                svi_interfaces: c.svi_interfaces.into_iter().collect(),
                cpu_bridge_reachable: cpu_reachable,
            }
        })
        .collect();

    if let Some(vid_f) = filter_vlan_id {
        vlan_matrix.retain(|m| m.vlan_id == vid_f);
    }
    if let Some(iface_f) = filter_interface {
        vlan_matrix.retain(|m| {
            m.configured_tagged.iter().any(|x| x == iface_f)
                || m.configured_untagged.iter().any(|x| x == iface_f)
                || m.current_tagged.iter().any(|x| x == iface_f)
                || m.current_untagged.iter().any(|x| x == iface_f)
                || m.pvid_ports.iter().any(|x| x == iface_f)
                || m.svi_interfaces.iter().any(|x| x == iface_f)
        });
    }

    let mac_needle = filter_mac.map(|s| s.trim().to_ascii_lowercase());
    let filtered_hosts: Vec<&RosMap> = fdb_hosts
        .iter()
        .filter(|h| {
            if let Some(vid_f) = filter_vlan_id {
                if h.u64_field("vid").map(|v| v as u16) != Some(vid_f) {
                    return false;
                }
            }
            if let Some(iface_f) = filter_interface {
                let on_iface = h.opt_str("on-interface").or_else(|| h.opt_str("interface")).unwrap_or("");
                if on_iface != iface_f {
                    return false;
                }
            }
            if let Some(ref mn) = mac_needle {
                if !h.str_field("mac-address").to_ascii_lowercase().contains(mn) {
                    return false;
                }
            }
            true
        })
        .collect();

    let bridge_summaries: Vec<Value> = bridge_order
        .iter()
        .map(|name| {
            let b = bridge_map[name];
            serde_json::json!({
                "name": b.get("name"),
                "vlan_filtering": b.bool_field("vlan-filtering"),
                "protocol_mode": b.opt_str("protocol-mode").unwrap_or("rstp"),
                "pvid": b.opt_string("pvid").and_then(|s| s.parse::<u16>().ok()).unwrap_or(1),
                "frame_types": b.opt_str("frame-types").unwrap_or("admit-all"),
                "ingress_filtering": b.get("ingress-filtering").cloned().unwrap_or(Value::Null),
                "igmp_snooping": b.bool_field("igmp-snooping"),
                "dhcp_snooping": b.bool_field("dhcp-snooping"),
                "mac_address": b.get("mac-address").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    let sev_rank = |s: &str| match s {
        "high" => 0_u8,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    };
    findings.sort_by_key(|f| sev_rank(f.severity));

    let fdb_cap = fdb_limit.unwrap_or(30).clamp(1, 100);
    let compact_hosts: Vec<Value> = filtered_hosts
        .iter()
        .map(|h| {
            let mut m = Map::new();
            m.insert(
                "mac_address".to_string(),
                h.get("mac-address").cloned().unwrap_or(Value::Null),
            );
            m.insert("vid".to_string(), h.get("vid").cloned().unwrap_or(Value::Null));
            m.insert(
                "interface".to_string(),
                h.get("on-interface")
                    .or_else(|| h.get("interface"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            m.insert("bridge".to_string(), h.get("bridge").cloned().unwrap_or(Value::Null));
            m.insert("dynamic".to_string(), Value::Bool(h.bool_field("dynamic")));
            m.insert("local".to_string(), Value::Bool(h.bool_field("local")));
            if let Some(age) = h.get("age") {
                if !age.is_null() {
                    m.insert("age".to_string(), age.clone());
                }
            }
            Value::Object(m)
        })
        .collect();

    let mut slice_len = compact_hosts.len().min(fdb_cap);
    let fdb_truncated = compact_hosts.len() > slice_len;

    let build_out = |count: usize, truncated: bool| -> Value {
        serde_json::json!({
            "bridges": bridge_summaries,
            "vlan_matrix": vlan_matrix,
            "hw_offload_summary": {
                "total_ports": active_ports.len(),
                "hw_offloaded_active": hw_active_count,
                "hw_disabled_or_inactive": hw_inactive,
            },
            "fdb_summary": {
                "total_entries": fdb_hosts.len(),
                "matched_entries": filtered_hosts.len(),
                "returned_entries": count,
                "truncated": truncated,
                "entries": &compact_hosts[..count],
            },
            "findings": findings,
        })
    };

    let mut out = build_out(slice_len, fdb_truncated);
    while slice_len > 0 && serde_json::to_string(&out).map(|s| s.len()).unwrap_or(0) > 24_000 {
        slice_len /= 2;
        out = build_out(slice_len, true);
    }
    out
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_diagnose_bridge_vlan" => {
            Some(run_tool_safely(|| handle_diagnose_bridge_vlan(args, ctx)).await)
        }
        "mikrotik_packet_capture" => {
            Some(run_tool_safely(|| handle_packet_capture(args, ctx)).await)
        }
        "mikrotik_manage_ipv6_nd_dhcp" => {
            Some(run_tool_safely(|| handle_ipv6_nd_dhcp(args, ctx)).await)
        }
        _ => None,
    }
}

async fn handle_diagnose_bridge_vlan(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let bridge = args.opt_str("bridge");
    let vlan_id = args.u64_field("vlan_id").map(|v| v as u16);
    let iface_filter = args.opt_str("interface_filter");
    let mac_address = args.opt_str("mac_address");
    let include_fdb = args.bool_or("include_fdb", true);
    let fdb_limit = args.u64_field("fdb_limit").map(|v| v as usize);
    let resp_fmt = ResponseFormat::from_args(args);

    let name_filter = bridge.map(|b| {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), b.to_string());
        m
    });
    let br_filter = bridge.map(|b| {
        let mut m = BTreeMap::new();
        m.insert("bridge".to_string(), b.to_string());
        m
    });

    let (bridges_res, ports_res, vlans_res, svis_res, fdb_items) = tokio::join!(
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "interface/bridge".to_string(),
            filter_params: name_filter,
            protocol: proto,
            read_only: Some(true),
            ..Default::default()
        }),
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "interface/bridge/port".to_string(),
            filter_params: br_filter.clone(),
            protocol: proto,
            read_only: Some(true),
            ..Default::default()
        }),
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "interface/bridge/vlan".to_string(),
            filter_params: br_filter.clone(),
            protocol: proto,
            read_only: Some(true),
            ..Default::default()
        }),
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "interface/vlan".to_string(),
            protocol: proto,
            read_only: Some(true),
            ..Default::default()
        }),
        async {
            if !include_fdb {
                return Vec::new();
            }
            ctx.manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(profile.id.clone()),
                    menu_path: "interface/bridge/host".to_string(),
                    proplist: Some(".id,mac-address,vid,on-interface,bridge,dynamic,local,age".to_string()),
                    filter_params: br_filter,
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await
                .map(|r| r.items)
                .unwrap_or_default()
        }
    );

    let analysis = analyze_bridge_vlan_topology(
        &bridges_res?.items,
        &ports_res?.items,
        &vlans_res?.items,
        &svis_res?.items,
        &fdb_items,
        BridgeVlanFilter {
            vlan_id,
            mac: mac_address,
            interface: iface_filter,
            fdb_limit,
        },
    );

    Ok(build_single_result(
        &format!(
            "Bridge VLAN & FDB Diagnostics: {}{}",
            profile.id,
            bridge.map(|b| format!(" ({b})")).unwrap_or_default()
        ),
        &profile.id,
        proto_str,
        analysis,
        resp_fmt,
        None,
    ))
}

async fn handle_packet_capture(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let action = args.opt_str("action").unwrap_or("capture");
    let max_packets = args.u64_field("max_packets").unwrap_or(50).clamp(1, 200) as usize;
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "status" {
        let res = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "tool/sniffer".to_string(),
                protocol: proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;
        let d = res.items.into_iter().next().map(Value::Object).unwrap_or(serde_json::json!({}));
        return Ok(build_single_result(
            &format!("Packet Sniffer Status: {}", profile.id),
            &profile.id,
            proto_str,
            d,
            resp_fmt,
            None,
        ));
    }

    if matches!(action, "hosts" | "protocols" | "read_packets") {
        let sub = match action {
            "hosts" => "tool/sniffer/host",
            "protocols" => "tool/sniffer/protocol",
            _ => "tool/sniffer/packet",
        };
        let res = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: sub.to_string(),
                protocol: proto,
                read_only: Some(action != "read_packets"),
                ..Default::default()
            })
            .await?;
        return Ok(build_paginated_result(PaginatedInput {
            title: &format!("Packet Sniffer ({action})"),
            router: &profile.id,
            protocol: proto_str,
            menu: sub,
            all_items: res.items,
            limit: if action == "read_packets" {
                limit.min(max_packets)
            } else {
                limit
            },
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    let iface = args.opt_str("interface");
    let ip_addr = args.opt_str("ip_address");
    let port = args.opt_str("port");
    let ip_proto = args.opt_str("ip_protocol");
    let mac_proto = args.opt_str("mac_protocol");
    let vlan_id = args.opt_str("vlan_id");
    let direction = args.opt_str("direction").unwrap_or("any");
    let duration_sec = args.u64_field("duration_sec").unwrap_or(3).clamp(1, 10);
    let memory_limit_kb = args.u64_field("memory_limit_kb").unwrap_or(256).clamp(64, 1024);
    let only_headers = args.bool_or("only_headers", true);

    let prev_res = ctx
        .manager
        .query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "tool/sniffer".to_string(),
            protocol: proto,
            read_only: Some(false),
            ..Default::default()
        })
        .await?;
    let prev_cfg = prev_res.items.into_iter().next().unwrap_or_default();

    let restore_keys = [
        "filter-interface",
        "filter-ip-address",
        "filter-port",
        "filter-ip-protocol",
        "filter-mac-protocol",
        "filter-vlan",
        "filter-direction",
        "memory-limit",
        "only-headers",
        "streaming-enabled",
    ];

    let _ = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: "tool/sniffer/stop".to_string(),
            params: Some(Map::new()),
            protocol: proto,
            ..Default::default()
        })
        .await;

    let capture_res: AppResult<()> = async {
        let mut set_p = Map::new();
        set_p.insert("file-name".to_string(), Value::String(String::new()));
        set_p.insert("streaming-enabled".to_string(), Value::String("no".to_string()));
        set_p.insert(
            "memory-limit".to_string(),
            Value::String(format!("{memory_limit_kb}KiB")),
        );
        set_p.insert(
            "only-headers".to_string(),
            Value::String(if only_headers { "yes" } else { "no" }.to_string()),
        );
        set_p.insert(
            "filter-interface".to_string(),
            Value::String(iface.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-ip-address".to_string(),
            Value::String(ip_addr.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-port".to_string(),
            Value::String(port.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-ip-protocol".to_string(),
            Value::String(ip_proto.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-mac-protocol".to_string(),
            Value::String(mac_proto.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-vlan".to_string(),
            Value::String(vlan_id.unwrap_or("").to_string()),
        );
        set_p.insert(
            "filter-direction".to_string(),
            Value::String(direction.to_string()),
        );

        ctx.manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "tool/sniffer/set".to_string(),
                params: Some(set_p),
                protocol: proto,
                ..Default::default()
            })
            .await?;

        ctx.progress
            .report(
                0.0,
                Some(duration_sec as f64),
                Some(&format!("Capturing packets for {duration_sec}s...")),
            )
            .await;

        ctx.manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "tool/sniffer/start".to_string(),
                params: Some(Map::new()),
                protocol: proto,
                ..Default::default()
            })
            .await?;

        for elapsed in 1..=duration_sec {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if elapsed < duration_sec {
                ctx.progress
                    .report(
                        elapsed as f64,
                        Some(duration_sec as f64),
                        Some(&format!("Capturing packets ({elapsed}/{duration_sec}s)...")),
                    )
                    .await;
            }
        }
        Ok(())
    }
    .await;

    let _ = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: "tool/sniffer/stop".to_string(),
            params: Some(Map::new()),
            protocol: proto,
            ..Default::default()
        })
        .await;

    capture_res?;

    ctx.progress
        .report(
            duration_sec as f64,
            Some(duration_sec as f64),
            Some("Reading captured packet headers..."),
        )
        .await;

    let (packets_res, protocols_res, hosts_res) = tokio::join!(
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "tool/sniffer/packet".to_string(),
            proplist: Some("number,time,interface,direction,src-mac-address,dst-mac-address,vlan-id,src-address,dst-address,protocol,ip-protocol,size,tcp-flags,dscp,fragment-offset".to_string()),
            protocol: proto,
            read_only: Some(false),
            ..Default::default()
        }),
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "tool/sniffer/protocol".to_string(),
            protocol: proto,
            read_only: Some(false),
            ..Default::default()
        }),
        ctx.manager.query_menu(QueryMenuOptions {
            router_id: Some(profile.id.clone()),
            menu_path: "tool/sniffer/host".to_string(),
            protocol: proto,
            read_only: Some(false),
            ..Default::default()
        }),
    );

    let packets_items = packets_res?.items;
    let protocol_items = protocols_res.map(|r| r.items).unwrap_or_default();
    let host_items = hosts_res.map(|r| r.items).unwrap_or_default();

    let mut restore_payload = Map::new();
    for k in restore_keys {
        if let Some(v) = prev_cfg.get(k) {
            if !v.is_null() {
                restore_payload.insert(k.to_string(), v.clone());
            }
        }
    }
    if !restore_payload.is_empty() {
        let _ = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "tool/sniffer/set".to_string(),
                params: Some(restore_payload),
                protocol: proto,
                ..Default::default()
            })
            .await;
    }

    let total_captured = packets_items.len();
    let packets: Vec<RosMap> = packets_items.into_iter().take(max_packets).collect();
    let protocols_slice: Vec<RosMap> = protocol_items.into_iter().take(20).collect();
    let hosts_slice: Vec<RosMap> = host_items.into_iter().take(20).collect();

    ctx.progress
        .report(
            duration_sec as f64,
            Some(duration_sec as f64),
            Some(&format!(
                "Packet capture complete ({total_captured} packet(s) captured)"
            )),
        )
        .await;

    Ok(build_single_result(
        &format!("Packet Sniffer Capture ({total_captured} packet(s) in {duration_sec}s)"),
        &profile.id,
        proto_str,
        serde_json::json!({
            "duration_sec": duration_sec,
            "only_headers": only_headers,
            "memory_limit_kb": memory_limit_kb,
            "fasttrack_note": "IPv4 FastTrack was temporarily bypassed only during the active capture window and is now restored after /tool/sniffer/stop.",
            "filters": {
                "interface": iface.unwrap_or("all"),
                "ip_address": ip_addr,
                "port": port,
                "ip_protocol": ip_proto,
                "vlan_id": vlan_id,
                "direction": direction,
            },
            "total_captured": total_captured,
            "returned_packets": packets.len(),
            "protocols": protocols_slice,
            "top_hosts": hosts_slice,
            "packets": packets,
        }),
        resp_fmt,
        None,
    ))
}

async fn handle_ipv6_nd_dhcp(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let target = args.opt_str("target").unwrap_or("nd");
    let action = args.opt_str("action").unwrap_or("status");
    let id = args.opt_str("id").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);
    let router_id = resolve_router_param(args);

    if action == "status" {
        let profile = ctx.manager.registry.resolve(router_id.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let safe_menu = |menu_path: &'static str| {
            let mgr = ctx.manager.clone();
            let pid = profile.id.clone();
            async move {
                mgr.query_menu(QueryMenuOptions {
                    router_id: Some(pid),
                    menu_path: menu_path.to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await
                .map(|r| r.items)
                .unwrap_or_default()
            }
        };

        let (settings, nd, nd_prefixes, dhcp_clients, dhcp_servers, pools) = tokio::join!(
            safe_menu("ipv6/settings"),
            safe_menu("ipv6/nd"),
            safe_menu("ipv6/nd/prefix"),
            safe_menu("ipv6/dhcp-client"),
            safe_menu("ipv6/dhcp-server"),
            safe_menu("ipv6/pool"),
        );

        return Ok(build_single_result(
            &format!("IPv6 SLAAC/ND & DHCPv6-PD Status: {}", profile.id),
            &profile.id,
            proto_str,
            serde_json::json!({
                "ipv6_settings": settings.into_iter().next(),
                "nd_interfaces": nd,
                "nd_prefixes": nd_prefixes,
                "dhcpv6_clients": dhcp_clients,
                "dhcpv6_servers": dhcp_servers,
                "ipv6_pools": pools,
            }),
            resp_fmt,
            None,
        ));
    }

    if action == "release_client" || action == "renew_client" {
        if target != "dhcpv6_client" {
            return Err(AppError::msg(format!(
                "action='{action}' is only supported for target='dhcpv6_client'."
            )));
        }
        let tid = id.as_deref().ok_or_else(|| {
            AppError::msg(format!(
                "'id' (.id or interface) is required for action='{action}'."
            ))
        })?;
        let verb = if action == "release_client" {
            "release"
        } else {
            "renew"
        };
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(tid.to_string()));
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: format!("ipv6/dhcp-client/{verb}"),
                params: Some(p),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("DHCPv6 Client {} ({tid})", verb.to_ascii_uppercase()),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    let (menu_path, singleton) = match target {
        "ipv6_settings" => ("ipv6/settings", true),
        "nd" => ("ipv6/nd", false),
        "nd_prefix" => ("ipv6/nd/prefix", false),
        "nd_prefix_default" => ("ipv6/nd/prefix/default", true),
        "dhcpv6_client" => ("ipv6/dhcp-client", false),
        "dhcpv6_server" => ("ipv6/dhcp-server", false),
        "dhcpv6_binding" => ("ipv6/dhcp-server/binding", false),
        "dhcpv6_option" => ("ipv6/dhcp-server/option", false),
        "dhcpv6_relay" => ("ipv6/dhcp-relay", false),
        other => return Err(AppError::validation(format!("Unknown IPv6 target '{other}'"))),
    };

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: menu_path.to_string(),
            title_prefix: format!("IPv6 ({target})"),
            action: action.to_string(),
            singleton,
            id,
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
