use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager, RunCommandOptions};
use crate::errors::AppError;
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::changelog_analyzer::{
    analyze_firmware_changelog, AnalyzeChangelogOptions, ChangelogFetcherOptions,
};
use crate::tools::helpers::{
    build_single_result, resolve_protocol_param, resolve_router_param, run_tool_safely,
    CallToolResult, ResponseFormat, ToolExecContext,
};
use futures_util::future::join_all;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};

fn escape_ros_string(val: &str) -> String {
    val.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

async fn query_safe(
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

fn canonical_item(item: &RosMap) -> String {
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

fn multiset_diff<F>(
    base: &Result<Vec<RosMap>, String>,
    target: &Result<Vec<RosMap>, String>,
    key_fn: F,
    compare_order: bool,
) -> Value
where
    F: Fn(&RosMap) -> String,
{
    let (Ok(base_items), Ok(target_items)) = (base, target) else {
        let base_val = match base {
            Ok(v) => Value::Array(v.iter().cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        let target_val = match target {
            Ok(v) => Value::Array(v.iter().cloned().map(Value::Object).collect()),
            Err(e) => serde_json::json!({ "unavailable": e }),
        };
        return serde_json::json!({
            "unavailable": true,
            "baseline": base_val,
            "target": target_val,
        });
    };

    let group = |items: &[RosMap]| -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for item in items {
            let k = key_fn(item);
            map.entry(k).or_default().push(canonical_item(item));
        }
        map
    };

    let map_a = group(base_items);
    let map_b = group(target_items);
    let all_keys: BTreeSet<&String> = map_a.keys().chain(map_b.keys()).collect();

    let mut missing_in_target = Vec::new();
    let mut extra_in_target = Vec::new();
    let mut differing = Vec::new();

    for key in all_keys {
        let fa = map_a.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let fb = map_b.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let mut rem_b: HashMap<&str, usize> = HashMap::new();
        for fp in fb {
            *rem_b.entry(fp.as_str()).or_insert(0) += 1;
        }
        let mut un_a = 0_usize;
        let mut un_b = fb.len();
        for fp in fa {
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
        for _ in 0..diff_count {
            if differing.len() < 25 {
                differing.push(key.clone());
            }
        }
        for _ in 0..(un_a - diff_count) {
            if missing_in_target.len() < 25 {
                missing_in_target.push(key.clone());
            }
        }
        for _ in 0..(un_b - diff_count) {
            if extra_in_target.len() < 25 {
                extra_in_target.push(key.clone());
            }
        }
    }

    let order_match = if compare_order {
        Some(
            base_items.len() == target_items.len()
                && base_items
                    .iter()
                    .zip(target_items.iter())
                    .all(|(a, b)| canonical_item(a) == canonical_item(b)),
        )
    } else {
        None
    };

    let in_sync = missing_in_target.is_empty()
        && extra_in_target.is_empty()
        && differing.is_empty()
        && order_match.unwrap_or(true);

    let mut out = Map::new();
    out.insert("in_sync".to_string(), Value::Bool(in_sync));
    out.insert("baseline_count".to_string(), Value::Number(base_items.len().into()));
    out.insert("target_count".to_string(), Value::Number(target_items.len().into()));
    if !missing_in_target.is_empty() {
        out.insert(
            "missing_in_target".to_string(),
            Value::Array(missing_in_target.into_iter().map(Value::String).collect()),
        );
    }
    if !extra_in_target.is_empty() {
        out.insert(
            "extra_in_target".to_string(),
            Value::Array(extra_in_target.into_iter().map(Value::String).collect()),
        );
    }
    if !differing.is_empty() {
        out.insert(
            "differing_fields".to_string(),
            Value::Array(differing.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(om) = order_match {
        out.insert("order_match".to_string(), Value::Bool(om));
    }
    Value::Object(out)
}

fn section_meta(sec: &str) -> Option<(&'static str, &'static str, bool)> {
    match sec {
        "system" => Some(("system/resource", "version,architecture-name", false)),
        "firmware" => Some(("system/routerboard", "current-firmware,upgrade-firmware", false)),
        "firewall_filter" => Some((
            "ip/firewall/filter",
            "chain,action,protocol,dst-port,src-address,dst-address,in-interface-list,out-interface-list,disabled,comment",
            true,
        )),
        "firewall_nat" => Some((
            "ip/firewall/nat",
            "chain,action,out-interface-list,dst-port,to-addresses,to-ports,disabled,comment",
            true,
        )),
        "address_lists" => Some(("ip/firewall/address-list", "list,address,disabled,comment", false)),
        "dns_static" => Some(("ip/dns/static", "name,address,type,disabled,comment", false)),
        "ntp" => Some(("system/ntp/client", "enabled,mode,servers", false)),
        "users" => Some(("user", "name,group,disabled", false)),
        "scripts" => Some(("system/script", "name,policy,source", false)),
        "scheduler" => Some(("system/scheduler", "name,interval,on-event,disabled", false)),
        "wireguard" => Some(("interface/wireguard", "name,listen-port,mtu,disabled", false)),
        _ => None,
    }
}

fn section_key(sec: &str, x: &RosMap) -> String {
    match sec {
        "system" => format!("ros:{}", x.opt_string("version").unwrap_or_else(|| "?".to_string())),
        "firmware" => format!(
            "fw:{}/{}",
            x.opt_string("current-firmware").unwrap_or_else(|| "?".to_string()),
            x.opt_string("upgrade-firmware").unwrap_or_else(|| "?".to_string())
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
        "dns_static" => format!("{}->{}", x.str_field("name"), x.str_field("address")),
        "ntp" => format!("ntp:{}:{}", x.string_val("enabled"), x.str_field("servers")),
        "users" => format!("{}:{}", x.str_field("name"), x.str_field("group")),
        "scripts" => {
            let mut hasher = Sha256::new();
            hasher.update(x.str_field("source").as_bytes());
            let hex = hex::encode(hasher.finalize());
            format!("{} ({})", x.str_field("name"), &hex[..10])
        }
        "scheduler" => format!("{}@{}", x.str_field("name"), x.str_field("interval")),
        "wireguard" => format!("{}:{}", x.str_field("name"), x.string_val("listen-port")),
        _ => String::new(),
    }
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_fleet_diff" => Some(run_tool_safely(|| handle_fleet_diff(args, ctx)).await),
        "mikrotik_fleet_updates" => Some(run_tool_safely(|| handle_fleet_updates(args, ctx)).await),
        "mikrotik_analyze_firmware_changelog" => {
            Some(run_tool_safely(|| handle_analyze_changelog(args, ctx)).await)
        }
        _ => None,
    }
}

fn changelog_fetcher(ctx: &ToolExecContext) -> ChangelogFetcherOptions {
    let settings = ctx.manager.db.as_ref().and_then(|db| db.get_persisted_settings());
    match settings {
        Some(settings) => ChangelogFetcherOptions {
            upgrade_feed_base_url: settings
                .upgrade_feed_url
                .filter(|s| !s.trim().is_empty()),
            cdn_base_url: settings
                .changelog_cdn_url
                .filter(|s| !s.trim().is_empty()),
            ..Default::default()
        },
        None => ChangelogFetcherOptions::default(),
    }
}

async fn handle_fleet_diff(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let generate_sync = args.bool_field("generate_sync_script");
    if generate_sync && ctx.access_mode == "readonly" {
        return Err(AppError::msg("Access denied: read-only sessions cannot export fleet sync scripts."));
    }
    let baseline_id = args
        .opt_str("baseline_router")
        .ok_or_else(|| AppError::validation("'baseline_router' is required"))?;
    let baseline = ctx.manager.registry.resolve(Some(baseline_id))?;
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);
    let tag_filter = args.opt_str("tag");
    let explicit_routers = args.str_vec("routers");

    let target_profiles = if !explicit_routers.is_empty() {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for id in explicit_routers {
            if id != baseline.id && seen.insert(id.clone()) {
                list.push(ctx.manager.registry.resolve(Some(&id))?);
            }
        }
        list
    } else if let Some(tag) = tag_filter {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.id != baseline.id && p.tags.iter().any(|t| t == tag))
            .collect()
    } else {
        ctx.manager
            .registry
            .list()
            .into_iter()
            .filter(|p| p.id != baseline.id)
            .collect()
    };

    if target_profiles.is_empty() {
        return Err(AppError::msg(
            "No target routers selected to compare against baseline_router.",
        ));
    }

    let sections: Vec<String> = match args.arr_field("sections") {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        None => vec![
            "system",
            "firmware",
            "firewall_filter",
            "firewall_nat",
            "address_lists",
            "dns_static",
            "ntp",
            "scripts",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect(),
    };

    let fetch_router_sections = |router_id: String| {
        let mgr = ctx.manager.clone();
        let secs = sections.clone();
        async move {
            let proto_str = mgr
                .registry
                .resolve(Some(&router_id))
                .and_then(|p| mgr.resolve_protocol(&p, req_proto))
                .unwrap_or("rest");
            let proto = RequestedProtocol::parse_opt(Some(proto_str));
            let futs = secs.into_iter().map(|sec| {
                let mgr2 = mgr.clone();
                let rid2 = router_id.clone();
                async move {
                    let res = if let Some((menu, proplist, _)) = section_meta(&sec) {
                        query_safe(&mgr2, &rid2, menu, proplist, proto).await
                    } else {
                        Err(format!("Unknown section '{sec}'"))
                    };
                    (sec, res)
                }
            });
            let mut map = HashMap::new();
            for (sec, res) in join_all(futs).await {
                map.insert(sec, res);
            }
            map
        }
    };

    let total_steps = (target_profiles.len() + 1) as f64;
    ctx.progress
        .report(
            0.0,
            Some(total_steps),
            Some(&format!("Reading baseline '{}'...", baseline.id)),
        )
        .await;
    let base_data = fetch_router_sections(baseline.id.clone()).await;

    let done_counter = AtomicUsize::new(1);
    ctx.progress
        .report(
            1.0,
            Some(total_steps),
            Some(&format!("Comparing {} target(s)...", target_profiles.len())),
        )
        .await;

    let cmp_futs = target_profiles.iter().map(|target| {
        let base_ref = &base_data;
        let secs_ref = &sections;
        let base_id = baseline.id.as_str();
        let counter_ref = &done_counter;
        async move {
            let target_data = fetch_router_sections(target.id.clone()).await;
            let mut section_diffs = Map::new();
            let mut drifted_sections = 0_usize;

            for sec in secs_ref {
                let order_sens = section_meta(sec).map(|(_, _, o)| o).unwrap_or(false);
                let b = base_ref
                    .get(sec)
                    .expect("baseline section queried");
                let t = target_data
                    .get(sec)
                    .expect("target section queried");
                let diff = multiset_diff(b, t, |item| section_key(sec, item), order_sens);
                if diff.get("in_sync").and_then(|v| v.as_bool()) == Some(false) {
                    drifted_sections += 1;
                }
                section_diffs.insert(sec.clone(), diff);
            }

            let mut sync_script: Option<String> = None;
            if generate_sync && drifted_sections > 0 {
                let mut lines = vec![format!(
                    "# Auto-generated idempotent sync plan: baseline '{base_id}' -> '{}'",
                    target.id
                )];

                if secs_ref.iter().any(|s| s == "address_lists") {
                    if let (Some(Ok(b_al)), Some(Ok(t_al))) =
                        (base_ref.get("address_lists"), target_data.get("address_lists"))
                    {
                        let target_keys: HashSetString = t_al
                            .iter()
                            .map(|x| format!("{}:{}", x.str_field("list"), x.str_field("address")))
                            .collect();
                        for item in b_al {
                            if item.string_val("disabled") == "true" {
                                continue;
                            }
                            let list = item.str_field("list");
                            let addr = item.str_field("address");
                            if !list.is_empty()
                                && !addr.is_empty()
                                && !target_keys.contains(&format!("{list}:{addr}"))
                            {
                                let list_esc = escape_ros_string(list);
                                let addr_esc = escape_ros_string(addr);
                                let comment_part = item
                                    .opt_string("comment")
                                    .map(|c| format!(" comment=\"{}\"", escape_ros_string(&c)))
                                    .unwrap_or_default();
                                lines.push(format!(
                                    ":if ([:len [/ip/firewall/address-list/find where list=\"{list_esc}\" and address=\"{addr_esc}\"]] = 0) do={{ /ip/firewall/address-list/add list=\"{list_esc}\" address=\"{addr_esc}\"{comment_part} }}"
                                ));
                            }
                        }
                    }
                }

                if secs_ref.iter().any(|s| s == "dns_static") {
                    if let (Some(Ok(b_dns)), Some(Ok(t_dns))) =
                        (base_ref.get("dns_static"), target_data.get("dns_static"))
                    {
                        let target_keys: HashSetString = t_dns
                            .iter()
                            .map(|x| format!("{}->{}", x.str_field("name"), x.str_field("address")))
                            .collect();
                        for item in b_dns {
                            if item.string_val("disabled") == "true" {
                                continue;
                            }
                            let n = item.str_field("name");
                            let a = item.str_field("address");
                            if !n.is_empty()
                                && !a.is_empty()
                                && !target_keys.contains(&format!("{n}->{a}"))
                            {
                                let n_esc = escape_ros_string(n);
                                let a_esc = escape_ros_string(a);
                                lines.push(format!(
                                    ":if ([:len [/ip/dns/static/find where name=\"{n_esc}\" and address=\"{a_esc}\"]] = 0) do={{ /ip/dns/static/add name=\"{n_esc}\" address=\"{a_esc}\" }}"
                                ));
                            }
                        }
                    }
                }

                if secs_ref.iter().any(|s| s == "ntp") {
                    if let Some(Ok(b_ntp)) = base_ref.get("ntp") {
                        if let Some(b0) = b_ntp.first() {
                            if section_diffs
                                .get("ntp")
                                .and_then(|d| d.get("in_sync"))
                                .and_then(|v| v.as_bool())
                                == Some(false)
                            {
                                let enabled = if b0.string_val("enabled") == "true" {
                                    "yes"
                                } else {
                                    "no"
                                };
                                let servers = b0
                                    .opt_string("servers")
                                    .map(|s| format!(" servers=\"{}\"", escape_ros_string(&s)))
                                    .unwrap_or_default();
                                lines.push(format!("/system/ntp/client/set enabled={enabled}{servers}"));
                            }
                        }
                    }
                }

                if secs_ref.iter().any(|s| s == "scripts") {
                    if let (Some(Ok(b_sc)), Some(Ok(t_sc))) =
                        (base_ref.get("scripts"), target_data.get("scripts"))
                    {
                        let target_by_name: HashMap<String, String> = t_sc
                            .iter()
                            .map(|s| {
                                (
                                    s.str_field("name").to_string(),
                                    s.str_field("source").to_string(),
                                )
                            })
                            .collect();
                        for s in b_sc {
                            let s_name = s.str_field("name");
                            if s_name.is_empty() {
                                continue;
                            }
                            let s_src = s.str_field("source");
                            if target_by_name.get(s_name).map(String::as_str) != Some(s_src) {
                                let n_esc = escape_ros_string(s_name);
                                let src_esc = escape_ros_string(s_src);
                                let pol_part = s
                                    .opt_string("policy")
                                    .map(|p| format!(" policy={p}"))
                                    .unwrap_or_default();
                                lines.push(format!(
                                    ":if ([:len [/system/script/find where name=\"{n_esc}\"]] = 0) do={{ /system/script/add name=\"{n_esc}\"{pol_part} source=\"{src_esc}\" }} else={{ /system/script/set [find where name=\"{n_esc}\"]{pol_part} source=\"{src_esc}\" }}"
                                ));
                            }
                        }
                    }
                }

                if lines.len() > 1 {
                    sync_script = Some(lines.join("\n"));
                }
            }

            let cur_done = counter_ref.fetch_add(1, Ordering::Relaxed) + 1;
            ctx.progress
                .report(
                    cur_done as f64,
                    Some(total_steps),
                    Some(&format!("Compared {}", target.id)),
                )
                .await;

            let cmp_val = serde_json::json!({
                "router": target.id,
                "in_sync": drifted_sections == 0,
                "drifted_sections": drifted_sections,
                "sections": section_diffs,
            });
            (target.id.clone(), cmp_val, sync_script)
        }
    });

    let results = join_all(cmp_futs).await;
    let mut comparisons = Vec::with_capacity(results.len());
    let mut sync_scripts = Map::new();
    let mut in_sync_count = 0_usize;

    for (tid, cmp_val, maybe_script) in results {
        if cmp_val.get("in_sync").and_then(|v| v.as_bool()) == Some(true) {
            in_sync_count += 1;
        }
        if let Some(sc) = maybe_script {
            sync_scripts.insert(tid, Value::String(sc));
        }
        comparisons.push(cmp_val);
    }

    let targets_total = comparisons.len();
    let mut data = Map::new();
    data.insert("baseline_router".to_string(), Value::String(baseline.id.clone()));
    data.insert(
        "sections_checked".to_string(),
        Value::Array(sections.into_iter().map(Value::String).collect()),
    );
    data.insert("targets_total".to_string(), Value::Number(targets_total.into()));
    data.insert("targets_in_sync".to_string(), Value::Number(in_sync_count.into()));
    data.insert(
        "targets_drifted".to_string(),
        Value::Number((targets_total - in_sync_count).into()),
    );
    data.insert("comparisons".to_string(), Value::Array(comparisons));
    if generate_sync {
        let next_step = if !sync_scripts.is_empty() {
            "Pass 'per_router_scripts' to mikrotik_fleet_execute(dry_run=true) to validate before applying."
        } else {
            "No auto-syncable drift detected in address_lists/dns_static/ntp/scripts."
        };
        data.insert("per_router_scripts".to_string(), Value::Object(sync_scripts));
        data.insert("next_step".to_string(), Value::String(next_step.to_string()));
    }

    Ok(build_single_result(
        &format!(
            "Fleet Drift vs '{}' ({in_sync_count}/{targets_total} in sync)",
            baseline.id
        ),
        "fleet",
        "gateway",
        Value::Object(data),
        resp_fmt,
        None,
    ))
}

type HashSetString = std::collections::HashSet<String>;

async fn handle_fleet_updates(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let explicit_routers = args.str_vec("routers");
    let tag_filter = args.opt_str("tag");
    let check_online = args.bool_field("check_online");
    let include_changelog = args.bool_field("include_changelog");
    let include_upstream_preview = args.bool_or("include_upstream_preview", true);
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    let targets = if !explicit_routers.is_empty() {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for id in &explicit_routers {
            if seen.insert(id.clone()) {
                list.push(ctx.manager.registry.resolve(Some(id))?);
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

    if targets.is_empty() {
        return Err(AppError::msg("No routers matched selection for update matrix."));
    }

    let total = targets.len() as f64;
    ctx.progress
        .report(0.0, Some(total), Some("Collecting fleet version & firmware status..."))
        .await;
    let done_counter = AtomicUsize::new(0);

    let row_futs = targets.iter().map(|profile| {
        let counter_ref = &done_counter;
        async move {
            let outcome = async {
                let proto_str = ctx.manager.resolve_protocol(profile, req_proto)?;
                let proto = RequestedProtocol::parse_opt(Some(proto_str));
                if check_online {
                    let mut p = Map::new();
                    p.insert("once".to_string(), Value::String(String::new()));
                    let _ = ctx
                        .manager
                        .run_command(RunCommandOptions {
                            router_id: Some(profile.id.clone()),
                            command_path: "system/package/update/check-for-updates".to_string(),
                            params: Some(p),
                            protocol: proto,
                            timeout_ms: Some(25_000),
                            ..Default::default()
                        })
                        .await;
                }

                let (res, rb, upd) = tokio::join!(
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/resource",
                        "version,board-name,architecture-name,uptime",
                        proto
                    ),
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/routerboard",
                        "model,current-firmware,upgrade-firmware",
                        proto
                    ),
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/package/update",
                        "channel,installed-version,latest-version,status",
                        proto
                    ),
                );

                let r0 = res.ok().and_then(|v| v.into_iter().next());
                let rb0 = rb.ok().and_then(|v| v.into_iter().next());
                let u0 = upd.ok().and_then(|v| v.into_iter().next());

                let installed = u0
                    .as_ref()
                    .and_then(|m| m.opt_string("installed-version"))
                    .or_else(|| r0.as_ref().and_then(|m| m.opt_string("version")))
                    .unwrap_or_else(|| "unknown".to_string());
                let latest = u0.as_ref().and_then(|m| m.opt_string("latest-version"));
                let cur_fw = rb0.as_ref().and_then(|m| m.opt_string("current-firmware"));
                let upg_fw = rb0.as_ref().and_then(|m| m.opt_string("upgrade-firmware"));
                let board = r0
                    .as_ref()
                    .and_then(|m| m.opt_string("board-name"))
                    .or_else(|| rb0.as_ref().and_then(|m| m.opt_string("model")));
                let arch = r0.as_ref().and_then(|m| m.opt_string("architecture-name"));
                let channel = u0.as_ref().and_then(|m| m.opt_string("channel"));
                let status = u0.as_ref().and_then(|m| m.opt_string("status"));

                let ros_upgrade_available = latest.as_deref().is_some_and(|l| l != installed);
                let firmware_upgrade_needed = match (&cur_fw, &upg_fw) {
                    (Some(c), Some(u)) => c != u,
                    _ => false,
                };

                let mut obj = Map::new();
                obj.insert("router".to_string(), Value::String(profile.id.clone()));
                obj.insert("reachable".to_string(), Value::Bool(r0.is_some()));
                if let Some(b) = board {
                    obj.insert("board".to_string(), Value::String(b));
                }
                if let Some(a) = arch {
                    obj.insert("architecture".to_string(), Value::String(a));
                }
                if let Some(ch) = channel {
                    obj.insert("channel".to_string(), Value::String(ch));
                }
                obj.insert("installed_version".to_string(), Value::String(installed));
                if let Some(l) = latest {
                    obj.insert("latest_version".to_string(), Value::String(l));
                }
                if let Some(st) = status {
                    obj.insert("update_status".to_string(), Value::String(st));
                }
                obj.insert(
                    "ros_upgrade_available".to_string(),
                    Value::Bool(ros_upgrade_available),
                );
                if let Some(cf) = cur_fw {
                    obj.insert("current_firmware".to_string(), Value::String(cf));
                }
                if let Some(uf) = upg_fw {
                    obj.insert("upgrade_firmware".to_string(), Value::String(uf));
                }
                obj.insert(
                    "firmware_upgrade_needed".to_string(),
                    Value::Bool(firmware_upgrade_needed),
                );
                Ok::<RosMap, AppError>(obj)
            }
            .await;

            let d = counter_ref.fetch_add(1, Ordering::Relaxed) + 1;
            match outcome {
                Ok(obj) => {
                    ctx.progress
                        .report(d as f64, Some(total), Some(&format!("Checked {}", profile.id)))
                        .await;
                    obj
                }
                Err(e) => {
                    ctx.progress
                        .report(d as f64, Some(total), Some(&format!("Failed {}", profile.id)))
                        .await;
                    let mut obj = Map::new();
                    obj.insert("router".to_string(), Value::String(profile.id.clone()));
                    obj.insert("reachable".to_string(), Value::Bool(false));
                    obj.insert("error".to_string(), Value::String(e.raw_message().to_string()));
                    obj
                }
            }
        }
    });

    let rows = join_all(row_futs).await;

    let mut version_matrix: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut fw_pending = 0_usize;
    let mut ros_pending = 0_usize;
    for r in &rows {
        if r.bool_field("reachable") {
            if let Some(v) = r.opt_str("installed_version") {
                version_matrix
                    .entry(v.to_string())
                    .or_default()
                    .push(Value::String(r.str_field("router").to_string()));
            }
        }
        if r.bool_field("firmware_upgrade_needed") {
            fw_pending += 1;
        }
        if r.bool_field("ros_upgrade_available") {
            ros_pending += 1;
        }
    }

    let distinct_versions = version_matrix.len();
    let version_matrix_val: Map<String, Value> = version_matrix
        .into_iter()
        .map(|(k, v)| (k, Value::Array(v)))
        .collect();

    let mut changelog_analyses: Option<Map<String, Value>> = None;
    if include_changelog {
        let fetcher = changelog_fetcher(ctx);
        let mut ca = Map::new();
        for row in &rows {
            if !row.bool_field("reachable") {
                continue;
            }
            let Some(inst) = row.opt_string("installed_version") else {
                continue;
            };
            let report = analyze_firmware_changelog(AnalyzeChangelogOptions {
                installed_version: inst,
                channel: Some(row.opt_string("channel").unwrap_or_else(|| "stable".to_string())),
                target_version: row.opt_string("latest_version"),
                board_name: row.opt_string("board"),
                current_firmware: row.opt_string("current_firmware"),
                upgrade_firmware: row.opt_string("upgrade_firmware"),
                include_upstream_preview,
                keywords: Vec::new(),
                lookback_releases: 4,
                fetcher: fetcher.clone(),
            })
            .await;
            ca.insert(
                row.str_field("router").to_string(),
                serde_json::json!({
                    "installed_version": report.installed_version,
                    "compared_target_version": report.compared_target_version,
                    "fixed_cves": report.fixed_cves,
                    "pending_cves": report.pending_cves,
                    "summary": report.summary,
                    "warnings": report.warnings,
                }),
            );
        }
        changelog_analyses = Some(ca);
    }

    let parity_label = if distinct_versions <= 1 {
        "Version Parity OK".to_string()
    } else {
        format!("{distinct_versions} Versions Skew")
    };
    let mut data = Map::new();
    data.insert("version_parity".to_string(), Value::Bool(distinct_versions <= 1));
    data.insert("version_matrix".to_string(), Value::Object(version_matrix_val));
    data.insert("ros_upgrades_available".to_string(), Value::Number(ros_pending.into()));
    data.insert("firmware_upgrades_needed".to_string(), Value::Number(fw_pending.into()));
    data.insert(
        "routers".to_string(),
        Value::Array(rows.into_iter().map(Value::Object).collect()),
    );
    if let Some(ca) = changelog_analyses {
        data.insert("changelog_summary_by_router".to_string(), Value::Object(ca));
    }

    Ok(build_single_result(
        &format!("Fleet Updates Matrix ({parity_label}, {ros_pending} ROS / {fw_pending} FW pending)"),
        "fleet",
        "gateway",
        Value::Object(data),
        resp_fmt,
        None,
    ))
}

async fn handle_analyze_changelog(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> crate::errors::AppResult<CallToolResult> {
    let all_routers = args.bool_field("all_routers");
    let explicit_routers = args.str_vec("routers");
    let installed_override = args.opt_str("installed_version").map(ToString::to_string);
    let target_override = args.opt_str("target_version").map(ToString::to_string);
    let channel_override = args.opt_str("channel").map(ToString::to_string);
    let include_upstream_preview = args.bool_or("include_upstream_preview", true);
    let keywords = args.str_vec("keywords");
    let lookback_releases = args.u64_field("lookback_releases").unwrap_or(5).clamp(1, 20) as usize;
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);
    let fetcher = changelog_fetcher(ctx);

    if let Some(inst) = installed_override.as_ref().filter(|_| !all_routers && explicit_routers.is_empty()) {
        let report = analyze_firmware_changelog(AnalyzeChangelogOptions {
            installed_version: inst.clone(),
            channel: Some(channel_override.unwrap_or_else(|| "stable".to_string())),
            target_version: target_override,
            board_name: None,
            current_firmware: None,
            upgrade_firmware: None,
            include_upstream_preview,
            keywords,
            lookback_releases,
            fetcher,
        })
        .await;
        let title = format!(
            "RouterOS Changelog Analysis ({} -> {})",
            report.installed_version, report.compared_target_version
        );
        return Ok(build_single_result(
            &title,
            "manual",
            "gateway",
            serde_json::to_value(report).unwrap_or(Value::Null),
            resp_fmt,
            None,
        ));
    }

    let targets = if all_routers {
        ctx.manager.registry.list()
    } else if !explicit_routers.is_empty() {
        let mut seen = BTreeSet::new();
        let mut list = Vec::new();
        for id in &explicit_routers {
            if seen.insert(id.clone()) {
                list.push(ctx.manager.registry.resolve(Some(id))?);
            }
        }
        list
    } else {
        vec![ctx
            .manager
            .registry
            .resolve(resolve_router_param(args).as_deref())?]
    };

    if targets.is_empty() {
        return Err(AppError::msg(
            "No routers matched for firmware changelog analysis.",
        ));
    }

    let analysis_futs = targets.iter().map(|profile| {
        let inst_ov = installed_override.clone();
        let ch_ov = channel_override.clone();
        let tgt_ov = target_override.clone();
        let kw = keywords.clone();
        let fetcher = fetcher.clone();
        async move {
            let res: Result<RosMap, AppError> = async {
                let proto_str = ctx.manager.resolve_protocol(profile, req_proto)?;
                let proto = RequestedProtocol::parse_opt(Some(proto_str));
                let (r_res, rb_res, upd_res) = tokio::join!(
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/resource",
                        "version,board-name",
                        proto
                    ),
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/routerboard",
                        "model,current-firmware,upgrade-firmware",
                        proto
                    ),
                    query_safe(
                        &ctx.manager,
                        &profile.id,
                        "system/package/update",
                        "channel,installed-version,latest-version",
                        proto
                    ),
                );
                let r0 = r_res.ok().and_then(|v| v.into_iter().next());
                let rb0 = rb_res.ok().and_then(|v| v.into_iter().next());
                let u0 = upd_res.ok().and_then(|v| v.into_iter().next());

                let installed = inst_ov
                    .or_else(|| u0.as_ref().and_then(|m| m.opt_string("installed-version")))
                    .or_else(|| r0.as_ref().and_then(|m| m.opt_string("version")))
                    .unwrap_or_else(|| "unknown".to_string());
                let channel = ch_ov
                    .or_else(|| u0.as_ref().and_then(|m| m.opt_string("channel")))
                    .unwrap_or_else(|| "stable".to_string());
                let target = tgt_ov.or_else(|| u0.as_ref().and_then(|m| m.opt_string("latest-version")));
                let board = r0
                    .as_ref()
                    .and_then(|m| m.opt_string("board-name"))
                    .or_else(|| rb0.as_ref().and_then(|m| m.opt_string("model")));

                let report = analyze_firmware_changelog(AnalyzeChangelogOptions {
                    installed_version: installed,
                    channel: Some(channel),
                    target_version: target,
                    board_name: board.clone(),
                    current_firmware: rb0.as_ref().and_then(|m| m.opt_string("current-firmware")),
                    upgrade_firmware: rb0.as_ref().and_then(|m| m.opt_string("upgrade-firmware")),
                    include_upstream_preview,
                    keywords: kw,
                    lookback_releases,
                    fetcher,
                })
                .await;

                let map = serde_json::to_value(report)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                let mut head = Map::new();
                head.insert("router".to_string(), Value::String(profile.id.clone()));
                head.insert("reachable".to_string(), Value::Bool(r0.is_some()));
                if let Some(b) = board {
                    head.insert("board".to_string(), Value::String(b));
                }
                for (k, v) in map {
                    head.insert(k, v);
                }
                Ok(head)
            }
            .await;

            match res {
                Ok(m) => m,
                Err(e) => {
                    let mut m = Map::new();
                    m.insert("router".to_string(), Value::String(profile.id.clone()));
                    m.insert("reachable".to_string(), Value::Bool(false));
                    m.insert("error".to_string(), Value::String(e.raw_message().to_string()));
                    m
                }
            }
        }
    });

    let analyses = join_all(analysis_futs).await;
    let is_single = analyses.len() == 1 && !all_routers && explicit_routers.is_empty();
    let title = if is_single {
        format!(
            "RouterOS Changelog Analysis: {}",
            analyses[0].str_field("router")
        )
    } else {
        format!(
            "Fleet RouterOS Changelog Analysis ({} router(s))",
            analyses.len()
        )
    };
    let router_label = if is_single {
        analyses[0].str_field("router")
    } else {
        "fleet"
    };
    let body = if is_single {
        Value::Object(analyses[0].clone())
    } else {
        serde_json::json!({
            "total": analyses.len(),
            "routers": analyses,
        })
    };

    Ok(build_single_result(
        &title,
        router_label,
        "gateway",
        body,
        resp_fmt,
        None,
    ))
}
