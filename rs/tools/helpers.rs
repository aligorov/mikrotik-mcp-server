use crate::clients::binary_protocol::proplist_to_csv;
use crate::clients::{
    QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager, RunCommandOptions,
};
use crate::errors::{AppError, AppResult, MikroTikError, MikroTikProtocol};
use crate::ros_val::{val_to_str, RosMap, RosMapExt};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use tokio::sync::mpsc;

pub const MAX_RESPONSE_BYTES: usize = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponseFormat {
    #[default]
    Markdown,
    Json,
}

impl ResponseFormat {
    pub fn from_args(args: &RosMap) -> Self {
        match args.str_field("response_format").trim().to_ascii_lowercase().as_str() {
            "json" => Self::Json,
            _ => Self::Markdown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolContentBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<ToolContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<RosMap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

pub fn tool_error_result(message: impl Into<String>) -> CallToolResult {
    CallToolResult {
        content: vec![ToolContentBlock {
            block_type: "text".to_string(),
            text: message.into(),
        }],
        structured_content: None,
        is_error: Some(true),
    }
}

pub fn tool_text_result(
    text: impl Into<String>,
    structured_content: Option<RosMap>,
) -> CallToolResult {
    CallToolResult {
        content: vec![ToolContentBlock {
            block_type: "text".to_string(),
            text: text.into(),
        }],
        structured_content,
        is_error: None,
    }
}

pub async fn run_tool_safely<F, Fut>(f: F) -> CallToolResult
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = AppResult<CallToolResult>>,
{
    match f().await {
        Ok(res) => res,
        Err(err) => tool_error_result(err.format_for_mcp()),
    }
}

#[derive(Clone, Default)]
pub struct ProgressReporter {
    token: Option<Value>,
    notify_tx: Option<mpsc::UnboundedSender<Value>>,
}

impl ProgressReporter {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn new(token: Option<Value>, notify_tx: Option<mpsc::UnboundedSender<Value>>) -> Self {
        Self { token, notify_tx }
    }

    pub fn is_enabled(&self) -> bool {
        self.token.is_some() && self.notify_tx.is_some()
    }

    pub async fn report(&self, progress: f64, total: Option<f64>, message: Option<&str>) {
        let (Some(tok), Some(tx)) = (&self.token, &self.notify_tx) else {
            return;
        };
        let mut params = Map::new();
        params.insert("progressToken".to_string(), tok.clone());
        params.insert(
            "progress".to_string(),
            serde_json::Number::from_f64(progress)
                .map(Value::Number)
                .unwrap_or(Value::Number(0.into())),
        );
        if let Some(tot) = total.and_then(serde_json::Number::from_f64) {
            params.insert("total".to_string(), Value::Number(tot));
        }
        if let Some(msg) = message.filter(|s| !s.is_empty()) {
            params.insert("message".to_string(), Value::String(msg.to_string()));
        }
        let notif = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": params,
        });
        let _ = tx.send(notif);
    }
}

#[derive(Clone)]
pub struct ToolExecContext {
    pub manager: Arc<RouterManager>,
    pub access_mode: String,
    pub deny_power_actions: bool,
    pub progress: ProgressReporter,
}

pub fn resolve_router_param(args: &RosMap) -> Option<String> {
    args.opt_str("router")
        .or_else(|| args.opt_str("router_id"))
        .or_else(|| args.opt_str("routerId"))
        .map(ToString::to_string)
}

pub fn resolve_protocol_param(args: &RosMap) -> RequestedProtocol {
    RequestedProtocol::parse_opt(args.opt_str("protocol"))
}

pub fn resolve_proplist_param(args: &RosMap) -> Option<String> {
    proplist_to_csv(args.get("proplist"))
}

pub fn resolve_limit_offset(args: &RosMap, default_limit: usize) -> (usize, usize) {
    let limit = args
        .u64_field("limit")
        .map(|v| (v as usize).clamp(1, 500))
        .unwrap_or(default_limit);
    let offset = args.u64_field("offset").unwrap_or(0) as usize;
    (limit, offset)
}

pub fn extract_filter_map(args: &RosMap, key: &str) -> Option<BTreeMap<String, String>> {
    let obj = args.obj_field(key)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if !v.is_null() {
            out.insert(k.clone(), val_to_str(v));
        }
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct PaginatedResponseEnvelope {
    pub router: String,
    pub protocol: String,
    pub menu: String,
    pub total: usize,
    pub count: usize,
    pub offset: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub truncated_for_size: bool,
    pub items: Vec<RosMap>,
}

fn render_items_markdown(title: &str, env: &PaginatedResponseEnvelope) -> String {
    let next_part = env
        .next_offset
        .filter(|_| env.has_more)
        .map(|n| format!(", next_offset={n}"))
        .unwrap_or_default();
    let trunc_part = if env.truncated_for_size {
        ", page reduced to fit byte budget"
    } else {
        ""
    };
    let mut lines = vec![
        format!("# {title}"),
        format!(
            "- **Router**: `{}` | **Protocol**: `{}` | **Menu**: `/{}`",
            env.router, env.protocol, env.menu
        ),
        format!(
            "- **Items**: showing {} of {} (offset {}{next_part}{trunc_part})",
            env.count, env.total, env.offset
        ),
        String::new(),
    ];

    if env.items.is_empty() {
        lines.push("_No records returned._".to_string());
        return lines.join("\n");
    }

    for (idx, item) in env.items.iter().enumerate() {
        let id = item.opt_string(".id").or_else(|| item.opt_string("id"));
        let name = item
            .opt_string("name")
            .or_else(|| item.opt_string("comment"))
            .or_else(|| item.opt_string("address"))
            .or_else(|| item.opt_string("interface"));
        let header = match (name, id) {
            (Some(n), Some(i)) => format!("{n} ({i})"),
            (None, Some(i)) => i,
            (Some(n), None) => n,
            (None, None) => format!("#{}", env.offset + idx + 1),
        };
        lines.push(format!("## {header}"));
        for (k, v) in item {
            if v.is_null() {
                continue;
            }
            let formatted = match v {
                Value::String(s) if s.is_empty() => continue,
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            lines.push(format!("- **{k}**: `{formatted}`"));
        }
        lines.push(String::new());
    }

    if env.has_more {
        if let Some(next) = env.next_offset {
            lines.push(format!(
                "> More results available. Call again with `offset={next}`."
            ));
        }
    }
    lines.join("\n")
}

pub struct PaginatedInput<'a> {
    pub title: &'a str,
    pub router: &'a str,
    pub protocol: &'a str,
    pub menu: &'a str,
    pub all_items: Vec<RosMap>,
    pub limit: usize,
    pub offset: usize,
    pub response_format: ResponseFormat,
    pub max_bytes: Option<usize>,
}

pub fn build_paginated_result(opts: PaginatedInput<'_>) -> CallToolResult {
    let max_bytes = opts.max_bytes.unwrap_or(MAX_RESPONSE_BYTES);
    let total = opts.all_items.len();
    let slice: Vec<RosMap> = if opts.offset >= total {
        Vec::new()
    } else {
        let end = (opts.offset + opts.limit).min(total);
        opts.all_items[opts.offset..end].to_vec()
    };

    if slice.is_empty() {
        let empty_env = PaginatedResponseEnvelope {
            router: opts.router.to_string(),
            protocol: opts.protocol.to_string(),
            menu: opts.menu.to_string(),
            total,
            count: 0,
            offset: opts.offset,
            has_more: false,
            next_offset: None,
            truncated_for_size: false,
            items: Vec::new(),
        };
        let text = match opts.response_format {
            ResponseFormat::Json => serde_json::to_string_pretty(&empty_env).unwrap_or_default(),
            ResponseFormat::Markdown => render_items_markdown(opts.title, &empty_env),
        };
        let sc = serde_json::to_value(&empty_env)
            .ok()
            .and_then(|v| v.as_object().cloned());
        return tool_text_result(text, sc);
    }

    let build_env = |count: usize, truncated_for_size: bool| -> (PaginatedResponseEnvelope, String) {
        let subset = slice[..count].to_vec();
        let next_idx = opts.offset + subset.len();
        let has_more = next_idx < total;
        let env = PaginatedResponseEnvelope {
            router: opts.router.to_string(),
            protocol: opts.protocol.to_string(),
            menu: opts.menu.to_string(),
            total,
            count: subset.len(),
            offset: opts.offset,
            has_more,
            next_offset: has_more.then_some(next_idx),
            truncated_for_size,
            items: subset,
        };
        let text = match opts.response_format {
            ResponseFormat::Json => serde_json::to_string_pretty(&env).unwrap_or_default(),
            ResponseFormat::Markdown => render_items_markdown(opts.title, &env),
        };
        (env, text)
    };

    let (full_env, full_text) = build_env(slice.len(), false);
    if full_text.len() <= max_bytes {
        let sc = serde_json::to_string(&full_env)
            .ok()
            .filter(|s| s.len() <= max_bytes)
            .and_then(|s| serde_json::from_str::<RosMap>(&s).ok());
        return tool_text_result(full_text, sc);
    }

    let mut lo = 1_usize;
    let mut hi = slice.len().saturating_sub(1);
    let mut best_count = 0_usize;
    let mut best_text = String::new();
    let mut best_env: Option<PaginatedResponseEnvelope> = None;

    while lo <= hi && hi > 0 {
        let mid = (lo + hi) / 2;
        let (cand_env, cand_text) = build_env(mid, true);
        if cand_text.len() <= max_bytes {
            best_count = mid;
            best_text = cand_text;
            best_env = Some(cand_env);
            lo = mid + 1;
        } else if mid == 1 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    // Check count=1 if slice had length 1 or binary search bounds were [1..0]
    if best_count == 0 && !slice.is_empty() {
        let (c1_env, c1_text) = build_env(1, true);
        if c1_text.len() <= max_bytes {
            best_count = 1;
            best_text = c1_text;
            best_env = Some(c1_env);
        }
    }

    if best_count == 0 {
        return tool_error_result(format!(
            "Error: A single record from '/{}' exceeds the {max_bytes}-byte response limit. Retry with a narrower 'proplist' (e.g. ['.id', 'name']) or specific query filter.",
            opts.menu
        ));
    }

    let sc = best_env
        .and_then(|e| serde_json::to_string(&e).ok())
        .filter(|s| s.len() <= max_bytes)
        .and_then(|s| serde_json::from_str::<RosMap>(&s).ok());
    tool_text_result(best_text, sc)
}

pub fn build_single_result(
    title: &str,
    router: &str,
    protocol: &str,
    data: Value,
    response_format: ResponseFormat,
    max_bytes: Option<usize>,
) -> CallToolResult {
    let limit_bytes = max_bytes.unwrap_or(MAX_RESPONSE_BYTES);
    let payload = serde_json::json!({
        "router": router,
        "protocol": protocol,
        "data": data,
    });

    let text = match response_format {
        ResponseFormat::Json => serde_json::to_string_pretty(&payload).unwrap_or_default(),
        ResponseFormat::Markdown => {
            let mut lines = vec![
                format!("# {title}"),
                format!("- **Router**: `{router}` | **Protocol**: `{protocol}`"),
                String::new(),
            ];
            match &data {
                Value::Null => lines.push("_Completed (empty response)._".to_string()),
                Value::String(s) if s.is_empty() => {
                    lines.push("_Completed (empty response)._".to_string());
                }
                Value::Array(_) => {
                    lines.push("```json".to_string());
                    lines.push(serde_json::to_string_pretty(&data).unwrap_or_default());
                    lines.push("```".to_string());
                }
                Value::Object(map) => {
                    if map.is_empty() {
                        lines.push("_Completed (empty response)._".to_string());
                    } else {
                        for (k, v) in map {
                            if v.is_null() {
                                continue;
                            }
                            let formatted = match v {
                                Value::String(s) if s.is_empty() => continue,
                                Value::String(s) => s.clone(),
                                Value::Bool(b) => b.to_string(),
                                Value::Number(n) => n.to_string(),
                                other => serde_json::to_string(other).unwrap_or_default(),
                            };
                            lines.push(format!("- **{k}**: `{formatted}`"));
                        }
                    }
                }
                other => lines.push(val_to_str(other)),
            }
            lines.join("\n")
        }
    };

    if text.len() > limit_bytes {
        let total_bytes = text.len();
        let notice = format!(
            "\n\n> [OUTPUT TRUNCATED: Response ({total_bytes} bytes) exceeded {limit_bytes}-byte budget. Truncated to fit LLM context. Use 'proplist', offset/limit pagination, or narrower command.]"
        );
        let mut safe_end = limit_bytes.saturating_sub(notice.len()).min(text.len());
        while safe_end > 0 && !text.is_char_boundary(safe_end) {
            safe_end -= 1;
        }
        return tool_text_result(format!("{}{notice}", &text[..safe_end]), None);
    }

    let sc = serde_json::to_string(&payload)
        .ok()
        .filter(|s| s.len() <= limit_bytes)
        .and_then(|s| serde_json::from_str::<RosMap>(&s).ok());
    tool_text_result(text, sc)
}

pub fn clean_menu_path(menu: &str) -> String {
    menu.trim().trim_matches('/').to_string()
}

pub fn build_url_path_with_id(menu: &str, id: &str) -> AppResult<String> {
    let clean = clean_menu_path(menu);
    let clean_id = id.trim().trim_start_matches('/');
    let decoded = urlencoding::decode(clean_id)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| clean_id.to_string());
    if clean_id.is_empty()
        || clean_id == "."
        || clean_id == ".."
        || decoded == "."
        || decoded == ".."
        || clean_id.contains('/')
        || decoded.contains('/')
        || clean_id.contains('\\')
        || decoded.contains('\\')
        || clean_id.contains('?')
        || clean_id.contains('#')
        || clean_id.contains('\0')
        || decoded.contains('\0')
    {
        return Err(AppError::msg(format!(
            "Invalid RouterOS item id '{id}' for /{clean}."
        )));
    }
    Ok(format!("{clean}/{clean_id}"))
}

#[derive(Debug, Clone)]
pub struct CrudActionInput {
    pub router_id: Option<String>,
    pub menu_path: String,
    pub title_prefix: String,
    pub action: String,
    pub singleton: bool,
    pub id: Option<String>,
    pub params: Option<RosMap>,
    pub filter_params: Option<BTreeMap<String, String>>,
    pub rest_query: Option<Vec<String>>,
    pub api_queries: Option<Vec<String>>,
    pub proplist: Option<String>,
    pub order_by: Option<String>,
    pub extra_print_args: Option<RosMap>,
    pub protocol: RequestedProtocol,
    pub limit: usize,
    pub offset: usize,
    pub response_format: ResponseFormat,
}

#[derive(Debug, Clone)]
pub struct WriteReconciliationResult {
    pub outcome: &'static str,
    pub menu_path: String,
    pub action: String,
    pub observed_count: usize,
    pub matched_item: Option<RosMap>,
    pub safe_to_retry: bool,
    pub summary: String,
}

fn row_matches_params(row: &RosMap, params: &RosMap) -> bool {
    let mut compared = 0_usize;
    for (k, v) in params {
        if v.is_null() || v.is_object() || v.is_array() {
            continue;
        }
        compared += 1;
        if row.string_val(k) != val_to_str(v) {
            return false;
        }
    }
    compared > 0
}

pub async fn reconcile_write_after_timeout(
    manager: &RouterManager,
    router_id: &str,
    menu_path: &str,
    action: &str,
    id: Option<&str>,
    params: Option<&RosMap>,
    protocol: RequestedProtocol,
) -> WriteReconciliationResult {
    let clean_menu = clean_menu_path(menu_path);
    let inner = async {
        if action == "add" {
            let mut scalar_filters = BTreeMap::new();
            if let Some(p) = params {
                for (k, v) in p {
                    if matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_)) {
                        scalar_filters.insert(k.clone(), val_to_str(v));
                    }
                }
            }
            let res = manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(router_id.to_string()),
                    menu_path: clean_menu.clone(),
                    filter_params: (!scalar_filters.is_empty()).then_some(scalar_filters),
                    protocol,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let matched = params.and_then(|p| {
                res.items
                    .iter()
                    .find(|r| row_matches_params(r, p))
                    .cloned()
            });
            if let Some(m) = matched {
                let mid = m.opt_str(".id").unwrap_or("?");
                return Ok::<_, AppError>(WriteReconciliationResult {
                    outcome: "applied_despite_timeout",
                    menu_path: clean_menu.clone(),
                    action: action.to_string(),
                    observed_count: res.items.len(),
                    summary: format!(
                        "Reconciliation found matching item already exists in /{clean_menu} (.id={mid}); do NOT blindly retry 'add' to avoid duplicate entries."
                    ),
                    matched_item: Some(m),
                    safe_to_retry: false,
                });
            }
            return Ok(WriteReconciliationResult {
                outcome: "not_applied",
                menu_path: clean_menu.clone(),
                action: action.to_string(),
                observed_count: res.items.len(),
                matched_item: None,
                safe_to_retry: true,
                summary: format!(
                    "Reconciliation did NOT find matching item in /{clean_menu}; write does not appear to have committed."
                ),
            });
        }

        if let Some(id_str) = id.filter(|s| !s.is_empty()) {
            let mut filter = BTreeMap::new();
            if id_str.starts_with('*') {
                filter.insert(".id".to_string(), id_str.to_string());
            } else {
                filter.insert("name".to_string(), id_str.to_string());
            }
            let res = manager
                .query_menu(QueryMenuOptions {
                    router_id: Some(router_id.to_string()),
                    menu_path: clean_menu.clone(),
                    filter_params: Some(filter),
                    protocol,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await?;
            let row = res.items.first().cloned();
            if action == "remove" {
                let absent = res.items.is_empty();
                return Ok(WriteReconciliationResult {
                    outcome: if absent {
                        "applied_despite_timeout"
                    } else {
                        "not_applied"
                    },
                    menu_path: clean_menu.clone(),
                    action: action.to_string(),
                    observed_count: res.items.len(),
                    matched_item: row,
                    safe_to_retry: !absent,
                    summary: if absent {
                        format!("Reconciliation confirmed item '{id_str}' is absent from /{clean_menu} (remove completed on router).")
                    } else {
                        format!("Reconciliation found item '{id_str}' still exists in /{clean_menu}.")
                    },
                });
            }
            let Some(row) = row else {
                return Ok(WriteReconciliationResult {
                    outcome: "reconcile_failed",
                    menu_path: clean_menu.clone(),
                    action: action.to_string(),
                    observed_count: 0,
                    matched_item: None,
                    safe_to_retry: false,
                    summary: format!(
                        "Reconciliation could not find item '{id_str}' in /{clean_menu} after timeout."
                    ),
                });
            };
            let mut desired = Map::new();
            if action == "enable" {
                desired.insert("disabled".to_string(), Value::String("false".to_string()));
            } else if action == "disable" {
                desired.insert("disabled".to_string(), Value::String("true".to_string()));
            } else if let Some(p) = params {
                desired = p.clone();
            }
            let matched = row_matches_params(&row, &desired);
            return Ok(WriteReconciliationResult {
                outcome: if matched {
                    "applied_despite_timeout"
                } else {
                    "not_applied"
                },
                menu_path: clean_menu.clone(),
                action: action.to_string(),
                observed_count: res.items.len(),
                matched_item: Some(row),
                safe_to_retry: !matched,
                summary: if matched {
                    format!("Reconciliation confirmed /{clean_menu} item '{id_str}' already reflects requested state; do NOT retry blindly.")
                } else {
                    format!("Reconciliation read /{clean_menu} item '{id_str}' and observed requested change was NOT applied yet.")
                },
            });
        }

        let res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: clean_menu.clone(),
                protocol,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;
        let row = res.items.first().cloned();
        let matched = match (&row, params) {
            (Some(r), Some(p)) => row_matches_params(r, p),
            _ => false,
        };
        Ok(WriteReconciliationResult {
            outcome: if matched {
                "applied_despite_timeout"
            } else {
                "not_applied"
            },
            menu_path: clean_menu.clone(),
            action: action.to_string(),
            observed_count: res.items.len(),
            matched_item: row,
            safe_to_retry: !matched,
            summary: if matched {
                format!("Reconciliation confirmed singleton /{clean_menu} reflects requested parameters.")
            } else {
                format!("Reconciliation could not confirm requested change on /{clean_menu}.")
            },
        })
    };

    match inner.await {
        Ok(r) => r,
        Err(e) => WriteReconciliationResult {
            outcome: "reconcile_failed",
            menu_path: clean_menu.clone(),
            action: action.to_string(),
            observed_count: 0,
            matched_item: None,
            safe_to_retry: false,
            summary: format!(
                "Post-timeout state reconciliation on /{clean_menu} failed ({e}); inspect router state manually before retrying."
            ),
        },
    }
}

pub async fn execute_crud_action(
    manager: &RouterManager,
    input: CrudActionInput,
) -> AppResult<CallToolResult> {
    let clean_menu = clean_menu_path(&input.menu_path);
    let profile = manager.registry.resolve(input.router_id.as_deref())?;
    let proto_str = manager.resolve_protocol(&profile, input.protocol)?;
    let proto_enum = RequestedProtocol::parse_opt(Some(proto_str));

    if input.action == "list" {
        let res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id),
                menu_path: clean_menu.clone(),
                proplist: input.proplist,
                rest_query: input.rest_query,
                api_queries: input.api_queries,
                filter_params: input.filter_params,
                order_by: input.order_by,
                extra_print_args: input.extra_print_args,
                protocol: proto_enum,
                ..Default::default()
            })
            .await?;
        return Ok(build_paginated_result(PaginatedInput {
            title: &input.title_prefix,
            router: &res.router_id,
            protocol: res.protocol,
            menu: &clean_menu,
            all_items: res.items,
            limit: input.limit,
            offset: input.offset,
            response_format: input.response_format,
            max_bytes: None,
        }));
    }

    let op_res: AppResult<CallToolResult> = async {
        let params = input.params.clone().unwrap_or_default();
        if input.action == "add" {
            let data = if proto_str == "rest" {
                let (_, client) =
                    manager.get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
                client.put(&clean_menu, params).await?
            } else {
                manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: format!("{clean_menu}/add"),
                        params: Some(params),
                        protocol: RequestedProtocol::Api,
                        ..Default::default()
                    })
                    .await?
                    .data
            };
            return Ok(build_single_result(
                &format!("{}: Added", input.title_prefix),
                &profile.id,
                proto_str,
                data,
                input.response_format,
                None,
            ));
        }

        if input.action == "set" {
            if input.singleton {
                let res = manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: format!("{clean_menu}/set"),
                        params: Some(params),
                        protocol: proto_enum,
                        ..Default::default()
                    })
                    .await?;
                return Ok(build_single_result(
                    &format!("{}: Updated", input.title_prefix),
                    &res.router_id,
                    res.protocol,
                    res.data,
                    input.response_format,
                    None,
                ));
            }
            let id = input
                .id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::msg(format!("'id' is required for action='set' on /{clean_menu}.")))?;
            let data = if proto_str == "rest" {
                let (_, client) =
                    manager.get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
                client
                    .patch(&build_url_path_with_id(&clean_menu, id)?, params)
                    .await?
            } else {
                let mut api_p = params;
                api_p.insert("numbers".to_string(), Value::String(id.to_string()));
                manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: format!("{clean_menu}/set"),
                        params: Some(api_p),
                        protocol: RequestedProtocol::Api,
                        ..Default::default()
                    })
                    .await?
                    .data
            };
            return Ok(build_single_result(
                &format!("{}: Updated ({id})", input.title_prefix),
                &profile.id,
                proto_str,
                data,
                input.response_format,
                None,
            ));
        }

        let id = input
            .id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::msg(format!(
                    "'id' is required for action='{}' on /{clean_menu}.",
                    input.action
                ))
            })?;

        if input.action == "remove" {
            let data = if proto_str == "rest" {
                let (_, client) =
                    manager.get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
                client
                    .delete(&build_url_path_with_id(&clean_menu, id)?)
                    .await?
            } else {
                let mut api_p = Map::new();
                api_p.insert("numbers".to_string(), Value::String(id.to_string()));
                manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: format!("{clean_menu}/remove"),
                        params: Some(api_p),
                        protocol: RequestedProtocol::Api,
                        ..Default::default()
                    })
                    .await?
                    .data
            };
            let final_data = if data.is_null() {
                serde_json::json!({ "removed": true, "id": id })
            } else {
                data
            };
            return Ok(build_single_result(
                &format!("{}: Removed ({id})", input.title_prefix),
                &profile.id,
                proto_str,
                final_data,
                input.response_format,
                None,
            ));
        }

        let mut cmd_p = Map::new();
        cmd_p.insert("numbers".to_string(), Value::String(id.to_string()));
        let res = manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: format!("{clean_menu}/{}", input.action),
                params: Some(cmd_p),
                protocol: proto_enum,
                ..Default::default()
            })
            .await?;
        let final_data = if res.data.is_null() {
            serde_json::json!({ "ok": true, "id": id, "action": input.action })
        } else {
            res.data
        };
        Ok(build_single_result(
            &format!("{}: {} ({id})", input.title_prefix, input.action.to_ascii_uppercase()),
            &res.router_id,
            res.protocol,
            final_data,
            input.response_format,
            None,
        ))
    }
    .await;

    match op_res {
        Ok(r) => Ok(r),
        Err(AppError::MikroTik(merr)) if merr.ambiguous_write_outcome => {
            let recon = reconcile_write_after_timeout(
                manager,
                &profile.id,
                &clean_menu,
                &input.action,
                input.id.as_deref(),
                input.params.as_ref(),
                proto_enum,
            )
            .await;
            let proto_tag = if proto_str == "rest" {
                MikroTikProtocol::Rest
            } else {
                MikroTikProtocol::Api
            };
            Err(MikroTikError::new(
                format!("{} | {}", merr.message, recon.summary),
                proto_tag,
            )
            .with_router(&profile.id)
            .with_timeout(merr.timed_out, true)
            .with_detail(format!(
                "reconciliation={}; safeToRetry={}",
                recon.outcome, recon.safe_to_retry
            ))
            .with_hint(if recon.safe_to_retry {
                "State check did not find the change on the router; verify connectivity and retry carefully."
            } else {
                "Do NOT automatically re-send this write without inspecting existing router state."
            })
            .into())
        }
        Err(other) => Err(other),
    }
}

// ============================================================================
// Shared RouterOS File Chunk Reader & Full Config Exporter
// ============================================================================

#[derive(Debug, Clone)]
pub struct FoundRouterFile {
    pub router_id: String,
    pub protocol: &'static str,
    pub resolved_name: String,
    pub meta: Option<RosMap>,
}

pub async fn find_router_file_meta(
    manager: &RouterManager,
    router_id: Option<&str>,
    file_name: &str,
    protocol: RequestedProtocol,
) -> AppResult<FoundRouterFile> {
    let mut filter = BTreeMap::new();
    filter.insert("name".to_string(), file_name.to_string());
    let mut res = manager
        .query_menu(QueryMenuOptions {
            router_id: router_id.map(ToString::to_string),
            menu_path: "file".to_string(),
            proplist: Some(".id,name,size,type".to_string()),
            filter_params: Some(filter),
            protocol,
            ..Default::default()
        })
        .await?;

    let mut resolved_name = file_name.to_string();
    if res.items.is_empty() && !file_name.contains('/') {
        let flash_name = format!("flash/{file_name}");
        let mut f2 = BTreeMap::new();
        f2.insert("name".to_string(), flash_name.clone());
        let flash_res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(res.router_id.clone()),
                menu_path: "file".to_string(),
                proplist: Some(".id,name,size,type".to_string()),
                filter_params: Some(f2),
                protocol: RequestedProtocol::parse_opt(Some(res.protocol)),
                ..Default::default()
            })
            .await?;
        if !flash_res.items.is_empty() {
            resolved_name = flash_name;
            res.items = flash_res.items;
        }
    }

    Ok(FoundRouterFile {
        router_id: res.router_id,
        protocol: res.protocol,
        resolved_name,
        meta: res.items.into_iter().next(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterFileChunk {
    pub router_id: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<usize>,
    pub offset: usize,
    pub bytes_read: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub data: String,
}

pub async fn read_router_file_chunk(
    manager: &RouterManager,
    router_id: Option<&str>,
    file_name: &str,
    offset: usize,
    chunk_size: usize,
    protocol: RequestedProtocol,
) -> AppResult<RouterFileChunk> {
    let found = find_router_file_meta(manager, router_id, file_name, protocol).await?;
    let Some(meta) = found.meta else {
        return Err(AppError::msg(format!(
            "File '{file_name}' not found on router '{}'.",
            found.router_id
        )));
    };

    let file_size = meta.u64_field("size").map(|s| s as usize);
    if let Some(sz) = file_size {
        if offset >= sz {
            return Ok(RouterFileChunk {
                router_id: found.router_id,
                protocol: found.protocol.to_string(),
                file_size: Some(sz),
                offset,
                bytes_read: 0,
                has_more: false,
                next_offset: None,
                data: String::new(),
            });
        }
    }

    let effective_chunk = match file_size {
        Some(sz) => chunk_size.min(sz.saturating_sub(offset).max(1)),
        None => chunk_size,
    };

    let mut params = Map::new();
    params.insert("file".to_string(), Value::String(found.resolved_name));
    params.insert(
        "chunk-size".to_string(),
        Value::String(effective_chunk.to_string()),
    );
    params.insert("offset".to_string(), Value::String(offset.to_string()));

    let res = manager
        .run_command(RunCommandOptions {
            router_id: Some(found.router_id.clone()),
            command_path: "file/read".to_string(),
            params: Some(params),
            protocol: RequestedProtocol::parse_opt(Some(found.protocol)),
            ..Default::default()
        })
        .await?;

    let chunk_text = match &res.data {
        Value::Array(arr) => arr
            .first()
            .and_then(Value::as_object)
            .map(|o| o.str_field("data").to_string())
            .unwrap_or_default(),
        Value::Object(obj) => obj.str_field("data").to_string(),
        _ => String::new(),
    };

    let bytes_read = chunk_text.len();
    let next_pos = offset + bytes_read;
    let has_more = match file_size {
        Some(sz) => next_pos < sz,
        None => bytes_read == effective_chunk,
    };

    Ok(RouterFileChunk {
        router_id: found.router_id,
        protocol: found.protocol.to_string(),
        file_size,
        offset,
        bytes_read,
        has_more,
        next_offset: has_more.then_some(next_pos),
        data: chunk_text,
    })
}

static EXPORT_MENU_ERROR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^#\s*error exporting\b.*$").expect("export menu err re"));

pub fn extract_export_menu_errors(rsc: &str) -> Vec<String> {
    EXPORT_MENU_ERROR_RE
        .find_iter(rsc)
        .map(|m| m.as_str().trim().to_string())
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct ExportRouterConfigOptions {
    pub router_id: Option<String>,
    pub menu_path: Option<String>,
    pub compact: Option<bool>,
    pub terse: bool,
    pub show_sensitive: bool,
    pub protocol: RequestedProtocol,
    pub max_total_bytes: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct ExportedRouterConfig {
    pub router_id: String,
    pub protocol: &'static str,
    pub rsc: String,
    pub truncated: bool,
    pub incomplete: bool,
    pub menu_errors: Vec<String>,
}

pub async fn export_full_router_config(
    manager: &RouterManager,
    opts: ExportRouterConfigOptions,
) -> AppResult<ExportedRouterConfig> {
    let profile = manager.registry.resolve(opts.router_id.as_deref())?;
    let proto_str = manager.resolve_protocol(&profile, opts.protocol)?;
    let proto_enum = RequestedProtocol::parse_opt(Some(proto_str));

    let mut rand_b = [0u8; 3];
    rand::thread_rng().fill_bytes(&mut rand_b);
    let temp_name = format!(
        "mcp-tmp-snap-{}-{}.rsc",
        jiff::Timestamp::now().as_millisecond(),
        hex::encode(rand_b)
    );

    let export_cmd = match opts.menu_path.as_deref().map(clean_menu_path) {
        Some(mp) if !mp.is_empty() => format!("{mp}/export"),
        _ => "export".to_string(),
    };
    let max_total = opts.max_total_bytes.unwrap_or(512 * 1024);

    let mut export_params = Map::new();
    export_params.insert("file".to_string(), Value::String(temp_name.clone()));
    if opts.compact != Some(false) {
        export_params.insert("compact".to_string(), Value::String(String::new()));
    }
    if opts.terse {
        export_params.insert("terse".to_string(), Value::String(String::new()));
    }
    if opts.show_sensitive {
        export_params.insert("show-sensitive".to_string(), Value::String(String::new()));
    }

    manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: export_cmd,
            params: Some(export_params),
            protocol: proto_enum,
            timeout_ms: Some(60_000),
            read_only: false,
        })
        .await?;

    let read_outcome: AppResult<ExportedRouterConfig> = async {
        let mut parts = Vec::new();
        let mut offset = 0_usize;
        let mut truncated = false;
        let mut expected_file_size: Option<usize> = None;
        let chunk_size = 24_576_usize;
        let max_chunks = 64.max((max_total / chunk_size) + 3);

        for guard in 0..max_chunks {
            let chunk = read_router_file_chunk(
                manager,
                Some(&profile.id),
                &temp_name,
                offset,
                chunk_size,
                proto_enum,
            )
            .await?;
            if let Some(sz) = chunk.file_size {
                expected_file_size = Some(sz);
            }
            if !chunk.data.is_empty() {
                parts.push(chunk.data);
            }
            let Some(next) = chunk.next_offset.filter(|_| chunk.has_more && chunk.bytes_read > 0) else {
                break;
            };
            offset = next;
            if offset >= max_total || guard == max_chunks - 1 {
                truncated = true;
                break;
            }
        }

        let rsc = parts.join("");
        if !truncated {
            if let Some(exp_sz) = expected_file_size {
                if rsc.len() < exp_sz {
                    truncated = true;
                }
            }
        }
        let menu_errors = extract_export_menu_errors(&rsc);
        let incomplete = truncated || !menu_errors.is_empty() || rsc.trim().is_empty();

        Ok(ExportedRouterConfig {
            router_id: profile.id.clone(),
            protocol: proto_str,
            rsc,
            truncated,
            incomplete,
            menu_errors,
        })
    }
    .await;

    // Best-effort cleanup of ephemeral .rsc file
    if let Ok(found) = find_router_file_meta(manager, Some(&profile.id), &temp_name, proto_enum).await
    {
        if let Some(id) = found.meta.as_ref().and_then(|m| m.opt_str(".id")) {
            let mut rm = Map::new();
            rm.insert("numbers".to_string(), Value::String(id.to_string()));
            let _ = manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id),
                    command_path: "file/remove".to_string(),
                    params: Some(rm),
                    protocol: proto_enum,
                    ..Default::default()
                })
                .await;
        }
    }

    read_outcome
}
