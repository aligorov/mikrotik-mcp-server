use crate::clients::RouterManager;
use crate::logging::{classify_tool_execution, is_power_action_invocation, McpAuditEntry};
use crate::rbac::{
    authorize_tool_for_role, classify_risky_mutation, is_non_admin_role,
};
use crate::ros_val::{now_iso, RosMap, RosMapExt};
use crate::server::elicitation::{
    ElicitationBroker, ElicitationOutcome, DEFAULT_ELICITATION_TIMEOUT,
};
use crate::server::{prompts, resources, schema_validator};
use crate::telemetry::{generate_span_id, now_unix_nanos, CompletedSpan, OtlpAttrValue, TraceContext};
use crate::tools::helpers::{
    tool_error_result, CallToolResult, ProgressReporter, ToolExecContext,
};
use crate::{server_version, SERVER_NAME};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tokio::sync::mpsc;

static READONLY_SECRET_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:password|secret|private[-_]?key|pre[-_]?shared[-_]?key|wpa2?[-_]pre[-_]shared[-_]key|passphrase|export[-_]passphrase|eab[-_]hmac[-_]key|auth[-_]?key|tcp[-_]md5[-_]key|authentication[-_]password|encryption[-_]password|key[-_]passphrase|(?:trap[-_])?community|ipsec[-_]secret|pin|webhook[-_]?(?:secret|url)|api[-_]?key|token|psk|client[-_]?secret|radius[-_]?secret|ssh[-_]?key|contents|source|on[-_]event)$")
        .expect("readonly secret re")
});

static FENCED_JSON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(```json\s*\n)(.*?)(\n```)").expect("fenced json re")
});

static MD_LINE_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(\s*-\s+\*\*([^*]+)\*\*:\s*`)([^`]+)(`)$").expect("md line kv re")
});

fn is_readonly_secret_key(key: &str, scrub_name_field: bool) -> bool {
    let trimmed = key.trim();
    READONLY_SECRET_FIELD_RE.is_match(trimmed)
        || trimmed.to_ascii_lowercase().ends_with("-script")
        || trimmed.eq_ignore_ascii_case("per_router_scripts")
        || (scrub_name_field && trimmed.eq_ignore_ascii_case("name"))
}

fn scrub_readonly_value(node: &Value, depth: usize, scrub_name_field: bool) -> Value {
    if depth > 12 {
        return Value::String("[REDACTED]".into());
    }
    match node {
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| scrub_readonly_value(item, depth + 1, scrub_name_field))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if !v.is_null() && v.as_str() != Some("") && is_readonly_secret_key(k, scrub_name_field) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                    continue;
                }
                out.insert(
                    k.clone(),
                    scrub_readonly_value(v, depth + 1, scrub_name_field),
                );
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn redact_readonly_tool_result(
    mut result: CallToolResult,
    scrub_name_field: bool,
) -> CallToolResult {
    if result.is_error == Some(true) {
        return result;
    }
    for block in &mut result.content {
        if block.block_type != "text" {
            continue;
        }
        let trimmed = block.text.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(parsed) = serde_json::from_str::<Value>(&block.text) {
                let scrubbed = scrub_readonly_value(&parsed, 0, scrub_name_field);
                if let Ok(pretty) = serde_json::to_string_pretty(&scrubbed) {
                    block.text = pretty;
                    continue;
                }
            }
        }
        block.text = FENCED_JSON_RE
            .replace_all(&block.text, |caps: &regex::Captures| {
                if let Ok(parsed) = serde_json::from_str::<Value>(&caps[2]) {
                    let scrubbed = scrub_readonly_value(&parsed, 0, scrub_name_field);
                    if let Ok(pretty) = serde_json::to_string_pretty(&scrubbed) {
                        return format!("{}{}{}", &caps[1], pretty, &caps[3]);
                    }
                }
                caps[0].to_string()
            })
            .into_owned();
        block.text = MD_LINE_KV_RE
            .replace_all(&block.text, |caps: &regex::Captures| {
                let key = &caps[2];
                if is_readonly_secret_key(key, scrub_name_field) {
                    format!("{}[REDACTED]{}", &caps[1], &caps[4])
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
    }
    if let Some(sc) = result.structured_content.take() {
        if let Value::Object(scrubbed_map) =
            scrub_readonly_value(&Value::Object(sc), 0, scrub_name_field)
        {
            result.structured_content = Some(scrubbed_map);
        }
    }
    result
}

fn check_readonly_snapshot_guard(
    manager: &RouterManager,
    resolved_router: Option<&str>,
    args: &RosMap,
) -> Option<String> {
    let action = args.opt_str("action").unwrap_or("list");
    if action != "read" && action != "diff" {
        return None;
    }
    if args.bool_field("show_sensitive") {
        return Some("Access denied: 'show_sensitive=true' requires admin scope.".to_string());
    }
    let Some(router_id) = resolved_router.filter(|r| manager.registry.has(r)) else {
        return Some(
            "Access denied: unable to verify snapshot sensitivity for readonly scope.".to_string(),
        );
    };
    let mut ids_to_check = Vec::new();
    if action == "read" {
        ids_to_check.push(args.opt_str("snapshot_id").unwrap_or("latest"));
    } else {
        ids_to_check.push(args.opt_str("from_snapshot").unwrap_or("latest"));
        if let Some(to_snap) = args.opt_str("to_snapshot").filter(|s| *s != "live") {
            ids_to_check.push(to_snap);
        }
    }
    for snap_id in ids_to_check {
        if let Ok(meta) = manager.snapshot_store.resolve_snapshot_id(router_id, snap_id) {
            if meta.show_sensitive {
                return Some(format!(
                    "Access denied: snapshot '{}' contains sensitive secrets (showSensitive=true) and requires admin scope.",
                    meta.id
                ));
            }
        }
    }
    None
}

pub fn build_server_instructions(manager: &RouterManager, access_mode: &str) -> String {
    let ver = server_version();
    let mode_banner = match access_mode {
        "readonly" => " [READ-ONLY SESSION: only inspection, audits, topology, and non-mutating diagnostics are allowed]",
        "firewall-admin" => " [SCOPED ROLE: firewall-admin — fleet read visibility + firewall/IDS/incident/snapshot mutations]",
        "vpn-operator" => " [SCOPED ROLE: vpn-operator — fleet read visibility + WireGuard/PPP/IPsec/ZeroTier/snapshot mutations]",
        "operator" => " [SCOPED ROLE: operator — network/firewall/VPN operations enabled; gateway policy, router credentials, users/AAA, and PKI restricted]",
        _ => "",
    };
    let profiles = manager.registry.list();
    if profiles.is_empty() {
        return [
            format!("MikroTik RouterOS 7.24+ MCP Gateway v{ver} is connected, but 0 routers are configured.{mode_banner}"),
            "Proactively offer the user these connection options:".to_string(),
            "1. Connect right now in chat: ask for router host/IP, username, password, and whether SSL (www-ssl 443 / api-ssl 8729) or plaintext (www 80 / api 8728) is enabled, then register via `mikrotik_manage_router_profile`.".to_string(),
            "2. Single or multi-router via MCP config `env`: set MIKROTIK_HOST (e.g. `core=auto[ha],branch=10.10.20.1[branch]`), MIKROTIK_USERNAME, MIKROTIK_PASSWORD.".to_string(),
            "3. Multi-router inventory via YAML: pass `--config /path/to/routers.yaml`.".to_string(),
            "Call `mikrotik_list_routers` anytime to show full setup instructions and RouterOS commands.".to_string(),
        ]
        .join("\n");
    }

    let default_id = manager.registry.get_default_router_id();
    let router_ids = profiles
        .iter()
        .map(|p| p.id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let def_note = match default_id {
        Some(d) => format!("; default: {d}"),
        None => "; no default — pass explicit 'router' parameter".to_string(),
    };
    let second_line = if profiles.len() >= 2 {
        "Multi-router fleet active: use `mikrotik_security_audit`, `mikrotik_topology_map`, `mikrotik_fleet_overview`, `mikrotik_fleet_diff`, `mikrotik_fleet_updates`, `mikrotik_config_snapshots`, `mikrotik_fleet_incidents`, and `mikrotik_fleet_execute` (with canary/templates/pre-snapshots/safe_mode)."
    } else {
        "Use `mikrotik_security_audit`, `mikrotik_router_snapshot`, `mikrotik_config_snapshots`, and `mikrotik_discover_routers` before making changes, and validate scripts via `mikrotik_validate_script`."
    };
    format!(
        "MikroTik RouterOS 7.24+ MCP Gateway v{ver} ({} router(s): {router_ids}{def_note}).{mode_banner}\n{second_line}",
        profiles.len()
    )
}

#[derive(Clone, Default)]
pub struct McpSessionContext {
    pub access_mode: String,
    pub deny_power_actions: bool,
    pub notify_tx: Option<mpsc::UnboundedSender<Value>>,
    pub elicitation: Option<Arc<ElicitationBroker>>,
    pub trace_parent: Option<TraceContext>,
}

#[allow(clippy::too_many_arguments)]
fn emit_tool_trace_span(
    manager: &RouterManager,
    session: &McpSessionContext,
    span_name: &str,
    tool_name: &str,
    action: &str,
    router_id: Option<&str>,
    role: &str,
    mutating: bool,
    is_error: bool,
    err_msg: Option<&str>,
    start_ns: u64,
    duration_ms: u64,
) {
    if !manager.is_otlp_enabled() {
        return;
    }
    let trace_ctx = session
        .trace_parent
        .clone()
        .unwrap_or_else(TraceContext::new_root);
    if !trace_ctx.sampled {
        return;
    }
    let mut attributes = vec![
        (
            "mcp.tool.name".to_string(),
            OtlpAttrValue::Str(tool_name.to_string()),
        ),
        (
            "mcp.tool.action".to_string(),
            OtlpAttrValue::Str(action.to_string()),
        ),
        (
            "mcp.access.role".to_string(),
            OtlpAttrValue::Str(role.to_string()),
        ),
        ("mcp.mutating".to_string(), OtlpAttrValue::Bool(mutating)),
        (
            "mcp.status".to_string(),
            OtlpAttrValue::Str(if is_error { "error" } else { "ok" }.to_string()),
        ),
        (
            "mcp.duration_ms".to_string(),
            OtlpAttrValue::Int(duration_ms as i64),
        ),
    ];
    if let Some(rid) = router_id {
        attributes.push((
            "mcp.router.id".to_string(),
            OtlpAttrValue::Str(rid.to_string()),
        ));
    }
    manager.record_trace_span(CompletedSpan {
        trace_id: trace_ctx.trace_id,
        span_id: generate_span_id(),
        parent_span_id: trace_ctx.parent_span_id,
        name: span_name.to_string(),
        start_unix_ns: start_ns,
        end_unix_ns: now_unix_nanos().max(start_ns),
        is_error,
        status_message: err_msg.map(ToString::to_string),
        attributes,
    });
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

const MAX_JSONRPC_BATCH: usize = 32;
const MAX_BATCH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub async fn handle_jsonrpc_payload(
    manager: &Arc<RouterManager>,
    session: &McpSessionContext,
    payload: Value,
) -> Option<Value> {
    if let Value::Array(batch) = payload {
        if batch.is_empty() {
            return Some(jsonrpc_err(Value::Null, -32600, "Invalid Request: empty batch"));
        }
        if batch.len() > MAX_JSONRPC_BATCH {
            return Some(jsonrpc_err(
                Value::Null,
                -32600,
                format!("Invalid Request: batch exceeds maximum of {MAX_JSONRPC_BATCH} items"),
            ));
        }
        let mut replies = Vec::with_capacity(batch.len());
        let mut total_bytes: usize = 2;
        for item in batch {
            if let Some(resp) = handle_single_jsonrpc(manager, session, item).await {
                let sz = serde_json::to_vec(&resp).map(|v| v.len()).unwrap_or(0);
                total_bytes = total_bytes.saturating_add(sz + 1);
                if total_bytes > MAX_BATCH_RESPONSE_BYTES {
                    return Some(jsonrpc_err(
                        Value::Null,
                        -32000,
                        "Response size limit exceeded for JSON-RPC batch",
                    ));
                }
                replies.push(resp);
            }
        }
        if replies.is_empty() {
            None
        } else {
            Some(Value::Array(replies))
        }
    } else {
        handle_single_jsonrpc(manager, session, payload).await
    }
}

pub fn is_initialize_request_payload(payload: &Value) -> bool {
    match payload {
        Value::Object(m) => {
            m.get("method").and_then(Value::as_str) == Some("initialize")
                && m.get("id").is_some_and(|id| !id.is_null())
        }
        Value::Array(arr) => arr.iter().any(|item| {
            item.as_object()
                .and_then(|m| m.get("method"))
                .and_then(Value::as_str)
                == Some("initialize")
        }),
        _ => false,
    }
}

async fn handle_single_jsonrpc(
    manager: &Arc<RouterManager>,
    session: &McpSessionContext,
    msg: Value,
) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_err(Value::Null, -32600, "Invalid JSON-RPC message"));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return has_id.then(|| jsonrpc_err(id, -32600, "Missing 'method' in JSON-RPC request"));
    };

    // JSON-RPC notifications (no id) never produce a response
    if !has_id {
        return None;
    }

    let params = obj.get("params");

    match method {
        "initialize" => {
            if let Some(ref eb) = session.elicitation {
                eb.record_initialize_capabilities(params);
            }
            let client_ver = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            let negotiated = match client_ver {
                "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => client_ver,
                _ => "2025-03-26",
            };
            let eff_mode = manager.get_effective_access_mode(&session.access_mode);
            Some(jsonrpc_ok(
                id,
                serde_json::json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "logging": {},
                        "prompts": { "listChanged": true },
                        "resources": { "listChanged": true },
                        "tools": { "listChanged": true },
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": server_version(),
                    },
                    "instructions": build_server_instructions(manager, eff_mode),
                }),
            ))
        }
        "ping" | "logging/setLevel" => Some(jsonrpc_ok(id, serde_json::json!({}))),
        "tools/list" => Some(jsonrpc_ok(
            id,
            serde_json::json!({
                "tools": schema_validator::MANIFEST.manifest.tools,
            }),
        )),
        "tools/call" => {
            let Some(tool_name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, -32602, "Missing 'name' in tools/call params"));
            };
            if !schema_validator::MANIFEST.tool_schemas.contains_key(tool_name) {
                return Some(jsonrpc_err(
                    id,
                    -32602,
                    format!("Tool {tool_name} not found"),
                ));
            }
            let raw_args_val = params.and_then(|p| p.get("arguments"));
            let meta = params.and_then(|p| p.get("_meta"));
            let progress_token = meta.and_then(|m| m.get("progressToken")).cloned();
            let meta_trace = meta
                .and_then(|m| m.get("traceparent").or_else(|| m.get("traceParent")))
                .and_then(Value::as_str)
                .and_then(TraceContext::parse_traceparent);
            let overridden_session;
            let sess_ref = if meta_trace.is_some() {
                overridden_session = McpSessionContext {
                    trace_parent: meta_trace,
                    ..session.clone()
                };
                &overridden_session
            } else {
                session
            };
            let result = execute_audited_tool_call(
                manager,
                sess_ref,
                tool_name,
                raw_args_val,
                progress_token,
            )
            .await;
            Some(jsonrpc_ok(
                id,
                serde_json::to_value(result).unwrap_or_else(|_| serde_json::json!({})),
            ))
        }
        "resources/list" => Some(jsonrpc_ok(id, resources::list_resources(manager))),
        "resources/templates/list" => Some(jsonrpc_ok(id, resources::list_resource_templates())),
        "resources/read" => {
            let Some(uri) = params.and_then(|p| p.get("uri")).and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, -32602, "Missing 'uri' in resources/read"));
            };
            let start_ns = now_unix_nanos();
            let started = Instant::now();
            let eff_role = manager.get_effective_access_mode(&session.access_mode);
            match resources::read_resource(manager, uri).await {
                Ok(res) => {
                    let dur = started.elapsed().as_millis() as u64;
                    manager.audit_logger.record(McpAuditEntry {
                        ts: now_iso(),
                        router: None,
                        protocol: Some(session.access_mode.clone()),
                        tool: "resources/read".to_string(),
                        action: "resources:read".to_string(),
                        target: Some(uri.to_string()),
                        mutating: false,
                        status: "ok".to_string(),
                        duration_ms: dur,
                        args: None,
                        error: None,
                    }).await;
                    emit_tool_trace_span(
                        manager,
                        session,
                        "resources/read",
                        "resources/read",
                        "resources:read",
                        None,
                        eff_role,
                        false,
                        false,
                        None,
                        start_ns,
                        dur,
                    );
                    Some(jsonrpc_ok(id, res))
                }
                Err(err) => {
                    let dur = started.elapsed().as_millis() as u64;
                    let formatted = err.format_for_mcp();
                    manager.audit_logger.record(McpAuditEntry {
                        ts: now_iso(),
                        router: None,
                        protocol: Some(session.access_mode.clone()),
                        tool: "resources/read".to_string(),
                        action: "resources:read".to_string(),
                        target: Some(uri.to_string()),
                        mutating: false,
                        status: "error".to_string(),
                        duration_ms: dur,
                        args: None,
                        error: Some(formatted.clone()),
                    }).await;
                    emit_tool_trace_span(
                        manager,
                        session,
                        "resources/read",
                        "resources/read",
                        "resources:read",
                        None,
                        eff_role,
                        false,
                        true,
                        Some(&formatted),
                        start_ns,
                        dur,
                    );
                    Some(jsonrpc_err(id, -32602, formatted))
                }
            }
        }
        "prompts/list" => Some(jsonrpc_ok(id, prompts::list_prompts())),
        "prompts/get" => {
            let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, -32602, "Missing 'name' in prompts/get"));
            };
            let args_map = params
                .and_then(|p| p.get("arguments"))
                .and_then(Value::as_object);
            match prompts::get_prompt(name, args_map) {
                Ok(res) => Some(jsonrpc_ok(id, res)),
                Err(err) => Some(jsonrpc_err(id, -32602, err.format_for_mcp())),
            }
        }
        other => Some(jsonrpc_err(id, -32601, format!("Method not found: {other}"))),
    }
}

pub async fn execute_audited_tool_call(
    manager: &Arc<RouterManager>,
    session: &McpSessionContext,
    tool_name: &str,
    raw_args_val: Option<&Value>,
    progress_token: Option<Value>,
) -> CallToolResult {
    let start_ns = now_unix_nanos();
    let started = Instant::now();
    let span_name = format!("tools/call {tool_name}");

    let validated_args = match schema_validator::prepare_and_validate_tool_args(tool_name, raw_args_val)
    {
        Ok(a) => a,
        Err(val_err) => {
            let msg = format!("Input validation error: {val_err}");
            let raw_map = raw_args_val.and_then(Value::as_object).cloned();
            let dur = started.elapsed().as_millis() as u64;
            manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: None,
                protocol: None,
                tool: tool_name.to_string(),
                action: "validation_error".to_string(),
                target: None,
                mutating: false,
                status: "error".to_string(),
                duration_ms: dur,
                args: raw_map,
                error: Some(msg.clone()),
            }).await;
            emit_tool_trace_span(
                manager,
                session,
                &span_name,
                tool_name,
                "validation_error",
                None,
                manager.get_effective_access_mode(&session.access_mode),
                false,
                true,
                Some(&msg),
                start_ns,
                dur,
            );
            return tool_error_result(msg);
        }
    };

    let cls = classify_tool_execution(tool_name, Some(&validated_args));
    let resolved_router = cls
        .router_id
        .clone()
        .or_else(|| (!cls.multi_router).then(|| manager.registry.get_default_router_id()).flatten());

    let eff_access = manager.get_effective_access_mode(&session.access_mode);
    let rbac_deny = authorize_tool_for_role(
        eff_access,
        tool_name,
        &validated_args,
        cls.mutating,
        &cls.action,
    )
    .err()
    .or_else(|| {
        (is_non_admin_role(eff_access) && tool_name == "mikrotik_config_snapshots")
            .then(|| {
                check_readonly_snapshot_guard(manager, resolved_router.as_deref(), &validated_args)
            })
            .flatten()
    });

    if let Some(deny_msg) = rbac_deny {
        let dur = started.elapsed().as_millis() as u64;
        manager.audit_logger.record(McpAuditEntry {
            ts: now_iso(),
            router: resolved_router.clone(),
            protocol: validated_args.opt_string("protocol"),
            tool: tool_name.to_string(),
            action: cls.action.clone(),
            target: cls.target,
            mutating: cls.mutating,
            status: "error".to_string(),
            duration_ms: dur,
            args: Some(validated_args),
            error: Some(deny_msg.clone()),
        }).await;
        emit_tool_trace_span(
            manager,
            session,
            &span_name,
            tool_name,
            &cls.action,
            resolved_router.as_deref(),
            eff_access,
            cls.mutating,
            true,
            Some(&deny_msg),
            start_ns,
            dur,
        );
        return tool_error_result(deny_msg);
    }

    let eff_deny_power = manager.get_effective_deny_power_actions(session.deny_power_actions);
    if eff_deny_power && is_power_action_invocation(tool_name, Some(&validated_args)) {
        let deny_msg = "Access denied: denyPowerActions blocks power commands, arbitrary scripts, and executable hooks.".to_string();
        let dur = started.elapsed().as_millis() as u64;
        manager.audit_logger.record(McpAuditEntry {
            ts: now_iso(),
            router: resolved_router.clone(),
            protocol: validated_args.opt_string("protocol"),
            tool: tool_name.to_string(),
            action: cls.action.clone(),
            target: cls.target,
            mutating: true,
            status: "error".to_string(),
            duration_ms: dur,
            args: Some(validated_args),
            error: Some(deny_msg.clone()),
        }).await;
        emit_tool_trace_span(
            manager,
            session,
            &span_name,
            tool_name,
            &cls.action,
            resolved_router.as_deref(),
            eff_access,
            true,
            true,
            Some(&deny_msg),
            start_ns,
            dur,
        );
        return tool_error_result(deny_msg);
    }

    let (elicit_enabled, require_elicit) = manager.elicitation_policy();
    if elicit_enabled {
        if let Some(prompt) = classify_risky_mutation(
            tool_name,
            &validated_args,
            cls.mutating,
            resolved_router.as_deref(),
        ) {
            let outcome = match session.elicitation.as_deref() {
                Some(broker) => {
                    broker
                        .request_confirmation(
                            session.notify_tx.as_ref(),
                            &prompt,
                            DEFAULT_ELICITATION_TIMEOUT,
                        )
                        .await
                }
                None => ElicitationOutcome::Unavailable,
            };
            let deny_opt = match outcome {
                ElicitationOutcome::Approved => None,
                ElicitationOutcome::Declined(reason) => Some(reason),
                ElicitationOutcome::Unavailable if require_elicit => Some(format!(
                    "Operation blocked: requireElicitationForRisky is enabled, and this MCP client/transport does not support interactive MCP Elicitation for '{}'.",
                    prompt.summary
                )),
                ElicitationOutcome::Unavailable => None,
            };
            if let Some(deny_msg) = deny_opt {
                let dur = started.elapsed().as_millis() as u64;
                manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: resolved_router.clone(),
                    protocol: validated_args.opt_string("protocol"),
                    tool: tool_name.to_string(),
                    action: cls.action.clone(),
                    target: cls.target,
                    mutating: true,
                    status: "error".to_string(),
                    duration_ms: dur,
                    args: Some(validated_args),
                    error: Some(deny_msg.clone()),
                }).await;
                emit_tool_trace_span(
                    manager,
                    session,
                    &span_name,
                    tool_name,
                    &cls.action,
                    resolved_router.as_deref(),
                    eff_access,
                    true,
                    true,
                    Some(&deny_msg),
                    start_ns,
                    dur,
                );
                return tool_error_result(deny_msg);
            }
        }
    }

    let should_lock = cls.mutating
        && !cls.multi_router
        && !cls.skip_router_lock
        && resolved_router
            .as_deref()
            .is_some_and(|r| manager.registry.has(r));

    let run_inner = || async {
        // Re-verify effective access mode in case global readOnlyMode flipped while awaiting confirmation or router lock.
        let eff_access_inner = manager.get_effective_access_mode(&session.access_mode);
        if let Err(deny_msg) = authorize_tool_for_role(
            eff_access_inner,
            tool_name,
            &validated_args,
            cls.mutating,
            &cls.action,
        ) {
            let dur = started.elapsed().as_millis() as u64;
            manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: resolved_router.clone(),
                protocol: validated_args.opt_string("protocol"),
                tool: tool_name.to_string(),
                action: cls.action.clone(),
                target: cls.target.clone(),
                mutating: cls.mutating,
                status: "error".to_string(),
                duration_ms: dur,
                args: Some(validated_args.clone()),
                error: Some(deny_msg.clone()),
            }).await;
            emit_tool_trace_span(
                manager,
                session,
                &span_name,
                tool_name,
                &cls.action,
                resolved_router.as_deref(),
                eff_access_inner,
                cls.mutating,
                true,
                Some(&deny_msg),
                start_ns,
                dur,
            );
            return tool_error_result(deny_msg);
        }

        if eff_access_inner != "readonly" && !cls.skip_router_provisioning {
            if let Some(ref rid) = resolved_router {
                if manager.registry.has(rid) {
                    if cls.mutating {
                        manager
                            .audit_logger
                            .ensure_router_audit_logging(manager, Some(rid))
                            .await;
                    } else {
                        let mgr_bg = Arc::clone(manager);
                        let rid_bg = rid.clone();
                        tokio::spawn(async move {
                            mgr_bg
                                .audit_logger
                                .ensure_router_audit_logging(&mgr_bg, Some(&rid_bg))
                                .await;
                        });
                    }
                }
            }
        }

        let ctx = ToolExecContext {
            manager: Arc::clone(manager),
            access_mode: eff_access_inner.to_string(),
            deny_power_actions: eff_deny_power,
            progress: ProgressReporter::new(progress_token, session.notify_tx.clone()),
        };

        let raw_result = crate::tools::dispatch_tool(tool_name, &validated_args, &ctx).await;

        let eff_now = manager.get_effective_access_mode(&session.access_mode);
        let non_admin_now = is_non_admin_role(eff_now);
        let scrub_name = (tool_name == "mikrotik_manage_telemetry_export"
            && validated_args.str_field("target") == "snmp_community")
            || ["path", "command", "menu_path"].iter().any(|key| {
                crate::clients::binary_protocol::normalize_api_command(validated_args.str_field(key))
                    .to_ascii_lowercase().contains("/snmp/community")
            });
        let final_result = if non_admin_now && tool_name == "mikrotik_fleet_diff" && validated_args.bool_field("generate_sync_script") {
            tool_error_result("Access denied: read-only or non-admin sessions cannot export fleet sync scripts.")
        } else if non_admin_now {
            redact_readonly_tool_result(raw_result, scrub_name)
        } else {
            raw_result
        };

        let (status, error_text) = if final_result.is_error == Some(true) {
            let err_t = final_result
                .content
                .first()
                .map(|c| c.text.clone())
                .unwrap_or_else(|| "Tool returned error".to_string());
            ("error", Some(err_t))
        } else {
            ("ok", None)
        };

        let dur = started.elapsed().as_millis() as u64;
        let audit_entry = manager.audit_logger.record(McpAuditEntry {
            ts: now_iso(),
            router: resolved_router.clone(),
            protocol: validated_args.opt_string("protocol"),
            tool: tool_name.to_string(),
            action: cls.action.clone(),
            target: cls.target.clone(),
            mutating: cls.mutating,
            status: status.to_string(),
            duration_ms: dur,
            args: Some(validated_args.clone()),
            error: error_text.clone(),
        }).await;
        emit_tool_trace_span(
            manager,
            session,
            &span_name,
            tool_name,
            &cls.action,
            resolved_router.as_deref(),
            eff_now,
            cls.mutating,
            status == "error",
            error_text.as_deref(),
            start_ns,
            dur,
        );

        if tool_name == "mikrotik_manage_router_profile"
            && status == "ok"
            && (cls.action == "add" || cls.action == "update")
        {
            if let Some(ref rid) = resolved_router {
                if manager.registry.has(rid) {
                    let mgr_bg = Arc::clone(manager);
                    let rid_bg = rid.clone();
                    tokio::spawn(async move {
                        mgr_bg
                            .audit_logger
                            .ensure_router_audit_logging(&mgr_bg, Some(&rid_bg))
                            .await;
                    });
                }
            }
        }

        if cls.mutating && !cls.skip_router_marker {
            if let Some(ref rid) = resolved_router {
                if manager.registry.has(rid) {
                    manager
                        .audit_logger
                        .emit_router_marker(
                            manager,
                            crate::logging::RouterLogMarker {
                                router_id: Some(rid),
                                tool: &audit_entry.tool,
                                action: &audit_entry.action,
                                target: audit_entry.target.as_deref(),
                                status,
                                error: audit_entry.error.as_deref(),
                            },
                        )
                        .await;
                }
            }
        }

        final_result
    };

    if should_lock {
        let lock_id = resolved_router.clone().unwrap();
        manager.with_router_lock(&lock_id, run_inner).await
    } else {
        run_inner().await
    }
}
