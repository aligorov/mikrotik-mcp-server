use crate::clients::binary_client::ApiCommandOptions;
use crate::clients::rest_client::RestRequestOptions;
use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager, RunCommandOptions};
use crate::errors::{AppError, AppResult, MikroTikError, MikroTikProtocol};
use crate::ros_val::{val_to_str, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, build_url_path_with_id, clean_menu_path,
    extract_export_menu_errors, find_router_file_meta, read_router_file_chunk,
    resolve_limit_offset, resolve_proplist_param, resolve_protocol_param, resolve_router_param,
    run_tool_safely, tool_error_result, tool_text_result, CallToolResult, PaginatedInput,
    ResponseFormat, ToolExecContext, MAX_RESPONSE_BYTES,
};
use crate::tools::script_validator::{estimate_safe_mode_changes, SafeModeChangeEstimate};
use rand::RngCore;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::LazyLock;

static SAFE_PING_TARGET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._:-]+$").expect("ping target re"));
static TIMEOUT_OR_TRANSPORT_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)timeout|timed out|ETIMEDOUT|ECONNABORTED|ECONNRESET|EPIPE|socket hang up|RestTimeout")
        .expect("timeout err re")
});
static INLINE_SYNTAX_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:syntax error \(|expected end of command)")
        .expect("inline syntax err re")
});
static API_SAFE_MODE_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:syntax error \(|expected end of command|Execution failed in safe-mode session|Script Error:)")
        .expect("api safe mode err re")
});
static REST_UNROLLED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)Execution failed and safe-mode was unrolled").expect("rest unrolled re"));
static REST_PRE_RELEASE_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:syntax error \(|expected end of command|Script Error:)").expect("rest pre-release err re")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeModeCommitStatus {
    Committed,
    RolledBack,
    Unknown,
    NotApplicable,
}

impl SafeModeCommitStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SafeModeWrapOptions {
    pub verify_after: bool,
    pub verify_ping: Option<String>,
    pub defer_release: bool,
}

fn build_inline_verification_lines(opts: &SafeModeWrapOptions) -> AppResult<Vec<String>> {
    let mut lines = Vec::new();
    if opts.verify_after {
        lines.push(":local _mcpVerifyId [/system/identity/get name]".to_string());
    }
    if let Some(raw_target) = &opts.verify_ping {
        let target = raw_target.trim();
        if !SAFE_PING_TARGET_RE.is_match(target) {
            return Err(AppError::msg(format!(
                "Invalid verify_ping target '{raw_target}'."
            )));
        }
        lines.push(format!(
            ":if ([/ping address=\"{target}\" count=2] = 0) do={{ :error (\"Post-flight verify_ping to '{target}' failed (0 replies)\") }}"
        ));
    }
    Ok(lines)
}

pub fn wrap_script_with_safe_mode(script: &str, opts: &SafeModeWrapOptions) -> AppResult<String> {
    let verify_lines = build_inline_verification_lines(opts)?;
    let mut body_lines = vec![script.to_string()];
    body_lines.extend(verify_lines);
    if !opts.defer_release {
        Ok(format!(
            ":onerror safeErr in={{\n  /safe-mode/take on-error=unroll\n  {}\n  /safe-mode/release\n}} do={{\n  /safe-mode/unroll\n  :error (\"Execution failed and safe-mode was unrolled: \" . $safeErr)\n}}",
            body_lines.join("\n  ")
        ))
    } else {
        Ok(format!(
            ":onerror safeErr in={{\n  {script}\n}} do={{\n  :error (\"Execution failed in safe-mode session: \" . $safeErr)\n}}"
        ))
    }
}

#[derive(Debug, Clone)]
pub struct ManagedSafeModeOptions {
    pub router_id: Option<String>,
    pub script: String,
    pub safe_mode: bool,
    pub as_string: Option<bool>,
    pub output_file: Option<String>,
    pub verify_after: bool,
    pub verify_ping: Option<String>,
    pub protocol: RequestedProtocol,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ManagedSafeModeExecutionResult {
    pub router: String,
    pub protocol: &'static str,
    pub ok: bool,
    pub commit_status: SafeModeCommitStatus,
    pub output: Option<Value>,
    pub verification: Option<RosMap>,
    pub safe_mode_estimate: SafeModeChangeEstimate,
    pub error: Option<String>,
}

async fn run_direct_verification(
    manager: &RouterManager,
    router_id: &str,
    proto: RequestedProtocol,
    verify_after: bool,
    verify_ping: Option<&str>,
) -> AppResult<Option<RosMap>> {
    if !verify_after && verify_ping.is_none() {
        return Ok(None);
    }
    let mut verification = Map::new();
    if verify_after {
        let id_res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "system/identity".to_string(),
                proplist: Some("name".to_string()),
                protocol: proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;
        verification.insert("reachable".to_string(), Value::Bool(true));
        if let Some(name) = id_res.items.first().and_then(|m| m.opt_string("name")) {
            verification.insert("identity".to_string(), Value::String(name));
        }
    }
    if let Some(target) = verify_ping {
        let mut p = Map::new();
        p.insert("address".to_string(), Value::String(target.to_string()));
        p.insert("count".to_string(), Value::Number(2.into()));
        let ping_res = manager
            .run_command(RunCommandOptions {
                router_id: Some(router_id.to_string()),
                command_path: "ping".to_string(),
                params: Some(p),
                protocol: proto,
                timeout_ms: Some(15_000),
                ..Default::default()
            })
            .await?;
        let rows: Vec<&RosMap> = match &ping_res.data {
            Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
            Value::Object(obj) => vec![obj],
            _ => Vec::new(),
        };
        let received = rows.iter().any(|r| {
            r.f64_field("received").unwrap_or(0.0) > 0.0
                || (r.contains_key("time") && r.str_field("status") != "timeout")
        });
        verification.insert("ping_target".to_string(), Value::String(target.to_string()));
        verification.insert("ping_ok".to_string(), Value::Bool(received));
        if !received {
            return Err(AppError::msg(format!(
                "Post-flight verify_ping to '{target}' failed (0 replies) on '{router_id}'."
            )));
        }
    }
    Ok(Some(verification))
}

fn extract_ret_text(val: &Value) -> String {
    val.as_object()
        .and_then(|o| o.opt_string("ret"))
        .unwrap_or_default()
}

pub async fn execute_script_with_managed_safe_mode(
    manager: &RouterManager,
    opts: ManagedSafeModeOptions,
) -> AppResult<ManagedSafeModeExecutionResult> {
    let profile = manager.registry.resolve(opts.router_id.as_deref())?;
    let proto_str = if opts.protocol == RequestedProtocol::Auto
        && opts.safe_mode
        && profile.api.enabled
        && (opts.verify_after || opts.verify_ping.is_some())
    {
        "api"
    } else {
        manager.resolve_protocol(&profile, opts.protocol)?
    };
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let safe_mode_estimate = estimate_safe_mode_changes(&opts.script);
    let as_string = opts.as_string.unwrap_or(true);
    let timeout_ms = opts.timeout_ms.unwrap_or(65_000);

    if let Some(ref f) = opts.output_file {
        let clean_file = f.trim();
        if clean_file.contains("..") || clean_file.contains('\0') {
            return Err(AppError::msg(format!(
                "Invalid output filename '{}'.",
                f
            )));
        }
    }

    if !opts.safe_mode {
        let mut params = Map::new();
        params.insert("script".to_string(), Value::String(opts.script));
        if as_string {
            params.insert("as-string".to_string(), Value::String(String::new()));
        }
        if let Some(ref f) = opts.output_file {
            params.insert("file".to_string(), Value::String(f.trim().to_string()));
        }

        let exec_res = manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "execute".to_string(),
                params: Some(params),
                protocol: proto,
                timeout_ms: Some(timeout_ms),
                ..Default::default()
            })
            .await;

        return match exec_res {
            Ok(res) => {
                let ret_text = extract_ret_text(&res.data);
                if as_string && INLINE_SYNTAX_ERR_RE.is_match(&ret_text) {
                    return Ok(ManagedSafeModeExecutionResult {
                        router: profile.id,
                        protocol: proto_str,
                        ok: false,
                        commit_status: SafeModeCommitStatus::NotApplicable,
                        output: None,
                        verification: None,
                        safe_mode_estimate,
                        error: Some(format!("RouterOS /execute failed: {ret_text}")),
                    });
                }
                let verification = run_direct_verification(
                    manager,
                    &profile.id,
                    proto,
                    opts.verify_after,
                    opts.verify_ping.as_deref(),
                )
                .await;
                match verification {
                    Ok(v) => Ok(ManagedSafeModeExecutionResult {
                        router: profile.id,
                        protocol: proto_str,
                        ok: true,
                        commit_status: SafeModeCommitStatus::NotApplicable,
                        output: Some(res.data),
                        verification: v,
                        safe_mode_estimate,
                        error: None,
                    }),
                    Err(e) => {
                        let msg = e.raw_message();
                        Ok(ManagedSafeModeExecutionResult {
                            router: profile.id,
                            protocol: proto_str,
                            ok: false,
                            commit_status: if TIMEOUT_OR_TRANSPORT_ERR_RE.is_match(msg) {
                                SafeModeCommitStatus::Unknown
                            } else {
                                SafeModeCommitStatus::NotApplicable
                            },
                            output: None,
                            verification: None,
                            safe_mode_estimate,
                            error: Some(msg.to_string()),
                        })
                    }
                }
            }
            Err(e) => {
                let msg = e.raw_message();
                Ok(ManagedSafeModeExecutionResult {
                    router: profile.id,
                    protocol: proto_str,
                    ok: false,
                    commit_status: if TIMEOUT_OR_TRANSPORT_ERR_RE.is_match(msg) {
                        SafeModeCommitStatus::Unknown
                    } else {
                        SafeModeCommitStatus::NotApplicable
                    },
                    output: None,
                    verification: None,
                    safe_mode_estimate,
                    error: Some(msg.to_string()),
                })
            }
        };
    }

    if proto_str == "api" {
        let mut take_params = Map::new();
        take_params.insert("on-error".to_string(), Value::String("unroll".to_string()));
        if let Err(err) = manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "safe-mode/take".to_string(),
                params: Some(take_params),
                protocol: RequestedProtocol::Api,
                timeout_ms: Some(15_000),
                ..Default::default()
            })
            .await
        {
            let msg = err.raw_message();
            return Ok(ManagedSafeModeExecutionResult {
                router: profile.id,
                protocol: "api",
                ok: false,
                commit_status: if TIMEOUT_OR_TRANSPORT_ERR_RE.is_match(msg) {
                    SafeModeCommitStatus::Unknown
                } else {
                    SafeModeCommitStatus::NotApplicable
                },
                output: None,
                verification: None,
                safe_mode_estimate,
                error: Some(format!("Failed to acquire Safe Mode before execution: {msg}")),
            });
        }

        let exec_outcome: AppResult<(Value, Option<RosMap>)> = async {
            let wrapped = wrap_script_with_safe_mode(
                &opts.script,
                &SafeModeWrapOptions {
                    verify_after: false,
                    verify_ping: None,
                    defer_release: true,
                },
            )?;
            let mut params = Map::new();
            params.insert("script".to_string(), Value::String(wrapped));
            if as_string {
                params.insert("as-string".to_string(), Value::String(String::new()));
            }
            if let Some(ref f) = opts.output_file {
                params.insert("file".to_string(), Value::String(f.trim().to_string()));
            }

            let res = manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "execute".to_string(),
                    params: Some(params),
                    protocol: RequestedProtocol::Api,
                    timeout_ms: Some(timeout_ms),
                    ..Default::default()
                })
                .await?;

            let ret_text = extract_ret_text(&res.data);
            if as_string && API_SAFE_MODE_ERR_RE.is_match(&ret_text) {
                return Err(AppError::msg(format!("RouterOS /execute failed: {ret_text}")));
            }

            let verification = run_direct_verification(
                manager,
                &profile.id,
                RequestedProtocol::Api,
                opts.verify_after,
                opts.verify_ping.as_deref(),
            )
            .await?;

            manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "safe-mode/release".to_string(),
                    params: None,
                    protocol: RequestedProtocol::Api,
                    timeout_ms: Some(15_000),
                    ..Default::default()
                })
                .await?;

            Ok((res.data, verification))
        }
        .await;

        return match exec_outcome {
            Ok((data, verification)) => Ok(ManagedSafeModeExecutionResult {
                router: profile.id,
                protocol: "api",
                ok: true,
                commit_status: SafeModeCommitStatus::Committed,
                output: Some(data),
                verification,
                safe_mode_estimate,
                error: None,
            }),
            Err(err) => {
                let msg = err.raw_message();
                if msg.contains("safe-mode/release") || msg.to_ascii_lowercase().contains("while releasing")
                    || err.as_mikrotik().is_some_and(|e| e.timed_out || e.ambiguous_write_outcome)
                {
                    // A new Binary session cannot undo changes from a retired one.
                    manager.invalidate_router(&profile.id).await;
                    return Ok(ManagedSafeModeExecutionResult {
                        router: profile.id,
                        protocol: "api",
                        ok: false,
                        commit_status: SafeModeCommitStatus::Unknown,
                        output: None,
                        verification: None,
                        safe_mode_estimate,
                        error: Some(msg.to_string()),
                    });
                }
                match manager
                    .run_command(RunCommandOptions {
                        router_id: Some(profile.id.clone()),
                        command_path: "safe-mode/unroll".to_string(),
                        params: None,
                        protocol: RequestedProtocol::Api,
                        timeout_ms: Some(15_000),
                        ..Default::default()
                    })
                    .await
                {
                    Ok(_) => Ok(ManagedSafeModeExecutionResult {
                        router: profile.id,
                        protocol: "api",
                        ok: false,
                        commit_status: SafeModeCommitStatus::RolledBack,
                        output: None,
                        verification: None,
                        safe_mode_estimate,
                        error: Some(msg.to_string()),
                    }),
                    Err(unroll_err) => {
                        manager.invalidate_router(&profile.id).await;
                        Ok(ManagedSafeModeExecutionResult {
                            router: profile.id,
                            protocol: "api",
                            ok: false,
                            commit_status: SafeModeCommitStatus::Unknown,
                            output: None,
                            verification: None,
                            safe_mode_estimate,
                            error: Some(format!(
                                "{msg} (explicit /safe-mode/unroll failed: {}; Binary API socket closed to trigger session unroll)",
                                unroll_err.raw_message()
                            )),
                        })
                    }
                }
            }
        };
    }

    // Stateless REST path
    let rest_script = wrap_script_with_safe_mode(
        &opts.script,
        &SafeModeWrapOptions {
            verify_after: opts.verify_after,
            verify_ping: opts.verify_ping.clone(),
            defer_release: false,
        },
    )?;
    let mut params = Map::new();
    params.insert("script".to_string(), Value::String(rest_script));
    if as_string {
        params.insert("as-string".to_string(), Value::String(String::new()));
    }
    if let Some(ref f) = opts.output_file {
        params.insert("file".to_string(), Value::String(f.trim().to_string()));
    }

    let exec_res = manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: "execute".to_string(),
            params: Some(params),
            protocol: RequestedProtocol::Rest,
            timeout_ms: Some(timeout_ms),
            ..Default::default()
        })
        .await;

    match exec_res {
        Ok(res) => {
            let ret_text = extract_ret_text(&res.data);
            if REST_UNROLLED_RE.is_match(&ret_text) {
                return Ok(ManagedSafeModeExecutionResult {
                    router: profile.id,
                    protocol: "rest",
                    ok: false,
                    commit_status: SafeModeCommitStatus::RolledBack,
                    output: Some(res.data),
                    verification: None,
                    safe_mode_estimate,
                    error: Some(ret_text),
                });
            }
            if as_string && REST_PRE_RELEASE_ERR_RE.is_match(&ret_text) {
                return Ok(ManagedSafeModeExecutionResult {
                    router: profile.id,
                    protocol: "rest",
                    ok: false,
                    commit_status: SafeModeCommitStatus::RolledBack,
                    output: Some(res.data),
                    verification: None,
                    safe_mode_estimate,
                    error: Some(format!("RouterOS /execute failed before release: {ret_text}")),
                });
            }
            match run_direct_verification(
                manager,
                &profile.id,
                RequestedProtocol::Rest,
                opts.verify_after,
                opts.verify_ping.as_deref(),
            )
            .await
            {
                Ok(v) => Ok(ManagedSafeModeExecutionResult {
                    router: profile.id,
                    protocol: "rest",
                    ok: true,
                    commit_status: SafeModeCommitStatus::Committed,
                    output: Some(res.data),
                    verification: v,
                    safe_mode_estimate,
                    error: None,
                }),
                Err(v_err) => Ok(ManagedSafeModeExecutionResult {
                    router: profile.id,
                    protocol: "rest",
                    ok: false,
                    commit_status: SafeModeCommitStatus::Unknown,
                    output: Some(res.data),
                    verification: None,
                    safe_mode_estimate,
                    error: Some(format!(
                        "Stateless REST /execute already reached /safe-mode/release before external post-flight verification failed: {}. Enable Binary API (api/api-ssl) for true external pre-release verification.",
                        v_err.raw_message()
                    )),
                }),
            }
        }
        Err(err) => {
            let msg = err.raw_message();
            let unrolled = REST_UNROLLED_RE.is_match(msg);
            Ok(ManagedSafeModeExecutionResult {
                router: profile.id,
                protocol: "rest",
                ok: false,
                commit_status: if unrolled {
                    SafeModeCommitStatus::RolledBack
                } else {
                    SafeModeCommitStatus::Unknown
                },
                output: None,
                verification: None,
                safe_mode_estimate,
                error: Some(msg.to_string()),
            })
        }
    }
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_console_inspect" => {
            Some(run_tool_safely(|| handle_console_inspect(args, ctx)).await)
        }
        "mikrotik_rest_request" => Some(run_tool_safely(|| handle_rest_request(args, ctx)).await),
        "mikrotik_api_command" => Some(run_tool_safely(|| handle_api_command(args, ctx)).await),
        "mikrotik_execute_script" => Some(run_tool_safely(|| handle_execute_script(args, ctx)).await),
        "mikrotik_safe_mode" => Some(run_tool_safely(|| handle_safe_mode(args, ctx)).await),
        "mikrotik_export_config" => Some(run_tool_safely(|| handle_export_config(args, ctx)).await),
        "mikrotik_item_action" => Some(run_tool_safely(|| handle_item_action(args, ctx)).await),
        _ => None,
    }
}

async fn handle_console_inspect(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> AppResult<CallToolResult> {
    let request = args.opt_str("request").unwrap_or("syntax");
    let path_parts: Vec<String> = match args.get("path") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .trim()
            .trim_matches('/')
            .split('/')
            .map(ToString::to_string)
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    let comma_path = path_parts.join(",");
    let mut params = Map::new();
    params.insert("request".to_string(), Value::String(request.to_string()));
    if !comma_path.is_empty() {
        params.insert("path".to_string(), Value::String(comma_path));
    }
    if let Some(input) = args.get("input").and_then(|v| v.as_str()) {
        params.insert("input".to_string(), Value::String(input.to_string()));
    }

    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let res = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: resolve_router_param(args),
            command_path: "console/inspect".to_string(),
            params: Some(params),
            protocol: req_proto,
            read_only: true,
            ..Default::default()
        })
        .await?;

    let items: Vec<RosMap> = match res.data {
        Value::Array(arr) => arr.into_iter().filter_map(|v| v.as_object().cloned()).collect(),
        Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    };

    let title = format!("Console Inspect ({request}: /{})", path_parts.join("/"));
    Ok(build_paginated_result(PaginatedInput {
        title: &title,
        router: &res.router_id,
        protocol: res.protocol,
        menu: "console/inspect",
        all_items: items,
        limit,
        offset,
        response_format: resp_fmt,
        max_bytes: None,
    }))
}

async fn handle_rest_request(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let method = args
        .opt_str("method")
        .ok_or_else(|| AppError::validation("'method' is required"))?;
    let path = args
        .opt_str("path")
        .ok_or_else(|| AppError::validation("'path' is required"))?;
    let timeout_ms = args.u64_field("timeout_ms");
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let query_params: Option<Vec<(String, String)>> = args.obj_field("query_params").map(|obj| {
        obj.iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), val_to_str(v)))
            .collect()
    });
    let body = args.obj_field("body").cloned().map(Value::Object);

    let role = if ctx.access_mode == "readonly"
        || method.eq_ignore_ascii_case("GET")
    {
        RouterAccountRole::Read
    } else {
        RouterAccountRole::Write
    };
    let (profile, client) = ctx
        .manager
        .get_rest_client(resolve_router_param(args).as_deref(), role)?;
    let data = client
        .request(RestRequestOptions {
            method: method.to_string(),
            path: path.to_string(),
            query_params,
            body,
            timeout_ms,
        })
        .await?;

    let clean = clean_menu_path(path);
    let title = format!("REST {method} /rest/{clean}");
    if let Value::Array(arr) = data {
        let items: Vec<RosMap> = arr.into_iter().filter_map(|v| v.as_object().cloned()).collect();
        return Ok(build_paginated_result(PaginatedInput {
            title: &title,
            router: &profile.id,
            protocol: "rest",
            menu: &clean,
            all_items: items,
            limit,
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    Ok(build_single_result(
        &title,
        &profile.id,
        "rest",
        data,
        resp_fmt,
        None,
    ))
}

async fn handle_api_command(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let command = args
        .opt_str("command")
        .ok_or_else(|| AppError::validation("'command' is required"))?;
    let proplist = resolve_proplist_param(args);
    let order_by = args.opt_str("order_by").map(ToString::to_string);
    let timeout_ms = args.u64_field("timeout_ms");
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    let params: Option<BTreeMap<String, String>> = args.obj_field("params").map(|obj| {
        obj.iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), val_to_str(v)))
            .collect()
    });
    let queries_vec = args.str_vec("queries");
    let queries = (!queries_vec.is_empty()).then_some(queries_vec);

    let clean_for_role = clean_menu_path(command);
    let role = if ctx.access_mode == "readonly"
        || clean_for_role == "print"
        || clean_for_role.ends_with("/print")
    {
        RouterAccountRole::Read
    } else {
        RouterAccountRole::Write
    };
    let (profile, client) = ctx
        .manager
        .get_binary_client(resolve_router_param(args).as_deref(), role)?;
    let res = client
        .execute(ApiCommandOptions {
            command: command.to_string(),
            params,
            queries,
            proplist,
            order_by,
            timeout_ms,
        })
        .await?;

    let clean_cmd = clean_menu_path(command);
    let title = format!("Binary API {command}");
    if !res.items.is_empty() || clean_cmd == "print" || clean_cmd.ends_with("/print") {
        let items = crate::clients::btree_items_to_ros_maps(res.items);
        return Ok(build_paginated_result(PaginatedInput {
            title: &title,
            router: &profile.id,
            protocol: "api",
            menu: &clean_cmd,
            all_items: items,
            limit,
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    let mut done_map = Map::new();
    for (k, v) in res.done_attributes {
        done_map.insert(k, Value::String(v));
    }
    Ok(build_single_result(
        &title,
        &profile.id,
        "api",
        serde_json::json!({
            "empty": res.empty,
            "doneAttributes": done_map,
        }),
        resp_fmt,
        None,
    ))
}

async fn handle_execute_script(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    if ctx.deny_power_actions {
        return Err(AppError::msg("Script execution is disabled by denyPowerActions."));
    }
    let target_router = resolve_router_param(args);
    let mode = args.opt_str("mode").unwrap_or("inline");
    let script = args
        .get("script")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("'script' is required"))?;
    let safe_mode = args.bool_field("safe_mode");
    let as_string = args.bool_or("as_string", true);
    let output_file = args.opt_str("file").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    if mode == "saved_script" {
        let profile = ctx.manager.registry.resolve(target_router.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let mut script_target = script.trim().to_string();

        let mut filter = BTreeMap::new();
        if script_target.starts_with('*') {
            filter.insert(".id".to_string(), script_target.clone());
        } else {
            filter.insert("name".to_string(), script_target.clone());
        }

        let found = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "system/script".to_string(),
                proplist: Some(".id,name".to_string()),
                filter_params: Some(filter),
                protocol: proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;

        if let Some(fid) = found.items.first().and_then(|m| m.opt_string(".id")) {
            script_target = fid;
        }

        let mut run_params = Map::new();
        if proto_str == "rest" {
            run_params.insert(".id".to_string(), Value::String(script_target.clone()));
        } else {
            run_params.insert("number".to_string(), Value::String(script_target.clone()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "system/script/run".to_string(),
                params: Some(run_params),
                protocol: proto,
                ..Default::default()
            })
            .await?;

        return Ok(build_single_result(
            &format!("Run Saved Script '{script}'"),
            &res.router_id,
            res.protocol,
            serde_json::json!({
                "started": true,
                "target": script_target,
                "note": "/system/script/run executes asynchronously in RouterOS without returning stdout; use mode='inline' with as_string=true to capture output.",
                "response": res.data,
            }),
            resp_fmt,
            None,
        ));
    }

    if safe_mode && !as_string {
        return Err(AppError::msg(
            "safe_mode=true requires synchronous execution (as_string=true); background async /execute returns immediately without waiting for Safe Mode commit or unroll.",
        ));
    }

    let exec_res = execute_script_with_managed_safe_mode(
        &ctx.manager,
        ManagedSafeModeOptions {
            router_id: target_router,
            script: script.to_string(),
            safe_mode,
            as_string: Some(as_string),
            output_file,
            verify_after: false,
            verify_ping: None,
            protocol: req_proto,
            timeout_ms: Some(65_000),
        },
    )
    .await?;

    if !exec_res.ok {
        let warn_part = exec_res
            .safe_mode_estimate
            .warning
            .as_deref()
            .map(|w| format!(" | {w}"))
            .unwrap_or_default();
        return Ok(tool_error_result(format!(
            "Error [router={}] [{}] commit_status={}: {}{} | Hint: Escape '$' inside double-quoted RouterOS strings as '\\$' and verify script syntax via mikrotik_validate_script.",
            exec_res.router,
            exec_res.protocol.to_ascii_uppercase(),
            exec_res.commit_status.as_str(),
            exec_res.error.as_deref().unwrap_or("RouterOS /execute failed"),
            warn_part
        )));
    }

    let response_data = if safe_mode || exec_res.safe_mode_estimate.warning.is_some() {
        let mut obj = match exec_res.output {
            Some(Value::Object(m)) => m,
            Some(other) => {
                let mut m = Map::new();
                m.insert("result".to_string(), other);
                m
            }
            None => Map::new(),
        };
        obj.insert(
            "commit_status".to_string(),
            Value::String(exec_res.commit_status.as_str().to_string()),
        );
        obj.insert(
            "safe_mode_estimate".to_string(),
            serde_json::to_value(&exec_res.safe_mode_estimate).unwrap_or(Value::Null),
        );
        Value::Object(obj)
    } else {
        exec_res.output.unwrap_or(Value::Null)
    };

    Ok(build_single_result(
        "Execute RouterOS Script",
        &exec_res.router,
        exec_res.protocol,
        response_data,
        resp_fmt,
        None,
    ))
}

async fn handle_safe_mode(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let action = args.opt_str("action").unwrap_or("status");
    let on_error = args.opt_str("on_error").unwrap_or("unroll");
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "status" {
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "safe-mode/print".to_string(),
                params: None,
                protocol: RequestedProtocol::parse_opt(Some(proto_str)),
                read_only: true,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Safe Mode Status ({})", profile.id),
            &profile.id,
            proto_str,
            res.data,
            resp_fmt,
            None,
        ));
    }

    if req_proto == RequestedProtocol::Rest || !profile.api.enabled {
        return Err(MikroTikError::new(
            format!("mikrotik_safe_mode action='{action}' cannot run over stateless REST API (Safe Mode is bound to a persistent RouterOS session)."),
            MikroTikProtocol::Api,
        )
        .with_router(&profile.id)
        .with_hint("Enable Binary API (api/api-ssl) in the router profile and use protocol='api' (or 'auto'), or run atomic Safe Mode scripts via mikrotik_execute_script(safe_mode=true) / mikrotik_fleet_execute(safe_mode=true).")
        .into());
    }

    match action {
        "take" => {
            let mut p = Map::new();
            p.insert("on-error".to_string(), Value::String(on_error.to_string()));
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "safe-mode/take".to_string(),
                    params: Some(p),
                    protocol: RequestedProtocol::Api,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Take Safe Mode ({})", profile.id),
                &profile.id,
                "api",
                serde_json::json!({
                    "taken": true,
                    "on-error": on_error,
                    "response": res.data,
                }),
                resp_fmt,
                None,
            ))
        }
        "release" => {
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "safe-mode/release".to_string(),
                    params: None,
                    protocol: RequestedProtocol::Api,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Release Safe Mode ({})", profile.id),
                &profile.id,
                "api",
                serde_json::json!({
                    "released": true,
                    "response": res.data,
                }),
                resp_fmt,
                None,
            ))
        }
        "unroll" => {
            let res = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "safe-mode/unroll".to_string(),
                    params: None,
                    protocol: RequestedProtocol::Api,
                    ..Default::default()
                })
                .await?;
            Ok(build_single_result(
                &format!("Unroll Safe Mode ({})", profile.id),
                &profile.id,
                "api",
                serde_json::json!({
                    "unrolled": true,
                    "response": res.data,
                }),
                resp_fmt,
                None,
            ))
        }
        other => Err(AppError::validation(format!("Unknown safe_mode action '{other}'"))),
    }
}

async fn handle_export_config(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let keep_file = args.opt_str("keep_file").map(|s| s.trim().to_string());
    let mut rand_b = [0u8; 3];
    rand::thread_rng().fill_bytes(&mut rand_b);
    let temp_name = keep_file.clone().unwrap_or_else(|| {
        format!(
            "mcp-tmp-export-{}-{}.rsc",
            jiff::Timestamp::now().as_millisecond(),
            hex::encode(rand_b)
        )
    });
    if temp_name.contains("..") || temp_name.contains('\0') {
        return Err(AppError::msg(format!("Invalid export filename '{temp_name}'.")));
    }

    let menu_path = args.opt_str("menu_path");
    let export_cmd = match menu_path.map(clean_menu_path) {
        Some(mp) if !mp.is_empty() => format!("{mp}/export"),
        _ => "export".to_string(),
    };
    let compact = args.bool_or("compact", true);
    let terse = args.bool_field("terse");
    let show_sensitive = args.bool_field("show_sensitive");
    let offset_bytes = args.u64_field("offset_bytes").unwrap_or(0) as usize;
    let max_bytes = args.u64_field("max_bytes").unwrap_or(20480).clamp(512, 24576) as usize;
    let req_proto = resolve_protocol_param(args);
    let resp_fmt = ResponseFormat::from_args(args);
    let target_router = resolve_router_param(args);

    if offset_bytes == 0 || keep_file.is_none() {
        ctx.progress
            .report(
                0.0,
                Some(3.0),
                Some(&format!("Running /{export_cmd} on router...")),
            )
            .await;

        let mut export_params = Map::new();
        export_params.insert("file".to_string(), Value::String(temp_name.clone()));
        if compact {
            export_params.insert("compact".to_string(), Value::String(String::new()));
        }
        if terse {
            export_params.insert("terse".to_string(), Value::String(String::new()));
        }
        if show_sensitive {
            export_params.insert("show-sensitive".to_string(), Value::String(String::new()));
        }

        ctx.manager
            .run_command(RunCommandOptions {
                router_id: target_router.clone(),
                command_path: export_cmd.clone(),
                params: Some(export_params),
                protocol: req_proto,
                timeout_ms: Some(60_000),
                ..Default::default()
            })
            .await?;
    } else {
        ctx.progress
            .report(
                0.0,
                Some(3.0),
                Some(&format!("Preparing export page read from '{temp_name}'...")),
            )
            .await;
    }

    ctx.progress
        .report(
            1.0,
            Some(3.0),
            Some(&format!(
                "Reading exported .rsc chunk (offset={offset_bytes}, max_bytes={max_bytes})..."
            )),
        )
        .await;

    let chunk = read_router_file_chunk(
        &ctx.manager,
        target_router.as_deref(),
        &temp_name,
        offset_bytes,
        max_bytes,
        req_proto,
    )
    .await?;

    if keep_file.is_none() {
        ctx.progress
            .report(2.0, Some(3.0), Some("Cleaning up temporary .rsc export file..."))
            .await;
        if let Ok(found) =
            find_router_file_meta(&ctx.manager, Some(&chunk.router_id), &temp_name, req_proto).await
        {
            if let Some(id) = found.meta.as_ref().and_then(|m| m.opt_string(".id")) {
                let mut rm = Map::new();
                rm.insert("numbers".to_string(), Value::String(id));
                let _ = ctx
                    .manager
                    .run_command(RunCommandOptions {
                        router_id: Some(chunk.router_id.clone()),
                        command_path: "file/remove".to_string(),
                        params: Some(rm),
                        protocol: req_proto,
                        ..Default::default()
                    })
                    .await;
            }
        }
    }

    ctx.progress
        .report(
            3.0,
            Some(3.0),
            Some(&format!("Export complete ({} bytes read)", chunk.bytes_read)),
        )
        .await;

    let menu_errors = extract_export_menu_errors(&chunk.data);
    let partial_warning = (!menu_errors.is_empty()).then(|| {
        format!(
            "RouterOS reported partial /export error(s): {}",
            menu_errors.join("; ")
        )
    });

    if resp_fmt == ResponseFormat::Json {
        let mut payload = Map::new();
        payload.insert("router".to_string(), Value::String(chunk.router_id.clone()));
        payload.insert("protocol".to_string(), Value::String(chunk.protocol.clone()));
        payload.insert("exportCommand".to_string(), Value::String(format!("/{export_cmd}")));
        payload.insert(
            "file".to_string(),
            Value::String(if keep_file.is_some() {
                temp_name.clone()
            } else {
                "(ephemeral, cleaned up)".to_string()
            }),
        );
        payload.insert(
            "total_bytes".to_string(),
            chunk
                .file_size
                .map(|s| Value::Number(s.into()))
                .unwrap_or(Value::Null),
        );
        payload.insert("offset_bytes".to_string(), Value::Number(chunk.offset.into()));
        payload.insert("bytes_read".to_string(), Value::Number(chunk.bytes_read.into()));
        payload.insert("has_more".to_string(), Value::Bool(chunk.has_more));
        payload.insert(
            "next_offset".to_string(),
            chunk
                .next_offset
                .map(|n| Value::Number(n.into()))
                .unwrap_or(Value::Null),
        );
        payload.insert(
            "incomplete".to_string(),
            Value::Bool(!menu_errors.is_empty() || chunk.has_more),
        );
        if !menu_errors.is_empty() {
            payload.insert(
                "menu_errors".to_string(),
                Value::Array(menu_errors.into_iter().map(Value::String).collect()),
            );
        }
        if let Some(w) = partial_warning {
            payload.insert("warning".to_string(), Value::String(w));
        }
        payload.insert(
            "usage_guidance".to_string(),
            Value::String(
                "Use .rsc exports for configuration comparison, audit, and cross-version migration; use an encrypted .backup (mikrotik_manage_files_and_backups action='save_backup') for full disaster recovery on the same device and RouterOS version."
                    .to_string(),
            ),
        );
        payload.insert("rsc".to_string(), Value::String(chunk.data.clone()));

        let val = Value::Object(payload);
        let serialized = serde_json::to_string_pretty(&val).unwrap_or_default();
        if serialized.len() <= MAX_RESPONSE_BYTES {
            return Ok(tool_text_result(serialized, None));
        }
        return Ok(build_single_result(
            &format!("RouterOS Export /{export_cmd}"),
            &chunk.router_id,
            &chunk.protocol,
            val,
            ResponseFormat::Json,
            None,
        ));
    }

    let mut md = vec![
        format!("# RouterOS Config Export (`/{export_cmd}`)"),
        format!(
            "- **Router**: `{}` | **Protocol**: `{}`",
            chunk.router_id, chunk.protocol
        ),
        format!(
            "- **Bytes**: {} read at offset {}{}",
            chunk.bytes_read,
            chunk.offset,
            chunk
                .file_size
                .map(|s| format!(" / {s} total"))
                .unwrap_or_default()
        ),
    ];
    if let Some(w) = partial_warning {
        md.push(format!("- **WARNING (Partial Export)**: {w}"));
    }
    if chunk.has_more {
        if let Some(next) = chunk.next_offset {
            md.push(format!(
                "- **More data**: Pass `keep_file=\"{temp_name}\"` and `offset_bytes={next}` (or read file `{temp_name}`)"
            ));
        }
    }
    md.push(String::new());
    md.push("```rsc".to_string());
    md.push(chunk.data);
    md.push("```".to_string());
    let rendered = md.join("\n");

    if rendered.len() > MAX_RESPONSE_BYTES {
        return Ok(tool_error_result(format!(
            "Error: Export response ({} bytes) exceeds the {MAX_RESPONSE_BYTES}-byte limit. Retry with a smaller 'max_bytes'.",
            rendered.len()
        )));
    }
    Ok(tool_text_result(rendered, None))
}

async fn handle_item_action(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let menu_path = args
        .opt_str("menu_path")
        .ok_or_else(|| AppError::validation("'menu_path' is required"))?;
    let id = args
        .opt_str("id")
        .ok_or_else(|| AppError::validation("'id' is required"))?;
    let action = args
        .opt_str("action")
        .ok_or_else(|| AppError::validation("'action' is required"))?;
    let clean_menu = clean_menu_path(menu_path);
    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let req_proto = resolve_protocol_param(args);
    let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "get" {
        if proto_str == "rest" {
            let (_, client) = ctx
                .manager
                .get_rest_client(Some(&profile.id), RouterAccountRole::Read)?;
            let data = client
                .get(&build_url_path_with_id(&clean_menu, id)?, None, None)
                .await?;
            return Ok(build_single_result(
                &format!("GET /{clean_menu}/{id}"),
                &profile.id,
                "rest",
                data,
                resp_fmt,
                None,
            ));
        }
        let queries = if id.starts_with('*') {
            vec![format!("?.id={id}")]
        } else {
            vec![format!("?.id={id}"), format!("?name={id}"), "?#|".to_string()]
        };
        let res = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: clean_menu.clone(),
                api_queries: Some(queries),
                protocol: RequestedProtocol::Api,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;
        let data = res
            .items
            .into_iter()
            .next()
            .map(Value::Object)
            .unwrap_or(Value::Null);
        return Ok(build_single_result(
            &format!("GET /{clean_menu}/{id}"),
            &profile.id,
            "api",
            data,
            resp_fmt,
            None,
        ));
    }

    if action == "remove" {
        if proto_str == "rest" {
            let (_, client) = ctx
                .manager
                .get_rest_client(Some(&profile.id), RouterAccountRole::Write)?;
            let data = client
                .delete(&build_url_path_with_id(&clean_menu, id)?)
                .await?;
            let final_data = if data.is_null() {
                serde_json::json!({ "removed": true, "id": id })
            } else {
                data
            };
            return Ok(build_single_result(
                &format!("Removed /{clean_menu}/{id}"),
                &profile.id,
                "rest",
                final_data,
                resp_fmt,
                None,
            ));
        }
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(id.to_string()));
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: format!("{clean_menu}/remove"),
                params: Some(p),
                protocol: RequestedProtocol::Api,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Removed /{clean_menu}/{id}"),
            &profile.id,
            "api",
            res.data,
            resp_fmt,
            None,
        ));
    }

    let mut p = Map::new();
    p.insert("numbers".to_string(), Value::String(id.to_string()));
    let res = ctx
        .manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: format!("{clean_menu}/{action}"),
            params: Some(p),
            protocol: proto,
            ..Default::default()
        })
        .await?;
    let final_data = if res.data.is_null() {
        serde_json::json!({ "ok": true, "id": id, "action": action })
    } else {
        res.data
    };
    Ok(build_single_result(
        &format!("{} /{clean_menu}/{id}", action.to_ascii_uppercase()),
        &profile.id,
        proto_str,
        final_data,
        resp_fmt,
        None,
    ))
}
