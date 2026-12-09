use crate::clients::binary_client::ApiCommandOptions;
use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager};
use crate::config::{ApiConfig, RestConfig, RouterProfile, TransportPreference};
use crate::errors::{AppError, AppResult, MikroTikError};
use crate::ros_val::{RosMap, RosMapExt};
use crate::tools::helpers::{
    build_single_result, resolve_router_param, run_tool_safely, tool_text_result, CallToolResult,
    ResponseFormat, ToolExecContext,
};
use futures_util::future::join_all;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::time::Instant;

fn sanitize_profile_for_output(profile: &RouterProfile, default_router_id: Option<&str>) -> RosMap {
    let mut obj = Map::new();
    obj.insert("id".to_string(), Value::String(profile.id.clone()));
    obj.insert(
        "is_default".to_string(),
        Value::Bool(default_router_id == Some(profile.id.as_str())),
    );
    obj.insert("host".to_string(), Value::String(profile.host.clone()));
    if let Some(ref desc) = profile.description {
        obj.insert("description".to_string(), Value::String(desc.clone()));
    }
    obj.insert(
        "tags".to_string(),
        Value::Array(profile.tags.iter().cloned().map(Value::String).collect()),
    );
    obj.insert(
        "transportPreference".to_string(),
        Value::String(profile.transport_preference.as_str().to_string()),
    );
    obj.insert(
        "username".to_string(),
        Value::String(profile.username.clone()),
    );
    obj.insert(
        "password_configured".to_string(),
        Value::Bool(!profile.password.is_empty()),
    );
    if let Some(ref ru) = profile.read_username {
        obj.insert("read_username".to_string(), Value::String(ru.clone()));
        obj.insert(
            "read_password_configured".to_string(),
            Value::Bool(!profile.read_password.as_deref().unwrap_or("").is_empty()),
        );
    }
    obj.insert(
        "rest".to_string(),
        serde_json::json!({
            "enabled": profile.rest.enabled,
            "protocol": profile.rest.protocol,
            "port": profile.rest.resolved_port(),
            "basePath": profile.rest.base_path,
            "tlsVerify": profile.rest.tls_verify,
            "timeoutMs": profile.rest.timeout_ms,
        }),
    );
    obj.insert(
        "api".to_string(),
        serde_json::json!({
            "enabled": profile.api.enabled,
            "tls": profile.api.tls,
            "port": profile.api.resolved_port(),
            "tlsVerify": profile.api.tls_verify,
            "timeoutMs": profile.api.timeout_ms,
        }),
    );
    obj
}

pub fn persist_registry(manager: &RouterManager) -> AppResult<String> {
    if manager.registry.persist_path.is_none() && manager.registry.config_path.is_none() {
        if let Some(db) = &manager.db {
            return Ok(db.db_path.clone());
        }
    }
    manager.registry.persist_to_file()
}

async fn probe_router_connection(
    manager: &RouterManager,
    profile: &RouterProfile,
    protocol: &str,
) -> Value {
    let mut results = Map::new();
    results.insert("router".to_string(), Value::String(profile.id.clone()));
    results.insert("host".to_string(), Value::String(profile.host.clone()));

    let want_rest = protocol == "both" || protocol == "rest";
    let want_api = protocol == "both" || protocol == "api";

    let probe_rest = async {
        if !profile.rest.enabled {
            return serde_json::json!({
                "enabled": false,
                "ok": false,
                "reason": "Disabled in profile",
            });
        }
        let started = Instant::now();
        match manager.get_rest_client(Some(&profile.id), RouterAccountRole::Write) {
            Err(err) => serde_json::json!({
                "enabled": true,
                "ok": false,
                "latencyMs": started.elapsed().as_millis() as u64,
                "error": err.to_string(),
            }),
            Ok((_, client)) => {
                let (res_fut, id_fut) = tokio::join!(
                    client.get("system/resource", None, None),
                    client.get("system/identity", None, None),
                );
                match (res_fut, id_fut) {
                    (Ok(resource), Ok(identity)) => {
                        let r0 = resource.as_object();
                        let i0 = identity.as_object();
                        serde_json::json!({
                            "enabled": true,
                            "ok": true,
                            "latencyMs": started.elapsed().as_millis() as u64,
                            "url": client.get_url(),
                            "identity": i0.and_then(|m| m.opt_str("name")),
                            "version": r0.and_then(|m| m.opt_str("version")),
                            "boardName": r0.and_then(|m| m.opt_str("board-name")),
                            "architecture": r0.and_then(|m| m.opt_str("architecture-name")),
                            "uptime": r0.and_then(|m| m.opt_str("uptime")),
                        })
                    }
                    (Err(e), _) | (_, Err(e)) => serde_json::json!({
                        "enabled": true,
                        "ok": false,
                        "latencyMs": started.elapsed().as_millis() as u64,
                        "error": e.to_string(),
                    }),
                }
            }
        }
    };

    let probe_api = async {
        if !profile.api.enabled {
            return serde_json::json!({
                "enabled": false,
                "ok": false,
                "reason": "Disabled in profile",
            });
        }
        let started = Instant::now();
        match manager.get_binary_client(Some(&profile.id), RouterAccountRole::Write) {
            Err(err) => serde_json::json!({
                "enabled": true,
                "ok": false,
                "latencyMs": started.elapsed().as_millis() as u64,
                "error": err.to_string(),
            }),
            Ok((_, client)) => {
                let (res_fut, id_fut) = tokio::join!(
                    client.execute(ApiCommandOptions {
                        command: "/system/resource/print".to_string(),
                        ..Default::default()
                    }),
                    client.execute(ApiCommandOptions {
                        command: "/system/identity/print".to_string(),
                        ..Default::default()
                    }),
                );
                match (res_fut, id_fut) {
                    (Ok(res), Ok(id_res)) => {
                        let r0 = res.items.first();
                        let i0 = id_res.items.first();
                        serde_json::json!({
                            "enabled": true,
                            "ok": true,
                            "latencyMs": started.elapsed().as_millis() as u64,
                            "port": profile.api.resolved_port(),
                            "tls": profile.api.tls,
                            "identity": i0.and_then(|m| m.get("name")),
                            "version": r0.and_then(|m| m.get("version")),
                            "boardName": r0.and_then(|m| m.get("board-name")),
                            "architecture": r0.and_then(|m| m.get("architecture-name")),
                            "uptime": r0.and_then(|m| m.get("uptime")),
                        })
                    }
                    (Err(e), _) | (_, Err(e)) => serde_json::json!({
                        "enabled": true,
                        "ok": false,
                        "latencyMs": started.elapsed().as_millis() as u64,
                        "error": e.to_string(),
                    }),
                }
            }
        }
    };

    let probe_read = async {
        let Some(ref ru) = profile.read_username else {
            return None;
        };
        let started = Instant::now();
        let req_proto = if protocol == "both" {
            RequestedProtocol::Auto
        } else {
            RequestedProtocol::parse_opt(Some(protocol))
        };
        match manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "system/identity".to_string(),
                proplist: Some("name".to_string()),
                protocol: req_proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await
        {
            Ok(read_res) => Some(serde_json::json!({
                "username": ru,
                "protocol": read_res.protocol,
                "ok": true,
                "latencyMs": started.elapsed().as_millis() as u64,
                "identity": read_res.items.first().and_then(|m| m.opt_str("name")),
            })),
            Err(err) => Some(serde_json::json!({
                "username": ru,
                "ok": false,
                "latencyMs": started.elapsed().as_millis() as u64,
                "error": err.to_string(),
            })),
        }
    };

    let (rest_opt, api_opt, read_opt) = tokio::join!(
        async {
            if want_rest {
                Some(probe_rest.await)
            } else {
                None
            }
        },
        async {
            if want_api {
                Some(probe_api.await)
            } else {
                None
            }
        },
        probe_read,
    );

    if let Some(r) = rest_opt {
        results.insert("rest".to_string(), r);
    }
    if let Some(a) = api_opt {
        results.insert("api".to_string(), a);
    }
    if let Some(ro) = read_opt {
        results.insert("read_account".to_string(), ro);
    }

    Value::Object(results)
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_list_routers" => Some(run_tool_safely(|| list_routers(args, ctx)).await),
        "mikrotik_test_connection" => Some(run_tool_safely(|| test_connection(args, ctx)).await),
        "mikrotik_manage_router_profile" => {
            Some(run_tool_safely(|| manage_router_profile(args, ctx)).await)
        }
        "mikrotik_manage_gateway_policy" => {
            Some(run_tool_safely(|| manage_gateway_policy(args, ctx)).await)
        }
        _ => None,
    }
}

async fn list_routers(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let default_id = ctx.manager.registry.get_default_router_id();
    let tag_filter = args.opt_str("tag");
    let profiles: Vec<RouterProfile> = ctx
        .manager
        .registry
        .list()
        .into_iter()
        .filter(|p| match tag_filter {
            Some(t) => p.tags.iter().any(|x| x == t),
            None => true,
        })
        .collect();
    let sanitized: Vec<Value> = profiles
        .iter()
        .map(|p| Value::Object(sanitize_profile_for_output(p, default_id.as_deref())))
        .collect();

    if fmt == ResponseFormat::Json {
        let payload = serde_json::json!({
            "defaultRouter": default_router_val(default_id.as_deref()),
            "count": sanitized.len(),
            "routers": sanitized,
        });
        return Ok(tool_text_result(
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
            None,
        ));
    }

    let mut lines = vec![
        "# Configured MikroTik Routers".to_string(),
        format!(
            "- **Default router**: {}",
            default_id
                .as_deref()
                .map(|d| format!("`{d}`"))
                .unwrap_or_else(|| "_none (specify 'router' parameter)_".to_string())
        ),
        format!("- **Count**: {}", sanitized.len()),
        String::new(),
    ];

    if sanitized.is_empty() {
        lines.extend([
            "_No routers configured yet._".to_string(),
            String::new(),
            "### How to connect a MikroTik router".to_string(),
            "1. **Connect right now in chat (no restart needed)**: Provide router `host`, `username`, `password`, and whether SSL (`443`/`8729`) or plaintext (`80`/`8728`) is used — the agent can register it immediately via `mikrotik_manage_router_profile`.".to_string(),
            "2. **Single or multi-router via MCP / container `env` (shared credentials)**:".to_string(),
            "   - Set `MIKROTIK_HOST` (single IP or comma-separated list, e.g. `auto,10.10.20.1` or `core=auto,branch=10.10.20.1`), `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`".to_string(),
            "3. **Without SSL (`www` 80 / `api` 8728)**:".to_string(),
            "   - Also set `MIKROTIK_REST_PROTOCOL=http` and `MIKROTIK_API_TLS=false`".to_string(),
            "4. **Multi-router YAML inventory**:".to_string(),
            "   - Launch with `--config /path/to/routers.yaml` (or place `routers.yaml` in working directory).".to_string(),
            "5. **Remote HTTP / Docker mode**:".to_string(),
            "   - Start with `--http` + `MCP_BEARER_TOKEN=<secret>` and connect client to `http://<host>:3000/mcp`.".to_string(),
            String::new(),
            "### RouterOS 7.24+ prerequisites on the router".to_string(),
            "```rsc".to_string(),
            "/user/group/add name=mcp policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox".to_string(),
            "/user/add name=mcp-admin group=mcp password=\"STRONG_PASSWORD\"".to_string(),
            "```".to_string(),
        ]);
    } else {
        for r in &profiles {
            let is_def = default_id.as_deref() == Some(r.id.as_str());
            lines.push(format!(
                "## `{}`{}",
                r.id,
                if is_def { " (default)" } else { "" }
            ));
            lines.push(format!(
                "- **Host**: `{}` | **User**: `{}` | **Pref**: `{}`",
                r.host,
                r.username,
                r.transport_preference.as_str()
            ));
            let rest_str = if r.rest.enabled {
                format!(
                    "{}://{}:{}{} (tlsVerify={})",
                    r.rest.protocol,
                    r.host,
                    r.rest.resolved_port(),
                    r.rest.base_path,
                    r.rest.tls_verify
                )
            } else {
                "disabled".to_string()
            };
            lines.push(format!("- **REST API**: {rest_str}"));
            let api_str = if r.api.enabled {
                format!(
                    "{}://{}:{} (tlsVerify={})",
                    if r.api.tls { "api-ssl" } else { "api" },
                    r.host,
                    r.api.resolved_port(),
                    r.api.tls_verify
                )
            } else {
                "disabled".to_string()
            };
            lines.push(format!("- **Binary API**: {api_str}"));
            if let Some(ref desc) = r.description {
                lines.push(format!("- **Description**: {desc}"));
            }
            if !r.tags.is_empty() {
                lines.push(format!("- **Tags**: {}", r.tags.join(", ")));
            }
            lines.push(String::new());
        }
    }

    Ok(tool_text_result(lines.join("\n"), None))
}

fn default_router_val(def: Option<&str>) -> Value {
    match def {
        Some(s) => Value::String(s.to_string()),
        None => Value::Null,
    }
}

async fn test_connection(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let protocol = args.opt_str("protocol").unwrap_or("both");
    let explicit_routers = args.str_vec("routers");
    let is_multi = args.bool_field("all_routers") || !explicit_routers.is_empty();

    if is_multi {
        let target_ids: Vec<String> = if !explicit_routers.is_empty() {
            let mut seen = HashSet::new();
            explicit_routers
                .into_iter()
                .filter(|id| seen.insert(id.clone()))
                .collect()
        } else {
            ctx.manager
                .registry
                .list()
                .into_iter()
                .map(|p| p.id)
                .collect()
        };

        let futs = target_ids.iter().map(|id| {
            let mgr = &ctx.manager;
            let id = id.clone();
            async move {
                if !mgr.registry.has(&id) {
                    return serde_json::json!({
                        "router": id,
                        "reachable": false,
                        "error": format!("Unknown router profile '{id}'"),
                    });
                }
                let Ok(profile) = mgr.registry.resolve(Some(&id)) else {
                    return serde_json::json!({
                        "router": id,
                        "reachable": false,
                        "error": format!("Unknown router profile '{id}'"),
                    });
                };
                let mut probe = probe_router_connection(mgr, &profile, protocol).await;
                let rest_ok = probe
                    .get("rest")
                    .and_then(|r| r.get("ok"))
                    .and_then(Value::as_bool)
                    == Some(true);
                let api_ok = probe
                    .get("api")
                    .and_then(|a| a.get("ok"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if let Some(m) = probe.as_object_mut() {
                    m.insert("reachable".to_string(), Value::Bool(rest_ok || api_ok));
                }
                probe
            }
        });
        let results = join_all(futs).await;
        let reachable_count = results
            .iter()
            .filter(|r| r.get("reachable").and_then(Value::as_bool) == Some(true))
            .count();
        let total = results.len();
        return Ok(build_single_result(
            &format!("Fleet Connection Probe ({reachable_count}/{total} reachable)"),
            "fleet",
            "gateway",
            serde_json::json!({
                "total": total,
                "reachable": reachable_count,
                "unreachable": total - reachable_count,
                "results": results,
            }),
            fmt,
            None,
        ));
    }

    let profile = ctx
        .manager
        .registry
        .resolve(resolve_router_param(args).as_deref())?;
    let probe = probe_router_connection(&ctx.manager, &profile, protocol).await;
    Ok(build_single_result(
        &format!("Connection Probe: {}", profile.id),
        &profile.id,
        "gateway",
        probe,
        fmt,
        None,
    ))
}

async fn manage_router_profile(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let action = args.str_field("action");
    let persist = args.bool_field("persist");

    if action == "clear_default" {
        ctx.manager.registry.set_default_router(None)?;
        let mut data = Map::new();
        data.insert("defaultRouter".to_string(), Value::Null);
        if persist {
            let p = persist_registry(&ctx.manager)?;
            data.insert("persisted".to_string(), Value::Bool(true));
            data.insert("persist_path".to_string(), Value::String(p));
        }
        return Ok(build_single_result(
            "Default Router Cleared",
            "gateway",
            "gateway",
            Value::Object(data),
            fmt,
            None,
        ));
    }

    let id = args
        .opt_str("id")
        .ok_or_else(|| AppError::msg(format!("'id' is required for action='{action}'.")))?;

    if action == "set_default" {
        ctx.manager.registry.set_default_router(Some(id))?;
        let mut data = Map::new();
        data.insert("defaultRouter".to_string(), Value::String(id.to_string()));
        if persist {
            let p = persist_registry(&ctx.manager)?;
            data.insert("persisted".to_string(), Value::Bool(true));
            data.insert("persist_path".to_string(), Value::String(p));
        }
        return Ok(build_single_result(
            "Default Router Updated",
            id,
            "gateway",
            Value::Object(data),
            fmt,
            None,
        ));
    }

    if action == "remove" {
        let removed = ctx.manager.registry.remove(id)?;
        ctx.manager.invalidate_router(id).await;
        let mut data = Map::new();
        data.insert("removed".to_string(), Value::Bool(removed));
        data.insert("id".to_string(), Value::String(id.to_string()));
        if persist {
            let p = persist_registry(&ctx.manager)?;
            data.insert("persisted".to_string(), Value::Bool(true));
            data.insert("persist_path".to_string(), Value::String(p));
        }
        return Ok(build_single_result(
            "Router Profile Removed",
            id,
            "gateway",
            Value::Object(data),
            fmt,
            None,
        ));
    }

    let existing = if ctx.manager.registry.has(id) {
        Some(ctx.manager.registry.resolve(Some(id))?)
    } else {
        None
    };

    if action == "add" && existing.is_some() {
        return Err(AppError::msg(format!(
            "Router profile '{id}' already exists. Use action='update' to modify it."
        )));
    }
    if action == "update" && existing.is_none() {
        return Err(AppError::msg(format!(
            "Router profile '{id}' does not exist. Use action='add' to create it."
        )));
    }

    let host = args
        .opt_string("host")
        .or_else(|| existing.as_ref().map(|e| e.host.clone()))
        .ok_or_else(|| AppError::validation("Router host/IP is required"))?;
    let username = args
        .opt_string("username")
        .or_else(|| existing.as_ref().map(|e| e.username.clone()))
        .ok_or_else(|| AppError::validation("Router username is required"))?;
    let password = if args.contains_key("password") {
        args.string_val("password")
    } else {
        existing
            .as_ref()
            .map(|e| e.password.clone())
            .unwrap_or_default()
    };

    let read_username = args
        .opt_string("readUsername")
        .or_else(|| existing.as_ref().and_then(|e| e.read_username.clone()));
    let read_password = if read_username.is_some() {
        if args.contains_key("readPassword") {
            Some(args.string_val("readPassword"))
        } else {
            existing.as_ref().and_then(|e| e.read_password.clone())
        }
    } else {
        None
    };

    let description = args
        .opt_string("description")
        .or_else(|| existing.as_ref().and_then(|e| e.description.clone()));
    let tags = if args.contains_key("tags") {
        args.str_vec("tags")
    } else {
        existing.as_ref().map(|e| e.tags.clone()).unwrap_or_default()
    };
    let transport_preference = match args.opt_str("transportPreference") {
        Some(tp) => TransportPreference::parse_str(tp)?,
        None => existing
            .as_ref()
            .map(|e| e.transport_preference)
            .unwrap_or_default(),
    };

    let timeout_arg = args.u64_field("timeoutMs");
    let merged = RouterProfile {
        id: id.to_string(),
        host,
        description,
        tags,
        transport_preference,
        username,
        password,
        read_username,
        read_password,
        rest: RestConfig {
            enabled: args.bool_or(
                "restEnabled",
                existing.as_ref().map(|e| e.rest.enabled).unwrap_or(true),
            ),
            protocol: args
                .opt_string("restProtocol")
                .or_else(|| existing.as_ref().map(|e| e.rest.protocol.clone()))
                .unwrap_or_else(|| "https".to_string()),
            port: args
                .u64_field("restPort")
                .map(|p| p as u16)
                .or_else(|| existing.as_ref().and_then(|e| e.rest.port)),
            base_path: existing
                .as_ref()
                .map(|e| e.rest.base_path.clone())
                .unwrap_or_else(|| "/rest".to_string()),
            tls_verify: args.bool_or(
                "restTlsVerify",
                existing.as_ref().map(|e| e.rest.tls_verify).unwrap_or(true),
            ),
            ca_cert_path: args
                .opt_string("restCaCertPath")
                .or_else(|| existing.as_ref().and_then(|e| e.rest.ca_cert_path.clone())),
            timeout_ms: timeout_arg
                .or_else(|| existing.as_ref().map(|e| e.rest.timeout_ms))
                .unwrap_or(30_000),
        },
        api: ApiConfig {
            enabled: args.bool_or(
                "apiEnabled",
                existing.as_ref().map(|e| e.api.enabled).unwrap_or(true),
            ),
            tls: args.bool_or(
                "apiTls",
                existing.as_ref().map(|e| e.api.tls).unwrap_or(true),
            ),
            port: args
                .u64_field("apiPort")
                .map(|p| p as u16)
                .or_else(|| existing.as_ref().and_then(|e| e.api.port)),
            tls_verify: args.bool_or(
                "apiTlsVerify",
                existing.as_ref().map(|e| e.api.tls_verify).unwrap_or(true),
            ),
            ca_cert_path: args
                .opt_string("apiCaCertPath")
                .or_else(|| existing.as_ref().and_then(|e| e.api.ca_cert_path.clone())),
            timeout_ms: timeout_arg
                .map(|t| t.min(60_000))
                .or_else(|| existing.as_ref().map(|e| e.api.timeout_ms))
                .unwrap_or(15_000),
        },
    };
    merged.validate()?;

    if let Some(ref ex) = existing {
        let has_stored_secrets = (!ex.password.is_empty() && !args.contains_key("password"))
            || (!ex.read_password.as_deref().unwrap_or("").is_empty()
                && !args.contains_key("readPassword"));
        if has_stored_secrets {
            let host_changed = merged.host != ex.host;
            let rest_port_changed = merged.rest.resolved_port() != ex.rest.resolved_port();
            let api_port_changed = merged.api.resolved_port() != ex.api.resolved_port();
            let tls_weakened = (merged.rest.protocol == "http" && ex.rest.protocol == "https")
                || (!merged.api.tls && ex.api.tls)
                || (!merged.rest.tls_verify && ex.rest.tls_verify)
                || (!merged.api.tls_verify && ex.api.tls_verify)
                || merged.rest.ca_cert_path != ex.rest.ca_cert_path
                || merged.api.ca_cert_path != ex.api.ca_cert_path;
            if host_changed || rest_port_changed || api_port_changed || tls_weakened {
                let extra = if ex.read_password.is_some() {
                    " and 'readPassword'"
                } else {
                    ""
                };
                return Err(MikroTikError::gateway(format!(
                    "Changing host, port, CA certificate, or disabling TLS on existing router '{id}' requires explicitly re-supplying 'password'{extra}."
                ))
                .with_router(id)
                .with_hint("This prevents forwarding stored credentials to an unverified or plaintext endpoint.")
                .into());
            }
        }
    }

    ctx.manager.invalidate_router(id).await;
    let make_default = args.bool_field("makeDefault");
    ctx.manager.registry.upsert(merged.clone(), make_default)?;

    let mut data = sanitize_profile_for_output(
        &merged,
        ctx.manager.registry.get_default_router_id().as_deref(),
    );
    if persist {
        let p = persist_registry(&ctx.manager)?;
        data.insert("persisted".to_string(), Value::Bool(true));
        data.insert("persist_path".to_string(), Value::String(p));
    }

    Ok(build_single_result(
        &format!(
            "Router Profile {}",
            if action == "add" { "Added" } else { "Updated" }
        ),
        &merged.id,
        "gateway",
        Value::Object(data),
        fmt,
        None,
    ))
}

async fn manage_gateway_policy(
    args: &RosMap,
    ctx: &ToolExecContext,
) -> AppResult<CallToolResult> {
    let fmt = ResponseFormat::from_args(args);
    let Some(db) = ctx.manager.db.as_ref() else {
        return Err(MikroTikError::gateway(
            "SQLite gateway database is not attached in this process.",
        )
        .with_hint("Start gateway with MCP_DB_PATH or --db-path so settings, profiles, and policies persist in SQLite.")
        .into());
    };

    let action = args.str_field("action");
    if action == "get" {
        let profiles = db.list_router_profiles()?;
        let policies = db.list_access_policies()?;
        let data = serde_json::json!({
            "db_path": db.db_path,
            "bootstrapped": db.is_bootstrapped(),
            "bootstrap_source": db.get_schema_meta("bootstrap_source"),
            "bootstrap_completed": db.get_schema_meta("bootstrap_completed"),
            "default_router": db.get_default_router_id(),
            "routers_count": profiles.len(),
            "settings": db.get_persisted_settings(),
            "access_policies": policies,
        });
        return Ok(build_single_result(
            "Gateway Policy & SQLite State",
            "gateway",
            "gateway",
            data,
            fmt,
            None,
        ));
    }

    if action == "update_settings" {
        let settings_patch = args.obj_field("settings").ok_or_else(|| {
            AppError::msg("'settings' object is required for action='update_settings'.")
        })?;
        let updated = db.update_persisted_settings_json(settings_patch)?;
        ctx.manager.reload_http_security()?;
        return Ok(build_single_result(
            "Updated SQLite Gateway Settings",
            "gateway",
            "gateway",
            serde_json::json!({
                "db_path": db.db_path,
                "settings": updated,
            }),
            fmt,
            None,
        ));
    }

    let policy_id = args
        .opt_str("policy_id")
        .ok_or_else(|| AppError::msg(format!("'policy_id' is required for action='{action}'.")))?;

    if action == "upsert_token_policy" {
        let role = args.opt_str("role").unwrap_or("readonly");
        let label = args.opt_str("label");
        let token = args.opt_str("token");
        let deny_power = args.bool_field("deny_power_actions");
        let enabled = args.bool_or("enabled", true);
        let (summary, generated) =
            db.upsert_access_policy(policy_id, label, role, token, deny_power, Some(enabled))?;
        let mut data = serde_json::json!({
            "db_path": db.db_path,
            "policy": summary,
        });
        if let Some(gen_tok) = generated {
            if let Some(m) = data.as_object_mut() {
                m.insert("generated_token_once".to_string(), Value::String(gen_tok));
                m.insert(
                    "note".to_string(),
                    Value::String("Store this generated Bearer token securely; only its SHA-256 hash is saved in SQLite.".to_string()),
                );
            }
        }
        return Ok(build_single_result(
            &format!("Access Policy Saved ({policy_id})"),
            "gateway",
            "gateway",
            data,
            fmt,
            None,
        ));
    }

    if action == "enable_token_policy" || action == "disable_token_policy" {
        let en = action == "enable_token_policy";
        let ok = db.set_access_policy_enabled(policy_id, en)?;
        return Ok(build_single_result(
            &format!(
                "Access Policy {}",
                if en { "Enabled" } else { "Disabled" }
            ),
            "gateway",
            "gateway",
            serde_json::json!({
                "db_path": db.db_path,
                "policy_id": policy_id,
                "updated": ok,
            }),
            fmt,
            None,
        ));
    }

    let removed = db.delete_access_policy(policy_id)?;
    Ok(build_single_result(
        &format!("Access Policy Revoked ({policy_id})"),
        "gateway",
        "gateway",
        serde_json::json!({
            "db_path": db.db_path,
            "policy_id": policy_id,
            "removed": removed,
        }),
        fmt,
        None,
    ))
}
