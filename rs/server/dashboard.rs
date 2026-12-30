use crate::clients::binary_client::{ApiCommandOptions, RouterOsBinaryClient};
use crate::clients::rest_client::{value_to_ros_maps, RouterOsRestClient};
use crate::clients::{QueryMenuOptions, RequestedProtocol};
use crate::config::{
    detect_linux_gateway_ip, ApiConfig, GatewayRuntimeConfig, RestConfig, RouterProfile,
    TransportPreference,
};
use crate::errors::{AppError, AppResult};
use crate::logging::{McpAuditEntry, RouterLogMarker};
use crate::net_safety::{parse_string_list_val, validate_cidr_rules};
use crate::rbac::{is_valid_policy_role, scopes_to_access_role, MCP_ENDPOINT_SCOPES};
use crate::ros_val::{now_iso, RosMapExt};
use crate::server::http_gateway::{
    build_host_validation_policy, check_bearer_auth, check_ip_whitelist, GatewayHttpState,
    IpWhitelistCheck,
};
use crate::snapshots::{compute_unified_diff, SaveSnapshotInput};
use crate::storage::{GatewayDatabase, InitialGatewaySetup, InitialSetupResult, TokenResetResult};
use crate::tools::helpers::{export_full_router_config, ExportRouterConfigOptions};
use crate::{server_version, SERVER_NAME};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");

pub fn dashboard_router() -> Router<Arc<GatewayHttpState>> {
    Router::new()
        .route("/dashboard", get(get_dashboard_html))
        .route("/api/dashboard/setup/status", get(get_setup_status))
        .route("/api/dashboard/setup/test", post(post_setup_test))
        .route("/api/dashboard/setup", post(post_setup))
        .route("/api/dashboard/reset-token", post(post_reset_token))
        .route("/api/dashboard/overview", get(get_overview))
        .route("/api/dashboard/routers", get(get_routers).post(post_router_upsert))
        .route("/api/dashboard/routers/{router_id}", delete(delete_router))
        .route("/api/dashboard/routers/{router_id}/default", post(post_router_default))
        .route("/api/dashboard/routers/{router_id}/test", post(post_router_test))
        .route("/api/dashboard/policies", get(get_policies).post(post_policy_upsert))
        .route("/api/dashboard/policies/{id}/toggle", post(post_policy_toggle))
        .route("/api/dashboard/policies/{id}", delete(delete_policy))
        .route("/api/dashboard/settings", get(get_settings).post(post_settings))
        .route("/api/dashboard/ca", post(post_ca_cert))
        .route("/api/dashboard/audit", get(get_audit))
        .route("/api/dashboard/topology", get(get_topology))
        .route("/api/dashboard/snapshots", get(get_snapshots))
        .route("/api/dashboard/snapshots/capture", post(post_capture_snapshot))
        .route(
            "/api/dashboard/snapshots/{router_id}/{snapshot_id}/view",
            get(get_snapshot_view),
        )
        .route(
            "/api/dashboard/snapshots/{router_id}/{snapshot_id}/download",
            get(get_snapshot_download),
        )
        .route(
            "/api/dashboard/snapshots/{router_id}/{snapshot_id}/diff",
            get(get_snapshot_diff),
        )
        .route(
            "/api/dashboard/snapshots/{router_id}/{snapshot_id}",
            delete(delete_snapshot),
        )
        .route("/api/dashboard/incidents", get(get_incidents))
        .route("/api/dashboard/incidents/sweep", post(post_incidents_sweep))
        .route("/api/dashboard/audit-log", get(get_audit_log))
}

fn guard_dashboard(
    state: &GatewayHttpState,
    addr: Option<SocketAddr>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    require_auth: bool,
) -> Result<bool, Response> {
    let sec = state.security.read().unwrap().clone();
    if let Some(resp) = check_ip_whitelist(IpWhitelistCheck {
        allowed_rules: &sec.dashboard_allowed_ips,
        trusted_proxies: &sec.trusted_proxies,
        socket_ip: addr.map(|a| a.ip()),
        method,
        path,
        headers,
        context_name: "Web Dashboard",
        env_var_name: "MCP_DASHBOARD_ALLOWED_IPS",
    }) {
        return Err(resp);
    }

    if !require_auth {
        return Ok(sec.global_read_only);
    }

    let auth = check_bearer_auth(state, headers, MCP_ENDPOINT_SCOPES, false)?;

    let is_ro = sec.global_read_only
        || state.manager.get_effective_access_mode("admin") == "readonly"
        || !auth.scopes.iter().any(|s| s == "mikrotik:admin");
    Ok(is_ro)
}

fn guard_dashboard_auth(
    state: &GatewayHttpState,
    addr: Option<SocketAddr>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<crate::server::http_gateway::AuthContext, Response> {
    let sec = state.security.read().unwrap().clone();
    if let Some(resp) = check_ip_whitelist(IpWhitelistCheck {
        allowed_rules: &sec.dashboard_allowed_ips,
        trusted_proxies: &sec.trusted_proxies,
        socket_ip: addr.map(|a| a.ip()),
        method,
        path,
        headers,
        context_name: "Web Dashboard",
        env_var_name: "MCP_DASHBOARD_ALLOWED_IPS",
    }) {
        return Err(resp);
    }
    check_bearer_auth(state, headers, MCP_ENDPOINT_SCOPES, false)
}

fn guard_dashboard_admin(
    state: &GatewayHttpState,
    addr: Option<SocketAddr>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let is_ro = guard_dashboard(state, addr, method, path, headers, false)?;
    check_bearer_auth(state, headers, &["mikrotik:admin"], false)?;
    let connection_test = *method == Method::POST && path.starts_with("/api/dashboard/routers/") && path.ends_with("/test");
    let is_mutation = *method != Method::GET && !connection_test;
    if is_mutation && (is_ro || state.manager.get_effective_access_mode("admin") == "readonly") {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Gateway is in readOnlyMode. Disable readOnlyMode via POST /api/dashboard/settings first."
            })),
        )
            .into_response());
    }
    Ok(())
}

fn guard_dashboard_admin_allow_readonly(
    state: &GatewayHttpState,
    addr: Option<SocketAddr>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<bool, Response> {
    let is_ro = guard_dashboard(state, addr, method, path, headers, false)?;
    check_bearer_auth(state, headers, &["mikrotik:admin"], false)?;
    Ok(is_ro || state.manager.get_effective_access_mode("admin") == "readonly")
}

fn dashboard_csp_header() -> &'static str {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    static CSP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CSP.get_or_init(|| {
        let script_hash = DASHBOARD_HTML
            .split_once("<script>")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .map(|(body, _)| {
                let digest = Sha256::digest(body.as_bytes());
                format!(
                    "'sha256-{}'",
                    base64::engine::general_purpose::STANDARD.encode(digest)
                )
            })
            .unwrap_or_else(|| "'none'".to_string());
        format!(
            "default-src 'self'; script-src {script_hash}; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
        )
    })
    .as_str()
}

async fn get_dashboard_html(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(&state, Some(addr), &Method::GET, "/dashboard", &headers, false)
    {
        return resp;
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::HeaderName::from_static("x-content-type-options"),
                "nosniff",
            ),
            (header::HeaderName::from_static("x-frame-options"), "DENY"),
            (
                header::HeaderName::from_static("content-security-policy"),
                dashboard_csp_header(),
            ),
        ],
        DASHBOARD_HTML,
    )
        .into_response()
}

async fn get_overview(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/overview",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let default_id = state.manager.registry.get_default_router_id();
    let routers: Vec<Value> = state
        .manager
        .registry
        .list()
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "isDefault": default_id.as_deref() == Some(p.id.as_str()),
                "host": p.host,
                "description": p.description,
                "tags": p.tags,
                "transportPreference": p.transport_preference,
                "rest": {
                    "enabled": p.rest.enabled,
                    "protocol": p.rest.protocol,
                    "port": p.rest.resolved_port(),
                },
                "api": {
                    "enabled": p.api.enabled,
                    "tls": p.api.tls,
                    "port": p.api.resolved_port(),
                },
            })
        })
        .collect();

    let snap_store = Arc::clone(&state.manager.snapshot_store);
    let snap_count = tokio::task::spawn_blocking(move || {
        snap_store
            .list_snapshots(None)
            .map(|s| s.len())
            .unwrap_or(0)
    })
    .await
    .unwrap_or(0);

    let can_manage = check_bearer_auth(&state, &headers, &["mikrotik:admin"], false).is_ok();
    let display_mode = if is_ro && !can_manage {
        check_bearer_auth(&state, &headers, MCP_ENDPOINT_SCOPES, false)
            .map(|a| scopes_to_access_role(&a.scopes))
            .unwrap_or("readonly")
    } else if is_ro {
        "readonly"
    } else {
        "admin"
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "service": SERVER_NAME,
            "version": server_version(),
            "accessMode": display_mode,
            "canManageSettings": can_manage,
            "defaultRouter": default_id,
            "routers": routers,
            "watcher": state.manager.fleet_watcher.get_status(),
            "auditWriter": state.manager.audit_logger.writer_status(),
            "otlpTracer": state.manager.otlp_status(),
            "snapshotsCount": snap_count,
        })),
    )
        .into_response()
}

async fn get_audit(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/audit",
        &headers,
        true,
    ) {
        return resp;
    }
    let ids: Vec<String> = state
        .manager
        .registry
        .list()
        .into_iter()
        .map(|p| p.id)
        .collect();
    match crate::tools::security_audit_tools::run_security_audit(
        &state.manager,
        ids,
        RequestedProtocol::Auto,
        None,
    )
    .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_topology(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/topology",
        &headers,
        true,
    ) {
        return resp;
    }
    match crate::tools::topology_tools::build_fleet_topology(
        &state.manager,
        None,
        RequestedProtocol::Auto,
        None,
    )
    .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_snapshots(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/snapshots",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };
    let snap_store = Arc::clone(&state.manager.snapshot_store);
    let snapshots = tokio::task::spawn_blocking(move || {
        snap_store.list_snapshots(None).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    let storage_dir = if is_ro {
        "(local-snapshot-store)".to_string()
    } else {
        state
            .manager
            .snapshot_store
            .base_dir
            .to_string_lossy()
            .into_owned()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "storageDir": storage_dir,
            "snapshots": snapshots,
        })),
    )
        .into_response()
}

async fn post_capture_snapshot(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/snapshots/capture",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let started = Instant::now();
    let body_obj = body.as_object();
    let router_id = body_obj
        .and_then(|o| o.opt_str("routerId"))
        .map(ToString::to_string)
        .or_else(|| state.manager.registry.get_default_router_id())
        .unwrap_or_default();

    if is_ro {
        state.manager.audit_logger.record(McpAuditEntry {
            ts: now_iso(),
            router: (!router_id.is_empty()).then_some(router_id),
            protocol: Some("dashboard".to_string()),
            tool: "dashboard_snapshots".to_string(),
            action: "snapshot:capture".to_string(),
            target: None,
            mutating: true,
            status: "error".to_string(),
            duration_ms: started.elapsed().as_millis() as u64,
            args: None,
            error: Some("Read-only token cannot capture new snapshots.".to_string()),
        }).await;
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Read-only token cannot capture new snapshots." })),
        )
            .into_response();
    }

    if router_id.is_empty() || !state.manager.registry.has(&router_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Invalid or unknown router '{router_id}'") })),
        )
            .into_response();
    }

    let label = body_obj.and_then(|o| o.opt_string("label"));
    let show_sensitive = body_obj.is_some_and(|o| o.bool_field("showSensitive"));
    let mgr = Arc::clone(&state.manager);
    let rid = router_id.clone();
    let lbl_clone = label.clone();

    let res = mgr
        .with_router_lock(&rid, || async {
            mgr.audit_logger
                .ensure_router_audit_logging(&mgr, Some(&rid))
                .await;
            let exported = export_full_router_config(
                &mgr,
                ExportRouterConfigOptions {
                    router_id: Some(rid.clone()),
                    show_sensitive,
                    ..Default::default()
                },
            )
            .await?;

            let mut version = None;
            let mut board = None;
            if let Ok(res_info) = mgr
                .query_menu(QueryMenuOptions {
                    router_id: Some(rid.clone()),
                    menu_path: "system/resource".to_string(),
                    proplist: Some("version,board-name".to_string()),
                    ..Default::default()
                })
                .await
            {
                if let Some(first) = res_info.items.first() {
                    version = first.opt_string("version");
                    board = first.opt_string("board-name");
                }
            }

            let snap_store = Arc::clone(&mgr.snapshot_store);
            let input = SaveSnapshotInput {
                router_id: rid.clone(),
                rsc: exported.rsc,
                label: lbl_clone,
                menu_path: None,
                show_sensitive,
                router_version: version,
                board_name: board,
                retention: None,
                truncated: exported.truncated,
                incomplete: exported.incomplete,
                menu_errors: exported.menu_errors,
            };
            tokio::task::spawn_blocking(move || snap_store.save_snapshot(input))
                .await
                .map_err(|e| AppError::msg(e.to_string()))?
        })
        .await;

    let mut args_map = Map::new();
    args_map.insert("routerId".to_string(), Value::String(router_id.clone()));
    if let Some(ref l) = label {
        args_map.insert("label".to_string(), Value::String(l.clone()));
    }
    args_map.insert("showSensitive".to_string(), Value::Bool(show_sensitive));

    match res {
        Ok(meta) => {
            let entry = state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:capture".to_string(),
                target: Some(meta.id.clone()),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: Some(args_map),
                error: None,
            }).await;
            state
                .manager
                .audit_logger
                .emit_router_marker(
                    &state.manager,
                    RouterLogMarker {
                        router_id: Some(&router_id),
                        tool: &entry.tool,
                        action: &entry.action,
                        target: entry.target.as_deref(),
                        status: "ok",
                        error: None,
                    },
                )
                .await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "snapshot": meta })),
            )
                .into_response()
        }
        Err(err) => {
            let err_str = err.to_string();
            let entry = state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:capture".to_string(),
                target: label,
                mutating: true,
                status: "error".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: Some(args_map),
                error: Some(err_str.clone()),
            }).await;
            state
                .manager
                .audit_logger
                .emit_router_marker(
                    &state.manager,
                    RouterLogMarker {
                        router_id: Some(&router_id),
                        tool: &entry.tool,
                        action: &entry.action,
                        target: entry.target.as_deref(),
                        status: "error",
                        error: entry.error.as_deref(),
                    },
                )
                .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err_str })),
            )
                .into_response()
        }
    }
}

async fn get_snapshot_view(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((router_id, snapshot_id)): AxumPath<(String, String)>,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/snapshots/view",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let snap_store = Arc::clone(&state.manager.snapshot_store);
    let rid_view = router_id.clone();
    let sid_view = snapshot_id.clone();
    let read_res = tokio::task::spawn_blocking(move || snap_store.read_snapshot_full(&rid_view, &sid_view))
        .await
        .map_err(|e| AppError::msg(e.to_string()))
        .and_then(|r| r);
    match read_res {
        Ok((meta, rsc)) => {
            if is_ro && meta.show_sensitive {
                state.manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id.clone()),
                    protocol: Some("dashboard".to_string()),
                    tool: "dashboard_snapshots".to_string(),
                    action: "snapshot:view".to_string(),
                    target: Some(snapshot_id.clone()),
                    mutating: false,
                    status: "denied".to_string(),
                    duration_ms: 0,
                    args: None,
                    error: Some("Read-only token denied showSensitive snapshot".to_string()),
                }).await;
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Read-only token cannot view snapshots captured with showSensitive=true."
                    })),
                )
                    .into_response();
            }
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:view".to_string(),
                target: Some(snapshot_id),
                mutating: false,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(serde_json::json!({ "meta": meta, "rsc": rsc }))).into_response()
        }
        Err(err) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:view".to_string(),
                target: Some(snapshot_id),
                mutating: false,
                status: "error".to_string(),
                duration_ms: 0,
                args: None,
                error: Some(err.to_string()),
            }).await;
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

async fn get_snapshot_download(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((router_id, snapshot_id)): AxumPath<(String, String)>,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/snapshots/download",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let snap_store = Arc::clone(&state.manager.snapshot_store);
    let rid_dl = router_id.clone();
    let sid_dl = snapshot_id.clone();
    let dl_res = tokio::task::spawn_blocking(move || snap_store.read_snapshot_full(&rid_dl, &sid_dl))
        .await
        .map_err(|e| AppError::msg(e.to_string()))
        .and_then(|r| r);
    match dl_res {
        Ok((meta, rsc)) => {
            if is_ro && meta.show_sensitive {
                state.manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id.clone()),
                    protocol: Some("dashboard".to_string()),
                    tool: "dashboard_snapshots".to_string(),
                    action: "snapshot:download".to_string(),
                    target: Some(snapshot_id.clone()),
                    mutating: false,
                    status: "denied".to_string(),
                    duration_ms: 0,
                    args: None,
                    error: Some("Read-only token denied showSensitive snapshot".to_string()),
                }).await;
                return (
                    StatusCode::FORBIDDEN,
                    "Read-only token cannot download snapshots captured with showSensitive=true.",
                )
                    .into_response();
            }
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:download".to_string(),
                target: Some(snapshot_id),
                mutating: false,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            let disp = format!("attachment; filename=\"{}.rsc\"", meta.id);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                    (header::CONTENT_DISPOSITION, disp),
                ],
                rsc,
            )
                .into_response()
        }
        Err(err) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:download".to_string(),
                target: Some(snapshot_id),
                mutating: false,
                status: "error".to_string(),
                duration_ms: 0,
                args: None,
                error: Some(err.to_string()),
            }).await;
            (StatusCode::NOT_FOUND, err.to_string()).into_response()
        }
    }
}

async fn get_snapshot_diff(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((router_id, snapshot_id)): AxumPath<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/snapshots/diff",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let started = Instant::now();
    let to = query.get("to").map(String::as_str).unwrap_or("live");
    if is_ro && to == "live" {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Read-only token cannot run live router export diff; compare two stored non-sensitive snapshots instead."
            })),
        )
            .into_response();
    }

    let snap_store = Arc::clone(&state.manager.snapshot_store);
    let rid_from = router_id.clone();
    let sid_from = snapshot_id.clone();
    let from_res = tokio::task::spawn_blocking(move || snap_store.read_snapshot_full(&rid_from, &sid_from))
        .await
        .map_err(|e| AppError::msg(e.to_string()))
        .and_then(|r| r);
    let (from_meta, from_rsc) = match from_res {
        Ok(x) => x,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    };

    if is_ro && from_meta.show_sensitive {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Read-only token cannot diff snapshots captured with showSensitive=true."
            })),
        )
            .into_response();
    }

    let (to_rsc, to_label, to_meta) = if to == "live" {
        let mgr = Arc::clone(&state.manager);
        let rid = router_id.clone();
        let show_sens = from_meta.show_sensitive;
        let exp_res = mgr
            .with_router_lock(&rid, || async {
                mgr.audit_logger
                    .ensure_router_audit_logging(&mgr, Some(&rid))
                    .await;
                export_full_router_config(
                    &mgr,
                    ExportRouterConfigOptions {
                        router_id: Some(rid.clone()),
                        show_sensitive: show_sens,
                        ..Default::default()
                    },
                )
                .await
            })
            .await;

        match exp_res {
            Ok(exported) => {
                let mut args_m = Map::new();
                args_m.insert("routerId".to_string(), Value::String(router_id.clone()));
                args_m.insert("snapshotId".to_string(), Value::String(snapshot_id.clone()));
                args_m.insert("showSensitive".to_string(), Value::Bool(show_sens));
                state.manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id.clone()),
                    protocol: Some("dashboard".to_string()),
                    tool: "dashboard_snapshots".to_string(),
                    action: "snapshot:diff_live".to_string(),
                    target: Some(from_meta.id.clone()),
                    mutating: true,
                    status: "ok".to_string(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    args: Some(args_m),
                    error: None,
                }).await;
                (
                    exported.rsc,
                    format!("live:{router_id}"),
                    serde_json::json!({ "source": "live", "routerId": router_id }),
                )
            }
            Err(err) => {
                let err_s = err.to_string();
                state.manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id),
                    protocol: Some("dashboard".to_string()),
                    tool: "dashboard_snapshots".to_string(),
                    action: "snapshot:diff_live".to_string(),
                    target: Some(snapshot_id),
                    mutating: true,
                    status: "error".to_string(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    args: None,
                    error: Some(err_s.clone()),
                }).await;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": err_s })),
                )
                    .into_response();
            }
        }
    } else {
        let snap_store = Arc::clone(&state.manager.snapshot_store);
        let rid_to = router_id.clone();
        let to_id = to.to_string();
        let to_res = tokio::task::spawn_blocking(move || snap_store.read_snapshot_full(&rid_to, &to_id))
            .await
            .map_err(|e| AppError::msg(e.to_string()))
            .and_then(|r| r);
        match to_res {
            Ok((tm, tr)) => {
                if is_ro && tm.show_sensitive {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Read-only token cannot diff snapshots captured with showSensitive=true."
                        })),
                    )
                        .into_response();
                }
                let lbl = format!("{router_id}/{}", tm.id);
                let meta_j = serde_json::json!({
                    "source": "snapshot",
                    "id": tm.id,
                    "createdAt": tm.created_at,
                });
                (tr, lbl, meta_j)
            }
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": err.to_string() })),
                )
                    .into_response()
            }
        }
    };

    let diff = compute_unified_diff(
        &from_rsc,
        &to_rsc,
        &format!("{router_id}/{}", from_meta.id),
        &to_label,
        3,
        28_000,
    );

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "from": from_meta,
            "to": to_meta,
            "identical": diff.identical,
            "addedLines": diff.added_lines,
            "removedLines": diff.removed_lines,
            "hunkCount": diff.hunk_count,
            "unifiedDiff": diff.unified_diff,
            "truncated": diff.truncated,
        })),
    )
        .into_response()
}

async fn delete_snapshot(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((router_id, snapshot_id)): AxumPath<(String, String)>,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::DELETE,
        "/api/dashboard/snapshots",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    let started = Instant::now();
    if is_ro {
        state.manager.audit_logger.record(McpAuditEntry {
            ts: now_iso(),
            router: Some(router_id),
            protocol: Some("dashboard".to_string()),
            tool: "dashboard_snapshots".to_string(),
            action: "snapshot:delete".to_string(),
            target: Some(snapshot_id),
            mutating: true,
            status: "error".to_string(),
            duration_ms: started.elapsed().as_millis() as u64,
            args: None,
            error: Some("Read-only token cannot delete snapshots.".to_string()),
        }).await;
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Read-only token cannot delete snapshots." })),
        )
            .into_response();
    }

    let mgr = Arc::clone(&state.manager);
    let rid = router_id.clone();
    let sid = snapshot_id.clone();
    let del_res = if mgr.registry.has(&rid) {
        mgr.with_router_lock(&rid, || async {
            let ss = Arc::clone(&mgr.snapshot_store);
            let r = rid.clone();
            let s = sid.clone();
            tokio::task::spawn_blocking(move || ss.delete_snapshot(&r, &s))
                .await
                .map_err(|e| AppError::msg(e.to_string()))?
        })
        .await
    } else {
        let ss = Arc::clone(&mgr.snapshot_store);
        let r = rid.clone();
        let s = sid.clone();
        tokio::task::spawn_blocking(move || ss.delete_snapshot(&r, &s))
            .await
            .map_err(|e| AppError::msg(e.to_string()))
            .and_then(|x| x)
    };

    let mut args_m = Map::new();
    args_m.insert("routerId".to_string(), Value::String(router_id.clone()));
    args_m.insert("snapshotId".to_string(), Value::String(snapshot_id.clone()));

    match del_res {
        Ok(removed) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:delete".to_string(),
                target: Some(snapshot_id.clone()),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: Some(args_m),
                error: None,
            }).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": removed, "snapshotId": snapshot_id })),
            )
                .into_response()
        }
        Err(err) => {
            let err_s = err.to_string();
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_snapshots".to_string(),
                action: "snapshot:delete".to_string(),
                target: Some(snapshot_id),
                mutating: true,
                status: "error".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: None,
                error: Some(err_s.clone()),
            }).await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err_s })),
            )
                .into_response()
        }
    }
}

async fn get_incidents(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/incidents",
        &headers,
        true,
    ) {
        return resp;
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": state.manager.fleet_watcher.get_status(),
            "incidents": state.manager.fleet_watcher.list_incidents(None, None, None, None, Some("all")),
        })),
    )
        .into_response()
}

async fn post_incidents_sweep(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let is_ro = match guard_dashboard(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/incidents/sweep",
        &headers,
        true,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };

    if is_ro {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Read-only token cannot trigger active fleet sweeps." })),
        )
            .into_response();
    }

    let started = Instant::now();
    match state.manager.fleet_watcher.run_check_now(None).await {
        Ok(summary) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some("fleet".to_string()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_incidents".to_string(),
                action: "incidents:sweep".to_string(),
                target: None,
                mutating: true,
                status: "ok".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(summary)).into_response()
        }
        Err(err) => {
            let err_s = err.to_string();
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some("fleet".to_string()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_incidents".to_string(),
                action: "incidents:sweep".to_string(),
                target: None,
                mutating: true,
                status: "error".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: None,
                error: Some(err_s.clone()),
            }).await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err_s })),
            )
                .into_response()
        }
    }
}

async fn get_audit_log(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/audit-log",
        &headers,
        true,
    ) {
        return resp;
    }
    let logger = Arc::clone(&state.manager.audit_logger);
    let entries: Vec<_> = tokio::task::spawn_blocking(move || {
        logger
            .query(None, false, None, None, true)
            .into_iter()
            .take(100)
            .collect()
    })
    .await
    .unwrap_or_default();
    (StatusCode::OK, Json(serde_json::json!({ "entries": entries }))).into_response()
}

fn random_hex_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn normalize_ca_pem(pem: &str) -> AppResult<String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AppError::validation(format!("Invalid X.509 PEM certificate: {e}")))?;
    if certs.is_empty() {
        return Err(AppError::validation("Enter at least one X.509 CA certificate."));
    }

    let mut roots = rustls::RootCertStore::empty();
    let mut normalized = String::new();
    for cert in certs {
        roots
            .add(cert.clone())
            .map_err(|e| AppError::validation(format!("Invalid root CA certificate: {e}")))?;
        normalized.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = STANDARD.encode(cert.as_ref());
        for start in (0..encoded.len()).step_by(64) {
            normalized.push_str(&encoded[start..(start + 64).min(encoded.len())]);
            normalized.push('\n');
        }
        normalized.push_str("-----END CERTIFICATE-----\n");
    }
    Ok(normalized)
}

fn err_response(err: AppError) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn sanitize_router_for_ui_scoped(
    p: &RouterProfile,
    default_id: Option<&str>,
    redact_for_readonly: bool,
) -> Value {
    let mut v = sanitize_router_for_ui(p, default_id);
    if redact_for_readonly {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("username".to_string(), Value::Null);
            if let Some(rest) = obj.get_mut("rest").and_then(Value::as_object_mut) {
                rest.insert("caCertPath".to_string(), Value::Null);
            }
            if let Some(api) = obj.get_mut("api").and_then(Value::as_object_mut) {
                api.insert("caCertPath".to_string(), Value::Null);
            }
        }
    }
    v
}

fn sanitize_router_for_ui(p: &RouterProfile, default_id: Option<&str>) -> Value {
    serde_json::json!({
        "id": p.id,
        "isDefault": default_id == Some(p.id.as_str()),
        "host": p.host,
        "description": p.description,
        "tags": p.tags,
        "transportPreference": p.transport_preference,
        "username": p.username,
        "hasPassword": !p.password.is_empty(),
        "readUsername": p.read_username,
        "hasReadPassword": p.read_password.as_ref().is_some_and(|s| !s.is_empty()),
        "rest": {
            "enabled": p.rest.enabled,
            "protocol": p.rest.protocol,
            "port": p.rest.port,
            "resolvedPort": p.rest.resolved_port(),
            "basePath": p.rest.base_path,
            "tlsVerify": p.rest.tls_verify,
            "caCertPath": p.rest.ca_cert_path,
            "timeoutMs": p.rest.timeout_ms,
        },
        "api": {
            "enabled": p.api.enabled,
            "tls": p.api.tls,
            "port": p.api.port,
            "resolvedPort": p.api.resolved_port(),
            "tlsVerify": p.api.tls_verify,
            "caCertPath": p.api.ca_cert_path,
            "timeoutMs": p.api.timeout_ms,
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DashboardRouterPayload {
    pub id: String,
    pub host: String,
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub transport_preference: Option<String>,
    pub username: String,
    pub password: Option<String>,
    pub read_username: Option<String>,
    pub read_password: Option<String>,
    pub clear_read_account: Option<bool>,
    pub rest_enabled: Option<bool>,
    pub rest_protocol: Option<String>,
    pub rest_port: Option<u16>,
    pub rest_base_path: Option<String>,
    pub tls_verify: Option<bool>,
    pub rest_tls_verify: Option<bool>,
    pub api_tls_verify: Option<bool>,
    pub rest_timeout_ms: Option<u64>,
    pub api_timeout_ms: Option<u64>,
    pub api_enabled: Option<bool>,
    pub api_tls: Option<bool>,
    pub api_port: Option<u16>,
    pub ca_cert_path: Option<String>,
    pub make_default: Option<bool>,
}

fn build_profile_from_payload(
    state: &GatewayHttpState,
    payload: DashboardRouterPayload,
) -> AppResult<RouterProfile> {
    let id = payload.id.trim().to_string();
    let raw_host = payload.host.trim();
    let host = if raw_host.eq_ignore_ascii_case("auto") {
        detect_linux_gateway_ip().ok_or_else(|| {
            AppError::validation(
                "Could not auto-detect gateway IP from /proc/net/route; please enter router IP or hostname explicitly.",
            )
        })?
    } else {
        raw_host.to_string()
    };

    let existing = (!id.is_empty() && state.manager.registry.has(&id))
        .then(|| state.manager.registry.resolve(Some(&id)).ok())
        .flatten();
    let username = payload.username.trim().to_string();
    if username.is_empty() {
        return Err(AppError::validation("Router username is required."));
    }

    let password_supplied = payload.password.as_deref().is_some_and(|pw| !pw.is_empty());
    let password = match payload.password.as_deref() {
        Some(pw) if !pw.is_empty() => pw.to_string(),
        _ => existing
            .as_ref()
            .map(|e| e.password.clone())
            .unwrap_or_default(),
    };

    let read_password_supplied = payload
        .read_password
        .as_deref()
        .is_some_and(|pw| !pw.is_empty());
    let (read_username, read_password) = if payload.clear_read_account.unwrap_or(false) {
        (None, None)
    } else {
        let ru = payload
            .read_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| existing.as_ref().and_then(|e| e.read_username.clone()));
        let rp = if ru.is_some() {
            match payload.read_password.as_deref() {
                Some(pw) if !pw.is_empty() => Some(pw.to_string()),
                _ => existing.as_ref().and_then(|e| e.read_password.clone()),
            }
        } else {
            None
        };
        (ru, rp)
    };

    if payload
        .ca_cert_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(AppError::validation(
            "Setting 'caCertPath' via the dashboard API is disabled; upload the CA certificate as PEM via POST /api/dashboard/ca.",
        ));
    }

    let pref = match payload.transport_preference.as_deref() {
        Some(s) if !s.trim().is_empty() => TransportPreference::parse_str(s)?,
        _ => existing
            .as_ref()
            .map(|e| e.transport_preference)
            .unwrap_or(TransportPreference::Auto),
    };

    let rest_proto = match payload
        .rest_protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("http") => "http".to_string(),
        Some("https") => "https".to_string(),
        Some(other) => {
            return Err(AppError::validation(format!(
                "Invalid restProtocol '{other}': must be 'https' or 'http'."
            )));
        }
        None => existing
            .as_ref()
            .map(|e| e.rest.protocol.clone())
            .unwrap_or_else(|| "https".to_string()),
    };

    let profile = RouterProfile {
        id,
        host,
        description: payload
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        tags: payload
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        transport_preference: pref,
        username,
        password,
        read_username,
        read_password,
        rest: RestConfig {
            enabled: payload
                .rest_enabled
                .unwrap_or_else(|| existing.as_ref().map(|e| e.rest.enabled).unwrap_or(true)),
            protocol: rest_proto,
            port: payload
                .rest_port
                .or_else(|| existing.as_ref().and_then(|e| e.rest.port)),
            base_path: payload
                .rest_base_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| existing.as_ref().map(|e| e.rest.base_path.clone()))
                .unwrap_or_else(|| "/rest".to_string()),
            tls_verify: payload
                .rest_tls_verify
                .or(payload.tls_verify)
                .unwrap_or_else(|| existing.as_ref().map(|e| e.rest.tls_verify).unwrap_or(true)),
            ca_cert_path: existing.as_ref().and_then(|e| e.rest.ca_cert_path.clone()),
            timeout_ms: payload.rest_timeout_ms
                .or_else(|| existing.as_ref().map(|e| e.rest.timeout_ms))
                .unwrap_or(30_000),
        },
        api: ApiConfig {
            enabled: payload
                .api_enabled
                .unwrap_or_else(|| existing.as_ref().map(|e| e.api.enabled).unwrap_or(true)),
            tls: payload
                .api_tls
                .unwrap_or_else(|| existing.as_ref().map(|e| e.api.tls).unwrap_or(true)),
            port: payload
                .api_port
                .or_else(|| existing.as_ref().and_then(|e| e.api.port)),
            tls_verify: payload
                .api_tls_verify
                .or(payload.tls_verify)
                .unwrap_or_else(|| existing.as_ref().map(|e| e.api.tls_verify).unwrap_or(true)),
            ca_cert_path: existing.as_ref().and_then(|e| e.api.ca_cert_path.clone()),
            timeout_ms: payload.api_timeout_ms
                .or_else(|| existing.as_ref().map(|e| e.api.timeout_ms))
                .unwrap_or(15_000),
        },
    };
    profile.validate()?;
    if let Some(ref ex) = existing {
        profile.ensure_credentials_resupplied(ex, password_supplied, read_password_supplied)?;
    }
    Ok(profile)
}

async fn get_setup_status(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/setup/status",
        &headers,
        false,
    ) {
        return resp;
    }
    let (setup_required, reset_required) = if let Some(db) = state.manager.db.as_ref().map(Arc::clone) {
        let allow_no_auth = state.allow_insecure_no_auth;
        tokio::task::spawn_blocking(move || {
            if !allow_no_auth {
                if let Err(err) = db.process_reset_trigger_file() {
                    eprintln!("[mikrotik-mcp-gateway] Warning: ignored reset trigger on status check: {err}");
                }
            }
            (
                db.is_setup_required(allow_no_auth),
                db.is_reset_required(allow_no_auth),
            )
        })
        .await
        .unwrap_or((false, false))
    } else {
        (false, false)
    };
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let req_hostname = url::Url::parse(&format!("http://{req_host}"))
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string));

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "setupRequired": setup_required,
            "resetRequired": reset_required,
            "version": server_version(),
            "requestHost": req_hostname,
        })),
    )
        .into_response()
}

fn setup_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

fn setup_closed() -> Response {
    setup_error(
        StatusCode::CONFLICT,
        "Initial setup has already been completed. Sign in with an admin Bearer token.",
    )
}

fn setup_invalid_code() -> Response {
    setup_error(
        StatusCode::FORBIDDEN,
        "Invalid initial setup code. Open the current setup-code.txt in the gateway data volume.",
    )
}

fn authorize_initial_setup(
    state: &GatewayHttpState,
    addr: SocketAddr,
    path: &str,
    headers: &HeaderMap,
    body: &Value,
) -> Result<(Arc<GatewayDatabase>, String), Response> {
    guard_dashboard(state, Some(addr), &Method::POST, path, headers, false)?;
    let Some(db) = &state.manager.db else {
        return Err(setup_error(StatusCode::SERVICE_UNAVAILABLE, "Gateway database is unavailable."));
    };
    if !db.is_setup_required(state.allow_insecure_no_auth) {
        return Err(setup_closed());
    }
    let code = body.get("setupCode").and_then(Value::as_str).unwrap_or("").trim();
    if !db.verify_setup_code(code) {
        return Err(setup_invalid_code());
    }
    Ok((Arc::clone(db), code.to_string()))
}

fn initial_router(
    state: &GatewayHttpState,
    body: &Value,
) -> AppResult<(RouterProfile, Option<String>)> {
    let router = body
        .get("router")
        .ok_or_else(|| AppError::validation("Enter the MikroTik IP address, login, and password."))?;
    let payload: DashboardRouterPayload = serde_json::from_value(router.clone())
        .map_err(|e| AppError::validation(format!("Invalid router settings: {e}")))?;
    if payload.password.as_deref().is_none_or(str::is_empty) {
        return Err(AppError::validation("Enter the MikroTik password."));
    }
    if payload.ca_cert_path.is_some() {
        return Err(AppError::validation("Provide the CA certificate as PEM."));
    }

    let mut profile = build_profile_from_payload(state, payload)?;
    // Parse a host component only. The transport and port are independent fields.
    if profile.host.parse::<std::net::IpAddr>().is_err() {
        let host = url::Host::parse(&profile.host)
            .map_err(|_| AppError::validation("Enter a valid MikroTik IP address or hostname."))?;
        profile.host = match host {
            url::Host::Ipv6(ip) => ip.to_string(),
            other => other.to_string(),
        };
    }
    let root_ca = body
        .get("caPem")
        .and_then(Value::as_str)
        .filter(|pem| !pem.trim().is_empty())
        .map(normalize_ca_pem)
        .transpose()?;
    Ok((profile, root_ca))
}

async fn test_initial_router(
    profile: &RouterProfile,
    root_ca: Option<&str>,
) -> AppResult<(&'static str, String)> {
    let mut attempted = Vec::new();
    if profile.rest.enabled && profile.transport_preference != TransportPreference::Api {
        attempted.push("REST");
        let opts = Some(vec![(".proplist".to_string(), "version".to_string())]);
        let client = RouterOsRestClient::with_root_ca(profile.clone(), root_ca)?;
        if let Ok(raw) = client
            .get("system/resource", opts, Some(profile.rest.timeout_ms.min(8_000)))
            .await
        {
            let items = value_to_ros_maps(raw);
            if let Some(version) = items.first().and_then(|item| item.opt_str("version")) {
                return Ok(("rest", version.to_string()));
            }
        }
    }
    if profile.api.enabled && profile.transport_preference != TransportPreference::Rest {
        attempted.push("API");
        let client = RouterOsBinaryClient::with_root_ca(profile.clone(), root_ca.map(str::to_string));
        let timeout_ms = profile.api.timeout_ms.min(8_000);
        let result = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            client.execute(ApiCommandOptions {
                command: "/system/resource/print".to_string(),
                proplist: Some("version".to_string()),
                timeout_ms: Some(timeout_ms),
                ..Default::default()
            }),
        )
        .await;
        client.close().await;
        if let Ok(Ok(result)) = result {
            if let Some(version) = result.items.first().and_then(|item| item.get("version")) {
                return Ok(("api", version.clone()));
            }
        }
    }
    if attempted.is_empty() {
        return Err(AppError::validation("Enable the selected MikroTik transport."));
    }
    Err(AppError::validation(format!(
        "Could not connect to MikroTik over {}. Check the IP, login, password, service port, and TLS settings.",
        attempted.join(" or ")
    )))
}

async fn post_setup_test(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (db, code) = match authorize_initial_setup(
        &state, addr, "/api/dashboard/setup/test", &headers, &body,
    ) {
        Ok(authorized) => authorized,
        Err(resp) => return resp,
    };
    let _guard = state.setup_lock.lock().await;
    if !db.is_setup_required(state.allow_insecure_no_auth) {
        return setup_closed();
    }
    if !db.verify_setup_code(&code) {
        return setup_invalid_code();
    }
    let (profile, root_ca) = match initial_router(&state, &body) {
        Ok(settings) => settings,
        Err(e) => return err_response(e),
    };
    let started = Instant::now();
    match test_initial_router(&profile, root_ca.as_deref()).await {
        Ok((protocol, version)) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(profile.id.clone()),
                protocol: Some(protocol.to_string()),
                tool: "dashboard_setup".to_string(),
                action: "setup:test".to_string(),
                target: Some(profile.id.clone()),
                mutating: false,
                status: "ok".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: None,
                error: None,
            }).await;
            (
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "ok": true,
                    "router": sanitize_router_for_ui(&profile, None),
                    "protocol": protocol,
                    "version": version,
                })),
            )
                .into_response()
        }
        Err(e) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(profile.id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_setup".to_string(),
                action: "setup:test".to_string(),
                target: Some(profile.id.clone()),
                mutating: false,
                status: "error".to_string(),
                duration_ms: started.elapsed().as_millis() as u64,
                args: None,
                error: Some(e.to_string()),
            }).await;
            err_response(e)
        }
    }
}

async fn post_setup(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (db, code) = match authorize_initial_setup(
        &state, addr, "/api/dashboard/setup", &headers, &body,
    ) {
        Ok(authorized) => authorized,
        Err(resp) => return resp,
    };

    let _guard = state.setup_lock.lock().await;
    if !db.is_setup_required(state.allow_insecure_no_auth) {
        return setup_closed();
    }
    if !db.verify_setup_code(&code) {
        return setup_invalid_code();
    }

    let token_field = |key| {
        body.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let admin_token = token_field("adminToken").map_or_else(|| random_hex_token(24), str::to_string);
    let readonly_token = token_field("readonlyToken");
    let ingest_token = token_field("ingestToken");
    let mut seen = std::collections::HashSet::from([code.as_str()]);
    for token in [Some(admin_token.as_str()), readonly_token, ingest_token].into_iter().flatten() {
        if GatewayDatabase::validate_bearer_token(token).is_err() {
            return setup_error(StatusCode::BAD_REQUEST, "Bearer tokens must contain 12–256 visible ASCII characters.");
        }
        if !seen.insert(token) {
            return setup_error(StatusCode::BAD_REQUEST, "Use different values for the setup code and each Bearer token.");
        }
    }

    let mut allowed_hosts = parse_string_list_val(body.get("allowedHosts"));
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| url::Url::parse(&format!("http://{v}")).ok())
        .and_then(|u| u.host_str().map(str::to_string))
    {
        if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
            allowed_hosts.push(host);
        }
    }
    let test_runtime = GatewayRuntimeConfig {
        http_host: state.base_http_host.clone(),
        allowed_hosts: allowed_hosts.clone(),
        ..Default::default()
    };
    if let Err(e) = build_host_validation_policy(&test_runtime) {
        return err_response(e);
    }

    let allowed_client_ips = parse_string_list_val(body.get("allowedClientIps"));
    let dashboard_allowed_ips = parse_string_list_val(body.get("dashboardAllowedIps"));
    let ingest_allowed_ips = parse_string_list_val(body.get("ingestAllowedIps"));
    let trusted_proxies = parse_string_list_val(body.get("trustedProxies"));
    for (list, name) in [
        (&allowed_client_ips, "allowedClientIps"),
        (&dashboard_allowed_ips, "dashboardAllowedIps"),
        (&ingest_allowed_ips, "ingestAllowedIps"),
        (&trusted_proxies, "trustedProxies"),
    ] {
        if let Err(e) = validate_cidr_rules(list, name) {
            return err_response(e);
        }
    }
    for list in [&allowed_client_ips, &dashboard_allowed_ips] {
        if check_ip_whitelist(IpWhitelistCheck {
            allowed_rules: list,
            trusted_proxies: &trusted_proxies,
            socket_ip: Some(addr.ip()),
            method: &Method::POST,
            path: "/api/dashboard/setup",
            headers: &headers,
            context_name: "Web Dashboard",
            env_var_name: "Allowed IPs",
        })
        .is_some()
        {
            return setup_error(StatusCode::BAD_REQUEST, "Include your current connection in the client and Dashboard IP allowlists.");
        }
    }

    let (mut profile, root_ca) = match initial_router(&state, &body) {
        Ok(settings) => settings,
        Err(e) => return err_response(e),
    };
    match test_initial_router(&profile, root_ca.as_deref()).await {
        Ok(("api", _)) if profile.transport_preference == TransportPreference::Auto => {
            profile.transport_preference = TransportPreference::Api;
        }
        Ok(_) => {}
        Err(e) => return err_response(e),
    }

    let mut settings_patch = Map::new();
    for (key, values) in [
        ("allowedHosts", allowed_hosts),
        ("allowedClientIps", allowed_client_ips),
        ("dashboardAllowedIps", dashboard_allowed_ips),
        ("ingestAllowedIps", ingest_allowed_ips),
        ("trustedProxies", trusted_proxies),
    ] {
        settings_patch.insert(key.to_string(), Value::Array(values.into_iter().map(Value::String).collect()));
    }
    if let Some(pem) = root_ca {
        settings_patch.insert("rootCaPem".to_string(), Value::String(pem));
    }
    match db.complete_initial_setup(InitialGatewaySetup {
        router: Some(&profile),
        settings_patch: &settings_patch,
        admin_token: &admin_token,
        readonly_token,
        ingest_token,
        setup_code: &code,
    }) {
        Ok(InitialSetupResult::Complete) => {}
        Ok(InitialSetupResult::AlreadyComplete) => return setup_closed(),
        Ok(InitialSetupResult::InvalidCode) => return setup_invalid_code(),
        Err(e) => return err_response(e),
    }
    db.remove_setup_code_file();

    let router_reload = state.manager.registry.reload_database_profiles();
    let security_reload = state.reload_security_from_db();
    let runtime_reload_failed = router_reload.is_err() || security_reload.is_err();
    state.manager.audit_logger.record(McpAuditEntry {
        ts: now_iso(),
        router: Some(profile.id.clone()),
        protocol: Some("dashboard".to_string()),
        tool: "dashboard_setup".to_string(),
        action: "initial_setup".to_string(),
        target: Some(profile.id.clone()),
        mutating: true,
        status: "ok".to_string(),
        duration_ms: 0,
        args: None,
        error: None,
    }).await;

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "adminToken": admin_token,
            "readonlyToken": readonly_token,
            "ingestToken": ingest_token,
            "routerId": profile.id,
            "restartRequired": runtime_reload_failed,
        })),
    )
        .into_response()
}

async fn post_reset_token(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = guard_dashboard(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/reset-token",
        &headers,
        false,
    ) {
        return resp;
    }
    let Some(db) = state.manager.db.as_ref().map(Arc::clone) else {
        return setup_error(StatusCode::SERVICE_UNAVAILABLE, "Gateway database is unavailable.");
    };
    let _guard = state.setup_lock.lock().await;
    let reset_code = body
        .get("resetCode")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let policy_id = body
        .get("policyId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin-1")
        .to_string();
    if let Err(e) = GatewayDatabase::validate_policy_id(&policy_id) {
        return err_response(e);
    }
    let admin_token = body
        .get("adminToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| random_hex_token(24), str::to_string);
    if let Err(e) = GatewayDatabase::validate_bearer_token(&admin_token) {
        return err_response(e);
    }
    let revoke_others = body
        .get("revokeOtherAdmins")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let db_exec = Arc::clone(&db);
    let pol_exec = policy_id.clone();
    let tok_exec = admin_token.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        db_exec.complete_admin_token_reset(&reset_code, &pol_exec, &tok_exec, revoke_others)
    })
    .await;
    let (summary, revoked_other_admins) = match outcome {
        Ok(Ok(TokenResetResult::Complete {
            summary,
            revoked_other_admins,
        })) => (summary, revoked_other_admins),
        Ok(Ok(TokenResetResult::NotPending)) => {
            return setup_error(
                StatusCode::CONFLICT,
                "No token reset is currently pending. Create reset-admin-token in the gateway data volume or run --reset-token-code first.",
            );
        }
        Ok(Ok(TokenResetResult::InvalidCode)) => {
            return setup_error(
                StatusCode::FORBIDDEN,
                "Invalid reset code. Open the current reset-code.txt in the gateway data volume.",
            );
        }
        Ok(Err(e)) => return err_response(e),
        Err(_) => {
            return setup_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Reset worker task failed.",
            )
        }
    };

    let state_reload = Arc::clone(&state);
    let reload_failed = tokio::task::spawn_blocking(move || state_reload.reload_security_from_db())
        .await
        .ok()
        .and_then(Result::ok)
        .is_none();

    state
        .manager
        .audit_logger
        .record(McpAuditEntry {
            ts: now_iso(),
            router: None,
            protocol: Some("dashboard".to_string()),
            tool: "dashboard_reset_token".to_string(),
            action: "policy:reset_admin_token".to_string(),
            target: Some(summary.id.clone()),
            mutating: true,
            status: "ok".to_string(),
            duration_ms: 0,
            args: None,
            error: None,
        })
        .await;

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "adminToken": admin_token,
            "policyId": summary.id,
            "revokedOtherAdmins": revoked_other_admins,
            "restartRequired": reload_failed,
        })),
    )
        .into_response()
}

async fn get_routers(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let auth = match guard_dashboard_auth(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/routers",
        &headers,
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let is_ro_scope = !auth.scopes.iter().any(|s| s == "mikrotik:admin");
    let def_id = state.manager.registry.get_default_router_id();
    let list: Vec<Value> = state
        .manager
        .registry
        .list()
        .iter()
        .map(|p| sanitize_router_for_ui_scoped(p, def_id.as_deref(), is_ro_scope))
        .collect();
    let detected_gw = if is_ro_scope {
        None
    } else {
        tokio::task::spawn_blocking(detect_linux_gateway_ip)
            .await
            .ok()
            .flatten()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "defaultRouter": def_id,
            "detectedGatewayIp": detected_gw,
            "routers": list,
        })),
    )
        .into_response()
}

async fn post_router_upsert(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<DashboardRouterPayload>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/routers",
        &headers,
    ) {
        return resp;
    }
    let make_default = payload.make_default.unwrap_or(false);
    let profile = match build_profile_from_payload(&state, payload) {
        Ok(p) => p,
        Err(e) => return err_response(e),
    };
    if let Err(e) = state.manager.registry.upsert(profile.clone(), make_default) {
        return err_response(e);
    }
    state.manager.invalidate_router(&profile.id).await;
    if let Some(db) = &state.manager.db {
        let _ = db.set_setup_completed();
    }
    state.manager.audit_logger.record(McpAuditEntry {
        ts: now_iso(),
        router: Some(profile.id.clone()),
        protocol: Some("dashboard".to_string()),
        tool: "dashboard_routers".to_string(),
        action: "router:upsert".to_string(),
        target: Some(profile.id.clone()),
        mutating: true,
        status: "ok".to_string(),
        duration_ms: 0,
        args: None,
        error: None,
    }).await;
    let def_id = state.manager.registry.get_default_router_id();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "router": sanitize_router_for_ui(&profile, def_id.as_deref()),
        })),
    )
        .into_response()
}

async fn delete_router(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(router_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::DELETE,
        &format!("/api/dashboard/routers/{router_id}"),
        &headers,
    ) {
        return resp;
    }
    match state.manager.registry.remove(&router_id) {
        Ok(true) => {
            state.manager.invalidate_router(&router_id).await;
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_routers".to_string(),
                action: "router:delete".to_string(),
                target: Some(router_id),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("Router '{router_id}' not found.") })),
        )
            .into_response(),
        Err(e) => err_response(e),
    }
}

async fn post_router_default(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(router_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        &format!("/api/dashboard/routers/{router_id}/default"),
        &headers,
    ) {
        return resp;
    }
    match state.manager.registry.set_default_router(Some(&router_id)) {
        Ok(()) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_routers".to_string(),
                action: "router:set_default".to_string(),
                target: Some(router_id.clone()),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "defaultRouter": router_id })),
            )
                .into_response()
        }
        Err(e) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: Some(router_id.clone()),
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_routers".to_string(),
                action: "router:set_default".to_string(),
                target: Some(router_id),
                mutating: true,
                status: "error".to_string(),
                duration_ms: 0,
                args: None,
                error: Some(e.to_string()),
            }).await;
            err_response(e)
        }
    }
}

async fn post_router_test(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(router_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        &format!("/api/dashboard/routers/{router_id}/test"),
        &headers,
    ) {
        return resp;
    }
    let profile = match state.manager.registry.resolve(Some(&router_id)) {
        Ok(p) => p,
        Err(e) => return err_response(e),
    };
    let mut rest_ok = false;
    let mut rest_err: Option<String> = None;
    let mut api_ok = false;
    let mut api_err: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut version: Option<String> = None;
    let mut board: Option<String> = None;

    if profile.rest.enabled {
        match state
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.clone()),
                menu_path: "system/resource".to_string(),
                proplist: Some("version,board-name".to_string()),
                protocol: RequestedProtocol::Rest,
                timeout_ms: Some(10_000),
                read_only: Some(true),
                ..Default::default()
            })
            .await
        {
            Ok(res) => {
                rest_ok = true;
                if let Some(row) = res.items.first() {
                    version = row.opt_str("version").map(ToString::to_string);
                    board = row.opt_str("board-name").map(ToString::to_string);
                }
                if let Ok(id_res) = state
                    .manager
                    .query_menu(QueryMenuOptions {
                        router_id: Some(router_id.clone()),
                        menu_path: "system/identity".to_string(),
                        proplist: Some("name".to_string()),
                        protocol: RequestedProtocol::Rest,
                        timeout_ms: Some(5_000),
                        read_only: Some(true),
                        ..Default::default()
                    })
                    .await
                {
                    identity = id_res
                        .items
                        .first()
                        .and_then(|r| r.opt_str("name"))
                        .map(ToString::to_string);
                }
            }
            Err(e) => rest_err = Some(e.to_string()),
        }
    }

    if profile.api.enabled {
        match state
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.clone()),
                menu_path: "system/resource".to_string(),
                proplist: Some("version,board-name".to_string()),
                protocol: RequestedProtocol::Api,
                timeout_ms: Some(8_000),
                read_only: Some(true),
                ..Default::default()
            })
            .await
        {
            Ok(res) => {
                api_ok = true;
                if version.is_none() {
                    if let Some(row) = res.items.first() {
                        version = row.opt_str("version").map(ToString::to_string);
                        board = row.opt_str("board-name").map(ToString::to_string);
                    }
                }
            }
            Err(e) => api_err = Some(e.to_string()),
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": rest_ok || api_ok,
            "router": router_id,
            "restEnabled": profile.rest.enabled,
            "restOk": rest_ok,
            "restError": rest_err,
            "apiEnabled": profile.api.enabled,
            "apiOk": api_ok,
            "apiError": api_err,
            "identity": identity,
            "version": version,
            "boardName": board,
        })),
    )
        .into_response()
}

async fn get_policies(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/policies",
        &headers,
    ) {
        return resp;
    }
    let Some(db) = &state.manager.db else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Gateway SQLite DB is not available." })),
        )
            .into_response();
    };
    match db.list_access_policies() {
        Ok(policies) => (StatusCode::OK, Json(serde_json::json!({ "policies": policies }))).into_response(),
        Err(e) => err_response(e),
    }
}

async fn post_policy_upsert(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/policies",
        &headers,
    ) {
        return resp;
    }
    if state.manager.db.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Gateway SQLite DB is not available." })),
        )
            .into_response();
    }
    let Some(obj) = body.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Expected JSON object body." })),
        )
            .into_response();
    };

    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("readonly");
    if !is_valid_policy_role(role) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "role must be 'admin', 'operator', 'firewall-admin', 'vpn-operator', 'readonly', or 'ingest'."
            })),
        )
            .into_response();
    }

    let raw_id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let id = raw_id
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("{role}-{}", random_hex_token(4)));

    let label = obj
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_tok = obj
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(t) = raw_tok {
        if !(12..=256).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Token must be 12..=256 printable ASCII characters without spaces." })),
            )
                .into_response();
        }
    }

    let deny_power = obj
        .get("denyPowerActions")
        .and_then(Value::as_bool)
        .unwrap_or(role != "admin");
    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);

    match state.manager.upsert_token_policy(
        &id,
        label,
        role,
        raw_tok,
        deny_power,
        Some(enabled),
    ) {
        Ok((summary, generated_to_return)) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: None,
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_policies".to_string(),
                action: format!("policy:upsert:{role}"),
                target: Some(id),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "ok": true,
                    "policy": summary,
                    "generatedToken": generated_to_return,
                })),
            )
                .into_response()
        }
        Err(e) => err_response(e),
    }
}

async fn post_policy_toggle(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        &format!("/api/dashboard/policies/{id}/toggle"),
        &headers,
    ) {
        return resp;
    }
    if state.manager.db.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Gateway SQLite DB is not available." })),
        )
            .into_response();
    }
    let Some(enabled) = body.get("enabled").and_then(Value::as_bool) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "'enabled' boolean is required." })),
        )
            .into_response();
    };
    match state.manager.set_token_policy_enabled(&id, enabled) {
        Ok(true) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: None,
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_policies".to_string(),
                action: if enabled {
                    "policy:enable"
                } else {
                    "policy:disable"
                }
                .to_string(),
                target: Some(id),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Token policy not found." })),
        )
            .into_response(),
        Err(e) => err_response(e),
    }
}

async fn delete_policy(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::DELETE,
        &format!("/api/dashboard/policies/{id}"),
        &headers,
    ) {
        return resp;
    }
    if state.manager.db.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Gateway SQLite DB is not available." })),
        )
            .into_response();
    }
    match state.manager.revoke_token_policy(&id) {
        Ok(true) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: None,
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_policies".to_string(),
                action: "policy:delete".to_string(),
                target: Some(id),
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Token policy not found." })),
        )
            .into_response(),
        Err(e) => err_response(e),
    }
}

async fn get_settings(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::GET,
        "/api/dashboard/settings",
        &headers,
    ) {
        return resp;
    }
    let manager = Arc::clone(&state.manager);
    let loaded = tokio::task::spawn_blocking(move || {
        let db = manager.db.as_ref().ok_or_else(|| AppError::msg("Gateway database unavailable"))?;
        let mut s = db.get_persisted_settings_checked()?.unwrap_or_default();
        s.read_only_mode |= manager.startup_guards.read_only;
        s.deny_power_actions |= manager.startup_guards.deny_power;
        Ok::<_, AppError>((s, detect_linux_gateway_ip()))
    })
    .await;
    let Ok(Ok((settings, detected_gw))) = loaded else {
        return setup_error(StatusCode::SERVICE_UNAVAILABLE, "Gateway settings unavailable.");
    };
    let ca_present = settings.root_ca_pem.is_some();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "settings": {
                "readOnlyMode": settings.read_only_mode,
                "denyPowerActions": settings.deny_power_actions,
                "allowedHosts": settings.allowed_hosts,
                "allowedOrigins": settings.allowed_origins,
                "allowedClientIps": settings.allowed_client_ips,
                "dashboardAllowedIps": settings.dashboard_allowed_ips,
                "ingestAllowedIps": settings.ingest_allowed_ips.unwrap_or_default(),
                "trustedProxies": settings.trusted_proxies,
                "watchEnabled": settings.watch_enabled,
                "watchIntervalSec": settings.watch_interval_sec,
                "routerAuditLog": settings.router_audit_log,
                "routerLogMarkers": settings.router_log_markers,
                "idsAutoBanEnabled": settings.ids_auto_ban_enabled.unwrap_or(false),
                "idsAutoBanRouter": settings.ids_auto_ban_router,
                "idsAutoBanTimeout": settings.ids_auto_ban_timeout.unwrap_or_else(|| "1d".to_string()),
                "idsAutoBanCrowdsecOnly": settings.ids_auto_ban_crowdsec_only.unwrap_or(true),
                "idsAutoBanMinSeverity": settings
                    .ids_auto_ban_min_severity
                    .as_deref()
                    .map(crate::monitoring::normalize_ids_auto_ban_min_severity)
                    .unwrap_or("critical"),
                "elicitationEnabled": settings.elicitation_enabled.unwrap_or(true),
                "requireElicitationForRisky": settings.require_elicitation_for_risky.unwrap_or(false),
                "otlpEndpoint": settings.otlp_endpoint,
                "otlpServiceName": settings.otlp_service_name,
                "otlpHeadersConfigured": settings
                    .otlp_headers
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty()),
            },
            "otlpTracer": state.manager.otlp_status(),
            "detectedGatewayIp": detected_gw,
            "caFilePresent": ca_present,
        })),
    )
        .into_response()
}

async fn post_settings(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let is_ro = match guard_dashboard_admin_allow_readonly(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/settings",
        &headers,
    ) {
        Ok(ro) => ro,
        Err(resp) => return resp,
    };
    if state.manager.db.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Gateway SQLite DB is not available." })),
        )
            .into_response();
    }
    let Some(obj) = body.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Expected JSON object body." })),
        )
            .into_response();
    };
    if is_ro {
        let unlocking = obj.get("readOnlyMode").and_then(Value::as_bool) == Some(false)
            && obj.len() == 1;
        if !unlocking {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Gateway is in readOnlyMode. Submit only {\"readOnlyMode\": false} to disable read-only mode first."
                })),
            )
                .into_response();
        }
    }

    match state.manager.apply_settings_patch(obj, true) {
        Ok(_) => {
            state.manager.audit_logger.record(McpAuditEntry {
                ts: now_iso(),
                router: None,
                protocol: Some("dashboard".to_string()),
                tool: "dashboard_settings".to_string(),
                action: "settings:update".to_string(),
                target: None,
                mutating: true,
                status: "ok".to_string(),
                duration_ms: 0,
                args: None,
                error: None,
            }).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Err(e) => err_response(e),
    }
}

async fn post_ca_cert(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = guard_dashboard_admin(
        &state,
        Some(addr),
        &Method::POST,
        "/api/dashboard/ca",
        &headers,
    ) {
        return resp;
    }
    let Some(pem) = body.get("pem").and_then(Value::as_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Missing 'pem' string field." })),
        )
            .into_response();
    };
    let bind_all = body
        .get("applyToRouters")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(db) = &state.manager.db else {
        return setup_error(StatusCode::SERVICE_UNAVAILABLE, "Gateway database is unavailable.");
    };
    let pem = match normalize_ca_pem(pem) {
        Ok(pem) => pem,
        Err(e) => return err_response(e),
    };
    let patch = Map::from_iter([("rootCaPem".to_string(), Value::String(pem))]);
    if let Err(e) = db.update_persisted_settings_json(&patch) {
        return err_response(e);
    }
    let mut cleared_routers = 0usize;
    for mut profile in state.manager.registry.list() {
        if bind_all && (profile.rest.ca_cert_path.is_some() || profile.api.ca_cert_path.is_some()) {
            profile.rest.ca_cert_path = None;
            profile.api.ca_cert_path = None;
            if let Err(e) = state.manager.registry.upsert(profile.clone(), false) {
                return err_response(e);
            }
            cleared_routers += 1;
        }
        state.manager.invalidate_router(&profile.id).await;
    }
    state.manager.audit_logger.record(McpAuditEntry {
        ts: now_iso(),
        router: None,
        protocol: Some("dashboard".to_string()),
        tool: "dashboard_ca".to_string(),
        action: "ca:update".to_string(),
        target: Some(if bind_all {
            format!("applyToRouters:{cleared_routers}")
        } else {
            "global".to_string()
        }),
        mutating: true,
        status: "ok".to_string(),
        duration_ms: 0,
        args: None,
        error: None,
    }).await;
    (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
}
