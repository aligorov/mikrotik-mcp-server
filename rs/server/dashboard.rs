use crate::clients::{QueryMenuOptions, RequestedProtocol};
use crate::logging::McpAuditEntry;
use crate::ros_val::{now_iso, RosMapExt};
use crate::server::http_gateway::{check_bearer_auth, check_ip_whitelist, GatewayHttpState};
use crate::snapshots::{compute_unified_diff, SaveSnapshotInput};
use crate::tools::helpers::{export_full_router_config, ExportRouterConfigOptions};
use crate::{server_version, SERVER_NAME};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");

pub fn dashboard_router() -> Router<Arc<GatewayHttpState>> {
    Router::new()
        .route("/dashboard", get(get_dashboard_html))
        .route("/api/dashboard/overview", get(get_overview))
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
    if let Some(resp) = check_ip_whitelist(
        &state.dashboard_allowed_ips,
        &state.trusted_proxies,
        addr.map(|a| a.ip()),
        method,
        path,
        headers,
        "Web Dashboard",
        "MCP_DASHBOARD_ALLOWED_IPS",
    ) {
        return Err(resp);
    }

    if !require_auth {
        return Ok(state.global_read_only);
    }

    let auth = check_bearer_auth(
        state,
        headers,
        &["mikrotik:admin", "mikrotik:read"],
        false,
    )?;

    let is_ro = state.global_read_only
        || state.manager.get_effective_access_mode("admin") == "readonly"
        || (!auth.scopes.iter().any(|s| s == "mikrotik:admin")
            && auth.scopes.iter().any(|s| s == "mikrotik:read"));
    Ok(is_ro)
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
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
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

    let snap_count = state
        .manager
        .snapshot_store
        .list_snapshots(None)
        .map(|s| s.len())
        .unwrap_or(0);

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "service": SERVER_NAME,
            "version": server_version(),
            "accessMode": if is_ro { "readonly" } else { "admin" },
            "defaultRouter": default_id,
            "routers": routers,
            "watcher": state.manager.fleet_watcher.get_status(),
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
    let snapshots = state
        .manager
        .snapshot_store
        .list_snapshots(None)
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
        });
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

            mgr.snapshot_store.save_snapshot(SaveSnapshotInput {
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
            })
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
            });
            state
                .manager
                .audit_logger
                .emit_router_marker(
                    &state.manager,
                    Some(&router_id),
                    &entry.tool,
                    &entry.action,
                    entry.target.as_deref(),
                    "ok",
                    None,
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
            });
            state
                .manager
                .audit_logger
                .emit_router_marker(
                    &state.manager,
                    Some(&router_id),
                    &entry.tool,
                    &entry.action,
                    entry.target.as_deref(),
                    "error",
                    entry.error.as_deref(),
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

    match state
        .manager
        .snapshot_store
        .read_snapshot_full(&router_id, &snapshot_id)
    {
        Ok((meta, rsc)) => {
            if is_ro && meta.show_sensitive {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Read-only token cannot view snapshots captured with showSensitive=true."
                    })),
                )
                    .into_response();
            }
            (StatusCode::OK, Json(serde_json::json!({ "meta": meta, "rsc": rsc }))).into_response()
        }
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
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

    match state
        .manager
        .snapshot_store
        .read_snapshot_full(&router_id, &snapshot_id)
    {
        Ok((meta, rsc)) => {
            if is_ro && meta.show_sensitive {
                return (
                    StatusCode::FORBIDDEN,
                    "Read-only token cannot download snapshots captured with showSensitive=true.",
                )
                    .into_response();
            }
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
        Err(err) => (StatusCode::NOT_FOUND, err.to_string()).into_response(),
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

    let (from_meta, from_rsc) = match state
        .manager
        .snapshot_store
        .read_snapshot_full(&router_id, &snapshot_id)
    {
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
                });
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
                });
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": err_s })),
                )
                    .into_response();
            }
        }
    } else {
        match state.manager.snapshot_store.read_snapshot_full(&router_id, to) {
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
        });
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
            mgr.snapshot_store.delete_snapshot(&rid, &sid)
        })
        .await
    } else {
        mgr.snapshot_store.delete_snapshot(&rid, &sid)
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
            });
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
            });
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
            });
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
            });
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
    let entries: Vec<_> = state
        .manager
        .audit_logger
        .query(None, false, None, None, true)
        .into_iter()
        .take(100)
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "entries": entries }))).into_response()
}
