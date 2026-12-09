use crate::clients::RouterManager;
use crate::config::GatewayRuntimeConfig;
use crate::errors::{AppError, AppResult};
use crate::server::dashboard::dashboard_router;
use crate::server::ip_filter::{
    extract_client_ip_details, is_ip_allowed, render_forbidden_ip_html,
};
use crate::server::mcp_handler::{
    handle_jsonrpc_payload, is_initialize_request_payload, McpSessionContext,
};
use crate::{server_version, SERVER_NAME};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use rand::RngCore;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnboundedReceiverStream;
use url::Url;

const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
const SESSION_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SESSIONS: usize = 1000;
const MAX_STATELESS_REQUESTS: usize = 100;

static UNEXPANDED_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[[A-Za-z_][A-Za-z0-9_-]*\]$").expect("placeholder re"));

#[derive(Debug, Clone)]
pub struct HostValidationPolicy {
    pub allow_any: bool,
    pub exact_hosts: HashSet<String>,
    pub wildcard_suffixes: Vec<String>,
}

fn normalize_host_entry(raw: &str) -> AppResult<String> {
    let host = raw.trim();
    let candidate = if matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
        format!("http://[{host}]")
    } else if host.contains("://") {
        host.to_string()
    } else {
        format!("http://{host}")
    };
    let parsed = Url::parse(&candidate)
        .map_err(|_| AppError::msg(format!("Invalid MCP_ALLOWED_HOSTS entry: {host}")))?;
    let hn = parsed
        .host_str()
        .ok_or_else(|| AppError::msg(format!("Invalid MCP_ALLOWED_HOSTS entry: {host}")))?;
    Ok(hn.to_ascii_lowercase())
}

pub fn build_host_validation_policy(runtime: &GatewayRuntimeConfig) -> AppResult<HostValidationPolicy> {
    let mut exact_hosts = HashSet::from([
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "[::1]".to_string(),
    ]);
    if !matches!(runtime.http_host.as_str(), "0.0.0.0" | "::" | "[::]") {
        exact_hosts.insert(normalize_host_entry(&runtime.http_host)?);
    }

    let mut allow_any = false;
    let mut wildcard_suffixes = Vec::new();

    for raw in &runtime.allowed_hosts {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if UNEXPANDED_PLACEHOLDER_RE.is_match(entry) {
            eprintln!(
                "[mikrotik-mcp-gateway] Ignoring unexpanded MCP_ALLOWED_HOSTS placeholder: {entry}"
            );
            continue;
        }
        if entry == "*" {
            if runtime.allow_insecure_no_auth
                && runtime.bearer_tokens.is_empty()
                && runtime.read_only_tokens.is_empty()
            {
                return Err(AppError::msg(
                    "Refusing wildcard MCP_ALLOWED_HOSTS=* when Bearer auth is disabled (MCP_ALLOW_INSECURE_NO_AUTH=true).",
                ));
            }
            allow_any = true;
            continue;
        }
        if let Some(domain_raw) = entry.strip_prefix("*.") {
            let domain = domain_raw.to_ascii_lowercase();
            if domain.is_empty()
                || domain.contains('*')
                || domain.starts_with('.')
                || domain.ends_with('.')
            {
                return Err(AppError::msg(format!(
                    "Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"
                )));
            }
            let parsed = Url::parse(&format!("http://{domain}")).map_err(|_| {
                AppError::msg(format!("Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"))
            })?;
            if parsed.host_str() != Some(domain.as_str()) {
                return Err(AppError::msg(format!(
                    "Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"
                )));
            }
            let suffix = format!(".{domain}");
            if !wildcard_suffixes.contains(&suffix) {
                wildcard_suffixes.push(suffix);
            }
            continue;
        }
        if entry.contains('*') {
            return Err(AppError::msg(format!(
                "Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"
            )));
        }
        let normalized = normalize_host_entry(entry)?;
        exact_hosts.insert(normalized);
    }

    Ok(HostValidationPolicy {
        allow_any,
        exact_hosts,
        wildcard_suffixes,
    })
}

fn sha256_digest(val: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(val.as_bytes());
    h.finalize().into()
}

fn constant_time_token_match(candidate: &str, allowed: &[[u8; 32]]) -> Option<usize> {
    let cand = sha256_digest(candidate);
    let mut matched_idx = None;
    for (idx, digest) in allowed.iter().enumerate() {
        if bool::from(cand.ct_eq(digest)) && matched_idx.is_none() {
            matched_idx = Some(idx);
        }
    }
    matched_idx
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub deny_power_actions: bool,
}

struct ActiveSession {
    client_id: String,
    access_mode: String,
    deny_power_actions: bool,
    created_at: Instant,
    last_active: Instant,
    open_streams: usize,
    sse_senders: Vec<mpsc::UnboundedSender<Value>>,
}

#[derive(Debug, Clone)]
pub struct RuntimeHttpSecurity {
    pub host_policy: HostValidationPolicy,
    pub allowed_origins: HashSet<String>,
    pub allowed_client_ips: Vec<String>,
    pub ingest_allowed_ips: Vec<String>,
    pub dashboard_allowed_ips: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub auth_required: bool,
    pub global_read_only: bool,
    pub global_deny_power: bool,
}

pub struct GatewayHttpState {
    pub manager: Arc<RouterManager>,
    pub base_http_host: String,
    pub allow_insecure_no_auth: bool,
    pub security: RwLock<RuntimeHttpSecurity>,
    pub setup_lock: tokio::sync::Mutex<()>,
    pub admin_digests: Vec<[u8; 32]>,
    pub readonly_digests: Vec<[u8; 32]>,
    pub ingest_digests: Vec<[u8; 32]>,
    pub stateless_mode: bool,
    pub enable_json_response: bool,
    sessions: Mutex<HashMap<String, ActiveSession>>,
    active_stateless: AtomicUsize,
}

impl GatewayHttpState {
    pub fn reload_security_from_db(&self) -> AppResult<()> {
        let Some(db) = &self.manager.db else {
            return Ok(());
        };
        let Some(s) = db.get_persisted_settings() else {
            return Ok(());
        };
        let mut rt = GatewayRuntimeConfig {
            http_host: self.base_http_host.clone(),
            allow_insecure_no_auth: s.allow_insecure_no_auth || self.allow_insecure_no_auth,
            allowed_hosts: s.allowed_hosts,
            ..Default::default()
        };
        if !self.admin_digests.is_empty() {
            rt.bearer_tokens.push("__configured__".to_string());
        }
        let host_policy = build_host_validation_policy(&rt)?;
        let allowed_origins: HashSet<String> = s
            .allowed_origins
            .iter()
            .map(|o| o.trim_end_matches('/').to_string())
            .filter(|v| !v.is_empty())
            .collect();
        let auth_required = !rt.allow_insecure_no_auth;
        let mut guard = self.security.write().unwrap();
        *guard = RuntimeHttpSecurity {
            host_policy,
            allowed_origins,
            allowed_client_ips: s.allowed_client_ips,
            ingest_allowed_ips: s.ingest_allowed_ips.unwrap_or_default(),
            dashboard_allowed_ips: s.dashboard_allowed_ips,
            trusted_proxies: s.trusted_proxies,
            auth_required,
            global_read_only: s.read_only_mode,
            global_deny_power: s.deny_power_actions,
        };
        Ok(())
    }
}

pub struct HttpGatewayHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: JoinHandle<()>,
    cleanup_task: JoinHandle<()>,
    health_state_file: Option<String>,
    state: Arc<GatewayHttpState>,
}

impl HttpGatewayHandle {
    pub async fn close(mut self) {
        if let Some(ref hf) = self.health_state_file {
            let _ = fs::remove_file(hf);
        }
        self.cleanup_task.abort();
        self.state.sessions.lock().unwrap().clear();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.server_task.await;
    }
}

pub fn check_ip_whitelist(
    allowed_rules: &[String],
    trusted_proxies: &[String],
    socket_ip: Option<IpAddr>,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    context_name: &str,
    env_var_name: &str,
) -> Option<Response> {
    if allowed_rules.is_empty() {
        return None;
    }
    let extracted = extract_client_ip_details(socket_ip, headers, trusted_proxies);
    if is_ip_allowed(&extracted.ip, allowed_rules, !extracted.from_forwarded_header) {
        return None;
    }
    let accept_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"));
    let is_api = path.starts_with("/api/")
        || accept_json
        || *method == Method::POST
        || *method == Method::DELETE;

    if is_api {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("Forbidden: Client IP '{}' is not in {env_var_name} whitelist.", extracted.ip),
                    "clientIp": extracted.ip,
                })),
            )
                .into_response(),
        );
    }

    let html = render_forbidden_ip_html(&extracted.ip, context_name, env_var_name);
    Some(
        (
            StatusCode::FORBIDDEN,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    header::HeaderName::from_static("x-content-type-options"),
                    "nosniff",
                ),
                (header::HeaderName::from_static("x-frame-options"), "DENY"),
                (
                    header::HeaderName::from_static("content-security-policy"),
                    "default-src 'none'; style-src 'unsafe-inline'",
                ),
            ],
            html,
        )
            .into_response(),
    )
}

fn unauthorized_response(desc: &str) -> Response {
    let www = format!(
        "Bearer error=\"invalid_token\", error_description=\"{}\"",
        desc.replace('"', "'")
    );
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": desc,
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&www) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

pub fn check_bearer_auth(
    state: &GatewayHttpState,
    headers: &HeaderMap,
    allowed_scopes: &[&str],
    is_jsonrpc: bool,
) -> Result<AuthContext, Response> {
    let auth_required = state.security.read().unwrap().auth_required;
    if !auth_required {
        return Ok(AuthContext {
            client_id: "insecure-no-auth".to_string(),
            scopes: vec!["mikrotik:admin".to_string()],
            deny_power_actions: false,
        });
    }

    let Some(raw_auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(unauthorized_response("Missing Authorization header"));
    };
    let trimmed = raw_auth.trim();
    if trimmed.len() <= 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return Err(unauthorized_response("Authorization header must use Bearer token"));
    }
    let token = trimmed[7..].trim();
    if token.is_empty() {
        return Err(unauthorized_response("Empty Bearer token"));
    }

    let auth_ctx = if state.manager.db.as_ref().is_some_and(|d| d.is_bootstrapped()) {
        let Some(policy) = state
            .manager
            .db
            .as_ref()
            .and_then(|d| d.verify_bearer_token(token))
        else {
            return Err(unauthorized_response("Invalid bearer token"));
        };
        let scope = match policy.role.as_str() {
            "admin" => "mikrotik:admin",
            "ingest" => "mikrotik:ingest",
            _ => "mikrotik:read",
        };
        AuthContext {
            client_id: format!("gateway-{}-{}", policy.role, policy.id),
            scopes: vec![scope.to_string()],
            deny_power_actions: policy.deny_power_actions,
        }
    } else if let Some(idx) = constant_time_token_match(token, &state.admin_digests) {
        AuthContext {
            client_id: format!("gateway-admin-{}", idx + 1),
            scopes: vec!["mikrotik:admin".to_string()],
            deny_power_actions: false,
        }
    } else if let Some(idx) = constant_time_token_match(token, &state.readonly_digests) {
        AuthContext {
            client_id: format!("gateway-ro-{}", idx + 1),
            scopes: vec!["mikrotik:read".to_string()],
            deny_power_actions: false,
        }
    } else if let Some(idx) = constant_time_token_match(token, &state.ingest_digests) {
        AuthContext {
            client_id: format!("gateway-ingest-{}", idx + 1),
            scopes: vec!["mikrotik:ingest".to_string()],
            deny_power_actions: false,
        }
    } else {
        return Err(unauthorized_response("Invalid bearer token"));
    };

    if !auth_ctx
        .scopes
        .iter()
        .any(|s| allowed_scopes.contains(&s.as_str()))
    {
        let msg = format!(
            "Access denied: Bearer token scope ({}) cannot access this endpoint (requires one of: {}).",
            auth_ctx.scopes.join(","),
            allowed_scopes.join(", ")
        );
        if is_jsonrpc {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32003, "message": msg },
                    "id": null,
                })),
            )
                .into_response());
        }
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response());
    }

    Ok(auth_ctx)
}

async fn global_security_middleware(
    State(state): State<Arc<GatewayHttpState>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();

    // 1. Host header validation (DNS rebinding guard)
    let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": "Missing Host header" },
                "id": null,
            })),
        )
            .into_response();
    };
    if host_hdr
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@' | ' ' | '\t'))
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": format!("Invalid Host header: {host_hdr}") },
                "id": null,
            })),
        )
            .into_response();
    }
    let parsed_host = match Url::parse(&format!("http://{host_hdr}")) {
        Ok(u) => match u.host_str() {
            Some(h) => h.to_ascii_lowercase(),
            None => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32000, "message": format!("Invalid Host header: {host_hdr}") },
                        "id": null,
                    })),
                )
                    .into_response()
            }
        },
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": format!("Invalid Host header: {host_hdr}") },
                    "id": null,
                })),
            )
                .into_response()
        }
    };

    let sec = state.security.read().unwrap().clone();
    let host_ok = sec.host_policy.allow_any
        || sec.host_policy.exact_hosts.contains(&parsed_host)
        || sec
            .host_policy
            .wildcard_suffixes
            .iter()
            .any(|sfx| parsed_host.len() > sfx.len() && parsed_host.ends_with(sfx));
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": format!("Invalid Host: {parsed_host}") },
                "id": null,
            })),
        )
            .into_response();
    }

    // 2. Origin header validation
    if !sec.allowed_origins.is_empty() {
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let norm = origin.trim_end_matches('/');
            if !sec.allowed_origins.contains(norm) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32000, "message": format!("Forbidden Origin: {origin}") },
                        "id": null,
                    })),
                )
                    .into_response();
            }
        }
    }

    // 3. /healthz bypasses client IP allowlist (matching v2.3.1 route order)
    let path = req.uri().path().to_string();
    if path != "/healthz" && !sec.allowed_client_ips.is_empty() {
        let sock_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        if let Some(resp) = check_ip_whitelist(
            &sec.allowed_client_ips,
            &sec.trusted_proxies,
            sock_ip,
            req.method(),
            &path,
            headers,
            "MCP Gateway",
            "MCP_ALLOWED_CLIENT_IPS",
        ) {
            return resp;
        }
    }

    next.run(req).await
}

async fn get_healthz(State(state): State<Arc<GatewayHttpState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "service": SERVER_NAME,
            "version": server_version(),
            "routersConfigured": state.manager.registry.list().len(),
        })),
    )
}

async fn post_ingest_alerts(
    State(state): State<Arc<GatewayHttpState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body_bytes: Bytes,
) -> Response {
    let (ingest_ips, trusted_proxies) = {
        let sec = state.security.read().unwrap();
        (sec.ingest_allowed_ips.clone(), sec.trusted_proxies.clone())
    };
    if let Some(resp) = check_ip_whitelist(
        &ingest_ips,
        &trusted_proxies,
        Some(addr.ip()),
        &Method::POST,
        "/api/ingest/alerts",
        &headers,
        "Alert Ingest API",
        "MCP_INGEST_ALLOWED_IPS",
    ) {
        return resp;
    }

    if let Err(resp) = check_bearer_auth(
        &state,
        &headers,
        &["mikrotik:ingest", "mikrotik:admin"],
        false,
    ) {
        return resp;
    }

    let payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Invalid JSON payload: {e}") })),
            )
                .into_response()
        }
    };

    let router_override = query
        .get("router")
        .map(String::as_str)
        .or_else(|| headers.get("x-mikrotik-router").and_then(|v| v.to_str().ok()));

    match state
        .manager
        .alert_ingestor
        .ingest_payload(&payload, router_override)
    {
        Ok(summary) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "ok": true,
                "accepted": summary.accepted,
                "created": summary.created,
                "deduplicated": summary.deduplicated,
                "coalesced": summary.coalesced,
                "autoBanQueued": summary.auto_ban_queued,
                "incidentIds": summary.incident_ids,
            })),
        )
            .into_response(),
        Err(verr) => (
            StatusCode::from_u16(verr.status_code).unwrap_or(StatusCode::BAD_REQUEST),
            Json(serde_json::json!({ "error": verr.message })),
        )
            .into_response(),
    }
}

fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn resolve_access_mode(state: &GatewayHttpState, auth: &AuthContext) -> String {
    let global_ro = state.security.read().unwrap().global_read_only;
    if global_ro || state.manager.get_effective_access_mode("admin") == "readonly" {
        return "readonly".to_string();
    }
    if auth.scopes.iter().any(|s| s == "mikrotik:admin") {
        return "admin".to_string();
    }
    if auth.scopes.iter().any(|s| s == "mikrotik:read") {
        return "readonly".to_string();
    }
    "admin".to_string()
}

struct StatelessGuard<'a>(&'a AtomicUsize);
impl Drop for StatelessGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn post_mcp(
    State(state): State<Arc<GatewayHttpState>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let auth = match check_bearer_auth(
        &state,
        &headers,
        &["mikrotik:admin", "mikrotik:read"],
        true,
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let accept_raw = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("*/*");
    let accepts_sse = accept_raw.contains("text/event-stream");
    let accepts_json = accept_raw.contains("application/json") || accept_raw.contains("*/*");
    if !accepts_sse && !accepts_json {
        return (
            StatusCode::NOT_ACCEPTABLE,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": "Not Acceptable: Client must accept application/json or text/event-stream" },
                "id": null,
            })),
        )
            .into_response();
    }

    let payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32700, "message": "Parse error: Invalid JSON" },
                    "id": null,
                })),
            )
                .into_response()
        }
    };

    let access_mode = resolve_access_mode(&state, &auth);
    let (global_ro, global_dp) = {
        let sec = state.security.read().unwrap();
        (sec.global_read_only, sec.global_deny_power)
    };
    let deny_power = state
        .manager
        .get_effective_deny_power_actions(global_dp || auth.deny_power_actions);
    let use_sse_reply = !state.enable_json_response && accepts_sse;

    if state.stateless_mode {
        let prev = state.active_stateless.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_STATELESS_REQUESTS {
            state.active_stateless.fetch_sub(1, Ordering::AcqRel);
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Too many active stateless requests" },
                    "id": null,
                })),
            )
                .into_response();
        }
        let _guard = StatelessGuard(&state.active_stateless);
        return dispatch_mcp_response(
            Arc::clone(&state.manager),
            access_mode,
            deny_power,
            payload,
            None,
            use_sse_reply,
        )
        .await;
    }

    let raw_sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(sid) = raw_sid {
        let session_meta = {
            let mut guard = state.sessions.lock().unwrap();
            match guard.get_mut(&sid) {
                Some(s) if s.client_id == auth.client_id => {
                    s.last_active = Instant::now();
                    Some((s.access_mode.clone(), s.deny_power_actions))
                }
                _ => None,
            }
        };
        let Some((sess_mode, sess_deny_power)) = session_meta else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32001, "message": "Session not found" },
                    "id": null,
                })),
            )
                .into_response();
        };
        let eff_mode = if global_ro
            || (!auth.scopes.iter().any(|s| s == "mikrotik:admin")
                && auth.scopes.iter().any(|s| s == "mikrotik:read"))
        {
            "readonly".to_string()
        } else {
            sess_mode
        };
        let eff_deny = state.manager.get_effective_deny_power_actions(
            global_dp || sess_deny_power || auth.deny_power_actions,
        );

        return dispatch_mcp_response(
            Arc::clone(&state.manager),
            eff_mode,
            eff_deny,
            payload,
            Some(sid),
            use_sse_reply,
        )
        .await;
    }

    if is_initialize_request_payload(&payload) {
        let new_sid = {
            let mut guard = state.sessions.lock().unwrap();
            if guard.len() >= MAX_SESSIONS {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32000, "message": "Too many open sessions" },
                        "id": null,
                    })),
                )
                    .into_response();
            }
            let sid = generate_uuid_v4();
            let now = Instant::now();
            guard.insert(
                sid.clone(),
                ActiveSession {
                    client_id: auth.client_id,
                    access_mode: access_mode.clone(),
                    deny_power_actions: deny_power,
                    created_at: now,
                    last_active: now,
                    open_streams: 0,
                    sse_senders: Vec::new(),
                },
            );
            sid
        };

        return dispatch_mcp_response(
            Arc::clone(&state.manager),
            access_mode,
            deny_power,
            payload,
            Some(new_sid),
            use_sse_reply,
        )
        .await;
    }

    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "error": { "code": -32000, "message": "Bad Request: No valid session ID provided" },
            "id": null,
        })),
    )
        .into_response()
}

async fn dispatch_mcp_response(
    manager: Arc<RouterManager>,
    access_mode: String,
    deny_power_actions: bool,
    payload: Value,
    session_id: Option<String>,
    use_sse_reply: bool,
) -> Response {
    if !use_sse_reply {
        let session = McpSessionContext {
            access_mode,
            deny_power_actions,
            notify_tx: None,
        };
        let maybe_reply = handle_jsonrpc_payload(&manager, &session, payload).await;
        let mut resp = match maybe_reply {
            Some(val) => (StatusCode::OK, Json(val)).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        };
        if let Some(sid) = session_id {
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut()
                    .insert(header::HeaderName::from_static("mcp-session-id"), hv);
            }
        }
        return resp;
    }

    // Check fast-path for pure notifications (no id) -> 202 Accepted without SSE wrapper
    let has_any_id = match &payload {
        Value::Object(m) => m.contains_key("id"),
        Value::Array(arr) => arr.iter().any(|x| x.as_object().is_some_and(|m| m.contains_key("id"))),
        _ => true,
    };
    if !has_any_id {
        let session = McpSessionContext {
            access_mode,
            deny_power_actions,
            notify_tx: None,
        };
        let _ = handle_jsonrpc_payload(&manager, &session, payload).await;
        let mut resp = StatusCode::ACCEPTED.into_response();
        if let Some(sid) = session_id {
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut()
                    .insert(header::HeaderName::from_static("mcp-session-id"), hv);
            }
        }
        return resp;
    }

    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    let tx_final = tx.clone();
    tokio::spawn(async move {
        let session = McpSessionContext {
            access_mode,
            deny_power_actions,
            notify_tx: Some(tx),
        };
        if let Some(reply) = handle_jsonrpc_payload(&manager, &session, payload).await {
            let _ = tx_final.send(reply);
        }
    });

    let stream = UnboundedReceiverStream::new(rx).map(|val| {
        let data = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
        Ok::<Event, Infallible>(Event::default().event("message").data(data))
    });

    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response();
    if let Some(sid) = session_id {
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut()
                .insert(header::HeaderName::from_static("mcp-session-id"), hv);
        }
    }
    resp
}

struct OpenStreamTracker {
    state: Arc<GatewayHttpState>,
    sid: String,
}

impl Drop for OpenStreamTracker {
    fn drop(&mut self) {
        let mut guard = self.state.sessions.lock().unwrap();
        if let Some(s) = guard.get_mut(&self.sid) {
            s.open_streams = s.open_streams.saturating_sub(1);
            s.last_active = Instant::now();
            s.sse_senders.retain(|tx| !tx.is_closed());
        }
    }
}

async fn get_mcp(State(state): State<Arc<GatewayHttpState>>, headers: HeaderMap) -> Response {
    let auth = match check_bearer_auth(
        &state,
        &headers,
        &["mikrotik:admin", "mikrotik:read"],
        true,
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if state.stateless_mode {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": "Method not allowed in stateless mode." },
                "id": null,
            })),
        )
            .into_response();
    }

    let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    else {
        return (StatusCode::BAD_REQUEST, "Missing mcp-session-id header").into_response();
    };

    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    {
        let mut guard = state.sessions.lock().unwrap();
        let Some(sess) = guard.get_mut(&sid) else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32001, "message": "Session not found" },
                    "id": null,
                })),
            )
                .into_response();
        };
        if sess.client_id != auth.client_id {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32001, "message": "Session not found" },
                    "id": null,
                })),
            )
                .into_response();
        }
        sess.open_streams += 1;
        sess.last_active = Instant::now();
        sess.sse_senders.push(tx);
    }

    let tracker = OpenStreamTracker {
        state: Arc::clone(&state),
        sid: sid.clone(),
    };

    let stream = UnboundedReceiverStream::new(rx).map(move |val| {
        let _keep = &tracker;
        let data = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
        Ok::<Event, Infallible>(Event::default().event("message").data(data))
    });

    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&sid) {
        resp.headers_mut()
            .insert(header::HeaderName::from_static("mcp-session-id"), hv);
    }
    resp
}

async fn delete_mcp(State(state): State<Arc<GatewayHttpState>>, headers: HeaderMap) -> Response {
    let auth = match check_bearer_auth(
        &state,
        &headers,
        &["mikrotik:admin", "mikrotik:read"],
        true,
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if state.stateless_mode {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": "Method not allowed in stateless mode." },
                "id": null,
            })),
        )
            .into_response();
    }

    let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (StatusCode::BAD_REQUEST, "Missing mcp-session-id header").into_response();
    };

    let mut guard = state.sessions.lock().unwrap();
    match guard.get(sid) {
        Some(sess) if sess.client_id == auth.client_id => {
            guard.remove(sid);
            StatusCode::OK.into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32001, "message": "Session not found" },
                "id": null,
            })),
        )
            .into_response(),
    }
}

pub async fn start_http_gateway(
    runtime: &GatewayRuntimeConfig,
    manager: Arc<RouterManager>,
) -> AppResult<HttpGatewayHandle> {
    let db_bootstrapped = manager.db.as_ref().is_some_and(|d| d.is_bootstrapped());
    let db_has_policies = manager
        .db
        .as_ref()
        .is_some_and(|d| d.has_any_access_policy());
    let db_setup_required = manager
        .db
        .as_ref()
        .is_some_and(|d| d.is_setup_required(runtime.allow_insecure_no_auth));

    if !runtime.allow_insecure_no_auth
        && !db_setup_required
        && !db_has_policies
        && runtime.bearer_tokens.is_empty()
        && runtime.read_only_tokens.is_empty()
        && runtime.ingest_tokens.is_empty()
    {
        return Err(AppError::msg(
            "Refusing to start HTTP gateway without Bearer auth: set MCP_BEARER_TOKEN (or MCP_BEARER_TOKENS / MCP_READONLY_TOKENS / MCP_INGEST_TOKENS), or explicitly set MCP_ALLOW_INSECURE_NO_AUTH=true for isolated local testing.",
        ));
    }

    let host_policy = build_host_validation_policy(runtime)?;
    let allowed_origins: HashSet<String> = runtime
        .allowed_origins
        .iter()
        .map(|o| o.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let admin_digests: Vec<[u8; 32]> = runtime
        .bearer_tokens
        .iter()
        .map(|t| sha256_digest(t))
        .collect();
    let readonly_digests: Vec<[u8; 32]> = runtime
        .read_only_tokens
        .iter()
        .map(|t| sha256_digest(t))
        .collect();
    let ingest_digests: Vec<[u8; 32]> = runtime
        .ingest_tokens
        .iter()
        .map(|t| sha256_digest(t))
        .collect();

    let auth_required = !runtime.allow_insecure_no_auth
        && (db_bootstrapped
            || db_setup_required
            || !admin_digests.is_empty()
            || !readonly_digests.is_empty()
            || !ingest_digests.is_empty());

    let stateless_mode = runtime.session_mode.as_deref() == Some("stateless")
        || std::env::var("MCP_SESSION_MODE")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("stateless"));
    let enable_json_response = runtime.json_response == Some(true)
        || std::env::var("MCP_JSON_RESPONSE")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    let state = Arc::new(GatewayHttpState {
        manager,
        base_http_host: runtime.http_host.clone(),
        allow_insecure_no_auth: runtime.allow_insecure_no_auth,
        security: RwLock::new(RuntimeHttpSecurity {
            host_policy,
            allowed_origins,
            allowed_client_ips: runtime.allowed_client_ips.clone(),
            ingest_allowed_ips: runtime.ingest_allowed_ips.clone(),
            dashboard_allowed_ips: runtime.dashboard_allowed_ips.clone(),
            trusted_proxies: runtime.trusted_proxies.clone(),
            auth_required,
            global_read_only: runtime.read_only_mode,
            global_deny_power: runtime.deny_power_actions,
        }),
        setup_lock: tokio::sync::Mutex::new(()),
        admin_digests,
        readonly_digests,
        ingest_digests,
        stateless_mode,
        enable_json_response,
        sessions: Mutex::new(HashMap::new()),
        active_stateless: AtomicUsize::new(0),
    });

    {
        let weak_state = Arc::downgrade(&state);
        state.manager.set_security_reload_hook(Arc::new(move || {
            if let Some(st) = weak_state.upgrade() {
                st.reload_security_from_db()
            } else {
                Ok(())
            }
        }));
    }

    let mut app = Router::new()
        .route("/healthz", get(get_healthz))
        .route(
            &runtime.http_path,
            post(post_mcp).get(get_mcp).delete(delete_mcp),
        )
        .route("/api/ingest/alerts", post(post_ingest_alerts));

    if runtime.dashboard_enabled {
        app = app.merge(dashboard_router());
    }

    let app = app
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            global_security_middleware,
        ))
        .with_state(Arc::clone(&state));

    let bind_addr = if runtime.http_host.contains(':') && !runtime.http_host.starts_with('[') {
        format!("[{}]:{}", runtime.http_host, runtime.http_port)
    } else {
        format!("{}:{}", runtime.http_host, runtime.http_port)
    };
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| AppError::msg(format!("Failed binding HTTP server on {bind_addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| AppError::msg(e.to_string()))?;

    if let Some(db) = &state.manager.db {
        if runtime.dashboard_enabled && db_setup_required {
            db.publish_setup_code()?;
        } else if !db_setup_required {
            db.remove_setup_code_file();
        }
    }

    let health_state_file = std::env::var("MCP_HEALTH_STATE_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref hf) = health_state_file {
        let health_host = if matches!(runtime.http_host.as_str(), "::1" | "[::1]") {
            "[::1]"
        } else {
            "127.0.0.1"
        };
        let url = format!("http://{health_host}:{}/healthz", local_addr.port());
        let _ = fs::write(hf, url.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(hf, fs::Permissions::from_mode(0o600));
        }
    }

    let state_cleanup = Arc::clone(&state);
    let cleanup_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let now = Instant::now();
            let mut guard = state_cleanup.sessions.lock().unwrap();
            guard.retain(|_, sess| {
                let idle_expired =
                    sess.open_streams == 0 && now.duration_since(sess.last_active) > SESSION_IDLE;
                let age_expired = now.duration_since(sess.created_at) > SESSION_MAX_AGE;
                !(idle_expired || age_expired)
            });
        }
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    Ok(HttpGatewayHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        server_task,
        cleanup_task,
        health_state_file,
        state,
    })
}
