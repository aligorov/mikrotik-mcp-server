use crate::clients::RouterManager;
use crate::config::GatewayRuntimeConfig;
use crate::errors::{AppError, AppResult};
use crate::net_safety;
use crate::rbac::{role_to_scope, scopes_to_access_role, MCP_ENDPOINT_SCOPES};
use crate::server::dashboard::dashboard_router;
use crate::server::elicitation::ElicitationBroker;
use crate::server::ip_filter::{
    extract_client_ip_details, is_ip_allowed, render_forbidden_ip_html,
};
use crate::server::mcp_handler::{
    handle_jsonrpc_payload, is_initialize_request_payload, McpSessionContext,
};
use crate::telemetry::TraceContext;
use crate::{server_version, SERVER_NAME};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures_util::StreamExt;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Sleep;
use tokio_stream::wrappers::UnboundedReceiverStream;
use url::Url;

pub use crate::net_safety::HostValidationPolicy;

const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
const SESSION_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SESSIONS: usize = 1000;
const MAX_ACTIVE_OPERATIONS: usize = 100;
const MAX_BODY_BYTES: usize = 256 * 1024;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RATE_LIMIT_IPS: usize = 4_096;
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_AUTH_FAILURES_PER_IP: usize = 20;
const SETUP_WINDOW: Duration = Duration::from_secs(60);
const MAX_SETUP_ATTEMPTS_PER_IP: usize = 15;

#[derive(Debug, Clone, Copy)]
pub struct HttpTimeoutConfig {
    pub header_read_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for HttpTimeoutConfig {
    fn default() -> Self {
        Self {
            header_read_timeout: HTTP_HEADER_READ_TIMEOUT,
            request_timeout: HTTP_REQUEST_TIMEOUT,
        }
    }
}

struct AuthRateLimiter {
    auth_failures: HashMap<IpAddr, VecDeque<Instant>>,
    setup_attempts: HashMap<IpAddr, VecDeque<Instant>>,
}

impl AuthRateLimiter {
    fn new() -> Self {
        Self {
            auth_failures: HashMap::new(),
            setup_attempts: HashMap::new(),
        }
    }

    fn prune_bucket(bucket: &mut VecDeque<Instant>, window: Duration, now: Instant) {
        while bucket
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) > window)
        {
            bucket.pop_front();
        }
    }

    fn prune_map(map: &mut HashMap<IpAddr, VecDeque<Instant>>, window: Duration, now: Instant) {
        map.retain(|_, q| {
            Self::prune_bucket(q, window, now);
            !q.is_empty()
        });
        if map.len() >= MAX_RATE_LIMIT_IPS {
            if let Some(oldest_ip) = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                .map(|(ip, _)| *ip)
            {
                map.remove(&oldest_ip);
            }
        }
    }

    fn is_auth_blocked(&mut self, ip: IpAddr, now: Instant) -> bool {
        let Some(bucket) = self.auth_failures.get_mut(&ip) else {
            return false;
        };
        Self::prune_bucket(bucket, AUTH_FAILURE_WINDOW, now);
        if bucket.is_empty() {
            self.auth_failures.remove(&ip);
            return false;
        }
        bucket.len() >= MAX_AUTH_FAILURES_PER_IP
    }

    fn record_auth_failure(&mut self, ip: IpAddr, now: Instant) {
        if !self.auth_failures.contains_key(&ip) && self.auth_failures.len() >= MAX_RATE_LIMIT_IPS {
            Self::prune_map(&mut self.auth_failures, AUTH_FAILURE_WINDOW, now);
        }
        let bucket = self.auth_failures.entry(ip).or_default();
        Self::prune_bucket(bucket, AUTH_FAILURE_WINDOW, now);
        if bucket.len() < MAX_AUTH_FAILURES_PER_IP.saturating_mul(2) {
            bucket.push_back(now);
        }
    }

    fn check_and_record_setup(&mut self, ip: IpAddr, now: Instant) -> bool {
        if !self.setup_attempts.contains_key(&ip) && self.setup_attempts.len() >= MAX_RATE_LIMIT_IPS {
            Self::prune_map(&mut self.setup_attempts, SETUP_WINDOW, now);
        }
        let bucket = self.setup_attempts.entry(ip).or_default();
        Self::prune_bucket(bucket, SETUP_WINDOW, now);
        if bucket.len() >= MAX_SETUP_ATTEMPTS_PER_IP {
            return false;
        }
        bucket.push_back(now);
        true
    }
}

struct HeaderTimeoutStream {
    inner: TcpStream,
    header_done: bool,
    tail: [u8; 3],
    tail_len: usize,
    deadline: Pin<Box<Sleep>>,
}

impl HeaderTimeoutStream {
    fn new(inner: TcpStream, header_timeout: Duration) -> Self {
        Self {
            inner,
            header_done: false,
            tail: [0u8; 3],
            tail_len: 0,
            deadline: Box::pin(tokio::time::sleep(header_timeout)),
        }
    }

    fn scan_headers_complete(&mut self, incoming: &[u8]) {
        if self.header_done || incoming.is_empty() {
            return;
        }
        let mut window = Vec::with_capacity(self.tail_len + incoming.len());
        window.extend_from_slice(&self.tail[..self.tail_len]);
        window.extend_from_slice(incoming);
        if window.windows(4).any(|w| w == b"\r\n\r\n") {
            self.header_done = true;
            self.tail_len = 0;
            return;
        }
        let keep = window.len().min(3);
        self.tail[..keep].copy_from_slice(&window[window.len() - keep..]);
        self.tail_len = keep;
    }
}

impl AsyncRead for HeaderTimeoutStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if !self.header_done {
                    let filled = buf.filled();
                    if filled.len() > before {
                        let new_bytes = filled[before..].to_vec();
                        self.scan_headers_complete(&new_bytes);
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if !self.header_done && self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP header read timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for HeaderTimeoutStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct TimeoutTcpListener {
    inner: TcpListener,
    header_read_timeout: Duration,
}

impl axum::serve::Listener for TimeoutTcpListener {
    type Io = HeaderTimeoutStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    return (
                        HeaderTimeoutStream::new(stream, self.header_read_timeout),
                        addr,
                    );
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerAddr(SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TimeoutTcpListener>>
    for PeerAddr
{
    fn connect_info(target: axum::serve::IncomingStream<'_, TimeoutTcpListener>) -> Self {
        Self(*target.remote_addr())
    }
}

pub fn build_host_validation_policy(runtime: &GatewayRuntimeConfig) -> AppResult<HostValidationPolicy> {
    let has_tokens = !runtime.bearer_tokens.is_empty()
        || !runtime.operator_tokens.is_empty()
        || !runtime.firewall_tokens.is_empty()
        || !runtime.vpn_tokens.is_empty()
        || !runtime.read_only_tokens.is_empty();
    net_safety::build_host_validation_policy(
        &runtime.http_host,
        runtime.allow_insecure_no_auth,
        has_tokens,
        &runtime.allowed_hosts,
    )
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
    elicitation: Arc<ElicitationBroker>,
    created_at: Instant,
    last_active: Instant,
    open_streams: usize,
    sse_senders: Vec<mpsc::UnboundedSender<Value>>,
}

#[derive(Debug, Clone)]
pub struct CachedPolicyDigest {
    pub id: String,
    pub role: String,
    pub deny_power_actions: bool,
    pub digest: [u8; 32],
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
    pub db_bootstrapped: bool,
    pub cached_policies: Vec<CachedPolicyDigest>,
}

pub struct GatewayHttpState {
    pub manager: Arc<RouterManager>,
    pub base_http_host: String,
    pub allow_insecure_no_auth: bool,
    pub security: RwLock<RuntimeHttpSecurity>,
    pub setup_lock: tokio::sync::Mutex<()>,
    pub admin_digests: Vec<[u8; 32]>,
    pub operator_digests: Vec<[u8; 32]>,
    pub firewall_digests: Vec<[u8; 32]>,
    pub vpn_digests: Vec<[u8; 32]>,
    pub readonly_digests: Vec<[u8; 32]>,
    pub ingest_digests: Vec<[u8; 32]>,
    pub stateless_mode: bool,
    pub enable_json_response: bool,
    sessions: Mutex<HashMap<String, ActiveSession>>,
    operations: Arc<Semaphore>,
    rate_limiter: Mutex<AuthRateLimiter>,
    request_timeout: Duration,
}

fn is_unauthenticated_dashboard_flow(path: &str) -> bool {
    path.starts_with("/api/dashboard/setup") || path == "/api/dashboard/reset-token"
}

impl GatewayHttpState {
    pub async fn sync_security_if_db_changed(self: &Arc<Self>) {
        let Some(db) = self.manager.db.as_ref().map(Arc::clone) else {
            return;
        };
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(dv) = db.external_data_version_if_changed() {
                if this.reload_security_from_db().is_ok() {
                    db.mark_data_version_synced(dv);
                }
            }
        })
        .await;
    }

    pub fn reload_security_from_db(&self) -> AppResult<()> {
        let Some(db) = &self.manager.db else {
            return Ok(());
        };
        let db_bootstrapped = db.is_bootstrapped() || db.has_any_access_policy();
        let cached_policies: Vec<CachedPolicyDigest> = db
            .list_enabled_policy_digests()?
            .into_iter()
            .map(|(id, role, deny_power_actions, digest)| CachedPolicyDigest {
                id,
                role,
                deny_power_actions,
                digest,
            })
            .collect();
        let Some(s) = db.get_persisted_settings_checked()? else {
            let mut guard = self.security.write().unwrap_or_else(|e| e.into_inner());
            guard.db_bootstrapped = db_bootstrapped || guard.db_bootstrapped;
            guard.cached_policies = cached_policies;
            return Ok(());
        };
        let mut rt = GatewayRuntimeConfig {
            http_host: self.base_http_host.clone(),
            // Never allow SQLite settings to disable auth at runtime; only startup config may do so.
            allow_insecure_no_auth: self.allow_insecure_no_auth,
            allowed_hosts: s.allowed_hosts.clone(),
            ..Default::default()
        };
        if !self.admin_digests.is_empty()
            || !self.operator_digests.is_empty()
            || !self.firewall_digests.is_empty()
            || !self.vpn_digests.is_empty()
            || !self.readonly_digests.is_empty()
        {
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
        self.manager.audit_logger.refresh_router_logging_from_db(db);
        let _ = self.manager.fleet_watcher.configure(
            Some(s.watch_enabled),
            Some(s.watch_interval_sec.clamp(15, 3600)),
            None,
            None,
        );
        let mut guard = self.security.write().unwrap_or_else(|e| e.into_inner());
        *guard = RuntimeHttpSecurity {
            host_policy,
            allowed_origins,
            allowed_client_ips: s.allowed_client_ips,
            ingest_allowed_ips: s.ingest_allowed_ips.unwrap_or_default(),
            dashboard_allowed_ips: s.dashboard_allowed_ips,
            trusted_proxies: s.trusted_proxies,
            auth_required,
            global_read_only: s.read_only_mode || self.manager.startup_guards.read_only,
            global_deny_power: s.deny_power_actions || self.manager.startup_guards.deny_power,
            db_bootstrapped: db_bootstrapped || guard.db_bootstrapped,
            cached_policies,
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
        // A response deadline or client disconnect can precede the final audit record.
        // Drain admitted operations before the manager checkpoints and closes SQLite.
        let _drained = self.state.operations.acquire_many(MAX_ACTIVE_OPERATIONS as u32).await;
    }
}

pub struct IpWhitelistCheck<'a> {
    pub allowed_rules: &'a [String],
    pub trusted_proxies: &'a [String],
    pub socket_ip: Option<IpAddr>,
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: &'a HeaderMap,
    pub context_name: &'a str,
    pub env_var_name: &'a str,
}

pub fn check_ip_whitelist(check: IpWhitelistCheck<'_>) -> Option<Response> {
    let IpWhitelistCheck {
        allowed_rules,
        trusted_proxies,
        socket_ip,
        method,
        path,
        headers,
        context_name,
        env_var_name,
    } = check;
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
    let (auth_required, db_bootstrapped, cached_policies) = {
        let sec = state.security.read().unwrap_or_else(|e| e.into_inner());
        (
            sec.auth_required,
            sec.db_bootstrapped,
            sec.cached_policies.clone(),
        )
    };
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

    let auth_ctx = if db_bootstrapped {
        // Constant-time scan over in-memory cached SHA-256 digests (no blocking SQLite on hot path).
        let cand = sha256_digest(token);
        let mut matched: Option<CachedPolicyDigest> = None;
        for pol in &cached_policies {
            if bool::from(cand.ct_eq(&pol.digest)) && matched.is_none() {
                matched = Some(pol.clone());
            }
        }
        let Some(policy) = matched else {
            return Err(unauthorized_response("Invalid bearer token"));
        };
        let scope = role_to_scope(&policy.role);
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
    } else if let Some(idx) = constant_time_token_match(token, &state.operator_digests) {
        AuthContext {
            client_id: format!("gateway-operator-{}", idx + 1),
            scopes: vec!["mikrotik:operator".to_string()],
            deny_power_actions: true,
        }
    } else if let Some(idx) = constant_time_token_match(token, &state.firewall_digests) {
        AuthContext {
            client_id: format!("gateway-firewall-{}", idx + 1),
            scopes: vec!["mikrotik:firewall".to_string()],
            deny_power_actions: true,
        }
    } else if let Some(idx) = constant_time_token_match(token, &state.vpn_digests) {
        AuthContext {
            client_id: format!("gateway-vpn-{}", idx + 1),
            scopes: vec!["mikrotik:vpn".to_string()],
            deny_power_actions: true,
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
    mut req: Request,
    next: Next,
) -> Response {
    if let Some(ConnectInfo(PeerAddr(addr))) =
        req.extensions().get::<ConnectInfo<PeerAddr>>().copied()
    {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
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

    if req.uri().path() != "/healthz" {
        state.sync_security_if_db_changed().await;
    }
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
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = raw_origin.to_str() else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Forbidden Origin: invalid header encoding" },
                    "id": null,
                })),
            )
                .into_response();
        };
        let norm = origin.trim_end_matches('/');
        let allowed = if !sec.allowed_origins.is_empty() {
            sec.allowed_origins.contains(norm)
        } else if !sec.auth_required || is_unauthenticated_dashboard_flow(req.uri().path()) {
            let host_hdr = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            url::Url::parse(norm)
                .ok()
                .and_then(|u| u.host_str().map(|h| {
                    let origin_host_port = match u.port() {
                        Some(p) => format!("{h}:{p}"),
                        None => h.to_string(),
                    };
                    origin_host_port.eq_ignore_ascii_case(host_hdr)
                        || h.eq_ignore_ascii_case(host_hdr.split(':').next().unwrap_or(""))
                }))
                .unwrap_or(false)
        } else {
            true
        };
        if !allowed {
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

    // 3. Extract client IP for rate limiting & IP allowlist (/healthz bypasses both)
    let path = req.uri().path().to_string();
    let sock_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_client_ip_details(sock_ip, headers, &sec.trusted_proxies)
        .ip
        .parse::<IpAddr>()
        .ok()
        .or(sock_ip);
    let now = Instant::now();
    if is_unauthenticated_dashboard_flow(&path) {
        if let Some(ip) = client_ip {
            let allowed = state
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_record_setup(ip, now);
            if !allowed {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, "60")],
                    Json(serde_json::json!({
                        "error": "Too many setup attempts from this IP. Please retry later."
                    })),
                )
                    .into_response();
            }
        }
    }
    if path != "/healthz" {
        if let Some(ip) = client_ip {
            let blocked = state
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_auth_blocked(ip, now);
            if blocked {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, "60")],
                    Json(serde_json::json!({
                        "error": "Too many failed authentication attempts from this IP. Please retry later."
                    })),
                )
                    .into_response();
            }
        }
    }
    if path != "/healthz" && !sec.allowed_client_ips.is_empty() {
        if let Some(resp) = check_ip_whitelist(IpWhitelistCheck {
            allowed_rules: &sec.allowed_client_ips,
            trusted_proxies: &sec.trusted_proxies,
            socket_ip: sock_ip,
            method: req.method(),
            path: &path,
            headers,
            context_name: "MCP Gateway",
            env_var_name: "MCP_ALLOWED_CLIENT_IPS",
        }) {
            return resp;
        }
    }

    let mut resp = if matches!(*req.method(), Method::POST | Method::DELETE)
        && req.extensions().get::<MatchedPath>().is_some()
    {
        run_http_operation(&state, &sec, sock_ip, req, next).await
    } else {
        // Only wait for the response headers; streaming the SSE body has its own lifecycle.
        match tokio::time::timeout(state.request_timeout, next.run(req)).await {
            Ok(r) => r,
            Err(_) => (
                StatusCode::REQUEST_TIMEOUT,
                Json(serde_json::json!({ "error": "Request timed out." })),
            )
                .into_response(),
        }
    };
    if resp.status() == StatusCode::UNAUTHORIZED {
        if let Some(ip) = client_ip {
            state
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_auth_failure(ip, Instant::now());
        }
    }
    let h = resp.headers_mut();
    h.entry(header::HeaderName::from_static("x-content-type-options"))
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry(header::HeaderName::from_static("x-frame-options"))
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    h.entry(header::HeaderName::from_static("referrer-policy"))
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    h.entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    resp
}

async fn run_http_operation(
    state: &GatewayHttpState,
    security: &RuntimeHttpSecurity,
    socket_ip: Option<IpAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let dashboard = path.starts_with("/api/dashboard/");
    let ingest = path == "/api/ingest/alerts";
    if dashboard || ingest {
        let (allowed_rules, context_name, env_var_name) = if dashboard {
            (&security.dashboard_allowed_ips, "Web Dashboard", "MCP_DASHBOARD_ALLOWED_IPS")
        } else {
            (&security.ingest_allowed_ips, "Alert Ingest API", "MCP_INGEST_ALLOWED_IPS")
        };
        if let Some(resp) = check_ip_whitelist(IpWhitelistCheck {
            allowed_rules, trusted_proxies: &security.trusted_proxies, socket_ip,
            method: req.method(), path, headers: req.headers(), context_name, env_var_name,
        }) {
            return resp;
        }
    }
    // Axum runs Json extractors before entering the handler. Authorize first, then
    // recheck in the handler in case permissions changed during a slow upload.
    let setup = matches!(
        path,
        "/api/dashboard/setup" | "/api/dashboard/setup/test" | "/api/dashboard/reset-token"
    );
    if !setup {
        let scopes: &[&str] = if dashboard {
            &["mikrotik:admin"]
        } else if ingest {
            &["mikrotik:ingest", "mikrotik:admin"]
        } else {
            MCP_ENDPOINT_SCOPES
        };
        if let Err(resp) = check_bearer_auth(state, req.headers(), scopes, !dashboard && !ingest) {
            return resp;
        }
    }

    let body = std::mem::take(req.body_mut());
    let bytes = match tokio::time::timeout(state.request_timeout, to_bytes(body, MAX_BODY_BYTES)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    *req.body_mut() = Body::from(bytes);
    let Ok(permit) = Arc::clone(&state.operations).try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Too many active operations").into_response();
    };
    let permit = Arc::new(permit);
    req.extensions_mut().insert(Arc::clone(&permit));
    // A timed-out JoinHandle detaches the task. Its permit remains held through
    // router cleanup, Safe Mode release/rollback and audit logging.
    let task = tokio::spawn(async move {
        let _permit = permit;
        next.run(req).await
    });
    match tokio::time::timeout(state.request_timeout, task).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({
                "error": "Response deadline exceeded. The operation may still complete. Check audit logs and router state before retrying.",
                "outcome": "unknown"
            })),
        ).into_response(),
    }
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
    if let Some(resp) = check_ip_whitelist(IpWhitelistCheck {
        allowed_rules: &ingest_ips,
        trusted_proxies: &trusted_proxies,
        socket_ip: Some(addr.ip()),
        method: &Method::POST,
        path: "/api/ingest/alerts",
        headers: &headers,
        context_name: "Alert Ingest API",
        env_var_name: "MCP_INGEST_ALLOWED_IPS",
    }) {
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

    if !has_json_content_type(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(serde_json::json!({
                "ok": false,
                "error": "Content-Type must be application/json",
            })),
        )
            .into_response();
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
        .or_else(|| headers.get("x-mikrotik-router").and_then(|v| v.to_str().ok()))
        .map(str::to_owned);
    let ingestor = Arc::clone(&state.manager.alert_ingestor);
    let Ok(result) = tokio::task::spawn_blocking(move || {
        ingestor.ingest_payload(&payload, router_override.as_deref())
    }).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match result {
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
    scopes_to_access_role(&auth.scopes).to_string()
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        })
}

async fn post_mcp(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(permit): Extension<Arc<OwnedSemaphorePermit>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let auth = match check_bearer_auth(&state, &headers, MCP_ENDPOINT_SCOPES, true) {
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

    if !has_json_content_type(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": { "code": -32000, "message": "Unsupported Media Type: Content-Type must be application/json" },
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
    let trace_parent = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(TraceContext::parse_traceparent);
    let (global_ro, global_dp) = {
        let sec = state.security.read().unwrap();
        (sec.global_read_only, sec.global_deny_power)
    };
    let deny_power = state
        .manager
        .get_effective_deny_power_actions(global_dp || auth.deny_power_actions);
    let use_sse_reply = !state.enable_json_response && accepts_sse;

    if state.stateless_mode {
        return dispatch_mcp_response(McpHttpDispatch {
            manager: Arc::clone(&state.manager),
            access_mode,
            deny_power_actions: deny_power,
            payload,
            session_id: None,
            use_sse_reply,
            elicitation: None,
            fallback_notify_tx: None,
            trace_parent,
            permit,
        })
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
                    s.sse_senders.retain(|tx| !tx.is_closed());
                    Some((
                        s.access_mode.clone(),
                        s.deny_power_actions,
                        Arc::clone(&s.elicitation),
                        s.sse_senders.clone(),
                    ))
                }
                _ => None,
            }
        };
        let Some((sess_mode, sess_deny_power, elicitation, live_sse_senders)) = session_meta else {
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
        let Some(payload) = elicitation.intercept_incoming_responses(payload) else {
            let mut resp = StatusCode::ACCEPTED.into_response();
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut()
                    .insert(header::HeaderName::from_static("mcp-session-id"), hv);
            }
            return resp;
        };

        let eff_mode = if global_ro || access_mode == "readonly" {
            "readonly".to_string()
        } else {
            sess_mode
        };
        let eff_deny = state.manager.get_effective_deny_power_actions(
            global_dp || sess_deny_power || auth.deny_power_actions,
        );
        let fallback_notify_tx = (!use_sse_reply && !live_sse_senders.is_empty()).then(|| {
            let (ftx, mut frx) = mpsc::unbounded_channel::<Value>();
            tokio::spawn(async move {
                while let Some(msg) = frx.recv().await {
                    for s in &live_sse_senders {
                        let _ = s.send(msg.clone());
                    }
                }
            });
            ftx
        });

        return dispatch_mcp_response(McpHttpDispatch {
            manager: Arc::clone(&state.manager),
            access_mode: eff_mode,
            deny_power_actions: eff_deny,
            payload,
            session_id: Some(sid),
            use_sse_reply,
            elicitation: Some(elicitation),
            fallback_notify_tx,
            trace_parent,
            permit,
        })
        .await;
    }

    if is_initialize_request_payload(&payload) {
        const MAX_SESSIONS_PER_CLIENT: usize = 32;
        let elicitation = Arc::new(ElicitationBroker::new());
        let new_sid = {
            let mut guard = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let client_sessions = guard
                .values()
                .filter(|s| s.client_id == auth.client_id)
                .count();
            if client_sessions >= MAX_SESSIONS_PER_CLIENT {
                if let Some(evict_id) = guard
                    .iter()
                    .filter(|(_, s)| s.client_id == auth.client_id && s.open_streams == 0)
                    .min_by_key(|(_, s)| s.last_active)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&evict_id);
                } else {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "error": { "code": -32000, "message": "Per-client session quota exceeded" },
                            "id": null,
                        })),
                    )
                        .into_response();
                }
            }
            if guard.len() >= MAX_SESSIONS {
                if let Some(evict_id) = guard
                    .iter()
                    .filter(|(_, s)| s.open_streams == 0)
                    .min_by_key(|(_, s)| s.last_active)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&evict_id);
                } else {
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
            }
            let sid = generate_uuid_v4();
            let now = Instant::now();
            guard.insert(
                sid.clone(),
                ActiveSession {
                    client_id: auth.client_id,
                    access_mode: access_mode.clone(),
                    deny_power_actions: deny_power,
                    elicitation: Arc::clone(&elicitation),
                    created_at: now,
                    last_active: now,
                    open_streams: 0,
                    sse_senders: Vec::new(),
                },
            );
            sid
        };

        return dispatch_mcp_response(McpHttpDispatch {
            manager: Arc::clone(&state.manager),
            access_mode,
            deny_power_actions: deny_power,
            payload,
            session_id: Some(new_sid),
            use_sse_reply,
            elicitation: Some(elicitation),
            fallback_notify_tx: None,
            trace_parent,
            permit,
        })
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

struct McpHttpDispatch {
    manager: Arc<RouterManager>,
    access_mode: String,
    deny_power_actions: bool,
    payload: Value,
    session_id: Option<String>,
    use_sse_reply: bool,
    elicitation: Option<Arc<ElicitationBroker>>,
    fallback_notify_tx: Option<mpsc::UnboundedSender<Value>>,
    trace_parent: Option<TraceContext>,
    permit: Arc<OwnedSemaphorePermit>,
}

async fn dispatch_mcp_response(d: McpHttpDispatch) -> Response {
    let McpHttpDispatch {
        manager,
        access_mode,
        deny_power_actions,
        payload,
        session_id,
        use_sse_reply,
        elicitation,
        fallback_notify_tx,
        trace_parent,
        permit,
    } = d;

    if !use_sse_reply {
        let session = McpSessionContext {
            access_mode,
            deny_power_actions,
            notify_tx: fallback_notify_tx,
            elicitation,
            trace_parent,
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
            notify_tx: fallback_notify_tx,
            elicitation,
            trace_parent,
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
        let _permit = permit;
        let session = McpSessionContext {
            access_mode,
            deny_power_actions,
            notify_tx: Some(tx),
            elicitation,
            trace_parent,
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
    let auth = match check_bearer_auth(&state, &headers, MCP_ENDPOINT_SCOPES, true) {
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

    const MAX_SSE_STREAMS_PER_SESSION: usize = 2;
    const MAX_SSE_STREAMS_GLOBAL: usize = 128;
    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    {
        let mut guard = state.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let total_streams: usize = guard.values().map(|s| s.open_streams).sum();
        if total_streams >= MAX_SSE_STREAMS_GLOBAL {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Global SSE stream limit reached" },
                    "id": null,
                })),
            )
                .into_response();
        }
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
        if sess.open_streams >= MAX_SSE_STREAMS_PER_SESSION {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Session SSE stream limit reached" },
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
    let auth = match check_bearer_auth(&state, &headers, MCP_ENDPOINT_SCOPES, true) {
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
    start_http_gateway_with_timeouts(runtime, manager, HttpTimeoutConfig::default()).await
}

pub async fn start_http_gateway_with_timeouts(
    runtime: &GatewayRuntimeConfig,
    manager: Arc<RouterManager>,
    timeouts: HttpTimeoutConfig,
) -> AppResult<HttpGatewayHandle> {
    let db_bootstrapped = manager
        .db
        .as_ref()
        .is_some_and(|d| d.is_bootstrapped() || d.has_any_access_policy());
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
        && runtime.operator_tokens.is_empty()
        && runtime.firewall_tokens.is_empty()
        && runtime.vpn_tokens.is_empty()
        && runtime.read_only_tokens.is_empty()
        && runtime.ingest_tokens.is_empty()
    {
        return Err(AppError::msg(
            "Refusing to start HTTP gateway without Bearer auth: set MCP_BEARER_TOKEN (or MCP_BEARER_TOKENS / MCP_OPERATOR_TOKENS / MCP_FIREWALL_TOKENS / MCP_VPN_TOKENS / MCP_READONLY_TOKENS / MCP_INGEST_TOKENS), or explicitly set MCP_ALLOW_INSECURE_NO_AUTH=true for isolated local testing.",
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
    let operator_digests: Vec<[u8; 32]> = runtime
        .operator_tokens
        .iter()
        .map(|t| sha256_digest(t))
        .collect();
    let firewall_digests: Vec<[u8; 32]> = runtime
        .firewall_tokens
        .iter()
        .map(|t| sha256_digest(t))
        .collect();
    let vpn_digests: Vec<[u8; 32]> = runtime
        .vpn_tokens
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

    let auth_required = !runtime.allow_insecure_no_auth;

    let stateless_mode = runtime.session_mode.as_deref() == Some("stateless");
    let enable_json_response = runtime.json_response == Some(true);

    let initial_policies: Vec<CachedPolicyDigest> = manager
        .db
        .as_ref()
        .map(|d| d.list_enabled_policy_digests())
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .map(|(id, role, deny_power_actions, digest)| CachedPolicyDigest {
            id,
            role,
            deny_power_actions,
            digest,
        })
        .collect();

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
            db_bootstrapped,
            cached_policies: initial_policies,
        }),
        setup_lock: tokio::sync::Mutex::new(()),
        admin_digests,
        operator_digests,
        firewall_digests,
        vpn_digests,
        readonly_digests,
        ingest_digests,
        stateless_mode,
        enable_json_response,
        sessions: Mutex::new(HashMap::new()),
        operations: Arc::new(Semaphore::new(MAX_ACTIVE_OPERATIONS)),
        rate_limiter: Mutex::new(AuthRateLimiter::new()),
        request_timeout: timeouts.request_timeout,
    });

    {
        state.manager.set_runtime_security_context(
            &state.base_http_host,
            state.allow_insecure_no_auth,
            !state.admin_digests.is_empty()
                || !state.operator_digests.is_empty()
                || !state.firewall_digests.is_empty()
                || !state.vpn_digests.is_empty()
                || !state.readonly_digests.is_empty(),
        );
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
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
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

    let health_state_file = runtime.health_state_file.clone();
    if let Some(ref hf) = health_state_file {
        let health_addr = match local_addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::from((Ipv4Addr::LOCALHOST, local_addr.port())),
            IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::from((Ipv6Addr::LOCALHOST, local_addr.port())),
            _ => local_addr,
        };
        let url = format!("http://{health_addr}/healthz");
        let result = write_health_state(hf, &url);
        if cfg!(feature = "container") {
            result?;
        } else if let Err(err) = result {
            eprintln!("[mikrotik-mcp-gateway] Warning: failed writing health state file: {err}");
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
    let timeout_listener = TimeoutTcpListener {
        inner: listener,
        header_read_timeout: timeouts.header_read_timeout,
    };
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            timeout_listener,
            app.into_make_service_with_connect_info::<PeerAddr>(),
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

pub fn write_health_state(path: &str, state: &str) -> AppResult<()> {
    use rand::RngCore;
    use std::io::Write;

    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let temp_path = format!("{path}.tmp.{}", hex::encode(nonce));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `create_new(true)` maps to O_CREAT | O_EXCL, which refuses to follow existing symlinks portably.
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path).map_err(|error| {
        AppError::msg(format!("Unable to open gateway health state file: {error}"))
    })?;
    let result = file
        .write_all(state.as_bytes())
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&temp_path, path));
    if let Err(error) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(AppError::msg(format!("Unable to write gateway health state file: {error}")));
    }
    Ok(())
}
