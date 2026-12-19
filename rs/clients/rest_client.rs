use crate::config::RouterProfile;
use crate::errors::{hint_for_rest_status, AppResult, MikroTikError, MikroTikProtocol};
use crate::ros_val::RosMap;
use reqwest::{Certificate, Client, Method};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

pub const REST_MAX_TIMEOUT_MS: u64 = 60_000;
const DISCRIMINATOR_KEYS: [&str; 5] = ["target", "type", "action", "mode", "chain"];

static ACCOUNT_QUEUES: LazyLock<Mutex<HashMap<String, Arc<Semaphore>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn build_rest_path(base_path: &str, raw_path: &str) -> Result<String, MikroTikError> {
    let clean_base = crate::net_safety::validate_rest_base_path(base_path)
        .map_err(|e| MikroTikError::new(e.to_string(), MikroTikProtocol::Rest))?;
    let mut clean = raw_path.trim().trim_start_matches('/').to_string();
    if clean.contains('?') || clean.contains('#') || clean.contains('\0') || clean.contains('\\') {
        return Err(MikroTikError::new(
            format!(
                "Invalid REST path '{raw_path}': query strings, fragments, backslashes, or null bytes are not allowed."
            ),
            MikroTikProtocol::Rest,
        ));
    }
    if let Some(stripped) = clean.strip_prefix("rest/") {
        clean = stripped.to_string();
    } else if clean == "rest" {
        clean.clear();
    }

    let mut encoded_segments = Vec::new();
    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        let decoded = urlencoding::decode(seg)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| seg.to_string());
        if seg == "."
            || seg == ".."
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(MikroTikError::new(
                format!("Invalid REST path segment '{seg}': path traversal is not permitted."),
                MikroTikProtocol::Rest,
            ));
        }
        encoded_segments.push(encode_rest_segment(seg));
    }

    if encoded_segments.is_empty() {
        Ok(clean_base)
    } else {
        Ok(format!("{clean_base}/{}", encoded_segments.join("/")))
    }
}

/// Percent-encodes a single RouterOS REST path segment while keeping literal `*`
/// unencoded so RouterOS `.id` values like `*3ABC7D` remain valid resource IDs.
fn encode_rest_segment(seg: &str) -> String {
    seg.split('*')
        .map(|part| urlencoding::encode(part).into_owned())
        .collect::<Vec<_>>()
        .join("*")
}

/// RouterOS REST PUT/PATCH parses keys sequentially, so discriminator attributes
/// (`target`, `type`, `action`, `mode`, `chain`) must precede dependent properties.
pub fn order_router_os_body_keys(body: &Value) -> Value {
    let Some(src) = body.as_object() else {
        return body.clone();
    };
    let mut ordered = Map::with_capacity(src.len());
    for key in DISCRIMINATOR_KEYS {
        if let Some(v) = src.get(key) {
            if !v.is_null() {
                ordered.insert(key.to_string(), v.clone());
            }
        }
    }
    for (k, v) in src {
        if !ordered.contains_key(k) {
            ordered.insert(k.clone(), v.clone());
        }
    }
    Value::Object(ordered)
}

#[derive(Debug, Clone)]
pub struct RestRequestOptions {
    pub method: String,
    pub path: String,
    pub query_params: Option<Vec<(String, String)>>,
    pub body: Option<Value>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RestPrintOptions {
    pub menu_path: String,
    pub proplist: Option<String>,
    pub query: Option<Vec<String>>,
    pub order_by: Option<String>,
    pub extra_params: Option<RosMap>,
    pub timeout_ms: Option<u64>,
}

pub struct RouterOsRestClient {
    profile: RouterProfile,
    client: Client,
    base_url: String,
    account_queue_key: String,
}

impl RouterOsRestClient {
    pub fn new(profile: RouterProfile) -> AppResult<Self> {
        Self::with_root_ca(profile, None)
    }

    pub(crate) fn with_root_ca(profile: RouterProfile, root_ca_pem: Option<&str>) -> AppResult<Self> {
        crate::ensure_rustls_crypto_provider();
        let rest = &profile.rest;
        let port = rest.resolved_port();
        let default_port = if rest.protocol == "https" { 443 } else { 80 };
        let port_suffix = if port == default_port {
            String::new()
        } else {
            format!(":{port}")
        };
        let host_authority = if matches!(profile.host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            format!("[{}]", profile.host)
        } else {
            profile.host.clone()
        };
        let base_url = format!("{}://{}{}", rest.protocol, host_authority, port_suffix);
        let account_queue_key = format!("{}{}|{}", base_url, rest.base_path, profile.username);

        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(1)
            .timeout(Duration::from_millis(rest.timeout_ms.min(REST_MAX_TIMEOUT_MS)))
            .no_proxy();

        if rest.protocol == "https" {
            let trimmed_root_ca = root_ca_pem.map(str::trim).filter(|s| !s.is_empty());
            if !rest.tls_verify {
                builder = builder.danger_accept_invalid_certs(true);
            } else if trimmed_root_ca.is_some() || rest.ca_cert_path.is_some() {
                let pem = if let Some(ca_path) = &rest.ca_cert_path {
                    let meta = fs::symlink_metadata(ca_path).map_err(|_| {
                        MikroTikError::new(
                            "Unable to read configured REST CA certificate.",
                            MikroTikProtocol::Rest,
                        )
                        .with_router(&profile.id)
                    })?;
                    if !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
                        return Err(MikroTikError::new(
                            "Configured REST CA certificate path must be a regular file <= 1 MiB.",
                            MikroTikProtocol::Rest,
                        )
                        .with_router(&profile.id)
                        .into());
                    }
                    fs::read(ca_path).map_err(|_| {
                        MikroTikError::new(
                            "Unable to read configured REST CA certificate.",
                            MikroTikProtocol::Rest,
                        )
                        .with_router(&profile.id)
                        .with_hint("Check rest.caCertPath points to a readable CA certificate file.")
                    })?
                } else {
                    trimmed_root_ca.unwrap_or_default().as_bytes().to_vec()
                };
                let certs = Certificate::from_pem_bundle(&pem).map_err(|_| {
                    MikroTikError::new(
                        "Invalid REST CA certificate bundle.",
                        MikroTikProtocol::Rest,
                    )
                    .with_router(&profile.id)
                })?;
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }

        let client = builder.build().map_err(|e| {
            MikroTikError::new(format!("Failed building HTTP client: {e}"), MikroTikProtocol::Rest)
                .with_router(&profile.id)
        })?;

        Ok(Self {
            profile,
            client,
            base_url,
            account_queue_key,
        })
    }

    pub fn close(&self) {
        // Reqwest connection pool drops automatically when client is dropped
    }

    pub fn get_url(&self) -> String {
        format!("{}{}", self.base_url, self.profile.rest.base_path)
    }

    fn semaphore(&self) -> Arc<Semaphore> {
        let mut guard = ACCOUNT_QUEUES.lock().unwrap();
        guard
            .entry(self.account_queue_key.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    fn is_transient_reset(err: &reqwest::Error) -> bool {
        if err.is_timeout() || err.is_status() {
            return false;
        }
        let msg = err.to_string().to_ascii_lowercase();
        msg.contains("connection reset")
            || msg.contains("broken pipe")
            || msg.contains("connection closed before message completed")
            || msg.contains("incomplete message")
            || msg.contains("socket hang up")
    }

    pub async fn request(&self, opts: RestRequestOptions) -> AppResult<Value> {
        let rest_path = build_rest_path(&self.profile.rest.base_path, &opts.path)
            .map_err(|e| e.with_router(&self.profile.id))?;
        let effective_timeout_ms = opts
            .timeout_ms
            .unwrap_or(self.profile.rest.timeout_ms)
            .clamp(100, REST_MAX_TIMEOUT_MS);

        let method_upper = opts.method.trim().to_ascii_uppercase();
        let method = Method::from_bytes(method_upper.as_bytes()).map_err(|_| {
            MikroTikError::new(
                format!("Unsupported HTTP method '{method_upper}'"),
                MikroTikProtocol::Rest,
            )
            .with_router(&self.profile.id)
        })?;

        let effective_body: Option<Value> = match &opts.body {
            Some(b) => Some(order_router_os_body_keys(b)),
            None if method == Method::POST => Some(Value::Object(Map::new())),
            None => None,
        };

        let has_file_side_effect = effective_body
            .as_ref()
            .and_then(|v| v.as_object())
            .is_some_and(|o| o.contains_key("file") || o.contains_key("append"));
        let is_idempotent_read = method == Method::GET
            || (method == Method::POST && rest_path.ends_with("/print") && !has_file_side_effect);

        let full_url = format!("{}{}", self.base_url, rest_path);
        let sem = self.semaphore();
        let _permit = sem.acquire_owned().await.map_err(|_| {
            MikroTikError::new("REST account queue closed", MikroTikProtocol::Rest)
                .with_router(&self.profile.id)
        })?;

        let send_once = || async {
            let mut req = self
                .client
                .request(method.clone(), &full_url)
                .basic_auth(&self.profile.username, Some(&self.profile.password))
                .header("Accept", "application/json")
                .timeout(Duration::from_millis(effective_timeout_ms));
            if let Some(qp) = &opts.query_params {
                if !qp.is_empty() {
                    req = req.query(qp);
                }
            }
            if let Some(body) = &effective_body {
                req = req
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()));
            }
            req.send().await
        };

        let resp = match send_once().await {
            Ok(r) => r,
            Err(err) => {
                if is_idempotent_read && Self::is_transient_reset(&err) {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    match send_once().await {
                        Ok(r2) => r2,
                        Err(err2) => {
                            return Err(self
                                .normalize_reqwest_error(
                                    err2,
                                    &method_upper,
                                    &rest_path,
                                    is_idempotent_read,
                                    effective_timeout_ms,
                                )
                                .into())
                        }
                    }
                } else {
                    return Err(self
                        .normalize_reqwest_error(
                            err,
                            &method_upper,
                            &rest_path,
                            is_idempotent_read,
                            effective_timeout_ms,
                        )
                        .into());
                }
            }
        };

        let status = resp.status().as_u16();
        const MAX_REST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
        let bytes = crate::net_safety::read_response_bytes_capped(resp, MAX_REST_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                MikroTikError::new(e.to_string(), MikroTikProtocol::Rest)
                    .with_router(&self.profile.id)
                    .with_status(status)
            })?;

        if (200..300).contains(&status) {
            if bytes.is_empty() {
                return Ok(Value::Null);
            }
            if let Ok(json) = serde_json::from_slice::<Value>(&bytes) {
                return Ok(json);
            }
            return Ok(Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        }

        let raw_text = crate::net_safety::sanitize_error_snippet(
            String::from_utf8_lossy(&bytes).trim(),
            1024,
        );
        let parsed_err = serde_json::from_slice::<Value>(&bytes).ok();
        let msg_text = parsed_err
            .as_ref()
            .and_then(|v| v.get("message"))
            .and_then(|m| m.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| crate::net_safety::sanitize_error_snippet(s, 512))
            .or_else(|| (!raw_text.is_empty()).then(|| raw_text.clone()))
            .unwrap_or_else(|| format!("HTTP {status}"));
        let detail = parsed_err
            .as_ref()
            .and_then(|v| v.get("detail"))
            .and_then(|d| d.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| crate::net_safety::sanitize_error_snippet(s, 512));
        let hint = hint_for_rest_status(status, detail.as_deref(), Some(&msg_text));

        Err(MikroTikError::new(
            format!("{method_upper} {rest_path} failed ({msg_text})"),
            MikroTikProtocol::Rest,
        )
        .with_router(&self.profile.id)
        .with_status(status)
        .with_opt_detail(detail)
        .with_hint(hint)
        .into())
    }

    pub async fn get(
        &self,
        path: &str,
        query_params: Option<Vec<(String, String)>>,
        timeout_ms: Option<u64>,
    ) -> AppResult<Value> {
        self.request(RestRequestOptions {
            method: "GET".to_string(),
            path: path.to_string(),
            query_params,
            body: None,
            timeout_ms,
        })
        .await
    }

    pub async fn put(&self, path: &str, body: RosMap) -> AppResult<Value> {
        self.request(RestRequestOptions {
            method: "PUT".to_string(),
            path: path.to_string(),
            query_params: None,
            body: Some(Value::Object(body)),
            timeout_ms: None,
        })
        .await
    }

    pub async fn patch(&self, path: &str, body: RosMap) -> AppResult<Value> {
        self.request(RestRequestOptions {
            method: "PATCH".to_string(),
            path: path.to_string(),
            query_params: None,
            body: Some(Value::Object(body)),
            timeout_ms: None,
        })
        .await
    }

    pub async fn delete(&self, path: &str) -> AppResult<Value> {
        self.request(RestRequestOptions {
            method: "DELETE".to_string(),
            path: path.to_string(),
            query_params: None,
            body: None,
            timeout_ms: None,
        })
        .await
    }

    pub async fn post(
        &self,
        path: &str,
        body: Option<RosMap>,
        timeout_ms: Option<u64>,
    ) -> AppResult<Value> {
        self.request(RestRequestOptions {
            method: "POST".to_string(),
            path: path.to_string(),
            query_params: None,
            body: Some(Value::Object(body.unwrap_or_default())),
            timeout_ms,
        })
        .await
    }

    pub async fn print(&self, opts: RestPrintOptions) -> AppResult<Vec<RosMap>> {
        let clean_menu = opts.menu_path.trim_matches('/');
        let mut body = opts.extra_params.unwrap_or_default();
        if let Some(prop) = opts.proplist.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body.insert(".proplist".to_string(), Value::String(prop.to_string()));
        }
        if let Some(q) = opts.query.filter(|v| !v.is_empty()) {
            body.insert(
                ".query".to_string(),
                Value::Array(q.into_iter().map(Value::String).collect()),
            );
        }
        if let Some(ob) = opts.order_by.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("order-by".to_string(), Value::String(ob.to_string()));
        }

        let res = self
            .post(&format!("{clean_menu}/print"), Some(body), opts.timeout_ms)
            .await?;
        Ok(value_to_ros_maps(res))
    }

    fn normalize_reqwest_error(
        &self,
        err: reqwest::Error,
        method: &str,
        rest_path: &str,
        is_idempotent_read: bool,
        effective_timeout_ms: u64,
    ) -> MikroTikError {
        if err.is_timeout() {
            let hint = if !is_idempotent_read {
                "Client timeout does NOT cancel an already-started RouterOS command, and REST aborts at 60s. Reconcile router state before retrying this write."
            } else {
                "Check router reachability, or remember REST API aborts commands >60s (use async /execute or Binary API)."
            };
            return MikroTikError::new(
                format!("{method} {rest_path} timed out after {effective_timeout_ms}ms"),
                MikroTikProtocol::Rest,
            )
            .with_router(&self.profile.id)
            .with_timeout(true, !is_idempotent_read)
            .with_hint(hint);
        }

        let reset_after_send = Self::is_transient_reset(&err);
        // Strip URL query/userinfo from reqwest error text so credentials never leak
        let safe_msg = err.without_url().to_string();
        MikroTikError::new(
            format!("{method} {rest_path} network/TLS error: {safe_msg}"),
            MikroTikProtocol::Rest,
        )
        .with_router(&self.profile.id)
        .with_timeout(false, !is_idempotent_read && reset_after_send)
        .with_hint("Check host/port, /ip/service (www/www-ssl), firewall rules, or set rest.tlsVerify=false for self-signed certificates.")
    }
}

pub fn value_to_ros_maps(val: Value) -> Vec<RosMap> {
    match val {
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .collect(),
        Value::Object(m) => vec![m],
        _ => Vec::new(),
    }
}
