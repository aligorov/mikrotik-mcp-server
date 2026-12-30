use crate::errors::{AppError, AppResult, MikroTikError};
use crate::storage::GatewayDatabase;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};
use url::Url;

pub const CONTAINER_DB_PATH: &str = "/app/data/gateway.db";
pub const CONTAINER_HEALTH_STATE_FILE: &str = "/app/data/.mcp-gateway.health";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportPreference {
    #[default]
    Auto,
    Rest,
    Api,
}

impl TransportPreference {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rest => "rest",
            Self::Api => "api",
        }
    }

    pub fn parse_str(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "rest" => Ok(Self::Rest),
            "api" => Ok(Self::Api),
            other => Err(AppError::validation(format!(
                "Invalid transportPreference '{other}' (expected auto, rest, or api)"
            ))),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_https() -> String {
    "https".to_string()
}
fn default_rest_base() -> String {
    "/rest".to_string()
}
fn default_rest_timeout() -> u64 {
    30_000
}
fn default_api_timeout() -> u64 {
    15_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_https")]
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_rest_base")]
    pub base_path: String,
    #[serde(default = "default_true")]
    pub tls_verify: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default = "default_rest_timeout")]
    pub timeout_ms: u64,
}

impl Default for RestConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol: "https".to_string(),
            port: None,
            base_path: "/rest".to_string(),
            tls_verify: true,
            ca_cert_path: None,
            timeout_ms: 30_000,
        }
    }
}

impl RestConfig {
    pub fn resolved_port(&self) -> u16 {
        self.port
            .unwrap_or_else(|| if self.protocol == "http" { 80 } else { 443 })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub tls_verify: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default = "default_api_timeout")]
    pub timeout_ms: u64,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tls: true,
            port: None,
            tls_verify: true,
            ca_cert_path: None,
            timeout_ms: 15_000,
        }
    }
}

impl ApiConfig {
    pub fn resolved_port(&self) -> u16 {
        self.port.unwrap_or(if self.tls { 8729 } else { 8728 })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterProfile {
    pub id: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub transport_preference: TransportPreference,
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_password: Option<String>,
    #[serde(default)]
    pub rest: RestConfig,
    #[serde(default)]
    pub api: ApiConfig,
}

static ROUTER_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]+$").expect("router id regex"));

impl RouterProfile {
    pub fn validate(&self) -> AppResult<()> {
        if self.id.is_empty() || self.id.len() > 64 || !ROUTER_ID_RE.is_match(&self.id) {
            return Err(AppError::validation(
                "Router ID must match [a-zA-Z0-9._-]+ (1..64 chars)",
            ));
        }
        let _ = crate::net_safety::validate_router_host(&self.host)?;
        if self.username.trim().is_empty() {
            return Err(AppError::validation("Router username is required"));
        }
        if let Some(desc) = &self.description {
            if desc.chars().count() > 300 {
                return Err(AppError::validation("description max length is 300"));
            }
        }
        if self.tags.len() > 50 || self.tags.iter().any(|t| t.is_empty() || t.len() > 40) {
            return Err(AppError::validation("Invalid router tags"));
        }
        if self.rest.protocol != "https" && self.rest.protocol != "http" {
            return Err(AppError::validation("rest.protocol must be 'https' or 'http'"));
        }
        let _ = crate::net_safety::validate_rest_base_path(&self.rest.base_path)?;
        if !(500..=120_000).contains(&self.rest.timeout_ms) {
            return Err(AppError::validation("rest.timeoutMs must be 500..120000"));
        }
        if !(500..=120_000).contains(&self.api.timeout_ms) {
            return Err(AppError::validation("api.timeoutMs must be 500..120000"));
        }
        if matches!(self.rest.port, Some(0)) || matches!(self.api.port, Some(0)) {
            return Err(AppError::validation("Port must be 1..65535"));
        }
        Ok(())
    }

    pub fn ensure_credentials_resupplied(
        &self,
        existing: &RouterProfile,
        password_supplied: bool,
        read_password_supplied: bool,
    ) -> AppResult<()> {
        let has_stored_secrets = (!existing.password.is_empty() && !password_supplied)
            || (!existing.read_password.as_deref().unwrap_or("").is_empty()
                && !read_password_supplied);
        if !has_stored_secrets {
            return Ok(());
        }
        let host_changed = self.host != existing.host;
        let user_changed =
            self.username != existing.username || self.read_username != existing.read_username;
        let rest_port_changed = self.rest.resolved_port() != existing.rest.resolved_port();
        let api_port_changed = self.api.resolved_port() != existing.api.resolved_port();
        let tls_weakened = (self.rest.protocol == "http" && existing.rest.protocol == "https")
            || (!self.api.tls && existing.api.tls)
            || (!self.rest.tls_verify && existing.rest.tls_verify)
            || (!self.api.tls_verify && existing.api.tls_verify)
            || self.rest.ca_cert_path != existing.rest.ca_cert_path
            || self.api.ca_cert_path != existing.api.ca_cert_path;
        if host_changed || user_changed || rest_port_changed || api_port_changed || tls_weakened {
            let extra = if existing.read_password.is_some() {
                " and 'readPassword'"
            } else {
                ""
            };
            return Err(crate::errors::MikroTikError::gateway(format!(
                "Changing host, port, username, CA certificate, or weakening TLS on existing router '{}' requires explicitly re-supplying 'password'{extra}.",
                self.id
            ))
            .with_router(&self.id)
            .with_hint("This prevents forwarding stored credentials to an unverified, changed, or plaintext endpoint.")
            .into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterProfileWithoutId {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub transport_preference: TransportPreference,
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_password: Option<String>,
    #[serde(default)]
    pub rest: RestConfig,
    #[serde(default)]
    pub api: ApiConfig,
}

impl RouterProfileWithoutId {
    pub fn into_profile(self, id: String) -> RouterProfile {
        RouterProfile {
            id,
            host: self.host,
            description: self.description,
            tags: self.tags,
            transport_preference: self.transport_preference,
            username: self.username,
            password: self.password,
            read_username: self.read_username,
            read_password: self.read_password,
            rest: self.rest,
            api: self.api,
        }
    }

    pub fn from_profile(p: &RouterProfile) -> Self {
        Self {
            host: p.host.clone(),
            description: p.description.clone(),
            tags: p.tags.clone(),
            transport_preference: p.transport_preference,
            username: p.username.clone(),
            password: p.password.clone(),
            read_username: p.read_username.clone(),
            read_password: p.read_password.clone(),
            rest: p.rest.clone(),
            api: p.api.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutersFile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_router: Option<String>,
    pub routers: BTreeMap<String, RouterProfileWithoutId>,
}

#[derive(Debug, Clone)]
pub struct GatewayRuntimeConfig {
    pub transport: String,
    pub http_host: String,
    pub http_port: u16,
    pub http_path: String,
    pub bearer_tokens: Vec<String>,
    pub operator_tokens: Vec<String>,
    pub firewall_tokens: Vec<String>,
    pub vpn_tokens: Vec<String>,
    pub read_only_tokens: Vec<String>,
    pub ingest_tokens: Vec<String>,
    pub read_only_mode: bool,
    pub deny_power_actions: bool,
    pub allow_insecure_no_auth: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub config_path: Option<String>,
    pub persist_path: Option<String>,
    pub db_path: Option<String>,
    pub health_state_file: Option<String>,
    pub incidents_db_path: Option<String>,
    pub default_router: Option<String>,
    pub audit_log_path: Option<String>,
    pub router_audit_log: bool,
    pub router_log_markers: bool,
    pub snapshot_dir: Option<String>,
    pub watch_enabled: bool,
    pub watch_interval_sec: u64,
    pub alert_webhook_url: Option<String>,
    pub alert_webhook_secret: Option<String>,
    pub dashboard_enabled: bool,
    pub dashboard_allowed_ips: Vec<String>,
    pub allowed_client_ips: Vec<String>,
    pub ingest_allowed_ips: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub session_mode: Option<String>,
    pub json_response: Option<bool>,
    pub allow_private_webhooks: Option<bool>,
    pub upgrade_feed_url: Option<String>,
    pub changelog_cdn_url: Option<String>,
    pub timezone: Option<String>,
    pub ids_auto_ban_enabled: Option<bool>,
    pub ids_auto_ban_router: Option<String>,
    pub ids_auto_ban_timeout: Option<String>,
    pub ids_auto_ban_crowdsec_only: Option<bool>,
    pub ids_auto_ban_min_severity: Option<String>,
    pub elicitation_enabled: Option<bool>,
    pub require_elicitation_for_risky: Option<bool>,
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: Option<String>,
    pub otlp_headers: Option<String>,
}

impl Default for GatewayRuntimeConfig {
    fn default() -> Self {
        Self {
            transport: "stdio".to_string(),
            http_host: "127.0.0.1".to_string(),
            http_port: 3000,
            http_path: "/mcp".to_string(),
            bearer_tokens: Vec::new(),
            operator_tokens: Vec::new(),
            firewall_tokens: Vec::new(),
            vpn_tokens: Vec::new(),
            read_only_tokens: Vec::new(),
            ingest_tokens: Vec::new(),
            read_only_mode: false,
            deny_power_actions: false,
            allow_insecure_no_auth: false,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            config_path: None,
            persist_path: None,
            db_path: None,
            health_state_file: None,
            incidents_db_path: None,
            default_router: None,
            audit_log_path: None,
            router_audit_log: false,
            router_log_markers: false,
            snapshot_dir: None,
            watch_enabled: false,
            watch_interval_sec: 60,
            alert_webhook_url: None,
            alert_webhook_secret: None,
            dashboard_enabled: true,
            dashboard_allowed_ips: Vec::new(),
            allowed_client_ips: Vec::new(),
            ingest_allowed_ips: Vec::new(),
            trusted_proxies: Vec::new(),
            session_mode: None,
            json_response: None,
            allow_private_webhooks: None,
            upgrade_feed_url: None,
            changelog_cdn_url: None,
            timezone: None,
            ids_auto_ban_enabled: None,
            ids_auto_ban_router: None,
            ids_auto_ban_timeout: None,
            ids_auto_ban_crowdsec_only: None,
            ids_auto_ban_min_severity: None,
            elicitation_enabled: None,
            require_elicitation_for_risky: None,
            otlp_endpoint: None,
            otlp_service_name: None,
            otlp_headers: None,
        }
    }
}

impl GatewayRuntimeConfig {
    pub fn for_container(allowed_hosts: Vec<String>) -> Self {
        Self {
            transport: "http".to_string(),
            http_host: "0.0.0.0".to_string(),
            allowed_hosts,
            db_path: Some(CONTAINER_DB_PATH.to_string()),
            health_state_file: Some(CONTAINER_HEALTH_STATE_FILE.to_string()),
            audit_log_path: Some("/app/data/mcp-audit.jsonl".to_string()),
            snapshot_dir: Some("/app/data/snapshots".to_string()),
            router_audit_log: true,
            router_log_markers: true,
            ..Self::default()
        }
    }
}

pub(crate) fn validate_container_listener(transport: &str, path: &str) -> AppResult<()> {
    match transport {
        "stdio" => return Ok(()),
        "http" => {}
        _ => return Err(AppError::validation("SQLite transport must be http or stdio")),
    }
    if !path.starts_with('/')
        || path.contains("//")
        || path.as_bytes().iter().any(|&c| !c.is_ascii_graphic())
        || path.contains(['{', '}', '?', '#', '\\'])
        || path.split('/').any(|segment| segment.starts_with([':', '*']))
    {
        return Err(AppError::validation("SQLite httpPath must be a literal absolute HTTP path"));
    }
    let trimmed = path.trim_end_matches('/');
    if matches!(trimmed, "/healthz" | "/dashboard" | "/api/ingest/alerts" | "/api/dashboard")
        || trimmed.starts_with("/api/dashboard/")
    {
        return Err(AppError::validation("SQLite httpPath overlaps a gateway endpoint"));
    }
    Ok(())
}

static ENV_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}").expect("env regex"));

pub fn interpolate_env_placeholders(value: &str) -> String {
    ENV_PLACEHOLDER_RE
        .replace_all(value, |caps: &regex::Captures| {
            let var_name = &caps[1];
            if let Ok(env_val) = std::env::var(var_name) {
                if !env_val.is_empty() {
                    return env_val;
                }
            }
            caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_default()
        })
        .into_owned()
}

fn deep_interpolate(node: Value) -> Value {
    match node {
        Value::String(s) => Value::String(interpolate_env_placeholders(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(deep_interpolate).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, deep_interpolate(v));
            }
            Value::Object(out)
        }
        other => other,
    }
}

pub fn parse_boolean_env(val: Option<&str>, fallback: bool) -> bool {
    let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback;
    };
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => fallback,
    }
}

pub fn parse_list_env(val: Option<&str>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn read_secret_env_or_file(name: &str) -> AppResult<Option<String>> {
    if let Ok(direct) = std::env::var(name) {
        if !direct.is_empty() {
            return Ok(Some(direct));
        }
    }
    let file_var = format!("{name}_FILE");
    let Some(file_path) = env_nonempty(&file_var) else {
        return Ok(None);
    };
    let resolved = fs::canonicalize(&file_path).unwrap_or_else(|_| PathBuf::from(&file_path));
    if !resolved.exists() {
        return Err(MikroTikError::gateway(format!(
            "Secret file declared in {file_var} does not exist: {}",
            resolved.display()
        ))
        .into());
    }
    let raw = fs::read_to_string(&resolved).map_err(|e| {
        MikroTikError::gateway(format!(
            "Failed reading {file_var} '{}': {e}",
            resolved.display()
        ))
    })?;
    let cleaned = raw.replace('\r', "").trim_end().to_string();
    Ok(Some(cleaned))
}

fn discover_default_config_file() -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    for name in ["routers.yaml", "routers.yml", "routers.json"] {
        let p = cwd.join(name);
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

fn dedup_preserve(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

pub fn load_gateway_runtime_config(argv: &[String]) -> AppResult<GatewayRuntimeConfig> {
    let has_stdio = argv.iter().any(|a| a == "--stdio");
    let has_http = argv.iter().any(|a| a == "--http");
    let env_transport = env_nonempty("MCP_TRANSPORT").map(|s| s.to_ascii_lowercase());
    let transport = if has_stdio {
        "stdio".to_string()
    } else if has_http {
        "http".to_string()
    } else if matches!(env_transport.as_deref(), Some("http" | "stdio")) {
        env_transport.unwrap()
    } else {
        "stdio".to_string()
    };

    let get_flag = |flag: &str| -> Option<String> {
        if let Some(pos) = argv.iter().position(|a| a == flag) {
            if pos + 1 < argv.len() {
                return Some(argv[pos + 1].clone());
            }
        }
        let prefix = format!("{flag}=");
        argv.iter()
            .find_map(|a| a.strip_prefix(&prefix).map(ToString::to_string))
    };

    let http_host = get_flag("--host")
        .or_else(|| env_nonempty("MCP_HOST"))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let http_port = get_flag("--port")
        .or_else(|| env_nonempty("MCP_PORT"))
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(3000);
    let mut http_path = get_flag("--path")
        .or_else(|| env_nonempty("MCP_PATH"))
        .unwrap_or_else(|| "/mcp".to_string());
    if !http_path.starts_with('/') {
        http_path.insert(0, '/');
    }

    let single_tok = read_secret_env_or_file("MCP_BEARER_TOKEN")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let multi_toks = parse_list_env(read_secret_env_or_file("MCP_BEARER_TOKENS")?.as_deref());
    let bearer_tokens = dedup_preserve(single_tok.into_iter().chain(multi_toks));

    let operator_tokens =
        dedup_preserve(parse_list_env(read_secret_env_or_file("MCP_OPERATOR_TOKENS")?.as_deref()));
    let firewall_tokens =
        dedup_preserve(parse_list_env(read_secret_env_or_file("MCP_FIREWALL_TOKENS")?.as_deref()));
    let vpn_tokens =
        dedup_preserve(parse_list_env(read_secret_env_or_file("MCP_VPN_TOKENS")?.as_deref()));

    let read_only_tokens =
        dedup_preserve(parse_list_env(read_secret_env_or_file("MCP_READONLY_TOKENS")?.as_deref()));

    let single_ing = read_secret_env_or_file("MCP_INGEST_TOKEN")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let multi_ing = parse_list_env(read_secret_env_or_file("MCP_INGEST_TOKENS")?.as_deref());
    let ingest_tokens = dedup_preserve(single_ing.into_iter().chain(multi_ing));

    let read_only_mode = argv.iter().any(|a| a == "--read-only")
        || parse_boolean_env(std::env::var("MCP_READONLY_MODE").ok().as_deref(), false);
    let deny_power_actions = argv.iter().any(|a| a == "--deny-power")
        || parse_boolean_env(std::env::var("MCP_DENY_POWER_ACTIONS").ok().as_deref(), false);
    let allow_insecure_no_auth =
        parse_boolean_env(std::env::var("MCP_ALLOW_INSECURE_NO_AUTH").ok().as_deref(), false);

    let allowed_hosts = parse_list_env(std::env::var("MCP_ALLOWED_HOSTS").ok().as_deref());
    let allowed_origins = parse_list_env(std::env::var("MCP_ALLOWED_ORIGINS").ok().as_deref());

    let config_path = get_flag("--config")
        .or_else(|| env_nonempty("MIKROTIK_CONFIG_PATH"))
        .or_else(discover_default_config_file);
    let persist_path = config_path
        .clone()
        .or_else(|| env_nonempty("MIKROTIK_PERSIST_PATH"));
    let db_path = get_flag("--db-path").or_else(|| env_nonempty("MCP_DB_PATH"));
    let incidents_db_path =
        get_flag("--incidents-db").or_else(|| env_nonempty("MCP_INCIDENTS_DB_PATH"));
    let default_router = env_nonempty("MIKROTIK_DEFAULT_ROUTER");
    let audit_log_path = get_flag("--audit-log").or_else(|| env_nonempty("MCP_AUDIT_LOG_PATH"));
    let router_audit_log =
        parse_boolean_env(std::env::var("MIKROTIK_ROUTER_AUDIT_LOG").ok().as_deref(), false);
    let router_log_markers = parse_boolean_env(
        std::env::var("MIKROTIK_ROUTER_LOG_MARKERS").ok().as_deref(),
        router_audit_log,
    );
    let snapshot_dir = get_flag("--snapshot-dir").or_else(|| env_nonempty("MCP_SNAPSHOT_DIR"));
    let watch_enabled = argv.iter().any(|a| a == "--watch")
        || parse_boolean_env(std::env::var("MCP_WATCH_ENABLED").ok().as_deref(), false);
    let watch_interval_sec = get_flag("--watch-interval")
        .or_else(|| env_nonempty("MCP_WATCH_INTERVAL_SEC"))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(60)
        .max(15);
    let alert_webhook_url = env_nonempty("MCP_ALERT_WEBHOOK_URL");
    let alert_webhook_secret = read_secret_env_or_file("MCP_ALERT_WEBHOOK_SECRET")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let dashboard_enabled = if argv.iter().any(|a| a == "--no-dashboard") {
        false
    } else {
        parse_boolean_env(std::env::var("MCP_DASHBOARD_ENABLED").ok().as_deref(), true)
    };
    let dashboard_allowed_ips = parse_list_env(
        get_flag("--dashboard-allowed-ips")
            .or_else(|| std::env::var("MCP_DASHBOARD_ALLOWED_IPS").ok())
            .as_deref(),
    );
    let allowed_client_ips = parse_list_env(
        get_flag("--allowed-client-ips")
            .or_else(|| std::env::var("MCP_ALLOWED_CLIENT_IPS").ok())
            .as_deref(),
    );
    let ingest_allowed_ips = parse_list_env(
        get_flag("--ingest-allowed-ips")
            .or_else(|| std::env::var("MCP_INGEST_ALLOWED_IPS").ok())
            .as_deref(),
    );
    let trusted_proxies = parse_list_env(
        get_flag("--trusted-proxies")
            .or_else(|| std::env::var("MCP_TRUSTED_PROXIES").ok())
            .as_deref(),
    );
    let session_mode = env_nonempty("MCP_SESSION_MODE")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s == "stateless" || s == "stateful");
    let json_response = env_nonempty("MCP_JSON_RESPONSE").map(|s| parse_boolean_env(Some(&s), false));
    let allow_private_webhooks =
        env_nonempty("MCP_ALLOW_PRIVATE_WEBHOOKS").map(|s| parse_boolean_env(Some(&s), false));
    let upgrade_feed_url = env_nonempty("MIKROTIK_UPGRADE_FEED_URL");
    let changelog_cdn_url = env_nonempty("MIKROTIK_CHANGELOG_CDN_URL");
    let timezone = env_nonempty("TZ");
    let ids_auto_ban_enabled =
        env_nonempty("MCP_IDS_AUTO_BAN_ENABLED").map(|s| parse_boolean_env(Some(&s), false));
    let ids_auto_ban_router = env_nonempty("MCP_IDS_AUTO_BAN_ROUTER");
    let ids_auto_ban_timeout = env_nonempty("MCP_IDS_AUTO_BAN_TIMEOUT");
    let ids_auto_ban_crowdsec_only =
        env_nonempty("MCP_IDS_AUTO_BAN_CROWDSEC_ONLY").map(|s| parse_boolean_env(Some(&s), true));
    let ids_auto_ban_min_severity = env_nonempty("MCP_IDS_AUTO_BAN_MIN_SEVERITY")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s == "critical" || s == "warning");
    let elicitation_enabled =
        env_nonempty("MCP_ELICITATION_ENABLED").map(|s| parse_boolean_env(Some(&s), true));
    let require_elicitation_for_risky =
        env_nonempty("MCP_REQUIRE_ELICITATION").map(|s| parse_boolean_env(Some(&s), false));
    let otlp_endpoint = env_nonempty("MCP_OTLP_ENDPOINT")
        .or_else(|| env_nonempty("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
        .or_else(|| env_nonempty("OTEL_EXPORTER_OTLP_ENDPOINT"))
        .map(|ep| crate::net_safety::normalize_otlp_traces_endpoint(&ep))
        .transpose()?;
    let otlp_service_name =
        env_nonempty("MCP_OTLP_SERVICE_NAME").or_else(|| env_nonempty("OTEL_SERVICE_NAME"));
    let otlp_headers = read_secret_env_or_file("MCP_OTLP_HEADERS")?
        .or(read_secret_env_or_file("OTEL_EXPORTER_OTLP_HEADERS")?)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref hdrs) = otlp_headers {
        let _ = crate::net_safety::parse_otlp_headers(hdrs)?;
    }

    Ok(GatewayRuntimeConfig {
        transport,
        http_host,
        http_port,
        http_path,
        bearer_tokens,
        operator_tokens,
        firewall_tokens,
        vpn_tokens,
        read_only_tokens,
        ingest_tokens,
        read_only_mode,
        deny_power_actions,
        allow_insecure_no_auth,
        allowed_hosts,
        allowed_origins,
        config_path,
        persist_path,
        db_path,
        health_state_file: env_nonempty("MCP_HEALTH_STATE_FILE"),
        incidents_db_path,
        default_router,
        audit_log_path,
        router_audit_log,
        router_log_markers,
        snapshot_dir,
        watch_enabled,
        watch_interval_sec,
        alert_webhook_url,
        alert_webhook_secret,
        dashboard_enabled,
        dashboard_allowed_ips,
        allowed_client_ips,
        ingest_allowed_ips,
        trusted_proxies,
        session_mode,
        json_response,
        allow_private_webhooks,
        upgrade_feed_url,
        changelog_cdn_url,
        timezone,
        ids_auto_ban_enabled,
        ids_auto_ban_router,
        ids_auto_ban_timeout,
        ids_auto_ban_crowdsec_only,
        ids_auto_ban_min_severity,
        elicitation_enabled,
        require_elicitation_for_risky,
        otlp_endpoint,
        otlp_service_name,
        otlp_headers,
    })
}

type LoadedProfiles = (Option<String>, Vec<RouterProfile>, Map<String, Value>);

fn load_profiles_from_file(file_path: &str) -> AppResult<LoadedProfiles> {
    let abs = PathBuf::from(file_path);
    if !abs.exists() {
        return Err(MikroTikError::gateway(format!(
            "Router config file not found: {}",
            abs.display()
        ))
        .with_hint("Create routers.yaml (see routers.example.yaml) or unset MIKROTIK_CONFIG_PATH.")
        .into());
    }
    let raw_text = fs::read_to_string(&abs)
        .map_err(|e| MikroTikError::gateway(format!("Failed reading '{}': {e}", abs.display())))?;
    let ext = abs
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let parsed_raw: Value = if ext == "json" {
        serde_json::from_str(&raw_text)
            .map_err(|e| MikroTikError::gateway(format!("Invalid JSON in '{}': {e}", abs.display())))?
    } else {
        serde_saphyr::from_str(&raw_text)
            .map_err(|e| MikroTikError::gateway(format!("Invalid YAML in '{}': {e}", abs.display())))?
    };

    let raw_routers = parsed_raw
        .as_object()
        .and_then(|o| o.get("routers"))
        .and_then(|r| r.as_object())
        .cloned()
        .unwrap_or_default();

    let interpolated = deep_interpolate(parsed_raw);
    let validated: RoutersFile = serde_json::from_value(interpolated)
        .map_err(|e| AppError::validation(format!("Invalid routers config file: {e}")))?;

    let mut profiles = Vec::with_capacity(validated.routers.len());
    for (id, item) in validated.routers {
        let p = item.into_profile(id);
        p.validate()?;
        profiles.push(p);
    }
    Ok((validated.default_router, profiles, raw_routers))
}

fn load_profiles_from_json_env(raw_json: &str) -> AppResult<(Option<String>, Vec<RouterProfile>)> {
    let parsed_val: Value = serde_json::from_str(raw_json)
        .map_err(|e| MikroTikError::gateway(format!("Invalid MIKROTIK_ROUTERS_JSON: {e}")))?;
    let interpolated = deep_interpolate(parsed_val);
    if interpolated.is_array() {
        let arr: Vec<RouterProfile> = serde_json::from_value(interpolated)
            .map_err(|e| AppError::validation(format!("Invalid MIKROTIK_ROUTERS_JSON: {e}")))?;
        for p in &arr {
            p.validate()?;
        }
        return Ok((None, arr));
    }
    if interpolated.as_object().is_some_and(|o| o.contains_key("routers")) {
        let file_obj: RoutersFile = serde_json::from_value(interpolated)
            .map_err(|e| AppError::validation(format!("Invalid MIKROTIK_ROUTERS_JSON: {e}")))?;
        let mut out = Vec::with_capacity(file_obj.routers.len());
        for (id, item) in file_obj.routers {
            let p = item.into_profile(id);
            p.validate()?;
            out.push(p);
        }
        return Ok((file_obj.default_router, out));
    }
    Err(MikroTikError::gateway(
        "MIKROTIK_ROUTERS_JSON must be an array of router profiles or an object with a 'routers' map.",
    )
    .into())
}

pub fn split_env_host_entries(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0_usize;
    for ch in raw.chars() {
        match ch {
            '[' => {
                depth += 1;
                cur.push(ch);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' | ';' | '\n' if depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn sanitize_derived_router_id(host: &str) -> String {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    let mut cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while cleaned.contains("--") {
        cleaned = cleaned.replace("--", "-");
    }
    let cleaned = cleaned.trim_matches('-');
    if cleaned.is_empty() {
        "router".to_string()
    } else {
        cleaned.chars().take(64).collect()
    }
}

struct ParsedEnvHost {
    explicit_id: Option<String>,
    host: String,
    rest_protocol: Option<String>,
    rest_port: Option<u16>,
    tags: Vec<String>,
}

static NAMED_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-zA-Z0-9._-]+)=(.+)$").expect("named host re"));
static INLINE_TAGS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(.+?)\[([a-zA-Z0-9._-]+(?:,[a-zA-Z0-9._-]+)*)\]$").expect("tags re")
});
static BRACKET_IPV6_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[([^\]]+)\](?::(\d+))?$").expect("ipv6 re"));
static HOST_PORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^:]+):(\d+)$").expect("host port re"));

fn parse_single_env_host_token(token: &str) -> AppResult<ParsedEnvHost> {
    let mut explicit_id = None;
    let mut target = token.trim().to_string();
    let mut tags = Vec::new();

    if let Some(caps) = NAMED_HOST_RE.captures(&target) {
        explicit_id = Some(caps[1].trim().to_string());
        target = caps[2].trim().to_string();
    }

    if let Some(caps) = INLINE_TAGS_RE.captures(&target) {
        let inner_target = caps[1].trim().to_string();
        for tag in caps[2].split(',') {
            let clean: String = tag.trim().chars().take(40).collect();
            if !clean.is_empty() && !tags.contains(&clean) {
                tags.push(clean);
            }
        }
        target = inner_target;
    }

    if target.is_empty() {
        return Err(MikroTikError::gateway(format!(
            "Empty router host in MIKROTIK_HOST entry '{token}'."
        ))
        .into());
    }

    let lower = target.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let parsed = Url::parse(&target).map_err(|_| {
            MikroTikError::gateway(format!("Invalid URL in MIKROTIK_HOST entry '{token}'."))
        })?;
        let host = parsed
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let rest_protocol = Some(if parsed.scheme() == "http" {
            "http".to_string()
        } else {
            "https".to_string()
        });
        let rest_port = parsed.port();
        return Ok(ParsedEnvHost {
            explicit_id,
            host,
            rest_protocol,
            rest_port,
            tags,
        });
    }

    if let Some(caps) = BRACKET_IPV6_RE.captures(&target) {
        let host = caps[1].to_string();
        let rest_port = caps.get(2).and_then(|m| m.as_str().parse::<u16>().ok());
        return Ok(ParsedEnvHost {
            explicit_id,
            host,
            rest_protocol: None,
            rest_port,
            tags,
        });
    }

    if matches!(target.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
        return Ok(ParsedEnvHost {
            explicit_id,
            host: target,
            rest_protocol: None,
            rest_port: None,
            tags,
        });
    }

    if let Some(caps) = HOST_PORT_RE.captures(&target) {
        let host = caps[1].trim().to_string();
        let rest_port = caps[2].parse::<u16>().ok();
        return Ok(ParsedEnvHost {
            explicit_id,
            host,
            rest_protocol: None,
            rest_port,
            tags,
        });
    }

    Ok(ParsedEnvHost {
        explicit_id,
        host: target,
        rest_protocol: None,
        rest_port: None,
        tags,
    })
}

fn load_profiles_from_env_hosts() -> AppResult<Vec<RouterProfile>> {
    let mut raw_tokens = Vec::new();
    if let Ok(h) = std::env::var("MIKROTIK_HOST") {
        raw_tokens.extend(split_env_host_entries(&h));
    }
    if let Ok(hs) = std::env::var("MIKROTIK_HOSTS") {
        raw_tokens.extend(split_env_host_entries(&hs));
    }
    if raw_tokens.is_empty() {
        return Ok(Vec::new());
    }

    let default_single_id = env_nonempty("MIKROTIK_ROUTER_ID").unwrap_or_else(|| "default".to_string());
    let username = env_nonempty("MIKROTIK_USERNAME").unwrap_or_else(|| "admin".to_string());
    let password = read_secret_env_or_file("MIKROTIK_PASSWORD")?.unwrap_or_default();
    let read_username = env_nonempty("MIKROTIK_READ_USERNAME");
    let read_password = if read_username.is_some() {
        read_secret_env_or_file("MIKROTIK_READ_PASSWORD")?
    } else {
        None
    };
    let ca_cert_path = env_nonempty("MIKROTIK_CA_CERT_PATH");
    let tls_verify = parse_boolean_env(
        std::env::var("MIKROTIK_TLS_VERIFY").ok().as_deref(),
        true,
    );
    let timeout_ms = env_nonempty("MIKROTIK_TIMEOUT_MS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30_000);
    let transport_preference = TransportPreference::parse_str(
        &env_nonempty("MIKROTIK_TRANSPORT_PREF").unwrap_or_else(|| "auto".to_string()),
    )?;
    let rest_enabled = parse_boolean_env(std::env::var("MIKROTIK_REST_ENABLED").ok().as_deref(), true);
    let default_rest_protocol = match env_nonempty("MIKROTIK_REST_PROTOCOL")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "http" => "http".to_string(),
        _ => "https".to_string(),
    };
    let default_rest_port = env_nonempty("MIKROTIK_REST_PORT").and_then(|s| s.parse::<u16>().ok());
    let rest_base_path =
        env_nonempty("MIKROTIK_REST_BASE_PATH").unwrap_or_else(|| "/rest".to_string());
    let api_enabled = parse_boolean_env(std::env::var("MIKROTIK_API_ENABLED").ok().as_deref(), true);
    let api_tls = parse_boolean_env(std::env::var("MIKROTIK_API_TLS").ok().as_deref(), true);
    let api_port = env_nonempty("MIKROTIK_API_PORT").and_then(|s| s.parse::<u16>().ok());

    let mut used_ids = HashSet::new();
    let mut profiles = Vec::with_capacity(raw_tokens.len());

    for raw_tok in &raw_tokens {
        let parsed = parse_single_env_host_token(raw_tok)?;
        let mut id = parsed.explicit_id.unwrap_or_else(|| {
            if raw_tokens.len() == 1 {
                default_single_id.clone()
            } else {
                sanitize_derived_router_id(&parsed.host)
            }
        });
        if used_ids.contains(&id) {
            let mut suffix = 2_usize;
            while used_ids.contains(&format!("{id}-{suffix}")) {
                suffix += 1;
            }
            id = format!("{id}-{suffix}");
        }
        used_ids.insert(id.clone());

        let rest_protocol = parsed
            .rest_protocol
            .clone()
            .unwrap_or_else(|| default_rest_protocol.clone());
        let rest_port = if parsed.rest_port.is_some() {
            parsed.rest_port
        } else if parsed.rest_protocol.is_some() {
            None
        } else {
            default_rest_port
        };

        let mut tags = vec!["env".to_string()];
        for t in parsed.tags {
            if !tags.contains(&t) {
                tags.push(t);
            }
        }

        let p = RouterProfile {
            id,
            host: parsed.host,
            description: Some(if raw_tokens.len() == 1 {
                "Configured via MIKROTIK_HOST environment variables".to_string()
            } else {
                "Configured via MIKROTIK_HOST / MIKROTIK_HOSTS environment list".to_string()
            }),
            tags,
            transport_preference,
            username: username.clone(),
            password: password.clone(),
            read_username: read_username.clone(),
            read_password: read_password.clone(),
            rest: RestConfig {
                enabled: rest_enabled,
                protocol: rest_protocol,
                port: rest_port,
                base_path: rest_base_path.clone(),
                tls_verify,
                ca_cert_path: ca_cert_path.clone(),
                timeout_ms,
            },
            api: ApiConfig {
                enabled: api_enabled,
                tls: api_tls,
                port: api_port,
                tls_verify,
                ca_cert_path: ca_cert_path.clone(),
                timeout_ms: timeout_ms.min(15_000),
            },
        };
        p.validate()?;
        profiles.push(p);
    }

    Ok(profiles)
}

pub fn detect_linux_gateway_ip() -> Option<String> {
    let raw = fs::read_to_string("/proc/net/route").ok()?;
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" && cols[2].len() == 8 && cols[2] != "00000000" {
            if let Ok(val) = u32::from_str_radix(cols[2], 16) {
                let octets = val.to_ne_bytes();
                return Some(format!(
                    "{}.{}.{}.{}",
                    octets[0], octets[1], octets[2], octets[3]
                ));
            }
        }
    }
    None
}

struct RegistryInner {
    profiles: Vec<RouterProfile>,
    default_router_id: Option<String>,
    raw_file_routers: Map<String, Value>,
    runtime_modified_ids: HashSet<String>,
    db: Option<Arc<GatewayDatabase>>,
}

pub struct RouterRegistry {
    inner: RwLock<RegistryInner>,
    pub config_path: Option<String>,
    pub persist_path: Option<String>,
}

impl RouterRegistry {
    pub fn new(
        initial_profiles: Vec<RouterProfile>,
        default_router_id: Option<String>,
        config_path: Option<String>,
        raw_file_routers: Map<String, Value>,
        persist_path: Option<String>,
        db: Option<Arc<GatewayDatabase>>,
    ) -> AppResult<Self> {
        let effective_persist = persist_path.or_else(|| config_path.clone());
        let reg = Self {
            inner: RwLock::new(RegistryInner {
                profiles: initial_profiles,
                default_router_id: None,
                raw_file_routers,
                runtime_modified_ids: HashSet::new(),
                db,
            }),
            config_path,
            persist_path: effective_persist,
        };
        if let Some(def) = default_router_id {
            reg.set_default_router(Some(&def))?;
        }
        Ok(reg)
    }

    pub fn attach_database(&self, db: Arc<GatewayDatabase>) {
        self.inner.write().unwrap().db = Some(db);
    }

    pub(crate) fn reload_database_profiles(&self) -> AppResult<()> {
        let mut guard = self.inner.write().unwrap();
        let Some(db) = &guard.db else {
            return Ok(());
        };
        let profiles = db.list_router_profiles()?;
        let default_router_id = db.get_default_router_id();
        guard.profiles = profiles;
        guard.default_router_id = default_router_id;
        Ok(())
    }

    pub fn from_environment(runtime: &GatewayRuntimeConfig) -> AppResult<Self> {
        let mut profiles: Vec<RouterProfile> = Vec::new();
        let mut file_default: Option<String> = None;
        let mut raw_file_routers = Map::new();

        if let Some(cfg_path) = &runtime.config_path {
            let (def, loaded, raw_map) = load_profiles_from_file(cfg_path)?;
            profiles = loaded;
            file_default = def;
            raw_file_routers = raw_map;
        }

        if let Some(inline_json) = env_nonempty("MIKROTIK_ROUTERS_JSON") {
            let (def, loaded) = load_profiles_from_json_env(&inline_json)?;
            for p in loaded {
                if let Some(existing) = profiles.iter_mut().find(|x| x.id == p.id) {
                    *existing = p;
                } else {
                    profiles.push(p);
                }
            }
            if def.is_some() {
                file_default = def;
            }
        }

        for env_p in load_profiles_from_env_hosts()? {
            if let Some(existing) = profiles.iter_mut().find(|x| x.id == env_p.id) {
                *existing = env_p;
            } else {
                profiles.push(env_p);
            }
        }

        let default_id = runtime
            .default_router
            .clone()
            .or(file_default)
            .or_else(|| (profiles.len() == 1).then(|| profiles[0].id.clone()));

        Self::new(
            profiles,
            default_id,
            runtime.config_path.clone(),
            raw_file_routers,
            runtime.persist_path.clone(),
            None,
        )
    }

    pub fn list(&self) -> Vec<RouterProfile> {
        self.inner.read().unwrap().profiles.clone()
    }

    pub fn has(&self, router_id: &str) -> bool {
        self.inner
            .read()
            .unwrap()
            .profiles
            .iter()
            .any(|p| p.id == router_id)
    }

    pub fn get_default_router_id(&self) -> Option<String> {
        let guard = self.inner.read().unwrap();
        if let Some(def) = &guard.default_router_id {
            if guard.profiles.iter().any(|p| &p.id == def) {
                return Some(def.clone());
            }
        }
        if guard.profiles.len() == 1 {
            return Some(guard.profiles[0].id.clone());
        }
        None
    }

    pub fn set_default_router(&self, router_id: Option<&str>) -> AppResult<()> {
        let mut guard = self.inner.write().unwrap();
        match router_id.map(str::trim).filter(|s| !s.is_empty()) {
            None => {
                guard.default_router_id = None;
                if let Some(db) = &guard.db {
                    db.set_default_router_id(None)?;
                }
                Ok(())
            }
            Some(rid) => {
                if !guard.profiles.iter().any(|p| p.id == rid) {
                    return Err(MikroTikError::gateway(format!(
                        "Default router '{rid}' is not present in registry."
                    ))
                    .into());
                }
                guard.default_router_id = Some(rid.to_string());
                if let Some(db) = &guard.db {
                    db.set_default_router_id(Some(rid))?;
                }
                Ok(())
            }
        }
    }

    pub fn resolve(&self, router_id: Option<&str>) -> AppResult<RouterProfile> {
        let guard = self.inner.read().unwrap();
        let explicit = router_id.map(str::trim).filter(|s| !s.is_empty());
        let effective = explicit.map(ToString::to_string).or_else(|| {
            if let Some(def) = &guard.default_router_id {
                if guard.profiles.iter().any(|p| &p.id == def) {
                    return Some(def.clone());
                }
            }
            (guard.profiles.len() == 1).then(|| guard.profiles[0].id.clone())
        });

        let Some(target_id) = effective else {
            let available: Vec<&str> = guard.profiles.iter().map(|p| p.id.as_str()).collect();
            if available.is_empty() {
                return Err(MikroTikError::gateway(
                    "No MikroTik routers are configured in the gateway.",
                )
                .with_hint(
                    "Add a router via mikrotik_manage_router_profile, routers.yaml, or MIKROTIK_HOST.",
                )
                .into());
            }
            let joined = available.join(", ");
            return Err(MikroTikError::gateway(format!(
                "Multiple routers configured ({joined}) and no 'router' parameter or defaultRouter was specified."
            ))
            .with_hint(format!(
                "Pass router=\"<id>\" (available: {joined}) or call mikrotik_list_routers."
            ))
            .into());
        };

        guard
            .profiles
            .iter()
            .find(|p| p.id == target_id)
            .cloned()
            .ok_or_else(|| {
                let available: Vec<&str> = guard.profiles.iter().map(|p| p.id.as_str()).collect();
                let hint = if available.is_empty() {
                    "No routers configured. Use mikrotik_manage_router_profile to add one.".to_string()
                } else {
                    format!("Available routers: {}", available.join(", "))
                };
                MikroTikError::gateway(format!("Unknown router '{target_id}'."))
                    .with_hint(hint)
                    .into()
            })
    }

    pub fn upsert(&self, profile: RouterProfile, make_default: bool) -> AppResult<RouterProfile> {
        profile.validate()?;
        let mut guard = self.inner.write().unwrap();
        if let Some(db) = &guard.db {
            db.upsert_router_profile(&profile)?;
        }
        if let Some(existing) = guard.profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile.clone();
        } else {
            guard.profiles.push(profile.clone());
        }
        guard.runtime_modified_ids.insert(profile.id.clone());
        if make_default || guard.profiles.len() == 1 {
            guard.default_router_id = Some(profile.id.clone());
            if let Some(db) = &guard.db {
                db.set_default_router_id(Some(&profile.id))?;
            }
        }
        Ok(profile)
    }

    pub fn remove(&self, router_id: &str) -> AppResult<bool> {
        let mut guard = self.inner.write().unwrap();
        let before = guard.profiles.len();
        guard.profiles.retain(|p| p.id != router_id);
        let deleted = guard.profiles.len() < before;
        guard.raw_file_routers.remove(router_id);
        guard.runtime_modified_ids.remove(router_id);
        if deleted {
            if let Some(db) = &guard.db {
                db.delete_router_profile(router_id)?;
            }
            if guard.default_router_id.as_deref() == Some(router_id) {
                let next_def = (guard.profiles.len() == 1).then(|| guard.profiles[0].id.clone());
                guard.default_router_id = next_def.clone();
                if let Some(db) = &guard.db {
                    db.set_default_router_id(next_def.as_deref())?;
                }
            }
        }
        Ok(deleted)
    }

    pub fn persist_to_file(&self) -> AppResult<String> {
        let Some(target) = &self.persist_path else {
            return Err(MikroTikError::gateway(
                "No configuration file path configured (set MIKROTIK_CONFIG_PATH, MIKROTIK_PERSIST_PATH, or --config).",
            )
            .into());
        };
        let guard = self.inner.read().unwrap();
        let mut routers_map = Map::new();
        for p in &guard.profiles {
            if !guard.runtime_modified_ids.contains(&p.id) {
                if let Some(raw_entry) = guard.raw_file_routers.get(&p.id) {
                    routers_map.insert(p.id.clone(), raw_entry.clone());
                    continue;
                }
            }
            let val = serde_json::to_value(RouterProfileWithoutId::from_profile(p))
                .map_err(|e| AppError::msg(e.to_string()))?;
            routers_map.insert(p.id.clone(), val);
        }
        let mut root = Map::new();
        let def = if let Some(d) = &guard.default_router_id {
            guard.profiles.iter().any(|p| &p.id == d).then(|| d.clone())
        } else if guard.profiles.len() == 1 {
            Some(guard.profiles[0].id.clone())
        } else {
            None
        };
        if let Some(d) = def {
            root.insert("defaultRouter".to_string(), Value::String(d));
        }
        root.insert("routers".to_string(), Value::Object(routers_map));
        let root_val = Value::Object(root);

        let path_obj = Path::new(target);
        if let Some(parent) = path_obj.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| AppError::msg(e.to_string()))?;
            }
        }
        let ext = path_obj
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let serialized = if ext == "json" {
            serde_json::to_string_pretty(&root_val).map_err(|e| AppError::msg(e.to_string()))?
        } else {
            serde_saphyr::to_string(&root_val).map_err(|e| AppError::msg(e.to_string()))?
        };
        use rand::RngCore;
        use std::io::Write;
        let mut nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut nonce);
        let tmp = format!("{target}.tmp.{}", hex::encode(nonce));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|e| AppError::msg(e.to_string()))?;
        let res = file
            .write_all(serialized.as_bytes())
            .and_then(|_| file.sync_all())
            .and_then(|_| fs::rename(&tmp, target));
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(AppError::msg(e.to_string()));
        }
        Ok(target.clone())
    }
}

pub fn initialize_gateway_from_database(
    runtime: GatewayRuntimeConfig,
    db_path: &str,
    apply_stored_transport_paths: bool,
) -> AppResult<(Arc<GatewayDatabase>, GatewayRuntimeConfig, Arc<RouterRegistry>, bool)> {
    let db = Arc::new(GatewayDatabase::open(db_path)?);
    let (merged_runtime, profiles, default_router, bootstrapped_now) = db.bootstrap_and_load(
        &runtime,
        apply_stored_transport_paths,
        || {
            if cfg!(feature = "container") {
                return Ok((Vec::new(), None));
            }
            let env_reg = RouterRegistry::from_environment(&runtime)?;
            Ok((env_reg.list(), env_reg.get_default_router_id()))
        },
    )?;
    if cfg!(feature = "container") {
        validate_container_listener(&merged_runtime.transport, &merged_runtime.http_path)?;
    }
    let persist_path = merged_runtime
        .persist_path
        .clone()
        .or_else(|| merged_runtime.config_path.clone());
    let registry = Arc::new(RouterRegistry::new(
        profiles,
        default_router,
        merged_runtime.config_path.clone(),
        Map::new(),
        persist_path,
        Some(Arc::clone(&db)),
    )?);
    Ok((db, merged_runtime, registry, bootstrapped_now))
}
