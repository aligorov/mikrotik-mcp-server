use crate::errors::{AppError, AppResult};
use regex::Regex;
use reqwest::{redirect::Policy, Client, Response};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use url::{Host, Url};

static UNEXPANDED_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[[A-Za-z_][A-Za-z0-9_-]*\]$").expect("placeholder re"));
static ROS_ROUTER_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]{1,64}$").expect("router id re"));
static ROS_DURATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:0|(?:\d+[wdhms])+)$").expect("ros duration re"));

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
        .map_err(|_| AppError::validation(format!("Invalid MCP_ALLOWED_HOSTS entry: {host}")))?;
    let hn = parsed
        .host_str()
        .ok_or_else(|| AppError::validation(format!("Invalid MCP_ALLOWED_HOSTS entry: {host}")))?;
    Ok(hn.to_ascii_lowercase())
}

pub fn build_host_validation_policy(
    http_host: &str,
    allow_insecure_no_auth: bool,
    has_auth_tokens: bool,
    allowed_hosts: &[String],
) -> AppResult<HostValidationPolicy> {
    let mut exact_hosts = HashSet::from([
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "[::1]".to_string(),
    ]);
    if !matches!(http_host, "0.0.0.0" | "::" | "[::]") {
        exact_hosts.insert(normalize_host_entry(http_host)?);
    }

    let mut allow_any = false;
    let mut wildcard_suffixes = Vec::new();

    for raw in allowed_hosts {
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
            if allow_insecure_no_auth && !has_auth_tokens {
                return Err(AppError::validation(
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
                return Err(AppError::validation(format!(
                    "Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"
                )));
            }
            let parsed = Url::parse(&format!("http://{domain}")).map_err(|_| {
                AppError::validation(format!("Invalid MCP_ALLOWED_HOSTS wildcard entry: {entry}"))
            })?;
            if parsed.host_str() != Some(domain.as_str()) {
                return Err(AppError::validation(format!(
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
            return Err(AppError::validation(format!(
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

pub fn parse_string_list_val(val: Option<&Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    match v {
        Value::String(s) => s
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToString::to_string)
            .collect(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

pub fn validate_cidr_rules(rules: &[String], field_name: &str) -> AppResult<()> {
    for raw in rules {
        let entry = raw.trim();
        if let Some((ip_part, prefix_str)) = entry.split_once('/') {
            let parsed = canonicalize_ip(ip_part.trim()).ok_or_else(|| {
                AppError::validation(format!("Invalid CIDR IP '{entry}' in {field_name}"))
            })?;
            let max_bits: u8 = if parsed.is_ipv4() { 32 } else { 128 };
            let prefix: u8 = prefix_str.trim().parse().map_err(|_| {
                AppError::validation(format!("Invalid CIDR prefix '{entry}' in {field_name}"))
            })?;
            if prefix > max_bits {
                return Err(AppError::validation(format!(
                    "CIDR prefix out of range in {field_name}: '{entry}'"
                )));
            }
        } else if canonicalize_ip(entry).is_none() {
            return Err(AppError::validation(format!(
                "Invalid IP/CIDR '{entry}' in {field_name}"
            )));
        }
    }
    Ok(())
}

pub fn validate_allowed_origins(origins: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::with_capacity(origins.len());
    for raw in origins {
        let entry = raw.trim().trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        let parsed = Url::parse(entry)
            .map_err(|_| AppError::validation(format!("Invalid origin '{entry}' in allowedOrigins")))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || (!parsed.path().is_empty() && parsed.path() != "/")
        {
            return Err(AppError::validation(format!(
                "Invalid origin '{entry}' in allowedOrigins: expected http(s)://host[:port]"
            )));
        }
        normalized.push(entry.to_string());
    }
    Ok(normalized)
}

pub fn validate_and_normalize_settings_patch(
    obj: &Map<String, Value>,
    http_host: &str,
    allow_insecure_no_auth: bool,
    has_auth_tokens: bool,
) -> AppResult<Map<String, Value>> {
    if obj.contains_key("allowInsecureNoAuth") {
        return Err(AppError::validation(
            "'allowInsecureNoAuth' cannot be modified at runtime.",
        ));
    }

    let mut patch = Map::new();
    let list_keys = [
        "allowedHosts",
        "allowedOrigins",
        "allowedClientIps",
        "dashboardAllowedIps",
        "ingestAllowedIps",
        "trustedProxies",
    ];
    let bool_keys = [
        "readOnlyMode",
        "denyPowerActions",
        "watchEnabled",
        "routerAuditLog",
        "routerLogMarkers",
        "idsAutoBanEnabled",
        "idsAutoBanCrowdsecOnly",
        "idsAutoBanCrowdSecOnly",
        "elicitationEnabled",
        "requireElicitationForRisky",
    ];
    let str_keys = [
        "idsAutoBanRouter",
        "idsAutoBanTimeout",
        "idsAutoBanMinSeverity",
        "otlpEndpoint",
        "otlpServiceName",
        "otlpHeaders",
    ];

    for (k, val) in obj {
        if list_keys.contains(&k.as_str()) {
            if !val.is_string() && !val.is_array() {
                return Err(AppError::validation(format!(
                    "'{k}' must be a string or array of strings."
                )));
            }
            if let Some(arr) = val.as_array() {
                if arr.iter().any(|x| !x.is_string()) {
                    return Err(AppError::validation(format!(
                        "All entries in '{k}' must be strings."
                    )));
                }
            }
            let mut items = parse_string_list_val(Some(val));
            if matches!(
                k.as_str(),
                "allowedClientIps" | "dashboardAllowedIps" | "ingestAllowedIps" | "trustedProxies"
            ) {
                validate_cidr_rules(&items, k)?;
            } else if k == "allowedOrigins" {
                items = validate_allowed_origins(&items)?;
            } else if k == "allowedHosts" {
                build_host_validation_policy(http_host, allow_insecure_no_auth, has_auth_tokens, &items)?;
            }
            patch.insert(
                k.clone(),
                Value::Array(items.into_iter().map(Value::String).collect()),
            );
        } else if bool_keys.contains(&k.as_str()) {
            let Some(v) = val.as_bool() else {
                return Err(AppError::validation(format!("'{k}' must be a boolean.")));
            };
            if k == "idsAutoBanCrowdSecOnly" {
                if !obj.contains_key("idsAutoBanCrowdsecOnly") {
                    patch.insert("idsAutoBanCrowdsecOnly".to_string(), Value::Bool(v));
                }
            } else {
                patch.insert(k.clone(), Value::Bool(v));
            }
        } else if k == "watchIntervalSec" {
            let Some(v) = val.as_u64() else {
                return Err(AppError::validation(
                    "'watchIntervalSec' must be an integer between 15 and 3600.",
                ));
            };
            if !(15..=3600).contains(&v) {
                return Err(AppError::validation(
                    "'watchIntervalSec' must be between 15 and 3600.",
                ));
            }
            patch.insert(k.clone(), Value::Number(v.into()));
        } else if str_keys.contains(&k.as_str()) {
            if val.is_null() || val.as_str().is_some_and(|s| s.trim().is_empty()) {
                patch.insert(k.clone(), Value::Null);
            } else if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                let normalized = match k.as_str() {
                    "idsAutoBanMinSeverity" => {
                        let lower = trimmed.to_ascii_lowercase();
                        match lower.as_str() {
                            "critical" | "high" => "critical".to_string(),
                            "warning" | "medium" => "warning".to_string(),
                            _ => {
                                return Err(AppError::validation(
                                    "Invalid 'idsAutoBanMinSeverity': expected 'critical' or 'warning'.",
                                ));
                            }
                        }
                    }
                    "idsAutoBanRouter" => {
                        if !ROS_ROUTER_ID_RE.is_match(trimmed) {
                            return Err(AppError::validation(format!(
                                "Invalid 'idsAutoBanRouter': '{trimmed}'"
                            )));
                        }
                        trimmed.to_string()
                    }
                    "idsAutoBanTimeout" => {
                        let lower = trimmed.to_ascii_lowercase();
                        if !ROS_DURATION_RE.is_match(&lower) || (lower != "0" && !crate::ros_val::parse_duration_str_sec(&lower)
                            .is_some_and(|secs| secs > 0.0 && secs <= 7.0 * 86_400.0)) {
                            return Err(AppError::validation(format!(
                                "Invalid 'idsAutoBanTimeout': expected a positive RouterOS duration up to 7d or '0', got '{trimmed}'."
                            )));
                        }
                        lower
                    }
                    "otlpEndpoint" => normalize_otlp_traces_endpoint(trimmed)?,
                    "otlpServiceName" => {
                        if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                            return Err(AppError::validation(
                                "Invalid 'otlpServiceName': max 128 printable characters.",
                            ));
                        }
                        trimmed.to_string()
                    }
                    "otlpHeaders" => {
                        let _ = parse_otlp_headers(trimmed)?;
                        trimmed.to_string()
                    }
                    _ => trimmed.to_string(),
                };
                patch.insert(k.clone(), Value::String(normalized));
            } else {
                return Err(AppError::validation(format!(
                    "'{k}' must be a string or null."
                )));
            }
        } else {
            patch.insert(k.clone(), val.clone());
        }
    }

    Ok(patch)
}

static SENSITIVE_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+\S+|(?:password|secret|token|passphrase|private[-_]?key|preshared[-_]?key|psk|api[-_]?key|community)\s*[:=]\s*[^\s,;"']+)"#,
    )
    .expect("sensitive err re")
});

/// Validates and normalizes an OTLP/HTTP endpoint URL, appending `/v1/traces` when a base URL
/// (such as `http://127.0.0.1:4318`) is supplied per `OTEL_EXPORTER_OTLP_ENDPOINT` conventions.
pub fn normalize_otlp_traces_endpoint(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("OTLP endpoint cannot be empty."));
    }
    let mut parsed = Url::parse(trimmed)
        .map_err(|_| AppError::validation(format!("Invalid OTLP endpoint URL: '{trimmed}'")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::validation(
            "OTLP endpoint must use 'http://' or 'https://'.",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::validation(
            "OTLP endpoint URL must not embed credentials; use otlpHeaders / OTEL_EXPORTER_OTLP_HEADERS.",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(AppError::validation("OTLP endpoint URL is missing a host."));
    };
    if is_cloud_metadata_host(host) {
        return Err(AppError::validation(
            "OTLP endpoint cannot target cloud metadata endpoints.",
        ));
    }
    if let Some(ip) = canonicalize_ip(host) {
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6.is_unspecified(),
        };
        if is_link_local || is_cloud_metadata_ip(ip) {
            return Err(AppError::validation(
                "OTLP endpoint cannot target link-local, unspecified, or cloud metadata IP addresses.",
            ));
        }
    }
    let path = parsed.path().trim_end_matches('/').to_string();
    if path.is_empty() {
        parsed.set_path("/v1/traces");
    } else if !path.ends_with("/v1/traces") {
        parsed.set_path(&format!("{path}/v1/traces"));
    }
    Ok(parsed.to_string())
}

/// Parses `OTEL_EXPORTER_OTLP_HEADERS` (`key1=val1,key2=val2`) into `(header, value)` pairs.
pub fn parse_otlp_headers(raw: &str) -> AppResult<Vec<(String, String)>> {
    let mut out = Vec::new();
    for pair in raw.split(',') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(AppError::validation(
                "Invalid OTLP header entry (expected 'Key=Value' comma-separated pairs).",
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(AppError::validation(format!(
                "Invalid OTLP header name '{key}'."
            )));
        }
        if val.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(AppError::validation("OTLP header value contains CR/LF."));
        }
        out.push((key.to_string(), val.to_string()));
    }
    Ok(out)
}

/// Canonicalizes an IP string into `IpAddr`, unwrapping canonical and hex IPv4-mapped IPv6 forms.
pub fn canonicalize_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let parsed = trimmed.parse::<IpAddr>().ok().or_else(|| {
        trimmed
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("::ffff:"))
            .and_then(|_| trimmed[7..].parse::<Ipv4Addr>().ok().map(IpAddr::V4))
    })?;
    Some(match parsed {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    })
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            // AWS/GCP/Azure IMDS, ECS task metadata, Alibaba metadata, Azure WireServer
            matches!(
                oct,
                [169, 254, 169, 254]
                    | [169, 254, 169, 253]
                    | [169, 254, 170, 2]
                    | [100, 100, 100, 200]
                    | [168, 63, 129, 16]
            )
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_cloud_metadata_ip(IpAddr::V4(mapped));
            }
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_embedded_ipv4_transition_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Deprecated IPv4-compatible ::/96 (excluding :: and ::1 handled separately)
    let is_v4_compat = segs[..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1);
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 1 || segs[2..6] == [0; 4]);
    is_v4_compat || is_nat64
}

pub fn is_cloud_metadata_host(raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "metadata.google.internal" || host == "metadata.goog" {
        return true;
    }
    canonicalize_ip(&host).is_some_and(is_cloud_metadata_ip)
}

pub fn is_blocked_outbound_ip(ip: IpAddr, allow_private: bool) -> bool {
    if is_cloud_metadata_ip(ip) {
        return true;
    }
    let ip = match ip {
        IpAddr::V6(v6) => {
            if is_embedded_ipv4_transition_v6(v6) {
                return true;
            }
            v6.to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6))
        }
        other => other,
    };
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_unspecified() || v4.is_multicast() || oct[0] >= 240 {
                return true;
            }
            if !allow_private
                && (v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || oct[0] == 0
                    || (oct[0] == 100 && (64..=127).contains(&oct[1])))
            {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if !allow_private {
                let is_ula = (segs[0] & 0xfe00) == 0xfc00;
                let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
                if v6.is_loopback() || is_ula || is_link_local {
                    return true;
                }
            }
            false
        }
    }
}

pub fn validate_external_url_static(
    raw: &str,
    allow_private: bool,
    require_https: bool,
    label: &str,
) -> AppResult<Url> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| AppError::validation(format!("Invalid {label}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if !require_https => {}
        _ => {
            let expected = if require_https {
                "https://"
            } else {
                "http:// or https://"
            };
            return Err(AppError::validation(format!(
                "{label} must use {expected}"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::validation(format!(
            "{label} cannot contain URL credentials (userinfo)"
        )));
    }
    let Some(host_str) = parsed.host_str() else {
        return Err(AppError::validation(format!("{label} must include a host")));
    };
    let clean_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_cloud_metadata_host(&clean_host) {
        return Err(AppError::validation(format!(
            "{label} cannot target cloud metadata endpoint"
        )));
    }
    if !allow_private && (clean_host == "localhost" || clean_host.ends_with(".localhost")) {
        return Err(AppError::validation(format!(
            "{label} cannot target localhost unless private targets are explicitly allowed"
        )));
    }
    if let Some(ip) = canonicalize_ip(&clean_host) {
        if is_blocked_outbound_ip(ip, allow_private) {
            return Err(AppError::validation(format!(
                "{label} cannot target restricted IP address"
            )));
        }
    }
    Ok(parsed)
}

pub async fn validate_and_resolve_external_url(
    raw: &str,
    allow_private: bool,
    require_https: bool,
    label: &str,
) -> AppResult<(Url, String, Vec<SocketAddr>)> {
    let parsed = validate_external_url_static(raw, allow_private, require_https, label)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::validation(format!("{label} must include a host")))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| AppError::validation(format!("{label} has invalid port")))?;

    let addrs: Vec<SocketAddr> = if let Some(ip) = canonicalize_ip(&host) {
        if is_blocked_outbound_ip(ip, allow_private) {
            return Err(AppError::validation(format!(
                "{label} cannot target restricted IP address"
            )));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| AppError::msg(format!("DNS lookup failed for {label}: {e}")))?
            .collect();
        if resolved.is_empty() {
            return Err(AppError::msg(format!("DNS lookup returned no addresses for {label}")));
        }
        for sa in &resolved {
            if is_blocked_outbound_ip(sa.ip(), allow_private) {
                return Err(AppError::validation(format!(
                    "{label} resolved to a restricted IP address"
                )));
            }
        }
        resolved
    };

    Ok((parsed, host, addrs))
}

pub fn build_pinned_http_client(
    host: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> AppResult<Client> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .no_proxy();
    if canonicalize_ip(host).is_none() && !addrs.is_empty() {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
        .build()
        .map_err(|e| AppError::msg(format!("Failed building HTTP client: {e}")))
}

pub async fn read_response_bytes_capped(mut resp: Response, max_bytes: usize) -> AppResult<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(AppError::msg(format!(
                "HTTP response exceeds {max_bytes} byte safety limit"
            )));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AppError::msg(e.without_url().to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::msg(format!(
                "HTTP response exceeds {max_bytes} byte safety limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn validate_router_host(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("Router host/IP is required"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains(['/', '\\', '?', '#', '@'])
    {
        return Err(AppError::validation(
            "Router host must be a bare IP address or hostname without scheme, path, query, fragment, or userinfo",
        ));
    }
    let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return Err(AppError::validation("Router host/IP is required"));
    }
    let normalized = if bare.contains(':') {
        let wrapped = format!("[{bare}]");
        if Host::parse(&wrapped).is_err() {
            return Err(AppError::validation("Invalid router IPv6 address"));
        }
        return check_router_host_target(bare);
    } else {
        match Host::parse(bare) {
            Ok(Host::Domain(d)) => d,
            Ok(Host::Ipv4(ip)) => ip.to_string(),
            Ok(Host::Ipv6(ip)) => ip.to_string(),
            Err(_) => {
                return Err(AppError::validation("Invalid router host or IP address"));
            }
        }
    };
    check_router_host_target(&normalized)
}

fn check_router_host_target(host: &str) -> AppResult<String> {
    if is_cloud_metadata_host(host) {
        return Err(AppError::validation(
            "Router host cannot target cloud metadata endpoint",
        ));
    }
    if let Some(ip) = canonicalize_ip(host) {
        let is_unspec = match ip {
            IpAddr::V4(v4) => v4.is_unspecified(),
            IpAddr::V6(v6) => v6.is_unspecified(),
        };
        if is_unspec {
            return Err(AppError::validation(
                "Router host cannot be an unspecified address",
            ));
        }
    }
    Ok(host.to_string())
}

pub fn validate_rest_base_path(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("rest.basePath cannot be empty"));
    }
    if trimmed.contains(['?', '#', '\\', '\0'])
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::validation(
            "rest.basePath cannot contain query, fragment, backslash, whitespace, or control characters",
        ));
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        let decoded = urlencoding::decode(seg)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| seg.to_string());
        if seg == "."
            || seg == ".."
            || decoded == "."
            || decoded == ".."
            || decoded.contains(['/', '\\', '\0', '?', '#'])
        {
            return Err(AppError::validation(
                "rest.basePath cannot contain path traversal segments",
            ));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Ok("/".to_string());
    }
    Ok(format!("/{}", segments.join("/")))
}

pub fn validate_changelog_channel(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "long-term" => Ok("long-term"),
        "stable" => Ok("stable"),
        "testing" => Ok("testing"),
        "development" => Ok("development"),
        _ => Err(AppError::validation(
            "Unsupported RouterOS release channel; expected long-term, stable, testing, or development",
        )),
    }
}

pub fn validate_ros_filename(raw: &str) -> AppResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("Filename cannot be empty"));
    }
    let decoded = urlencoding::decode(trimmed)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| trimmed.to_string());
    if trimmed.starts_with('/')
        || decoded.starts_with('/')
        || trimmed.contains(['\\', '?', '#', '\0'])
        || decoded.contains(['\\', '?', '#', '\0'])
        || trimmed.chars().any(|c| c.is_control())
        || decoded.chars().any(|c| c.is_control())
        || trimmed.split('/').any(|s| s == "..")
        || decoded.split('/').any(|s| s == "..")
    {
        return Err(AppError::validation(format!(
            "Unsafe RouterOS filename '{raw}'"
        )));
    }
    Ok(())
}

pub fn sanitize_error_snippet(raw: &str, max_chars: usize) -> String {
    let cleaned = SENSITIVE_ERR_RE.replace_all(raw, "[REDACTED]");
    let mut out = String::new();
    for ch in cleaned.chars().take(max_chars) {
        if !ch.is_control() || ch == '\n' || ch == ' ' {
            out.push(ch);
        }
    }
    if cleaned.chars().count() > max_chars {
        out.push_str("...[truncated]");
    }
    out
}

/// Strips control characters, quotes, and backslashes for single-line comments, logs, and incidents.
pub fn sanitize_single_line_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control() || matches!(ch, '"' | '\'' | '\\') {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        let is_ws = ch.is_whitespace();
        if is_ws && prev_space {
            continue;
        }
        out.push(ch);
        prev_space = is_ws;
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out.trim().to_string()
}

/// Rejects existing symlink paths without following them.
pub fn reject_symlink(path: &Path) -> AppResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::validation(format!(
            "Refusing to follow symlink path '{}'",
            path.display()
        ))),
        Ok(_) | Err(_) => Ok(()),
    }
}

/// Creates `dir` and all missing ancestors, applying mode `0700` on Unix ONLY to directories created by this call.
pub fn ensure_private_dir_all(dir: &Path) -> AppResult<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut to_create = Vec::<PathBuf>::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        to_create.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    fs::create_dir_all(dir).map_err(|e| AppError::msg(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for created in to_create {
            if fs::symlink_metadata(&created).is_ok_and(|m| m.is_dir()) {
                let _ = fs::set_permissions(&created, fs::Permissions::from_mode(0o700));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = to_create;
    Ok(())
}

/// Pre-creates a non-existent regular file with owner-only `0600` permissions while refusing symlinks.
pub fn precreate_private_file(path: &Path) -> AppResult<()> {
    reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir_all(parent)?;
        }
    }
    if fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    let mut oo = OpenOptions::new();
    oo.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600);
    }
    match oo.open(path) {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let _ = file;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => reject_symlink(path),
        Err(e) => Err(AppError::msg(e.to_string())),
    }
}

/// Opens a regular file for append with `0600` permissions, rejecting symlinks portably on Unix.
pub fn open_private_append(path: &Path) -> AppResult<File> {
    reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    let pre_id: Option<(u64, u64)> = {
        use std::os::unix::fs::MetadataExt;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(AppError::validation(format!(
                        "Refusing to append to non-regular file '{}'",
                        path.display()
                    )));
                }
                Some((meta.dev(), meta.ino()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(AppError::msg(e.to_string())),
        }
    };

    let mut oo = OpenOptions::new();
    oo.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600);
    }
    let file = oo.open(path).map_err(|e| AppError::msg(e.to_string()))?;
    let meta = file.metadata().map_err(|e| AppError::msg(e.to_string()))?;
    if !meta.is_file() {
        return Err(AppError::validation(format!(
            "Refusing to append to non-regular file '{}'",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some((dev, ino)) = pre_id {
            if (meta.dev(), meta.ino()) != (dev, ino) {
                return Err(AppError::validation(format!(
                    "File '{}' changed during open (possible symlink race)",
                    path.display()
                )));
            }
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Reads up to `max_bytes` from the tail of a regular non-symlink file and returns complete trimmed lines.
pub fn read_tail_lines(path: &Path, max_bytes: u64) -> AppResult<Vec<String>> {
    reject_symlink(path)?;
    let mut file = File::open(path).map_err(|e| AppError::msg(e.to_string()))?;
    let meta = file.metadata().map_err(|e| AppError::msg(e.to_string()))?;
    if !meta.is_file() {
        return Err(AppError::validation(format!(
            "Refusing to read non-regular file '{}'",
            path.display()
        )));
    }
    let len = meta.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| AppError::msg(e.to_string()))?;
    }
    let mut buf = Vec::with_capacity((len - start).min(max_bytes) as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| AppError::msg(e.to_string()))?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        let _ = lines.next();
    }
    Ok(lines
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_variants_and_transition_ipv6() {
        for bad in [
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://[::ffff:127.0.0.1]/admin",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest",
            "http://168.63.129.16/",
            "http://metadata.google.internal./",
            "http://localhost./",
            "http://sub.localhost/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "https://user:pass@example.com/hook",
        ] {
            assert!(
                validate_external_url_static(bad, false, false, "webhook").is_err(),
                "expected blocked URL: {bad}"
            );
        }
        assert!(validate_external_url_static("https://hooks.example.com/alert", false, true, "webhook").is_ok());
        assert!(validate_external_url_static("http://hooks.example.com/alert", false, true, "webhook").is_err());
        assert!(validate_external_url_static("http://192.168.1.10/hook", true, false, "webhook").is_ok());
        assert!(validate_external_url_static("http://[::ffff:169.254.169.254]/", true, false, "webhook").is_err());
    }

    #[test]
    fn validates_router_host_and_base_path() {
        assert_eq!(validate_router_host("192.168.88.1").unwrap(), "192.168.88.1");
        assert_eq!(validate_router_host("10.0.0.1").unwrap(), "10.0.0.1");
        assert_eq!(validate_router_host("router.local").unwrap(), "router.local");
        assert!(validate_router_host("169.254.169.254").is_err());
        assert!(validate_router_host("fd00:ec2::254").is_err());
        assert!(validate_router_host("metadata.google.internal").is_err());
        assert!(validate_router_host("0.0.0.0").is_err());
        assert!(validate_router_host("user@evil.test").is_err());
        assert!(validate_router_host("evil.test/path#").is_err());
        assert_eq!(validate_rest_base_path("/rest").unwrap(), "/rest");
        assert!(validate_rest_base_path("/rest?foo=1").is_err());
        assert!(validate_rest_base_path("/rest/../admin").is_err());
        assert_eq!(validate_changelog_channel("stable").unwrap(), "stable");
        assert!(validate_changelog_channel("stable/../../etc").is_err());
    }
}
