use crate::errors::{AppError, AppResult};
use regex::Regex;
use reqwest::{redirect::Policy, Client, Response};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;
use std::time::Duration;
use url::{Host, Url};

static SENSITIVE_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+\S+|(?:password|secret|token|passphrase|private[-_]?key|preshared[-_]?key|psk|api[-_]?key|community)\s*[:=]\s*[^\s,;"']+)"#,
    )
    .expect("sensitive err re")
});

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
            if !allow_private {
                if v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || oct[0] == 0
                    || (oct[0] == 100 && (64..=127).contains(&oct[1]))
                {
                    return true;
                }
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
