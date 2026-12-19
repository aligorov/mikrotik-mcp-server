use axum::http::HeaderMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIp {
    pub version: u8,
    pub value: u128,
}

pub fn strip_ipv4_mapped_prefix(raw_ip: &str) -> &str {
    let trimmed = raw_ip.trim();
    if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("::ffff:"))
    {
        &trimmed[7..]
    } else {
        trimmed
    }
}

pub fn is_loopback_ip(raw_ip: &str) -> bool {
    let trimmed = raw_ip.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match parse_ip(trimmed) {
        Some(p) if p.version == 4 => std::net::Ipv4Addr::from(p.value as u32).is_loopback(),
        Some(p) if p.version == 6 => std::net::Ipv6Addr::from(p.value).is_loopback(),
        _ => false,
    }
}

pub fn parse_ip(raw_ip: &str) -> Option<ParsedIp> {
    let trimmed = raw_ip.trim();
    let parsed = trimmed
        .parse::<IpAddr>()
        .ok()
        .or_else(|| strip_ipv4_mapped_prefix(trimmed).parse::<IpAddr>().ok())?;
    match parsed {
        IpAddr::V4(v4) => Some(ParsedIp {
            version: 4,
            value: u32::from(v4) as u128,
        }),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                Some(ParsedIp {
                    version: 4,
                    value: u32::from(mapped) as u128,
                })
            } else {
                Some(ParsedIp {
                    version: 6,
                    value: u128::from(v6),
                })
            }
        }
    }
}

pub fn match_cidr(client_ip: &str, rule: &str) -> bool {
    let trimmed_rule = rule.trim();
    if trimmed_rule.is_empty() {
        return false;
    }
    if trimmed_rule == "*" {
        return parse_ip(client_ip).is_some();
    }
    let (subnet, mask_opt) = match trimmed_rule.split_once('/') {
        Some((s, m)) => {
            let m_trim = m.trim();
            if m_trim.is_empty() || m_trim.len() > 3 || !m_trim.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            (s.trim(), Some(m_trim))
        }
        None => (trimmed_rule, None),
    };

    let (Some(client), Some(target)) = (parse_ip(client_ip), parse_ip(subnet)) else {
        return false;
    };
    if client.version != target.version {
        return false;
    }

    let max_bits: u32 = if client.version == 4 { 32 } else { 128 };
    let bits: u32 = match mask_opt {
        Some(m) => match m.parse::<u32>() {
            Ok(b) if b <= max_bits => b,
            _ => return false,
        },
        None => max_bits,
    };

    if bits == 0 {
        return true;
    }
    let shift = max_bits - bits;
    if shift == 128 {
        return true;
    }
    (client.value >> shift) == (target.value >> shift)
}

fn is_trusted_proxy_ip(ip: &str, trusted_proxies: &[String]) -> bool {
    !trusted_proxies.is_empty() && trusted_proxies.iter().any(|r| match_cidr(ip, r))
}

#[derive(Debug, Clone)]
pub struct ExtractedClientIp {
    pub ip: String,
    pub from_forwarded_header: bool,
}

pub fn extract_client_ip_details(
    socket_addr: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> ExtractedClientIp {
    let Some(ip) = socket_addr else {
        // Fail closed if ConnectInfo is absent (caller must reject empty IP when allowlist is set).
        return ExtractedClientIp {
            ip: String::new(),
            from_forwarded_header: true,
        };
    };
    let socket_ip = strip_ipv4_mapped_prefix(&ip.to_string()).to_string();

    if !is_trusted_proxy_ip(&socket_ip, trusted_proxies) {
        return ExtractedClientIp {
            ip: socket_ip,
            from_forwarded_header: false,
        };
    }

    let forwarded_vals: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !forwarded_vals.is_empty() {
        let joined = forwarded_vals.join(",");
        let hops: Vec<String> = joined
            .split(',')
            .map(|h| strip_ipv4_mapped_prefix(h).to_string())
            .filter(|h| !h.is_empty())
            .collect();
        if !hops.is_empty() {
            for hop in hops.iter().rev() {
                if !is_trusted_proxy_ip(hop, trusted_proxies) {
                    return ExtractedClientIp {
                        ip: hop.clone(),
                        from_forwarded_header: true,
                    };
                }
            }
            return ExtractedClientIp {
                ip: hops[0].clone(),
                from_forwarded_header: true,
            };
        }
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(strip_ipv4_mapped_prefix)
        .filter(|s| !s.is_empty())
    {
        return ExtractedClientIp {
            ip: real_ip.to_string(),
            from_forwarded_header: true,
        };
    }

    ExtractedClientIp {
        ip: socket_ip,
        from_forwarded_header: false,
    }
}

pub fn is_ip_allowed(
    client_ip: &str,
    allowed_rules: &[String],
    allow_direct_loopback: bool,
) -> bool {
    if allowed_rules.is_empty() {
        return true;
    }
    if allow_direct_loopback && is_loopback_ip(client_ip) {
        return true;
    }
    allowed_rules.iter().any(|r| match_cidr(client_ip, r))
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

pub fn render_forbidden_ip_html(client_ip: &str, context_name: &str, env_var_name: &str) -> String {
    let safe_ip = escape_html(&client_ip.chars().take(128).collect::<String>());
    let safe_ctx = escape_html(context_name);
    let safe_env = escape_html(env_var_name);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>403 Forbidden — {safe_ctx}</title>
<style>
  :root {{ --bg: #0b1020; --panel: #121a30; --border: #263458; --text: #e6edf7; --muted: #93a4c4; --crit: #ef4444; --mono: ui-monospace, Menlo, monospace; }}
  body {{ margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; box-sizing: border-box; }}
  .box {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 32px; max-width: 520px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
  h1 {{ margin: 0 0 12px 0; color: var(--crit); font-size: 22px; display: flex; align-items: center; justify-content: center; gap: 8px; }}
  p {{ margin: 10px 0; color: var(--muted); font-size: 14px; line-height: 1.5; }}
  code {{ background: #070b16; border: 1px solid var(--border); padding: 3px 8px; border-radius: 6px; font-family: var(--mono); color: #cbd5e1; font-size: 13px; }}
  .badge {{ display: inline-block; margin-top: 16px; font-size: 11px; padding: 4px 10px; border-radius: 999px; background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }}
</style>
</head>
<body>
<div class="box">
  <h1>403 Forbidden</h1>
  <p>Access to the MikroTik MCP {safe_ctx} is restricted by an IP whitelist.</p>
  <p>Your client IP address <code>{safe_ip}</code> is not in the allowed list.</p>
  <p>To grant access, add this IP or subnet (CIDR) to <code>{safe_env}</code> in the container environment.</p>
  <div class="badge">IP Whitelist Enforced</div>
</div>
</body>
</html>"#
    )
}
