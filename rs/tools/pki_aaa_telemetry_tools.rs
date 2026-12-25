use crate::clients::{QueryMenuOptions, RequestedProtocol, RunCommandOptions};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{parse_router_os_duration_sec, RosMap, RosMapExt};
use crate::tools::helpers::{
    build_paginated_result, build_single_result, execute_crud_action, extract_filter_map,
    resolve_limit_offset, resolve_proplist_param, resolve_protocol_param, resolve_router_param,
    run_tool_safely, CallToolResult, CrudActionInput, PaginatedInput, ResponseFormat,
    ToolExecContext,
};
use jiff::{civil::DateTime, tz::Offset, Timestamp};
use futures_util::future::join_all;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static IPV4_LITERAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+\.\d+$").expect("ipv4 re"));

fn has_unsafe_path_chars(name: &str) -> bool {
    name.contains("..") || name.contains('\0')
}

fn parse_ros_timestamp_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = s.parse::<Timestamp>() {
        return Some(dt.as_millisecond());
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%b/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"] {
        if let Ok(ndt) = DateTime::strptime(fmt, s) {
            return Some(Offset::UTC.to_timestamp(ndt).ok()?.as_millisecond());
        }
    }
    None
}

#[test]
fn certificate_dates_accept_ros_and_rfc3339_timestamps() {
    for date in ["1970-01-01T01:00:00+01:00", "1970-01-01 00:00:00", "jan/01/1970 00:00:00", "1970/01/01 00:00:00"] {
        assert_eq!(parse_ros_timestamp_ms(date), Some(0), "{date}");
    }
    assert_eq!(parse_ros_timestamp_ms("1970-01-01T00:00:00.123Z"), Some(123));
    assert_eq!(parse_ros_timestamp_ms("invalid"), None);
}

fn parse_days_remaining(cert: &RosMap, now_ms: i64) -> Option<f64> {
    if cert.bool_field("expired") {
        return Some(-1.0);
    }
    if let Some(sec) = parse_router_os_duration_sec(cert.get("expires-after")) {
        return Some(((sec / 86400.0) * 10.0).round() / 10.0);
    }
    if let Some(ia) = cert.opt_str("invalid-after") {
        if let Some(ms) = parse_ros_timestamp_ms(ia) {
            let days = (ms - now_ms) as f64 / 86_400_000.0;
            return Some((days * 10.0).round() / 10.0);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateAuditFinding {
    pub severity: &'static str,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    pub used_by: Vec<String>,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
struct EnrichedCert {
    name: String,
    common_name: Option<String>,
    subject_alt_name: Option<String>,
    issuer: Option<String>,
    ca: bool,
    trusted: bool,
    has_private_key: bool,
    key_type: Option<String>,
    key_size: Option<u64>,
    invalid_after: Option<String>,
    expires_after: Option<String>,
    days_remaining: Option<f64>,
    expired: bool,
    expiring_soon: bool,
    used_by: Vec<String>,
}

#[derive(Default)]
pub struct CertAnalysisOptions {
    pub days_threshold: Option<f64>,
    pub include_ca_store: bool,
    pub max_certificates: Option<usize>,
}

pub fn analyze_router_certificates(
    certificates: &[RosMap],
    services: &[RosMap],
    dns: Option<&RosMap>,
    sstp: Option<&RosMap>,
    ovpn: Option<&RosMap>,
    ipsec_identities: &[RosMap],
    opts: CertAnalysisOptions,
) -> Value {
    let CertAnalysisOptions {
        days_threshold,
        include_ca_store,
        max_certificates,
    } = opts;
    let threshold = days_threshold.unwrap_or(30.0);
    let now_ms = Timestamp::now().as_millisecond();

    let mut usage_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut record_use = |raw: Option<&str>, consumer: String| {
        let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        if r == "none" || r == "auto" {
            return;
        }
        for tok in r.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            usage_map
                .entry(tok.to_string())
                .or_default()
                .insert(consumer.clone());
        }
    };

    let mut findings: Vec<CertificateAuditFinding> = Vec::new();

    for svc in services {
        let svc_name = svc.str_field("name");
        if (svc_name == "www-ssl" || svc_name == "api-ssl") && !svc.bool_field("disabled") {
            let cert_name = svc.opt_str("certificate").unwrap_or("");
            if cert_name.is_empty() || cert_name == "none" {
                findings.push(CertificateAuditFinding {
                    severity: "high",
                    code: "tls-service-missing-certificate",
                    certificate: None,
                    used_by: vec![format!("ip/service:{svc_name}")],
                    detail: format!(
                        "Active TLS management service '{svc_name}' has no certificate assigned (certificate={}).",
                        if cert_name.is_empty() { "none" } else { cert_name }
                    ),
                    remediation: format!(
                        "/ip/service/set {svc_name} certificate=<valid-server-cert>"
                    ),
                });
            } else {
                record_use(Some(cert_name), format!("ip/service:{svc_name}"));
            }
        }
    }

    if let Some(d) = dns {
        if d.bool_field("verify-doh-cert") && d.opt_str("use-doh-server").is_some() {
            record_use(Some("ca-store"), "ip/dns:doh".to_string());
        }
    }
    if let Some(s) = sstp {
        if s.bool_field("enabled") {
            record_use(s.opt_str("certificate"), "sstp-server".to_string());
        }
    }
    if let Some(o) = ovpn {
        if o.bool_field("enabled") {
            record_use(o.opt_str("certificate"), "ovpn-server".to_string());
        }
    }
    for id in ipsec_identities {
        if !id.bool_field("disabled") {
            let peer = id
                .opt_str("peer")
                .or_else(|| id.opt_str(".id"))
                .unwrap_or("peer");
            record_use(id.opt_str("certificate"), format!("ipsec/identity:{peer}"));
            record_use(
                id.opt_str("remote-certificate"),
                format!("ipsec/identity-remote:{peer}"),
            );
        }
    }

    let mut cert_by_name = BTreeSet::new();
    let mut expired_count = 0_usize;
    let mut expiring_soon_count = 0_usize;

    let enriched: Vec<EnrichedCert> = certificates
        .iter()
        .map(|c| {
            let name = c
                .opt_string("name")
                .or_else(|| c.opt_string(".id"))
                .unwrap_or_else(|| "unnamed".to_string());
            cert_by_name.insert(name.clone());
            let used_by: Vec<String> = usage_map
                .get(&name)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let days_remaining = parse_days_remaining(c, now_ms);
            let expired =
                c.bool_field("expired") || days_remaining.is_some_and(|d| d <= 0.0);
            let expiring_soon =
                !expired && days_remaining.is_some_and(|d| d <= threshold);
            let is_ca = c.bool_field("ca")
                || c.str_field("key-usage").contains("key-cert-sign");
            let san = c.opt_string("subject-alt-name");
            let key_size = c.u64_field("key-size").filter(|&sz| sz > 0);
            let key_type_str = c
                .opt_str("key-type")
                .unwrap_or("rsa")
                .to_ascii_lowercase();

            if expired {
                expired_count += 1;
                let has_svc = used_by.iter().any(|u| u.starts_with("ip/service:"));
                findings.push(CertificateAuditFinding {
                    severity: if !used_by.is_empty() { "critical" } else { "medium" },
                    code: "certificate-expired",
                    certificate: Some(name.clone()),
                    used_by: used_by.clone(),
                    detail: format!(
                        "Certificate '{name}' is expired{}.",
                        if !used_by.is_empty() {
                            format!(" while bound to {}", used_by.join(", "))
                        } else {
                            String::new()
                        }
                    ),
                    remediation: if has_svc {
                        format!(
                            "Renew via mikrotik_manage_certificates(action='acme_letsencrypt' or 'create_ca_and_sign') and re-bind {}.",
                            used_by.join(", ")
                        )
                    } else {
                        format!("/certificate/remove [find where name=\"{name}\"]")
                    },
                });
            } else if expiring_soon {
                expiring_soon_count += 1;
                let d_rem = days_remaining.unwrap_or(0.0);
                findings.push(CertificateAuditFinding {
                    severity: if !used_by.is_empty() { "high" } else { "low" },
                    code: "certificate-expiring-soon",
                    certificate: Some(name.clone()),
                    used_by: used_by.clone(),
                    detail: format!(
                        "Certificate '{name}' expires in {d_rem} day(s) (threshold: {threshold}d)."
                    ),
                    remediation: format!(
                        "Renew '{name}' before expiration using ACME Let's Encrypt or local CA signing."
                    ),
                });
            }

            if !is_ca
                && used_by.iter().any(|u| u.starts_with("ip/service:"))
                && san.is_none()
            {
                findings.push(CertificateAuditFinding {
                    severity: "medium",
                    code: "tls-cert-missing-san",
                    certificate: Some(name.clone()),
                    used_by: used_by.clone(),
                    detail: format!(
                        "Management TLS certificate '{name}' lacks subject-alt-name (SAN); modern TLS clients reject CN-only certificates."
                    ),
                    remediation: format!(
                        "Re-issue '{name}' with subject-alt-name=\"IP:<router-ip>,DNS:<router-fqdn>\"."
                    ),
                });
            }

            if key_type_str == "rsa" {
                if let Some(sz) = key_size {
                    if sz < 2048 {
                        findings.push(CertificateAuditFinding {
                            severity: if !used_by.is_empty() { "high" } else { "low" },
                            code: "certificate-weak-rsa-key",
                            certificate: Some(name.clone()),
                            used_by: used_by.clone(),
                            detail: format!(
                                "Certificate '{name}' uses weak RSA key size ({sz} bits < 2048)."
                            ),
                            remediation: "Generate a >=2048-bit RSA or ECDSA P-256/P-384 certificate."
                                .to_string(),
                        });
                    }
                }
            }

            EnrichedCert {
                name,
                common_name: c.opt_string("common-name"),
                subject_alt_name: san,
                issuer: c.opt_string("issuer").or_else(|| c.opt_string("ca")),
                ca: is_ca,
                trusted: c.bool_field("trusted"),
                has_private_key: c.bool_field("private-key"),
                key_type: c.opt_string("key-type"),
                key_size,
                invalid_after: c.opt_string("invalid-after"),
                expires_after: c.opt_string("expires-after"),
                days_remaining,
                expired,
                expiring_soon,
                used_by,
            }
        })
        .collect();

    for (cert_name, consumers) in &usage_map {
        if cert_name == "ca-store" {
            continue;
        }
        if !cert_by_name.contains(cert_name) {
            let cons_vec: Vec<String> = consumers.iter().cloned().collect();
            findings.push(CertificateAuditFinding {
                severity: "critical",
                code: "bound-certificate-not-found",
                certificate: Some(cert_name.clone()),
                used_by: cons_vec.clone(),
                detail: format!(
                    "Configured certificate '{cert_name}' referenced by {} does not exist in /certificate.",
                    cons_vec.join(", ")
                ),
                remediation: format!(
                    "Import or generate '{cert_name}' and update dependent service configuration."
                ),
            });
        }
    }

    let bound_certificates: BTreeMap<String, Vec<String>> = usage_map
        .into_iter()
        .filter(|(k, _)| k != "ca-store")
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    let sev_rank = |s: &str| match s {
        "critical" => 0_u8,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    };
    findings.sort_by_key(|f| sev_rank(f.severity));

    let max_certs = max_certificates.unwrap_or(50).clamp(1, 200);
    let is_healthy_default_ca = |c: &EnrichedCert| -> bool {
        c.ca && !c.has_private_key && c.used_by.is_empty() && !c.expired && !c.expiring_soon && c.trusted
    };

    let mut ca_roots_healthy_omitted = 0_usize;
    let mut relevant: Vec<EnrichedCert> = enriched
        .into_iter()
        .filter(|c| {
            if !include_ca_store && is_healthy_default_ca(c) {
                ca_roots_healthy_omitted += 1;
                false
            } else {
                true
            }
        })
        .collect();

    relevant.sort_by_key(|c| {
        (if !c.used_by.is_empty() { 0_u8 } else { 10 })
            + (if c.expired {
                0
            } else if c.expiring_soon {
                1
            } else {
                5
            })
            + (if c.has_private_key { 0 } else { 2 })
    });

    let mut slice_len = relevant.len().min(max_certs);
    let certs_truncated = relevant.len() > slice_len;

    let build_report = |count: usize, truncated: bool| -> Value {
        serde_json::json!({
            "total_certificates": certificates.len(),
            "ca_roots_healthy_omitted": ca_roots_healthy_omitted,
            "certificates_truncated": truncated,
            "expired_count": expired_count,
            "expiring_soon_count": expiring_soon_count,
            "bound_certificates": bound_certificates,
            "certificates": &relevant[..count],
            "findings": findings,
        })
    };

    let mut report = build_report(slice_len, certs_truncated);
    while slice_len > 0 && serde_json::to_string(&report).map(|s| s.len()).unwrap_or(0) > 24_000 {
        slice_len /= 2;
        report = build_report(slice_len, true);
    }
    report
}

pub async fn call(name: &str, args: &RosMap, ctx: &ToolExecContext) -> Option<CallToolResult> {
    match name {
        "mikrotik_manage_certificates" => {
            Some(run_tool_safely(|| handle_certificates(args, ctx)).await)
        }
        "mikrotik_manage_aaa_radius" => Some(run_tool_safely(|| handle_aaa_radius(args, ctx)).await),
        "mikrotik_manage_telemetry_export" => {
            Some(run_tool_safely(|| handle_telemetry_export(args, ctx)).await)
        }
        _ => None,
    }
}

async fn handle_certificates(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let router_id = resolve_router_param(args);
    let action = args.opt_str("action").unwrap_or("audit_expiry");
    let id = args.opt_str("id").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "audit_expiry" {
        let profile = ctx.manager.registry.resolve(router_id.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let days_threshold = args.f64_field("days_threshold");
        let include_ca_store = args.bool_field("include_ca_store");

        let safe_q = |menu_path: &'static str| {
            let mgr = ctx.manager.clone();
            let pid = profile.id.clone();
            async move {
                mgr.query_menu(QueryMenuOptions {
                    router_id: Some(pid),
                    menu_path: menu_path.to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await
                .map(|r| r.items)
                .unwrap_or_default()
            }
        };

        let (certs_res, services, dns_rows, sstp_rows, ovpn_rows, ipsec_ids) = tokio::join!(
            ctx.manager.query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "certificate".to_string(),
                protocol: proto,
                read_only: Some(true),
                ..Default::default()
            }),
            safe_q("ip/service"),
            safe_q("ip/dns"),
            safe_q("interface/sstp-server/server"),
            safe_q("interface/ovpn-server/server"),
            safe_q("ip/ipsec/identity"),
        );

        let report = analyze_router_certificates(
            &certs_res?.items,
            &services,
            dns_rows.first(),
            sstp_rows.first(),
            ovpn_rows.first(),
            &ipsec_ids,
            CertAnalysisOptions {
                days_threshold,
                include_ca_store,
                max_certificates: None,
            },
        );

        return Ok(build_single_result(
            &format!("TLS & Certificate Audit: {}", profile.id),
            &profile.id,
            proto_str,
            report,
            resp_fmt,
            None,
        ));
    }

    if action == "list_crl" {
        let res = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id,
                menu_path: "certificate/crl".to_string(),
                proplist: resolve_proplist_param(args),
                filter_params: extract_filter_map(args, "filter"),
                order_by: args.opt_str("order_by").map(ToString::to_string),
                protocol: req_proto,
                read_only: Some(true),
                ..Default::default()
            })
            .await?;
        return Ok(build_paginated_result(PaginatedInput {
            title: "Certificate Revocation Lists (/certificate/crl)",
            router: &res.router_id,
            protocol: res.protocol,
            menu: "certificate/crl",
            all_items: res.items,
            limit,
            offset,
            response_format: resp_fmt,
            max_bytes: None,
        }));
    }

    if action == "sign" {
        let tid = id.as_deref().ok_or_else(|| {
            AppError::msg("'id' (certificate template name or .id) is required for action='sign'.")
        })?;
        let mut p = args.obj_field("params").cloned().unwrap_or_default();
        p.insert("number".to_string(), Value::String(tid.to_string()));
        if let Some(ca) = args.opt_str("ca_name") {
            p.insert("ca".to_string(), Value::String(ca.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "certificate/sign".to_string(),
                params: Some(p),
                protocol: req_proto,
                timeout_ms: Some(45_000),
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Signed Certificate '{tid}'"),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    if action == "create_ca_and_sign" {
        let profile = ctx.manager.registry.resolve(router_id.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let ca_name = args.opt_str("ca_name").unwrap_or("mcp-local-ca").to_string();
        let cert_name = args
            .opt_str("cert_name")
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{}-tls", profile.id));
        let cn = args
            .opt_str("common_name")
            .unwrap_or(&profile.host)
            .to_string();
        let san = args
            .opt_str("subject_alt_name")
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if IPV4_LITERAL_RE.is_match(&profile.host) || profile.host.contains(':') {
                    format!("IP:{}", profile.host)
                } else {
                    format!("DNS:{}", profile.host)
                }
            });
        let days_valid = args.u64_field("days_valid").unwrap_or(825).clamp(1, 3650);

        let existing = ctx
            .manager
            .query_menu(QueryMenuOptions {
                router_id: Some(profile.id.clone()),
                menu_path: "certificate".to_string(),
                proplist: Some(".id,name,ca,trusted".to_string()),
                protocol: proto,
                read_only: Some(false),
                ..Default::default()
            })
            .await?;
        let has_ca = existing.items.iter().any(|c| c.str_field("name") == ca_name);
        let mut created_ca = false;

        if !has_ca {
            let mut ca_params = Map::new();
            ca_params.insert("name".to_string(), Value::String(ca_name.clone()));
            ca_params.insert(
                "common-name".to_string(),
                Value::String(format!("{ca_name}-root")),
            );
            ca_params.insert(
                "key-usage".to_string(),
                Value::String("key-cert-sign,crl-sign".to_string()),
            );
            ca_params.insert(
                "days-valid".to_string(),
                Value::Number(days_valid.max(3650).into()),
            );
            ca_params.insert("key-size".to_string(), Value::Number(2048.into()));
            ca_params.insert("trusted".to_string(), Value::String("yes".to_string()));
            ctx.manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "certificate/add".to_string(),
                    params: Some(ca_params),
                    protocol: proto,
                    ..Default::default()
                })
                .await?;

            let mut sign_ca = Map::new();
            sign_ca.insert("number".to_string(), Value::String(ca_name.clone()));
            ctx.manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "certificate/sign".to_string(),
                    params: Some(sign_ca),
                    protocol: proto,
                    timeout_ms: Some(45_000),
                    ..Default::default()
                })
                .await?;
            created_ca = true;
        }

        if let Some(existing_srv_id) = existing
            .items
            .iter()
            .find(|c| c.str_field("name") == cert_name)
            .and_then(|c| c.opt_string(".id"))
        {
            execute_crud_action(
                &ctx.manager,
                CrudActionInput {
                    router_id: Some(profile.id.clone()),
                    menu_path: "certificate".to_string(),
                    title_prefix: "Replace template".to_string(),
                    action: "remove".to_string(),
                    singleton: false,
                    id: Some(existing_srv_id),
                    params: None,
                    filter_params: None,
                    rest_query: None,
                    api_queries: None,
                    proplist: None,
                    order_by: None,
                    extra_print_args: None,
                    protocol: proto,
                    limit: 1,
                    offset: 0,
                    response_format: ResponseFormat::Json,
                },
            )
            .await?;
        }

        let mut srv_params = Map::new();
        srv_params.insert("name".to_string(), Value::String(cert_name.clone()));
        srv_params.insert("common-name".to_string(), Value::String(cn.clone()));
        srv_params.insert("subject-alt-name".to_string(), Value::String(san.clone()));
        srv_params.insert(
            "key-usage".to_string(),
            Value::String("digital-signature,key-encipherment,tls-server".to_string()),
        );
        srv_params.insert("days-valid".to_string(), Value::Number(days_valid.into()));
        srv_params.insert("key-size".to_string(), Value::Number(2048.into()));
        if let Some(extra) = args.obj_field("params") {
            for (k, v) in extra {
                srv_params.insert(k.clone(), v.clone());
            }
        }
        ctx.manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "certificate/add".to_string(),
                params: Some(srv_params),
                protocol: proto,
                ..Default::default()
            })
            .await?;

        let mut sign_srv = Map::new();
        sign_srv.insert("number".to_string(), Value::String(cert_name.clone()));
        sign_srv.insert("ca".to_string(), Value::String(ca_name.clone()));
        let signed = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id: Some(profile.id.clone()),
                command_path: "certificate/sign".to_string(),
                params: Some(sign_srv),
                protocol: proto,
                timeout_ms: Some(45_000),
                ..Default::default()
            })
            .await?;

        return Ok(build_single_result(
            &format!("Provisioned & Signed TLS Certificate '{cert_name}'"),
            &profile.id,
            proto_str,
            serde_json::json!({
                "ca_name": ca_name,
                "ca_created_now": created_ca,
                "certificate": cert_name,
                "common_name": cn,
                "subject_alt_name": san,
                "days_valid": days_valid,
                "sign_result": signed.data,
                "next_step": format!("Export '{ca_name}' public CA (export_cert with export_private_key=false) to /app/config/ca.pem and bind '/ip/service/set www-ssl,api-ssl certificate={cert_name}'."),
            }),
            resp_fmt,
            None,
        ));
    }

    if action == "acme_letsencrypt" {
        let mut p = args.obj_field("params").cloned().unwrap_or_default();
        if let Some(dn) = args.opt_str("dns_name") {
            p.insert("dns-name".to_string(), Value::String(dn.to_string()));
        }
        if let Some(du) = args.opt_str("directory_url") {
            p.insert("directory-url".to_string(), Value::String(du.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "certificate/enable-ssl-certificate".to_string(),
                params: Some(p),
                protocol: req_proto,
                timeout_ms: Some(55_000),
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            "ACME / Let's Encrypt SSL Certificate Provisioning",
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    if action == "import_cert" {
        let file_name = args
            .opt_str("file_name")
            .ok_or_else(|| AppError::msg("'file_name' is required for action='import_cert'."))?;
        if has_unsafe_path_chars(file_name) {
            return Err(AppError::msg(format!("Invalid file_name '{file_name}'.")));
        }
        let mut p = Map::new();
        p.insert("file-name".to_string(), Value::String(file_name.to_string()));
        if let Some(pass) = args.get("passphrase").and_then(|v| v.as_str()) {
            p.insert("passphrase".to_string(), Value::String(pass.to_string()));
        }
        if let Some(extra) = args.obj_field("params") {
            for (k, v) in extra {
                p.insert(k.clone(), v.clone());
            }
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "certificate/import".to_string(),
                params: Some(p),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Imported Certificate from '{file_name}'"),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    if action == "export_cert" {
        let tid = id.as_deref().ok_or_else(|| {
            AppError::msg("'id' (certificate name or .id) is required for action='export_cert'.")
        })?;
        let file_name = args.opt_str("file_name");
        if let Some(fn_str) = file_name {
            if has_unsafe_path_chars(fn_str) {
                return Err(AppError::msg(format!("Invalid file_name '{fn_str}'.")));
            }
        }
        let export_private_key = args.bool_field("export_private_key");
        let mut ep = Map::new();
        ep.insert("type".to_string(), Value::String("pem".to_string()));
        if let Some(extra) = args.obj_field("params") {
            for (k, v) in extra {
                ep.insert(k.clone(), v.clone());
            }
        }
        ep.insert("numbers".to_string(), Value::String(tid.to_string()));
        if let Some(fn_str) = file_name {
            ep.insert("file-name".to_string(), Value::String(fn_str.to_string()));
        }
        if export_private_key {
            let pass = args
                .get("export_passphrase")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if pass.chars().count() < 8 {
                return Err(AppError::msg(
                    "Refusing to export certificate private key without 'export_passphrase' (minimum 8 characters).",
                ));
            }
            ep.insert("export-passphrase".to_string(), Value::String(pass.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "certificate/export-certificate".to_string(),
                params: Some(ep),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Exported Certificate '{tid}'"),
            &res.router_id,
            res.protocol,
            serde_json::json!({
                "certificate": tid,
                "includes_private_key": export_private_key,
                "file_name": file_name,
                "response": res.data,
            }),
            resp_fmt,
            None,
        ));
    }

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: "certificate".to_string(),
            title_prefix: "Certificate".to_string(),
            action: action.to_string(),
            singleton: false,
            id,
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: req_proto,
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn handle_aaa_radius(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let router_id = resolve_router_param(args);
    let target = args.opt_str("target").unwrap_or("radius_server");
    let action = args.opt_str("action").unwrap_or("status");
    let id = args.opt_str("id").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "status" {
        let profile = ctx.manager.registry.resolve(router_id.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let safe_q = |menu_path: &'static str| {
            let mgr = ctx.manager.clone();
            let pid = profile.id.clone();
            async move {
                mgr.query_menu(QueryMenuOptions {
                    router_id: Some(pid),
                    menu_path: menu_path.to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await
                .map(|r| r.items)
                .unwrap_or_default()
            }
        };

        let (servers, incoming, user_aaa, dot1x_srv, dot1x_act) = tokio::join!(
            safe_q("radius"),
            safe_q("radius/incoming"),
            safe_q("user/aaa"),
            safe_q("interface/dot1x/server"),
            safe_q("interface/dot1x/server/active"),
        );

        let mon_futs = servers.iter().map(|srv| {
            let mgr = ctx.manager.clone();
            let pid = profile.id.clone();
            let srv = srv.clone();
            async move {
                let sid = srv.str_field(".id").to_string();
                let mut sanitized = srv.clone();
                let has_secret = srv
                    .get("secret")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty());
                sanitized.remove("secret");
                sanitized.insert("secret_configured".to_string(), Value::Bool(has_secret));

                let mut monitor: Option<RosMap> = None;
                if !sid.is_empty() && !srv.bool_field("disabled") {
                    let mut p = Map::new();
                    p.insert("numbers".to_string(), Value::String(sid.clone()));
                    p.insert("once".to_string(), Value::String(String::new()));
                    if let Ok(mon) = mgr
                        .run_command(RunCommandOptions {
                            router_id: Some(pid),
                            command_path: "radius/monitor".to_string(),
                            params: Some(p),
                            protocol: proto,
                            timeout_ms: Some(10_000),
                            read_only: true,
                        })
                        .await
                    {
                        monitor = match mon.data {
                            Value::Array(a) => a.into_iter().next().and_then(|v| v.as_object().cloned()),
                            Value::Object(o) => Some(o),
                            _ => None,
                        };
                    }
                }
                (srv, sid, has_secret, sanitized, monitor)
            }
        });

        let mut warnings = Vec::new();
        let mut server_telemetry = Vec::new();
        for (srv, sid, has_secret, mut sanitized, monitor) in join_all(mon_futs).await {
            let timeouts = monitor.as_ref().and_then(|m| m.u64_field("timeouts")).unwrap_or(0);
            let bad_replies = monitor
                .as_ref()
                .and_then(|m| m.u64_field("bad-replies"))
                .unwrap_or(0);
            let addr = srv.opt_str("address").unwrap_or("unknown");
            if timeouts > 0 {
                warnings.push(format!(
                    "RADIUS server {addr} ({sid}) recorded {timeouts} timeout(s)."
                ));
            }
            if bad_replies > 0 {
                warnings.push(format!(
                    "RADIUS server {addr} ({sid}) recorded {bad_replies} bad repl(ies) — verify shared secret."
                ));
            }
            if srv.opt_str("protocol").unwrap_or("udp").eq_ignore_ascii_case("udp") && !has_secret {
                warnings.push(format!(
                    "RADIUS server {addr} ({sid}) uses UDP with an empty shared secret."
                ));
            }
            if let Some(m) = monitor {
                sanitized.insert("monitor".to_string(), Value::Object(m));
            }
            server_telemetry.push(sanitized);
        }

        let mut data = Map::new();
        data.insert(
            "user_aaa".to_string(),
            user_aaa.into_iter().next().map(Value::Object).unwrap_or(Value::Null),
        );
        data.insert(
            "radius_incoming_coa".to_string(),
            incoming.into_iter().next().map(Value::Object).unwrap_or(Value::Null),
        );
        data.insert(
            "radius_servers".to_string(),
            Value::Array(server_telemetry.into_iter().map(Value::Object).collect()),
        );
        data.insert(
            "dot1x_servers_count".to_string(),
            Value::Number(dot1x_srv.len().into()),
        );
        data.insert(
            "dot1x_active_sessions".to_string(),
            Value::Number(dot1x_act.len().into()),
        );
        if !warnings.is_empty() {
            data.insert(
                "warnings".to_string(),
                Value::Array(warnings.into_iter().map(Value::String).collect()),
            );
        }

        return Ok(build_single_result(
            &format!("AAA, RADIUS & 802.1X Status: {}", profile.id),
            &profile.id,
            proto_str,
            Value::Object(data),
            resp_fmt,
            None,
        ));
    }

    if target == "dot1x_active" && action != "list" {
        return Err(AppError::msg(
            "target='dot1x_active' (/interface/dot1x/server/active) is read-only; use action='list' or 'status'.",
        ));
    }

    let (menu_path, singleton) = match target {
        "radius_server" => ("radius", false),
        "radius_incoming" => ("radius/incoming", true),
        "user_aaa" => ("user/aaa", true),
        "dot1x_server" => ("interface/dot1x/server", false),
        "dot1x_active" => ("interface/dot1x/server/active", false),
        "dot1x_client" => ("interface/dot1x/client", false),
        other => return Err(AppError::validation(format!("Unknown AAA target '{other}'"))),
    };

    if action == "move" {
        if target != "radius_server" {
            return Err(AppError::msg(
                "action='move' is only supported for target='radius_server'.",
            ));
        }
        let tid = id
            .as_deref()
            .ok_or_else(|| AppError::msg("'id' is required for action='move'."))?;
        let mut p = Map::new();
        p.insert("numbers".to_string(), Value::String(tid.to_string()));
        if let Some(dest) = args.opt_str("destination") {
            p.insert("destination".to_string(), Value::String(dest.to_string()));
        }
        let res = ctx
            .manager
            .run_command(RunCommandOptions {
                router_id,
                command_path: "radius/move".to_string(),
                params: Some(p),
                protocol: req_proto,
                ..Default::default()
            })
            .await?;
        return Ok(build_single_result(
            &format!("Moved RADIUS Server ({tid})"),
            &res.router_id,
            res.protocol,
            res.data,
            resp_fmt,
            None,
        ));
    }

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: menu_path.to_string(),
            title_prefix: format!("AAA/RADIUS ({target})"),
            action: action.to_string(),
            singleton,
            id,
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: req_proto,
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}

async fn handle_telemetry_export(args: &RosMap, ctx: &ToolExecContext) -> AppResult<CallToolResult> {
    let router_id = resolve_router_param(args);
    let target = args.opt_str("target").unwrap_or("traffic_flow");
    let action = args.opt_str("action").unwrap_or("status");
    let id = args.opt_str("id").map(ToString::to_string);
    let req_proto = resolve_protocol_param(args);
    let (limit, offset) = resolve_limit_offset(args, 100);
    let resp_fmt = ResponseFormat::from_args(args);

    if action == "status" {
        let profile = ctx.manager.registry.resolve(router_id.as_deref())?;
        let proto_str = ctx.manager.resolve_protocol(&profile, req_proto)?;
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let safe_q = |menu_path: &'static str| {
            let mgr = ctx.manager.clone();
            let pid = profile.id.clone();
            async move {
                mgr.query_menu(QueryMenuOptions {
                    router_id: Some(pid),
                    menu_path: menu_path.to_string(),
                    protocol: proto,
                    read_only: Some(true),
                    ..Default::default()
                })
                .await
                .map(|r| r.items)
                .unwrap_or_default()
            }
        };

        let (snmp_rows, communities, tf_rows, tf_targets, graph_if, graph_res) = tokio::join!(
            safe_q("snmp"),
            safe_q("snmp/community"),
            safe_q("ip/traffic-flow"),
            safe_q("ip/traffic-flow/target"),
            safe_q("tool/graphing/interface"),
            safe_q("tool/graphing/resource"),
        );

        let mut traffic_flow_monitor = Value::Null;
        if tf_rows.first().is_some_and(|r| r.bool_field("enabled")) {
            let mut p = Map::new();
            p.insert("once".to_string(), Value::String(String::new()));
            if let Ok(mon) = ctx
                .manager
                .run_command(RunCommandOptions {
                    router_id: Some(profile.id.clone()),
                    command_path: "ip/traffic-flow/monitor".to_string(),
                    params: Some(p),
                    protocol: proto,
                    timeout_ms: Some(10_000),
                    read_only: true,
                })
                .await
            {
                traffic_flow_monitor = mon.data;
            }
        }

        let snmp_summary = snmp_rows.into_iter().next().map(|mut s| {
            if let Some(tc) = s.remove("trap-community") {
                let configured = !tc.is_null() && tc != Value::String(String::new()) && tc != Value::Bool(false);
                s.insert("trap_community_configured".to_string(), Value::Bool(configured));
            }
            Value::Object(s)
        });

        let sanitized_communities: Vec<Value> = communities
            .into_iter()
            .map(|c| {
                serde_json::json!({
                    ".id": c.get(".id"),
                    "community_configured": c.opt_str("name").is_some(),
                    "addresses": c.opt_str("addresses").unwrap_or(""),
                    "security": c.opt_str("security").unwrap_or("none"),
                    "read-access": c.get("read-access"),
                    "write-access": c.get("write-access"),
                    "authentication-protocol": c.get("authentication-protocol"),
                    "encryption-protocol": c.get("encryption-protocol"),
                    "disabled": c.get("disabled"),
                })
            })
            .collect();

        return Ok(build_single_result(
            &format!(
                "Telemetry Exporters Status (SNMP / NetFlow / Graphing): {}",
                profile.id
            ),
            &profile.id,
            proto_str,
            serde_json::json!({
                "snmp": snmp_summary,
                "snmp_communities": sanitized_communities,
                "traffic_flow": tf_rows.into_iter().next(),
                "traffic_flow_targets": tf_targets,
                "traffic_flow_monitor": traffic_flow_monitor,
                "graphing": {
                    "interface_rules": graph_if.len(),
                    "resource_rules": graph_res.len(),
                },
            }),
            resp_fmt,
            None,
        ));
    }

    let (menu_path, singleton) = match target {
        "snmp" => ("snmp", true),
        "snmp_community" => ("snmp/community", false),
        "traffic_flow" => ("ip/traffic-flow", true),
        "traffic_flow_target" => ("ip/traffic-flow/target", false),
        "traffic_flow_ipfix" => ("ip/traffic-flow/ipfix", true),
        "graphing_interface" => ("tool/graphing/interface", false),
        "graphing_resource" => ("tool/graphing/resource", false),
        "graphing_queue" => ("tool/graphing/queue", false),
        other => return Err(AppError::validation(format!("Unknown telemetry target '{other}'"))),
    };

    execute_crud_action(
        &ctx.manager,
        CrudActionInput {
            router_id,
            menu_path: menu_path.to_string(),
            title_prefix: format!("Telemetry ({target})"),
            action: action.to_string(),
            singleton,
            id,
            params: args.obj_field("params").cloned(),
            filter_params: extract_filter_map(args, "filter"),
            rest_query: None,
            api_queries: None,
            proplist: resolve_proplist_param(args),
            order_by: args.opt_str("order_by").map(ToString::to_string),
            extra_print_args: None,
            protocol: req_proto,
            limit,
            offset,
            response_format: resp_fmt,
        },
    )
    .await
}
