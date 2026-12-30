#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use mikrotik_mcp_gateway::clients::{RouterManager, RouterManagerOptions, StartupGuards};
use mikrotik_mcp_gateway::config::{
    detect_linux_gateway_ip, initialize_gateway_from_database, load_gateway_runtime_config,
    parse_boolean_env, read_secret_env_or_file, split_env_host_entries, GatewayRuntimeConfig,
    CONTAINER_HEALTH_STATE_FILE,
};
use mikrotik_mcp_gateway::logging::McpAuditLoggerConfig;
use mikrotik_mcp_gateway::monitoring::{
    AlertIngestorOptions, FleetWatcherConfig, IdsAutoBanDefaults,
};
use mikrotik_mcp_gateway::server::http_gateway::{start_http_gateway, write_health_state};
use mikrotik_mcp_gateway::server::stdio_gateway::run_stdio_gateway;
use mikrotik_mcp_gateway::server_version;
use mikrotik_mcp_gateway::storage::{GatewayDatabase, ResetTriggerOutcome};
use mikrotik_mcp_gateway::telemetry::OtlpExporterConfig;
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

fn resolve_gateway_db_path(runtime: &GatewayRuntimeConfig) -> String {
    if let Some(ref db) = runtime.db_path {
        return db.clone();
    }
    if let Some(ref ap) = runtime.audit_log_path {
        if let Some(parent) = Path::new(ap).parent() {
            return parent.join("gateway.db").to_string_lossy().into_owned();
        }
    }
    if let Some(ref sd) = runtime.snapshot_dir {
        if let Some(parent) = Path::new(sd).parent() {
            return parent.join("gateway.db").to_string_lossy().into_owned();
        }
    }
    if let Some(ref pp) = runtime.persist_path {
        let abs = fs::canonicalize(pp).unwrap_or_else(|_| PathBuf::from(pp));
        if let Some(parent) = abs.parent() {
            return parent.join("gateway.db").to_string_lossy().into_owned();
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    Path::new(&home)
        .join(".mikrotik-mcp")
        .join("gateway.db")
        .to_string_lossy()
        .into_owned()
}

fn run_builtin_healthcheck() -> i32 {
    if cfg!(feature = "container") {
        let healthy = fs::read_to_string(CONTAINER_HEALTH_STATE_FILE)
            .ok()
            .is_some_and(|target| target.trim() == "stdio" || probe_http(target.trim(), true));
        return if healthy { 0 } else { 1 };
    }
    let tmp_dir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let mut candidates = Vec::new();
    if let Ok(explicit) = std::env::var("MCP_HEALTH_STATE_FILE") {
        let t = explicit.trim();
        if !t.is_empty() {
            candidates.push(t.to_string());
        }
    }
    candidates.push(format!("{}/mcp-gateway.health", tmp_dir.trim_end_matches('/')));
    candidates.push("/app/data/.health_url".to_string());

    let mut target_url: Option<String> = None;
    for file in &candidates {
        if let Ok(raw) = fs::read_to_string(file) {
            let u = raw.trim();
            if u.starts_with("http://127.0.0.1:")
                || u.starts_with("http://[::1]:")
                || u.starts_with("http://localhost:")
            {
                target_url = Some(u.to_string());
                break;
            }
        }
    }

    if target_url.is_none() {
        if std::env::var("MCP_TRANSPORT")
            .ok()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("stdio"))
        {
            return 0;
        }
        let port = std::env::var("MCP_PORT")
            .ok()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .or_else(|| {
                let db_path = std::env::var("MCP_DB_PATH")
                    .unwrap_or_else(|_| "/app/data/gateway.db".to_string());
                Path::new(&db_path).is_file().then_some(db_path).and_then(|p| {
                    GatewayDatabase::open(&p).ok().and_then(|db| {
                        let port = db.get_persisted_settings().and_then(|s| s.http_port);
                        db.close();
                        port
                    })
                })
            })
            .unwrap_or(3000);
        let host = match std::env::var("MCP_HOST").unwrap_or_default().trim() {
            "::1" | "[::1]" => "[::1]",
            _ => "127.0.0.1",
        };
        target_url = Some(format!("http://{host}:{port}/healthz"));
    }

    if target_url.is_some_and(|url| probe_http(&url, false)) {
        0
    } else {
        1
    }
}

fn probe_http(url: &str, container: bool) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    if container {
        let loopback = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => return false,
        };
        if parsed.path() != "/healthz"
            || (!loopback && !enumerate_linux_local_ips().iter().any(|ip| ip == host))
        {
            return false;
        }
    }
    let port = if container {
        parsed.port_or_known_default().unwrap_or(80)
    } else {
        parsed.port().unwrap_or(3000)
    };
    let addr_str = if host.starts_with('[') {
        format!("{host}:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return false;
    };
    let Some(sock_addr): Option<SocketAddr> = addrs.next() else {
        return false;
    };
    let timeout = Duration::from_secs(3);
    let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let path = parsed.path();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr_str}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut resp = [0u8; 256];
    let Ok(n) = stream.read(&mut resp) else {
        return false;
    };
    let head = String::from_utf8_lossy(&resp[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

fn enumerate_linux_local_ips() -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for def in ["127.0.0.1", "localhost", "[::1]"] {
        hosts.insert(def.to_string());
    }
    if let Ok(trie) = fs::read_to_string("/proc/net/fib_trie") {
        let lines: Vec<&str> = trie.lines().collect();
        for i in 1..lines.len() {
            if lines[i].contains("/32 host LOCAL") {
                let prev = lines[i - 1].trim().trim_start_matches("|--").trim();
                if !prev.starts_with("127.") && prev.parse::<std::net::Ipv4Addr>().is_ok() {
                    hosts.insert(prev.to_string());
                }
            }
        }
    }
    if let Ok(inet6) = fs::read_to_string("/proc/net/if_inet6") {
        for line in inet6.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(&hex32) = cols.first() {
                if hex32.len() == 32 {
                    let mut groups = [0u16; 8];
                    let mut ok = true;
                    for (idx, g) in groups.iter_mut().enumerate() {
                        if let Ok(v) = u16::from_str_radix(&hex32[idx * 4..(idx + 1) * 4], 16) {
                            *g = v;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let ip6 = std::net::Ipv6Addr::from(groups);
                        if !ip6.is_loopback() && (groups[0] & 0xffc0) != 0xfe80 {
                            hosts.insert(format!("[{ip6}]"));
                        }
                    }
                }
            }
        }
    }
    hosts.into_iter().collect()
}

fn expand_auto_host_list(raw_list: &str, gw_ip: Option<&str>) -> Option<String> {
    let tokens = split_env_host_entries(raw_list);
    if tokens.is_empty() {
        return None;
    }
    let default_id = std::env::var("MIKROTIK_ROUTER_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local-router".to_string());
    let multi = tokens.len() > 1;
    let auto_re = Regex::new(
        r"(?i)^(([a-zA-Z0-9._-]+)=)?(https?://)?auto(:(\d+))?(\[[a-zA-Z0-9._-]+(?:,[a-zA-Z0-9._-]+)*\])?$",
    )
    .expect("auto host re");

    let mut out = Vec::new();
    for tok in tokens {
        let Some(caps) = auto_re.captures(&tok) else {
            out.push(tok);
            continue;
        };
        let Some(gw) = gw_ip.filter(|s| !s.is_empty()) else {
            eprintln!("[entrypoint] Could not auto-detect gateway IP for token \"{tok}\"; skipping");
            continue;
        };
        let explicit_prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let scheme = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let port_part = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let tag_part = caps.get(6).map(|m| m.as_str()).unwrap_or("");
        let prefix = if !explicit_prefix.is_empty() {
            explicit_prefix.to_string()
        } else if multi {
            format!("{default_id}=")
        } else {
            String::new()
        };
        out.push(format!("{prefix}{scheme}{gw}{port_part}{tag_part}"));
    }

    (!out.is_empty()).then(|| out.join(","))
}

/// Prepare container runtime defaults and load supported legacy configuration sources.
fn prepare_container_environment() -> Result<(), String> {
    let _ = fs::create_dir_all("/app/config");
    let _ = fs::create_dir_all("/app/data");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions("/app/data", fs::Permissions::from_mode(0o700));
    }

    for secret_var in [
        "MCP_BEARER_TOKEN",
        "MCP_BEARER_TOKENS",
        "MCP_OPERATOR_TOKENS",
        "MCP_FIREWALL_TOKENS",
        "MCP_VPN_TOKENS",
        "MCP_READONLY_TOKENS",
        "MCP_INGEST_TOKEN",
        "MCP_INGEST_TOKENS",
        "MIKROTIK_PASSWORD",
        "MIKROTIK_READ_PASSWORD",
        "MCP_ALERT_WEBHOOK_SECRET",
        "MCP_OTLP_HEADERS",
        "OTEL_EXPORTER_OTLP_HEADERS",
    ] {
        if let Some(val) = read_secret_env_or_file(secret_var).map_err(|e| e.to_string())? {
            std::env::set_var(secret_var, val);
        }
        std::env::remove_var(format!("{secret_var}_FILE"));
    }

    let set_default_env = |k: &str, v: &str| {
        if std::env::var(k).ok().filter(|s| !s.trim().is_empty()).is_none() {
            std::env::set_var(k, v);
        }
    };

    set_default_env("MCP_DB_PATH", "/app/data/gateway.db");
    set_default_env("MCP_INCIDENTS_DB_PATH", "/app/data/incidents.db");
    set_default_env("MCP_AUDIT_LOG_PATH", "/app/data/mcp-audit.jsonl");
    set_default_env("MCP_SNAPSHOT_DIR", "/app/data/snapshots");
    set_default_env("MIKROTIK_ROUTER_AUDIT_LOG", "true");
    let audit_val = std::env::var("MIKROTIK_ROUTER_AUDIT_LOG").unwrap_or_else(|_| "true".to_string());
    set_default_env("MIKROTIK_ROUTER_LOG_MARKERS", &audit_val);

    let allow_no_auth = parse_boolean_env(
        std::env::var("MCP_ALLOW_INSECURE_NO_AUTH").ok().as_deref(),
        false,
    );
    if std::env::var("MCP_BEARER_TOKEN").is_ok_and(|token| token.trim() == "auto") {
        std::env::remove_var("MCP_BEARER_TOKEN");
    }

    if std::env::var("MIKROTIK_CA_CERT_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
        && Path::new("/app/config/ca.pem").is_file()
    {
        std::env::set_var("MIKROTIK_CA_CERT_PATH", "/app/config/ca.pem");
    }

    let mut cfg_file = std::env::var("MIKROTIK_CONFIG_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if cfg_file.is_none() {
        for cand in [
            "/app/config/routers.yaml",
            "/app/config/routers.yml",
            "/app/config/routers.json",
        ] {
            if Path::new(cand).is_file() {
                cfg_file = Some(cand.to_string());
                break;
            }
        }
    }

    if let Some(ref cf) = cfg_file {
        if Path::new(cf).is_file() {
            std::env::set_var("MIKROTIK_CONFIG_PATH", cf);
            eprintln!("[entrypoint] Using multi-router config: {cf}");
            if std::env::var("MIKROTIK_HOST")
                .ok()
                .is_some_and(|h| h.trim() == "auto")
            {
                std::env::remove_var("MIKROTIK_HOST");
            }
        }
    }

    let h1 = std::env::var("MIKROTIK_HOST").unwrap_or_default();
    let h2 = std::env::var("MIKROTIK_HOSTS").unwrap_or_default();
    let combined_hosts = format!("{h1},{h2}").to_ascii_lowercase();
    if combined_hosts.contains("auto") {
        let detected_gw = detect_linux_gateway_ip();
        if let Some(ref gw) = detected_gw {
            eprintln!("[entrypoint] Auto-detected MikroTik gateway host: {gw}");
        }
        if !h1.trim().is_empty() {
            match expand_auto_host_list(&h1, detected_gw.as_deref()) {
                Some(exp) => std::env::set_var("MIKROTIK_HOST", exp),
                None => std::env::remove_var("MIKROTIK_HOST"),
            }
        }
        if !h2.trim().is_empty() {
            match expand_auto_host_list(&h2, detected_gw.as_deref()) {
                Some(exp) => std::env::set_var("MIKROTIK_HOSTS", exp),
                None => std::env::remove_var("MIKROTIK_HOSTS"),
            }
        }
    }

    if std::env::var("MCP_ALLOWED_HOSTS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
        && !allow_no_auth
    {
        let auto_hosts = enumerate_linux_local_ips().join(",");
        if !auto_hosts.is_empty() {
            std::env::set_var("MCP_ALLOWED_HOSTS", &auto_hosts);
            eprintln!("[entrypoint] Defaulting MCP_ALLOWED_HOSTS to: {auto_hosts}");
        }
    }

    Ok(())
}

fn scrub_sensitive_process_env() {
    let keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| {
            k.starts_with("MIKROTIK_")
                || k.starts_with("OTEL_EXPORTER_OTLP_")
                || (k.starts_with("MCP_")
                    && !matches!(
                        k.as_str(),
                        "MCP_DB_PATH"
                            | "MCP_INCIDENTS_DB_PATH"
                            | "MCP_HEALTH_STATE_FILE"
                            | "MCP_CONTAINER_MODE"
                    ))
        })
        .collect();
    for k in keys {
        std::env::remove_var(k);
    }
}

fn print_help() {
    if cfg!(feature = "container") {
        eprintln!(
            "MikroTik RouterOS 7.24+ MCP Gateway v{}\n\n\
             The container loads its configuration from /app/data/gateway.db.\n\
             Use /dashboard to complete setup and manage the gateway.\n\n\
             --healthcheck          Probe the running gateway\n\
             --reset-admin-token    Reset/rotate admin Bearer token in SQLite DB and exit\n\
             --reset-token-code     Write one-time reset-code.txt for /dashboard recovery and exit\n\
             --policy-id <id>       Admin policy ID for --reset-admin-token (default: admin-1)\n\
             --revoke-other-admins  Disable all other admin tokens during reset\n\
             --token-stdin          Read replacement admin Bearer token from stdin\n\
             --db-path <path>       Override SQLite DB path for reset commands\n\
             --version, -v          Show the version\n\
             --help, -h             Show this help",
            server_version()
        );
        return;
    }
    eprintln!(
        "MikroTik RouterOS 7.24+ MCP Gateway (mikrotik-mcp-gateway) v{}

Usage:
  mikrotik-mcp-gateway [options]

Transports:
  --stdio                           Run in stdio mode (default, for Claude Desktop, Cursor, Codex)
  --http                            Run in Streamable HTTP mode (for remote MCP hosts / Docker)

HTTP & Security options:
  --host <ip>                       Bind host (default: 127.0.0.1)
  --port <port>                     Listen port (default: 3000)
  --path <path>                     MCP endpoint path (default: /mcp)
  --read-only                       Enforce read-only mode across all sessions
  --deny-power                      Block reboot/shutdown/reset-configuration commands
  --dashboard-allowed-ips <cidrs>   Comma-separated IP/CIDR allowlist for /dashboard
  --allowed-client-ips <cidrs>      Comma-separated IP/CIDR allowlist for gateway
  --ingest-allowed-ips <cidrs>      Comma-separated IP/CIDR allowlist for /api/ingest/alerts
  --trusted-proxies <cidrs>         Trusted reverse-proxy IP/CIDRs allowed to supply X-Forwarded-For

Router, Storage & Recovery options:
  --config <path>                   Path to routers YAML/JSON configuration file (initial seed if DB empty)
  --db-path <path>                  SQLite gateway state DB path (single source of truth)
  --incidents-db <path>             SQLite incidents DB path
  --audit-log <path>                Path to JSONL MCP audit log
  --snapshot-dir <path>             Directory for local .rsc configuration snapshots
  --reset-admin-token               Reset/rotate admin Bearer token in SQLite DB and exit
  --reset-token-code                Write one-time reset-code.txt for /dashboard recovery and exit
  --policy-id <id>                  Admin policy ID for --reset-admin-token (default: admin-1)
  --revoke-other-admins             Disable all other admin tokens during reset
  --token-stdin                     Read replacement admin Bearer token from stdin
  --healthcheck                     Execute built-in container HTTP healthcheck and exit

Info:
  -h, --help                        Show this help message
  -v, --version                     Show version",
        server_version()
    );
}

fn parse_cli_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let prefix = format!("{flag}=");
    let mut found = None;
    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        if let Some(val) = arg.strip_prefix(&prefix) {
            if val.trim().is_empty() {
                return Err(format!("Flag {flag} requires a non-empty value."));
            }
            found = Some(val.trim().to_string());
        } else if arg == flag {
            let next = args
                .get(idx + 1)
                .ok_or_else(|| format!("Flag {flag} requires a value."))?;
            if next.trim().is_empty() {
                return Err(format!("Flag {flag} requires a non-empty value."));
            }
            found = Some(next.trim().to_string());
            idx += 1;
        }
        idx += 1;
    }
    Ok(found)
}

fn handle_token_reset_cli(args: &[String], default_db_path: &str) -> Option<i32> {
    let reset_direct = args.iter().any(|a| a == "--reset-admin-token");
    let reset_code = args.iter().any(|a| a == "--reset-token-code");
    if !reset_direct && !reset_code {
        return None;
    }
    if reset_direct && reset_code {
        eprintln!("[mikrotik-mcp-gateway] Use either --reset-admin-token or --reset-token-code, not both.");
        return Some(1);
    }
    if args.iter().any(|a| a == "--token" || a.starts_with("--token=") || a == "--admin-token" || a.starts_with("--admin-token=")) {
        eprintln!("[mikrotik-mcp-gateway] Pass custom tokens via stdin with --token-stdin instead of CLI flags.");
        return Some(1);
    }
    let db_path = match parse_cli_flag_value(args, "--db-path") {
        Ok(Some(p)) => p,
        Ok(None) => default_db_path.to_string(),
        Err(e) => {
            eprintln!("[mikrotik-mcp-gateway] {e}");
            return Some(1);
        }
    };
    let db = match GatewayDatabase::open(&db_path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[mikrotik-mcp-gateway] Failed opening gateway DB '{db_path}': {e}");
            return Some(1);
        }
    };

    let code = if reset_code {
        match db.publish_reset_code() {
            Ok(()) => {
                let path_display = db
                    .reset_code_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "reset-code.txt".to_string());
                println!("Reset code written to {path_display}");
                println!("Open /dashboard in your browser and enter this one-time code to set a new admin token.");
                0
            }
            Err(e) => {
                eprintln!("[mikrotik-mcp-gateway] Token reset failed: {e}");
                1
            }
        }
    } else {
        let policy_id = match parse_cli_flag_value(args, "--policy-id") {
            Ok(Some(p)) => p,
            Ok(None) => "admin-1".to_string(),
            Err(e) => {
                db.close();
                eprintln!("[mikrotik-mcp-gateway] {e}");
                return Some(1);
            }
        };
        let revoke_other_admins = args.iter().any(|a| a == "--revoke-other-admins");
        let from_stdin = args.iter().any(|a| a == "--token-stdin");
        let stdin_token = if from_stdin {
            let mut buf = String::new();
            if let Err(e) = std::io::stdin().take(4096).read_to_string(&mut buf) {
                db.close();
                eprintln!("[mikrotik-mcp-gateway] Failed reading token from stdin: {e}");
                return Some(1);
            }
            let t = buf.trim().to_string();
            if t.is_empty() {
                db.close();
                eprintln!("[mikrotik-mcp-gateway] No token provided on stdin.");
                return Some(1);
            }
            Some(t)
        } else {
            None
        };
        match db.cli_reset_admin_token(&policy_id, stdin_token.as_deref(), revoke_other_admins) {
            Ok(res) => {
                println!(
                    "Admin Bearer token reset for policy '{}' (role: {}, db: {}).",
                    res.summary.id, res.summary.role, db_path
                );
                if !from_stdin {
                    println!("New Admin Bearer Token: {}", res.token);
                }
                if res.revoked_other_admins > 0 {
                    println!("Revoked {} other admin token(s).", res.revoked_other_admins);
                }
                println!("Running gateway instances reload the updated token automatically.");
                0
            }
            Err(e) => {
                eprintln!("[mikrotik-mcp-gateway] Token reset failed: {e}");
                1
            }
        }
    };
    db.close();
    Some(code)
}

fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--healthcheck") {
        std::process::exit(run_builtin_healthcheck());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        std::process::exit(0);
    }
    if args.iter().any(|a| a == "--version" || a == "-v") {
        eprintln!("mikrotik-mcp-gateway v{}", server_version());
        std::process::exit(0);
    }

    let db_only_container = cfg!(feature = "container");
    let legacy_container_mode = !db_only_container
        && (args.iter().any(|a| a == "--entrypoint")
            || parse_boolean_env(std::env::var("MCP_CONTAINER_MODE").ok().as_deref(), false));

    if legacy_container_mode {
        if let Err(e) = prepare_container_environment() {
            eprintln!("[entrypoint] ERROR: {e}");
            std::process::exit(1);
        }
    }

    let initial_runtime = match initial_runtime(&args) {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[mikrotik-mcp-gateway] Fatal startup error: {err}");
            std::process::exit(1);
        }
    };
    let db_path = resolve_gateway_db_path(&initial_runtime);

    if args.iter().any(|a| a == "--container-ready") {
        match GatewayDatabase::open(&db_path) {
            Ok(db) => {
                let ok = db.is_bootstrapped();
                db.close();
                std::process::exit(if ok { 0 } else { 1 });
            }
            Err(_) => std::process::exit(1),
        }
    }

    if args.iter().any(|a| a == "--container-port") {
        let port = GatewayDatabase::open(&db_path)
            .ok()
            .and_then(|db| {
                let p = db.get_persisted_settings().and_then(|s| s.http_port);
                db.close();
                p
            })
            .unwrap_or(initial_runtime.http_port);
        println!("{port}");
        return;
    }

    if let Some(exit_code) = handle_token_reset_cli(&args, &db_path) {
        std::process::exit(exit_code);
    }

    let strip_env = legacy_container_mode
        && parse_boolean_env(std::env::var("MCP_STRIP_ENV").ok().as_deref(), false);

    let is_container_run =
        db_only_container || args.iter().any(|a| a == "--container-run") || strip_env;
    if db_only_container && !args.iter().any(|a| a == "--container-import") {
        match fs::remove_file(CONTAINER_HEALTH_STATE_FILE) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!("[mikrotik-mcp-gateway] Fatal startup error: {error}");
                std::process::exit(1);
            }
        }
    }
    let startup_guards = StartupGuards {
        read_only: initial_runtime.read_only_mode,
        deny_power: initial_runtime.deny_power_actions,
    };
    let (db, runtime, registry, bootstrapped_now) =
        match initialize_gateway_from_database(initial_runtime, &db_path, is_container_run) {
            Ok(res) => res,
            Err(err) => {
                eprintln!("[mikrotik-mcp-gateway] Fatal startup error: {err}");
                std::process::exit(1);
            }
        };

    if args.iter().any(|a| a == "--container-import") {
        db.close();
        return;
    }

    // Mutate process environment strictly before spawning Tokio worker threads.
    if strip_env {
        scrub_sensitive_process_env();
    }

    if is_container_run && !db_only_container {
        if let Some(ref tz) = runtime.timezone {
            std::env::set_var("TZ", tz);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .expect("Failed building Tokio runtime");

    if let Err(err) = rt.block_on(async_main(
        db,
        runtime,
        registry,
        bootstrapped_now,
        startup_guards,
    )) {
        eprintln!("[mikrotik-mcp-gateway] Fatal startup error: {err}");
        std::process::exit(1);
    }
}

fn initial_runtime(args: &[String]) -> mikrotik_mcp_gateway::errors::AppResult<GatewayRuntimeConfig> {
    if cfg!(feature = "container") {
        Ok(GatewayRuntimeConfig::for_container(enumerate_linux_local_ips()))
    } else {
        load_gateway_runtime_config(args)
    }
}

async fn async_main(
    db: std::sync::Arc<GatewayDatabase>,
    runtime: GatewayRuntimeConfig,
    registry: std::sync::Arc<mikrotik_mcp_gateway::config::RouterRegistry>,
    bootstrapped_now: bool,
    startup_guards: StartupGuards,
) -> mikrotik_mcp_gateway::errors::AppResult<()> {
    let db_only_container = cfg!(feature = "container");
    let manager = RouterManager::new(
        std::sync::Arc::clone(&registry),
        RouterManagerOptions {
            startup_guards,
            db: Some(std::sync::Arc::clone(&db)),
            incidents_db_path: runtime.incidents_db_path.clone(),
            incidents_db: None,
            audit: McpAuditLoggerConfig {
                audit_log_path: runtime.audit_log_path.clone(),
                router_audit_log: runtime.router_audit_log,
                router_log_markers: runtime.router_log_markers,
            },
            snapshot_dir: runtime.snapshot_dir.clone(),
            watcher: FleetWatcherConfig {
                enabled: runtime.watch_enabled,
                interval_sec: runtime.watch_interval_sec,
                webhook_url: runtime.alert_webhook_url.clone(),
                webhook_secret: runtime.alert_webhook_secret.clone(),
                allow_private_webhooks: runtime.allow_private_webhooks,
                ..Default::default()
            },
            ingest: AlertIngestorOptions::default(),
            auto_ban: IdsAutoBanDefaults {
                enabled: runtime.ids_auto_ban_enabled,
                router_id: runtime.ids_auto_ban_router.clone(),
                timeout: runtime.ids_auto_ban_timeout.clone(),
                crowdsec_only: runtime.ids_auto_ban_crowdsec_only,
                min_severity: runtime.ids_auto_ban_min_severity.clone(),
            },
            otlp: OtlpExporterConfig::normalized(
                runtime.otlp_endpoint.as_deref(),
                runtime.otlp_service_name.as_deref(),
                runtime.otlp_headers.as_deref(),
            )?,
        },
    )?;

    eprintln!(
        "[mikrotik-mcp-gateway] SQLite single source of truth: {} ({})",
        db.db_path,
        if bootstrapped_now {
            "migrated initial config"
        } else {
            "restored state from DB"
        }
    );
    manager.warm_audit_logging();

    if runtime.transport == "stdio" {
        eprintln!(
            "[mikrotik-mcp-gateway] Running in stdio mode ({} router(s) configured)",
            registry.list().len()
        );
        if db_only_container {
            write_health_state(CONTAINER_HEALTH_STATE_FILE, "stdio")?;
        }
        tokio::select! {
            _ = run_stdio_gateway(
                std::sync::Arc::clone(&manager),
                runtime.read_only_mode,
                runtime.deny_power_actions,
            ) => {}
            _ = wait_for_shutdown_signal() => {}
        }
        if db_only_container {
            let _ = fs::remove_file(CONTAINER_HEALTH_STATE_FILE);
        }
        manager.close_all().await;
        return Ok(());
    }

    if runtime.dashboard_enabled && !runtime.allow_insecure_no_auth {
        let db_startup = std::sync::Arc::clone(&db);
        match tokio::task::spawn_blocking(move || db_startup.process_reset_trigger_file()).await {
            Ok(Ok(outcome)) => log_reset_trigger_outcome(outcome, db.reset_code_path().as_deref()),
            Ok(Err(err)) => {
                if let Some(trigger_path) = db.reset_trigger_path() {
                    eprintln!(
                        "[mikrotik-mcp-gateway] Warning: ignored reset trigger {}: {err}",
                        trigger_path.display()
                    );
                }
            }
            Err(_) => {}
        }
    }

    let gateway = start_http_gateway(&runtime, std::sync::Arc::clone(&manager)).await?;
    let actual_port = gateway.local_addr.port();
    let setup_pending = db.is_setup_required(runtime.allow_insecure_no_auth);
    let auth_active = !runtime.allow_insecure_no_auth
        && (setup_pending
            || db.has_any_access_policy()
            || !runtime.bearer_tokens.is_empty()
            || !runtime.operator_tokens.is_empty()
            || !runtime.firewall_tokens.is_empty()
            || !runtime.vpn_tokens.is_empty()
            || !runtime.read_only_tokens.is_empty()
            || !runtime.ingest_tokens.is_empty());
    eprintln!(
        "[mikrotik-mcp-gateway] Streamable HTTP gateway listening on http://{}:{}{} (auth={}, routers={})",
        runtime.http_host,
        actual_port,
        runtime.http_path,
        if auth_active { "bearer" } else { "DISABLED" },
        registry.list().len()
    );
    if setup_pending {
        eprintln!(
            "[mikrotik-mcp-gateway] Initial setup pending: open /dashboard in your browser to configure admin token & routers"
        );
    }

    if runtime.dashboard_enabled && !runtime.allow_insecure_no_auth {
        wait_for_shutdown_and_watch_triggers(
            std::sync::Arc::clone(&db),
            std::sync::Arc::clone(&manager),
        )
        .await;
    } else {
        wait_for_shutdown_signal().await;
    }
    eprintln!("[mikrotik-mcp-gateway] Shutting down...");
    gateway.close().await;
    manager.close_all().await;
    Ok(())
}

fn log_reset_trigger_outcome(outcome: ResetTriggerOutcome, reset_code_path: Option<&Path>) {
    match outcome {
        ResetTriggerOutcome::NoTrigger => {}
        ResetTriggerOutcome::ResetCodeIssued => {
            let path_str = reset_code_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "reset-code.txt".to_string());
            eprintln!(
                "[mikrotik-mcp-gateway] Processed reset-admin-token trigger; open /dashboard and enter the one-time code from {path_str}"
            );
        }
        ResetTriggerOutcome::SetupCodeRefreshed => {
            eprintln!(
                "[mikrotik-mcp-gateway] Processed reset-admin-token trigger while initial setup is pending; refreshed setup-code.txt"
            );
        }
    }
}

async fn wait_for_shutdown_and_watch_triggers(
    db: std::sync::Arc<GatewayDatabase>,
    manager: std::sync::Arc<RouterManager>,
) {
    let Some(trigger_path) = db.reset_trigger_path() else {
        wait_for_shutdown_signal().await;
        return;
    };
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut last_err: Option<String> = None;
    let shutdown = wait_for_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = interval.tick() => {
                if tokio::fs::symlink_metadata(&trigger_path).await.is_ok() {
                    let db_ref = std::sync::Arc::clone(&db);
                    match tokio::task::spawn_blocking(move || db_ref.process_reset_trigger_file()).await {
                        Ok(Ok(outcome)) => {
                            last_err = None;
                            log_reset_trigger_outcome(outcome, db.reset_code_path().as_deref());
                            if outcome != ResetTriggerOutcome::NoTrigger {
                                let mgr = std::sync::Arc::clone(&manager);
                                let _ = tokio::task::spawn_blocking(move || mgr.reload_http_security()).await;
                            }
                        }
                        Ok(Err(err)) => {
                            let msg = err.to_string();
                            if last_err.as_deref() != Some(msg.as_str()) {
                                eprintln!(
                                    "[mikrotik-mcp-gateway] Warning: ignored reset trigger {}: {msg}",
                                    trigger_path.display()
                                );
                                last_err = Some(msg);
                            }
                        }
                        Err(_) => {}
                    }
                } else {
                    last_err = None;
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("sigterm handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(all(test, feature = "container"))]
#[path = "tests/container_config.rs"]
mod tests;
