#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use mikrotik_mcp_gateway::clients::{RouterManager, RouterManagerOptions};
use mikrotik_mcp_gateway::config::{
    initialize_gateway_from_database, load_gateway_runtime_config, parse_boolean_env,
    read_secret_env_or_file, split_env_host_entries, GatewayRuntimeConfig,
};
use mikrotik_mcp_gateway::logging::McpAuditLoggerConfig;
use mikrotik_mcp_gateway::monitoring::{
    AlertIngestorOptions, FleetWatcherConfig, IdsAutoBanDefaults,
};
use mikrotik_mcp_gateway::server::http_gateway::start_http_gateway;
use mikrotik_mcp_gateway::server::stdio_gateway::run_stdio_gateway;
use mikrotik_mcp_gateway::server_version;
use mikrotik_mcp_gateway::storage::GatewayDatabase;
use rand::RngCore;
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
                GatewayDatabase::open(&db_path)
                    .ok()
                    .and_then(|db| {
                        let p = db.get_persisted_settings().and_then(|s| s.http_port);
                        db.close();
                        p
                    })
            })
            .unwrap_or(3000);
        let host = match std::env::var("MCP_HOST").unwrap_or_default().trim() {
            "::1" | "[::1]" => "[::1]",
            _ => "127.0.0.1",
        };
        target_url = Some(format!("http://{host}:{port}/healthz"));
    }

    let Some(url_str) = target_url else {
        return 1;
    };
    let Ok(parsed) = Url::parse(&url_str) else {
        return 1;
    };
    let host = parsed.host_str().unwrap_or("127.0.0.1");
    let port = parsed.port().unwrap_or(3000);
    let path = parsed.path();
    let addr_str = if host.starts_with('[') {
        format!("{host}:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return 1;
    };
    let Some(sock_addr): Option<SocketAddr> = addrs.next() else {
        return 1;
    };
    let timeout = Duration::from_secs(3);
    let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, timeout) else {
        return 1;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return 1;
    }
    let mut resp = [0u8; 256];
    let Ok(n) = stream.read(&mut resp) else {
        return 1;
    };
    let head = String::from_utf8_lossy(&resp[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        1
    }
}

fn detect_linux_gateway_ip() -> Option<String> {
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

fn enumerate_linux_local_ips() -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for def in ["127.0.0.1", "localhost", "[::1]", "*.routingthecloud.com"] {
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

fn is_file_or_dir_writable(p: &Path) -> bool {
    if p.is_dir() {
        let probe = p.join(format!(".wprobe.{}", std::process::id()));
        if fs::write(&probe, b"").is_ok() {
            let _ = fs::remove_file(&probe);
            return true;
        }
        return false;
    }
    fs::OpenOptions::new().write(true).open(p).is_ok()
}

/// Built-in zero-shell container initialization matching `docker/entrypoint.sh`.
fn prepare_container_environment() -> Result<bool, String> {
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
        "MCP_READONLY_TOKENS",
        "MCP_INGEST_TOKEN",
        "MCP_INGEST_TOKENS",
        "MIKROTIK_PASSWORD",
        "MIKROTIK_READ_PASSWORD",
        "MCP_ALERT_WEBHOOK_SECRET",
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

    let token_file = Path::new("/app/data/.bearer_token");
    let had_token_file = token_file.exists();

    let allow_no_auth = parse_boolean_env(
        std::env::var("MCP_ALLOW_INSECURE_NO_AUTH").ok().as_deref(),
        false,
    );
    let bearer_tokens_set = std::env::var("MCP_BEARER_TOKENS")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());

    if !allow_no_auth && !bearer_tokens_set {
        let cur_tok = std::env::var("MCP_BEARER_TOKEN").unwrap_or_default();
        let ro_toks = std::env::var("MCP_READONLY_TOKENS").unwrap_or_default();
        let db_path = std::env::var("MCP_DB_PATH").unwrap_or_else(|_| "/app/data/gateway.db".to_string());
        let db_nonempty = fs::metadata(&db_path).map(|m| m.len() > 0).unwrap_or(false);

        if cur_tok.trim() == "auto"
            || (cur_tok.trim().is_empty() && ro_toks.trim().is_empty() && !db_nonempty)
        {
            let tok_nonempty = fs::metadata(token_file).map(|m| m.len() > 0).unwrap_or(false);
            let resolved_tok = if !tok_nonempty {
                let mut bytes = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut bytes);
                let generated = hex::encode(bytes);
                let _ = fs::write(token_file, generated.as_bytes());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(token_file, fs::Permissions::from_mode(0o600));
                }
                eprintln!("[entrypoint] Generated MCP Bearer token in {}", token_file.display());
                generated
            } else {
                eprintln!("[entrypoint] Loaded MCP Bearer token from {}", token_file.display());
                fs::read_to_string(token_file)
                    .unwrap_or_default()
                    .trim()
                    .to_string()
            };
            if !resolved_tok.is_empty() {
                std::env::set_var("MCP_BEARER_TOKEN", resolved_tok);
            }
        }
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

    if std::env::var("MIKROTIK_PERSIST_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
    {
        let persist = if let Some(ref cf) = cfg_file {
            if is_file_or_dir_writable(Path::new(cf)) {
                cf.clone()
            } else if is_file_or_dir_writable(Path::new("/app/config")) {
                cf.clone()
            } else {
                "/app/data/routers.yaml".to_string()
            }
        } else if is_file_or_dir_writable(Path::new("/app/config")) {
            "/app/config/routers.yaml".to_string()
        } else {
            "/app/data/routers.yaml".to_string()
        };
        std::env::set_var("MIKROTIK_PERSIST_PATH", persist);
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

    Ok(had_token_file)
}

fn scrub_sensitive_process_env() {
    let keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| {
            k.starts_with("MIKROTIK_")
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

Router & Storage options:
  --config <path>                   Path to routers YAML/JSON configuration file (initial seed if DB empty)
  --db-path <path>                  SQLite gateway state DB path (single source of truth)
  --incidents-db <path>             SQLite incidents DB path
  --audit-log <path>                Path to JSONL MCP audit log
  --snapshot-dir <path>             Directory for local .rsc configuration snapshots
  --healthcheck                     Execute built-in container HTTP healthcheck and exit

Info:
  -h, --help                        Show this help message
  -v, --version                     Show version",
        server_version()
    );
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

    let container_mode = args.iter().any(|a| a == "--entrypoint")
        || parse_boolean_env(std::env::var("MCP_CONTAINER_MODE").ok().as_deref(), false);

    let mut had_token_file = true;
    if container_mode {
        match prepare_container_environment() {
            Ok(had) => had_token_file = had,
            Err(e) => {
                eprintln!("[entrypoint] ERROR: {e}");
                std::process::exit(1);
            }
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .expect("Failed building Tokio runtime");

    if let Err(err) = rt.block_on(async_main(args, container_mode, had_token_file)) {
        eprintln!("[mikrotik-mcp-gateway] Fatal startup error: {err}");
        std::process::exit(1);
    }
}

async fn async_main(
    args: Vec<String>,
    container_mode: bool,
    had_token_file: bool,
) -> mikrotik_mcp_gateway::errors::AppResult<()> {
    let initial_runtime = load_gateway_runtime_config(&args)?;
    let db_path = resolve_gateway_db_path(&initial_runtime);

    if args.iter().any(|a| a == "--container-ready") {
        match GatewayDatabase::open(&db_path) {
            Ok(db) => {
                let ok = db.is_bootstrapped();
                db.close();
                if !ok {
                    std::process::exit(1);
                }
                return Ok(());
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
        return Ok(());
    }

    let strip_env = container_mode
        && parse_boolean_env(std::env::var("MCP_STRIP_ENV").ok().as_deref(), false);

    let is_container_run = args.iter().any(|a| a == "--container-run") || strip_env;
    let (db, runtime, registry, bootstrapped_now) =
        initialize_gateway_from_database(initial_runtime, &db_path, is_container_run)?;

    if args.iter().any(|a| a == "--container-import") {
        db.close();
        return Ok(());
    }

    if strip_env {
        if bootstrapped_now && !had_token_file {
            let _ = fs::remove_file("/app/data/.bearer_token");
        }
        scrub_sensitive_process_env();
    }

    if is_container_run {
        if let Some(ref tz) = runtime.timezone {
            std::env::set_var("TZ", tz);
        }
    }

    let manager = RouterManager::new(
        std::sync::Arc::clone(&registry),
        RouterManagerOptions {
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
        tokio::select! {
            _ = run_stdio_gateway(
                std::sync::Arc::clone(&manager),
                runtime.read_only_mode,
                runtime.deny_power_actions,
            ) => {}
            _ = wait_for_shutdown_signal() => {}
        }
        manager.close_all().await;
        return Ok(());
    }

    let gateway = start_http_gateway(&runtime, std::sync::Arc::clone(&manager)).await?;
    let actual_port = gateway.local_addr.port();
    let auth_active = db.has_any_access_policy()
        || !runtime.bearer_tokens.is_empty()
        || !runtime.read_only_tokens.is_empty()
        || !runtime.ingest_tokens.is_empty();
    eprintln!(
        "[mikrotik-mcp-gateway] Streamable HTTP gateway listening on http://{}:{}{} (auth={}, routers={})",
        runtime.http_host,
        actual_port,
        runtime.http_path,
        if auth_active { "bearer" } else { "DISABLED" },
        registry.list().len()
    );

    wait_for_shutdown_signal().await;
    eprintln!("[mikrotik-mcp-gateway] Shutting down...");
    gateway.close().await;
    manager.close_all().await;
    Ok(())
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
