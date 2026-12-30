use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use mikrotik_mcp_gateway::clients::binary_protocol::{
    build_sentence_words, decode_word_length, encode_sentence, encode_word_length,
    BuildSentenceOptions, ReplyType, SentenceStreamParser,
};
use mikrotik_mcp_gateway::clients::rest_client::{build_rest_path, order_router_os_body_keys};
use mikrotik_mcp_gateway::clients::{RequestedProtocol, RouterManager, RouterManagerOptions};
use mikrotik_mcp_gateway::config::{
    ApiConfig, GatewayRuntimeConfig, RestConfig, RouterProfile, RouterRegistry,
    TransportPreference,
};
use mikrotik_mcp_gateway::logging::{is_power_action_invocation, McpAuditLoggerConfig};
use mikrotik_mcp_gateway::monitoring::{
    normalize_ids_auto_ban_min_severity, validate_webhook_url, IdsAutoBanDefaults,
    NormalizedNsmAlert,
};
use mikrotik_mcp_gateway::server::http_gateway::start_http_gateway;
use mikrotik_mcp_gateway::server::ip_filter::{extract_client_ip_details, is_ip_allowed};
use mikrotik_mcp_gateway::server::schema_validator::{prepare_and_validate_tool_args, MANIFEST};
use mikrotik_mcp_gateway::storage::{sha256_hex, GatewayDatabase, PersistedGatewaySettings};
use mikrotik_mcp_gateway::tools::dispatch_tool;
use mikrotik_mcp_gateway::tools::generic_tools::{wrap_script_with_safe_mode, SafeModeWrapOptions};
use mikrotik_mcp_gateway::tools::helpers::{ProgressReporter, ToolExecContext};
use mikrotik_mcp_gateway::tools::ids_remediation_tools::{
    evaluate_ids_guardrails, IdsGuardrailInput,
};
use mikrotik_mcp_gateway::tools::script_validator::estimate_safe_mode_changes;
use reqwest::Client;
use rusqlite::Connection;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mikrotik-mcp-rs-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn file(&self, name: &str) -> String {
        self.path.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone)]
struct RecordedRestCall {
    method: String,
    path: String,
    raw_uri: String,
    raw_body: String,
}

async fn spawn_mock_routeros_server() -> (u16, Arc<Mutex<Vec<RecordedRestCall>>>) {
    let calls: Arc<Mutex<Vec<RecordedRestCall>>> = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&calls);

    let app = Router::new()
        .route(
            "/rest/{*path}",
            any(
                |State(log): State<Arc<Mutex<Vec<RecordedRestCall>>>>,
                 method: Method,
                 uri: Uri,
                 AxumPath(path): AxumPath<String>,
                 body: Bytes| async move {
                    let raw_body = String::from_utf8_lossy(&body).into_owned();
                    let raw_uri = uri.path().to_string();
                    log.lock().unwrap().push(RecordedRestCall {
                        method: method.to_string(),
                        path: path.clone(),
                        raw_uri: raw_uri.clone(),
                        raw_body: raw_body.clone(),
                    });

                    let clean = path.trim_matches('/');
                    if method == Method::PUT && clean == "ip/firewall/filter" {
                        let parsed: Value =
                            serde_json::from_str(&raw_body).unwrap_or_else(|_| Value::Object(Map::new()));
                        let mut out = parsed.as_object().cloned().unwrap_or_default();
                        out.insert(".id".to_string(), Value::String("*99".to_string()));
                        return (StatusCode::CREATED, Json(Value::Object(out))).into_response();
                    }
                    if method == Method::PATCH && raw_uri == "/rest/ip/firewall/address-list/*1A" {
                        let parsed: Value =
                            serde_json::from_str(&raw_body).unwrap_or_else(|_| Value::Object(Map::new()));
                        let mut out = parsed.as_object().cloned().unwrap_or_default();
                        out.insert(".id".to_string(), Value::String("*1A".to_string()));
                        out.insert("list".to_string(), Value::String("Suricata_Drop".to_string()));
                        out.insert("address".to_string(), Value::String("198.51.100.88".to_string()));
                        return (StatusCode::OK, Json(Value::Object(out))).into_response();
                    }
                    if method == Method::DELETE && raw_uri == "/rest/ip/firewall/address-list/*1A" {
                        return (StatusCode::OK, Json(serde_json::json!({}))).into_response();
                    }

                    match clean {
                        "system/resource/print" | "system/resource" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                "version": "7.24 (stable)",
                                "board-name": "CCR2116-Mock",
                                "architecture-name": "arm64",
                                "cpu-load": "4",
                                "free-memory": "268435456",
                                "total-memory": "536870912",
                                "free-hdd-space": "67108864",
                                "total-hdd-space": "134217728",
                                "uptime": "3d12:00:00",
                                "platform": "MikroTik"
                            }])),
                        )
                            .into_response(),
                        "system/identity/print" | "system/identity" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{ "name": "mock-gw-core" }])),
                        )
                            .into_response(),
                        "system/routerboard/print" | "system/routerboard" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                "routerboard": "true",
                                "model": "CCR2116-12G-4S+",
                                "serial-number": "MOCK0001",
                                "current-firmware": "7.24",
                                "upgrade-firmware": "7.24"
                            }])),
                        )
                            .into_response(),
                        "system/clock/print" | "system/clock" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                "time": "12:00:00",
                                "date": "dec/06/2026",
                                "time-zone-name": "UTC"
                            }])),
                        )
                            .into_response(),
                        "system/license/print" | "system/license" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{ "level": "p1", "software-id": "MOCK-SW" }])),
                        )
                            .into_response(),
                        "system/package/update/print" | "system/package/update" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                "channel": "stable",
                                "installed-version": "7.24",
                                "latest-version": "7.24"
                            }])),
                        )
                            .into_response(),
                        "ip/address/print" | "ip/address" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                ".id": "*1",
                                "address": "192.0.2.1/24",
                                "network": "192.0.2.0",
                                "interface": "ether1-wan",
                                "disabled": "false"
                            }])),
                        )
                            .into_response(),
                        "ip/firewall/filter/print" | "ip/firewall/filter" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                ".id": "*1",
                                "chain": "input",
                                "action": "accept",
                                "connection-state": "established,related",
                                "disabled": "false",
                                "comment": "defconf"
                            }])),
                        )
                            .into_response(),
                        "ip/firewall/address-list/print" | "ip/firewall/address-list" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                ".id": "*1A",
                                "list": "Suricata_Drop",
                                "address": "198.51.100.88",
                                "timeout": "1h",
                                "disabled": "false",
                                "comment": "[MCP-IDS] seed"
                            }])),
                        )
                            .into_response(),
                        "user/print" | "user" => (
                            StatusCode::OK,
                            Json(serde_json::json!([{
                                ".id": "*1",
                                "name": "mcp",
                                "group": "full",
                                "password": "super-secret-value"
                            }])),
                        )
                            .into_response(),
                        _ => (StatusCode::OK, Json(serde_json::json!([]))).into_response(),
                    }
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock router");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, calls)
}

#[tokio::test]
async fn test_manifest_and_all_56_tools_dispatched() {
    assert_eq!(MANIFEST.manifest.tools.len(), 56, "Expected exactly 56 MCP tools");
    assert_eq!(MANIFEST.manifest.resources.len(), 6, "Expected 6 static resources");
    assert_eq!(MANIFEST.manifest.templates.len(), 2, "Expected 2 resource templates");
    assert_eq!(MANIFEST.manifest.prompts.len(), 7, "Expected 7 prompts");

    let mut seen = HashSet::new();
    let dir = TempDirGuard::new("dispatch");
    let db = Arc::new(GatewayDatabase::open(&dir.file("gateway.db")).unwrap());
    let registry = Arc::new(
        RouterRegistry::new(vec![], None, None, Map::new(), None, Some(Arc::clone(&db))).unwrap(),
    );
    let manager = RouterManager::new(
        registry,
        RouterManagerOptions {
            db: Some(db),
            audit: McpAuditLoggerConfig {
                audit_log_path: Some(dir.file("audit.jsonl")),
                ..Default::default()
            },
            snapshot_dir: Some(dir.file("snapshots")),
            ..Default::default()
        },
    )
    .unwrap();
    let ctx = ToolExecContext {
        manager,
        access_mode: "admin".to_string(),
        deny_power_actions: false,
        progress: ProgressReporter::disabled(),
    };

    for tool in &MANIFEST.manifest.tools {
        let name = tool["name"].as_str().expect("tool must have string name");
        assert!(seen.insert(name.to_string()), "Duplicate tool name: {name}");
        let res = dispatch_tool(name, &Map::new(), &ctx).await;
        let combined = res
            .content
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !combined.starts_with(&format!("Unknown tool '{name}'")),
            "Tool '{name}' is in manifest but not registered in dispatch_tool!"
        );
    }
    assert_eq!(seen.len(), 56);
    ctx.manager.close_all().await;
}

#[test]
fn test_schema_validator_defaults_and_constraints() {
    let args = prepare_and_validate_tool_args("mikrotik_list_routers", None).expect("empty args ok");
    assert!(args.is_empty() || args.contains_key("response_format"));

    let valid = serde_json::json!({ "table": "filter", "action": "list" });
    let prepared = prepare_and_validate_tool_args("mikrotik_manage_firewall", Some(&valid))
        .expect("valid firewall filter list");
    assert_eq!(prepared.get("action").and_then(Value::as_str), Some("list"));

    let missing_required = serde_json::json!({ "method": "GET" });
    let err = prepare_and_validate_tool_args("mikrotik_rest_request", Some(&missing_required))
        .expect_err("path is required");
    assert!(err.contains("path"), "unexpected err: {err}");

    let bad_enum = serde_json::json!({ "table": "filter", "action": "nuke_everything" });
    assert!(prepare_and_validate_tool_args("mikrotik_manage_firewall", Some(&bad_enum)).is_err());
}

#[test]
fn test_binary_protocol_encode_decode_roundtrip() {
    for &len in &[0usize, 1, 127, 128, 16383, 16384, 2_097_151, 2_097_152, 268_435_455] {
        let encoded = encode_word_length(len);
        let decoded = decode_word_length(&encoded, 0)
            .expect("decode length")
            .expect("complete length");
        assert_eq!(decoded.0, len);
        assert_eq!(decoded.1, encoded.len());
    }

    let req_words = build_sentence_words(&BuildSentenceOptions {
        command: "ip/address/print".to_string(),
        params: None,
        queries: Some(vec!["disabled=no".to_string()]),
        proplist: Some(".id,address".to_string()),
        order_by: None,
        tag: Some("t-42".to_string()),
    });
    assert_eq!(req_words[0], "/ip/address/print");
    assert!(req_words.contains(&"=.proplist=.id,address".to_string()));
    assert!(req_words.contains(&".tag=t-42".to_string()));

    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_sentence(&[
        "!re".to_string(),
        "=address=10.0.0.1/24".to_string(),
        ".tag=t-42".to_string(),
    ]));
    wire.extend_from_slice(&encode_sentence(&[
        "!empty".to_string(),
        ".tag=t-42".to_string(),
    ]));
    wire.extend_from_slice(&encode_sentence(&[
        "!done".to_string(),
        ".tag=t-42".to_string(),
    ]));

    let mut dec = SentenceStreamParser::new();
    let mut sentences = Vec::new();
    for b in &wire {
        sentences.extend(dec.push(&[*b]).expect("byte-by-byte decode"));
    }
    assert_eq!(sentences.len(), 3);
    assert_eq!(sentences[0].reply_type, ReplyType::Re);
    assert_eq!(sentences[0].attributes.get("address").map(String::as_str), Some("10.0.0.1/24"));
    assert_eq!(sentences[0].tag.as_deref(), Some("t-42"));
    assert_eq!(sentences[1].reply_type, ReplyType::Empty);
    assert_eq!(sentences[2].reply_type, ReplyType::Done);
}

#[test]
fn test_rest_key_order_and_path_traversal() {
    let mut body = Map::new();
    body.insert("comment".to_string(), Value::String("first-inserted".to_string()));
    body.insert("in-interface".to_string(), Value::String("ether1".to_string()));
    body.insert("chain".to_string(), Value::String("input".to_string()));
    body.insert("action".to_string(), Value::String("drop".to_string()));
    body.insert("mode".to_string(), Value::String("passive".to_string()));
    body.insert("type".to_string(), Value::String("rule".to_string()));
    body.insert("target".to_string(), Value::String("10.0.0.0/24".to_string()));

    let ordered = order_router_os_body_keys(&Value::Object(body));
    let keys: Vec<&str> = ordered
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(&keys[..5], &["target", "type", "action", "mode", "chain"]);

    assert!(build_rest_path("/rest", "../../etc/passwd").is_err());
    assert!(build_rest_path("/rest", "ip/address?evil=1").is_err());
    assert_eq!(
        build_rest_path("/rest", "/rest/ip/firewall/filter").unwrap(),
        "/rest/ip/firewall/filter"
    );
    assert_eq!(
        build_rest_path("/rest", "ip/firewall/address-list/*3ABC7D").unwrap(),
        "/rest/ip/firewall/address-list/*3ABC7D"
    );
    assert_eq!(
        build_rest_path("/rest", "ip/firewall/address-list/my rule").unwrap(),
        "/rest/ip/firewall/address-list/my%20rule"
    );
}

#[test]
fn test_sqlite_v231_compatibility_and_bearer_auth() {
    let dir = TempDirGuard::new("sqlite");
    let db_path = dir.file("gateway.db");

    // Pre-populate DB with legacy v2.3.1 schema (before 'ingest' role CHECK or gateway.db v2)
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE gateway_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE router_profiles (id TEXT PRIMARY KEY, profile_json TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE access_policies (
               id TEXT PRIMARY KEY,
               label TEXT NOT NULL,
               token_hash TEXT UNIQUE NOT NULL,
               role TEXT NOT NULL CHECK(role IN ('admin', 'readonly')),
               deny_power_actions INTEGER NOT NULL DEFAULT 0,
               enabled INTEGER NOT NULL DEFAULT 1,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
             INSERT INTO schema_meta (key, value) VALUES ('bootstrap_completed', '2026-12-01T00:00:00Z');
             INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('default_router', '\"legacy-edge\"', '2026-12-01T00:00:00Z');",
        )
        .unwrap();

        let profile_json = serde_json::json!({
            "id": "legacy-edge",
            "host": "192.0.2.10",
            "transportPreference": "rest",
            "username": "mcp-write",
            "password": "pw",
            "rest": { "enabled": true, "protocol": "https", "tlsVerify": false, "timeoutMs": 30000 },
            "api": { "enabled": true, "tls": true, "tlsVerify": false, "timeoutMs": 15000 }
        })
        .to_string();
        conn.execute(
            "INSERT INTO router_profiles (id, profile_json, updated_at) VALUES ('legacy-edge', ?1, '2026-12-01T00:00:00Z')",
            [profile_json],
        )
        .unwrap();

        let hash = sha256_hex("legacy-token-123");
        conn.execute(
            "INSERT INTO access_policies (id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at)
             VALUES ('admin-1', 'Legacy Admin', ?1, 'admin', 0, 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            [hash],
        )
        .unwrap();

        let settings = PersistedGatewaySettings::default();
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('settings', ?1, '2026-12-01T00:00:00Z')",
            [serde_json::to_string(&settings).unwrap()],
        )
        .unwrap();
    }

    let db = GatewayDatabase::open(&db_path).unwrap();
    assert!(db.is_bootstrapped());
    assert_eq!(db.get_default_router_id().as_deref(), Some("legacy-edge"));
    assert_eq!(db.get_schema_meta("schema_version").as_deref(), Some("1"));
    let profiles = db.list_router_profiles().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, "legacy-edge");
    assert_eq!(profiles[0].rest.protocol, "https");

    let verified = db.verify_bearer_token("legacy-token-123").expect("token matches");
    assert_eq!(verified.role, "admin");
    assert!(db.verify_bearer_token("wrong-token").is_none());

    // Confirm CHECK constraint migration allows inserting 'ingest' role onto legacy v2.3.1 DB!
    db.upsert_access_policy(
        "ingest-1",
        Some("Suricata Ingest"),
        "ingest",
        Some("ingest-secret"),
        true,
        Some(true),
    )
    .expect("migrated schema accepts ingest role");
    let ing = db.verify_bearer_token("ingest-secret").unwrap();
    assert_eq!(ing.role, "ingest");
}

#[test]
fn test_security_ip_filter_power_actions_and_webhooks() {
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "1.2.3.4, 172.18.0.5".parse().unwrap());

    // Spoofed X-Forwarded-For from untrusted peer must be ignored
    let untrusted = extract_client_ip_details(
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        &headers,
        &["172.18.0.0/16".to_string()],
    );
    assert_eq!(untrusted.ip, "198.51.100.7");
    assert!(!untrusted.from_forwarded_header);

    // Trusted proxy socket honors X-Forwarded-For right-to-left skipping proxy hops
    let trusted = extract_client_ip_details(
        Some(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 2))),
        &headers,
        &["172.18.0.0/16".to_string()],
    );
    assert_eq!(trusted.ip, "1.2.3.4");
    assert!(trusted.from_forwarded_header);

    assert!(is_ip_allowed("10.20.30.40", &["0.0.0.0/0".to_string()], false));
    assert!(is_ip_allowed("2001:db8:abcd::1", &["2001:db8::/32".to_string()], false));
    assert!(!is_ip_allowed("203.0.113.5", &["192.168.1.0/24".to_string()], false));
    assert!(is_ip_allowed("127.0.0.1", &["192.168.1.0/24".to_string()], true));

    let reboot_args = serde_json::json!({ "command": "/system/reboot" })
        .as_object()
        .cloned()
        .unwrap();
    assert!(is_power_action_invocation("mikrotik_api_command", Some(&reboot_args)));

    let fleet_reset = serde_json::json!({ "script": ":delay 1s\n/system/reset-configuration no-defaults=yes" })
        .as_object()
        .cloned()
        .unwrap();
    assert!(is_power_action_invocation("mikrotik_fleet_execute", Some(&fleet_reset)));

    let read_args = serde_json::json!({ "command": "/system/resource/print" })
        .as_object()
        .cloned()
        .unwrap();
    assert!(!is_power_action_invocation("mikrotik_api_command", Some(&read_args)));

    assert!(validate_webhook_url(Some("http://169.254.169.254/latest/meta-data"), Some(false)).is_err());
    assert!(validate_webhook_url(Some("http://127.0.0.1:9000/hook"), Some(false)).is_err());
    assert!(validate_webhook_url(Some("http://127.0.0.1:9000/hook"), Some(true)).is_ok());

    let wrapped = wrap_script_with_safe_mode(
        "/ip/firewall/filter/add chain=input action=accept",
        &SafeModeWrapOptions {
            verify_after: true,
            verify_ping: Some("192.0.2.1".to_string()),
            defer_release: false,
        },
    )
    .unwrap();
    assert!(wrapped.contains("/safe-mode/take on-error=unroll"));
    assert!(wrapped.contains("/safe-mode/release"));
    assert!(wrapped.contains("/ping address=\"192.0.2.1\""));

    let est = estimate_safe_mode_changes("/ip/firewall/filter/add\n/ip/address/set\n");
    assert_eq!(est.estimated_changes, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_http_gateway_e2e_with_mock_router() {
    let (mock_port, rest_calls) = spawn_mock_routeros_server().await;
    let dir = TempDirGuard::new("http-e2e");

    let profile = RouterProfile {
        id: "mock-gw".to_string(),
        host: "127.0.0.1".to_string(),
        description: Some("Mock CHR Router".to_string()),
        tags: vec!["core".to_string(), "lab".to_string()],
        transport_preference: TransportPreference::Rest,
        username: "mcp-write".to_string(),
        password: "secret-write-password".to_string(),
        read_username: Some("mcp-read".to_string()),
        read_password: Some("secret-read-password".to_string()),
        rest: RestConfig {
            enabled: true,
            protocol: "http".to_string(),
            port: Some(mock_port),
            base_path: "/rest".to_string(),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 10_000,
        },
        api: ApiConfig::default(),
    };

    let admin_token = "adm_parity_token_123456";
    let readonly_token = "ro_parity_token_123456";
    let ingest_token = "ing_parity_token_123456";

    let db = Arc::new(GatewayDatabase::open(&dir.file("gateway.db")).unwrap());
    let registry = Arc::new(
        RouterRegistry::new(
            vec![profile],
            Some("mock-gw".to_string()),
            None,
            Map::new(),
            Some(dir.file("routers.yaml")),
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );

    let runtime = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        bearer_tokens: vec![admin_token.to_string()],
        read_only_tokens: vec![readonly_token.to_string()],
        ingest_tokens: vec![ingest_token.to_string()],
        dashboard_enabled: true,
        db_path: Some(dir.file("gateway.db")),
        incidents_db_path: Some(dir.file("incidents.db")),
        audit_log_path: Some(dir.file("audit.jsonl")),
        snapshot_dir: Some(dir.file("snapshots")),
        ..Default::default()
    };

    let manager = RouterManager::new(
        Arc::clone(&registry),
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            incidents_db_path: runtime.incidents_db_path.clone(),
            audit: McpAuditLoggerConfig {
                audit_log_path: runtime.audit_log_path.clone(),
                ..Default::default()
            },
            snapshot_dir: runtime.snapshot_dir.clone(),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Test IDS guardrails fail-closed against live mock router before HTTP test
    let guardrail_res = evaluate_ids_guardrails(
        &manager,
        IdsGuardrailInput {
            router_id: "mock-gw".to_string(),
            action: "ban_ip".to_string(),
            target_ip: "192.0.2.1".to_string(), // mock router's own IP!
            protocol: RequestedProtocol::Rest,
            proto_hint: None,
            flow_established: true,
            crowdsec_verified: true,
            allow_stateless_udp: false,
        },
    )
    .await
    .unwrap();
    assert!(!guardrail_res.allowed, "IDS must block banning router's own IP");

    let gw = start_http_gateway(&runtime, Arc::clone(&manager))
        .await
        .expect("start_http_gateway");
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().build().unwrap();

    // 2. Healthz endpoint (no auth required)
    let hz = http.get(format!("{base_url}/healthz")).send().await.unwrap();
    assert_eq!(hz.status(), StatusCode::OK);
    let hz_json: Value = hz.json().await.unwrap();
    assert_eq!(hz_json["status"], "ok");
    assert_eq!(hz_json["routersConfigured"], 1);

    // 3. Reject missing Bearer auth (401) & Host rebinding (403)
    let unauth = http
        .post(format!("{base_url}/mcp"))
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let rebind = http
        .post(format!("{base_url}/mcp"))
        .header("Host", "evil.attacker.example")
        .bearer_auth(admin_token)
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rebind.status(), StatusCode::FORBIDDEN);

    // 4. Full stateful Streamable HTTP MCP session (admin token)
    let init_resp = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(admin_token)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "e2e-rust-client", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .expect("mcp-session-id header")
        .to_str()
        .unwrap()
        .to_string();
    let init_body: Value = parse_mcp_json_or_sse(&init_resp.text().await.unwrap());
    assert_eq!(init_body["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));

    // notifications/initialized -> 202
    let notif = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(admin_token)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status(), StatusCode::ACCEPTED);

    // tools/list -> 56 tools
    let tools_res = mcp_rpc(&http, &base_url, admin_token, &sid, 2, "tools/list", serde_json::json!({})).await;
    assert_eq!(tools_res["result"]["tools"].as_array().unwrap().len(), 56);

    // resources/list -> 6 static + 2 dynamic for 'mock-gw' = 8
    let res_list = mcp_rpc(&http, &base_url, admin_token, &sid, 3, "resources/list", serde_json::json!({})).await;
    assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 8);

    // resources/read -> router health & routers list
    let r_routers = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        4,
        "resources/read",
        serde_json::json!({ "uri": "mikrotik://routers" }),
    )
    .await;
    assert!(r_routers["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("mock-gw"));

    // prompts/get
    let p_get = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        5,
        "prompts/get",
        serde_json::json!({ "name": "audit-fleet-security" }),
    )
    .await;
    assert!(!p_get["result"]["messages"].as_array().unwrap().is_empty());

    // tools/call: mikrotik_system_info against live mock router
    let overview_call = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        6,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_system_info",
            "arguments": { "router": "mock-gw", "response_format": "json" }
        }),
    )
    .await;
    assert_ne!(overview_call["result"]["isError"], Value::Bool(true), "{overview_call}");
    let ov_text = overview_call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ov_text.contains("CCR2116-Mock"), "unexpected overview: {ov_text}");

    // tools/call: mikrotik_manage_firewall add -> verifies REST PUT & discriminator key order
    let fw_add = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        7,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_manage_firewall",
            "arguments": {
                "router": "mock-gw",
                "table": "filter",
                "action": "add",
                "params": {
                    "comment": "parity-test",
                    "chain": "input",
                    "action": "drop"
                }
            }
        }),
    )
    .await;
    assert_ne!(fw_add["result"]["isError"], Value::Bool(true), "{fw_add}");
    {
        let recorded = rest_calls.lock().unwrap();
        let put_call = recorded
            .iter()
            .find(|c| c.method == "PUT" && c.path == "ip/firewall/filter")
            .expect("PUT /rest/ip/firewall/filter must have been invoked");
        let idx_action = put_call.raw_body.find("\"action\"").unwrap();
        let idx_chain = put_call.raw_body.find("\"chain\"").unwrap();
        let idx_comment = put_call.raw_body.find("\"comment\"").unwrap();
        assert!(
            idx_action < idx_chain && idx_chain < idx_comment,
            "REST discriminator key order broken: {}",
            put_call.raw_body
        );
    }

    // 5. Readonly token RBAC + Secret Redaction check
    let ro_init = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(readonly_token)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "ro", "version": "1" } }
        }))
        .send()
        .await
        .unwrap();
    let ro_sid = ro_init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let ro_mut = mcp_rpc(
        &http,
        &base_url,
        readonly_token,
        &ro_sid,
        11,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_manage_firewall",
            "arguments": { "router": "mock-gw", "table": "filter", "action": "add", "params": { "chain": "input", "action": "drop" } }
        }),
    )
    .await;
    assert_eq!(ro_mut["result"]["isError"], Value::Bool(true), "readonly token must block mutations: {ro_mut}");

    let ro_read_user = mcp_rpc(
        &http,
        &base_url,
        readonly_token,
        &ro_sid,
        12,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_rest_request",
            "arguments": { "router": "mock-gw", "method": "GET", "path": "user", "response_format": "json" }
        }),
    )
    .await;
    let user_txt = ro_read_user["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!user_txt.contains("super-secret-value"), "readonly secret not redacted: {user_txt}");
    assert!(user_txt.contains("[REDACTED]"), "expected [REDACTED] in readonly user output: {user_txt}");

    // 6. Suricata alert ingest endpoint (/api/ingest/alerts)
    let ingest_resp = http
        .post(format!("{base_url}/api/ingest/alerts?router=mock-gw"))
        .bearer_auth(ingest_token)
        .json(&serde_json::json!({
            "event_type": "alert",
            "src_ip": "198.51.100.77",
            "dest_ip": "192.0.2.1",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN Nmap Scripting Engine User-Agent",
                "signature_id": 2009582,
                "category": "Web Application Attack",
                "severity": 1
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::ACCEPTED);
    let ing_json: Value = ingest_resp.json().await.unwrap();
    assert_eq!(ing_json["ok"], Value::Bool(true));
    assert_eq!(ing_json["accepted"], Value::Number(1.into()));

    // 7. Web Dashboard HTML + Protected API
    let dash_html = http.get(format!("{base_url}/dashboard")).send().await.unwrap();
    assert_eq!(dash_html.status(), StatusCode::OK);
    let html_body = dash_html.text().await.unwrap();
    assert!(html_body.contains("MikroTik MCP Gateway"), "dashboard HTML missing brand");

    let dash_api_unauth = http
        .get(format!("{base_url}/api/dashboard/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(dash_api_unauth.status(), StatusCode::UNAUTHORIZED);

    let dash_api_ok = http
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dash_api_ok.status(), StatusCode::OK);
    let overview_json: Value = dash_api_ok.json().await.unwrap();
    assert_eq!(overview_json["routers"].as_array().unwrap().len(), 1);
    assert_eq!(overview_json["routers"][0]["id"], "mock-gw");

    // 8. Built-in --healthcheck CLI check against this live running gateway!
    let exe_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/release/mikrotik-mcp-gateway");
    if !cfg!(feature = "container") && exe_bin.exists() {
        let port_str = gw.local_addr.port().to_string();
        let state_missing = dir.file("nonexistent.health");
        let tmp_isolated = dir.path.to_string_lossy().into_owned();
        let bin_clone = exe_bin.clone();
        let hc_out = tokio::task::spawn_blocking(move || {
            Command::new(&bin_clone)
                .arg("--healthcheck")
                .env("MCP_TRANSPORT", "http")
                .env("MCP_HOST", "127.0.0.1")
                .env("MCP_PORT", port_str)
                .env("TMPDIR", tmp_isolated)
                .env("MCP_HEALTH_STATE_FILE", state_missing)
                .output()
                .expect("run --healthcheck")
        })
        .await
        .expect("join spawn_blocking");
        assert!(
            hc_out.status.success(),
            "--healthcheck failed against live server: stderr={}",
            String::from_utf8_lossy(&hc_out.stderr)
        );
    }

    // 9. DELETE /mcp closes session cleanly
    let del_resp = http
        .delete(format!("{base_url}/mcp"))
        .bearer_auth(admin_token)
        .header("mcp-session-id", &sid)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    let after_del = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(admin_token)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 99, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_del.status(), StatusCode::NOT_FOUND);

    gw.close().await;
    manager.close_all().await;
}

fn parse_mcp_json_or_sse(body: &str) -> Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).expect("valid JSON MCP response");
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let d = data.trim();
            if !d.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(d) {
                    return v;
                }
            }
        }
    }
    panic!("Unexpected MCP response format: {body}");
}

async fn mcp_rpc(
    http: &Client,
    base_url: &str,
    token: &str,
    sid: &str,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let resp = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(token)
        .header("mcp-session-id", sid)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "MCP method {method} HTTP failure");
    let text = resp.text().await.unwrap();
    parse_mcp_json_or_sse(&text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_first_run_setup_and_settings_panel() {
    let (mock_port, rest_calls) = spawn_mock_routeros_server().await;
    let dir = TempDirGuard::new("setup-ui");
    let db_path = dir.file("gateway.db");

    // Verify 3.0.0 unconfigured .bearer_token DB detection for seamless 3.0.1 wizard
    {
        let upgrade_dir = TempDirGuard::new("setup-upgrade");
        let up_db_path = upgrade_dir.file("gateway.db");
        fs::write(upgrade_dir.file(".bearer_token"), "abcdef1234567890abcdef1234567890abcdef1234567890").unwrap();
        let up_db = GatewayDatabase::open(&up_db_path).unwrap();
        let up_rt = GatewayRuntimeConfig {
            transport: "http".to_string(),
            bearer_tokens: vec!["abcdef1234567890abcdef1234567890abcdef1234567890".to_string()],
            db_path: Some(up_db_path.clone()),
            ..Default::default()
        };
        let _ = up_db
            .bootstrap_and_load(&up_rt, false, || Ok((vec![], None)))
            .unwrap();
        assert!(
            up_db.is_setup_required(false),
            "Existing unconfigured DB with 0 routers + .bearer_token must trigger first-run wizard"
        );
        fs::write(upgrade_dir.file(".bearer_token"), "unrelated-legacy-token-value").unwrap();
        assert!(
            !up_db.is_setup_required(false),
            "A legacy token file must match the existing admin policy"
        );
    }

    let base_rt = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        dashboard_enabled: true,
        db_path: Some(db_path.clone()),
        incidents_db_path: Some(dir.file("incidents.db")),
        audit_log_path: Some(dir.file("audit.jsonl")),
        snapshot_dir: Some(dir.file("snapshots")),
        ..Default::default()
    };
    let start_gateway = || async {
        let db = Arc::new(GatewayDatabase::open(&db_path).unwrap());
        let (runtime, profiles, default_id, _) = db
            .bootstrap_and_load(&base_rt, false, || Ok((vec![], None)))
            .unwrap();
        let registry = Arc::new(
            RouterRegistry::new(
                profiles,
                default_id,
                None,
                Map::new(),
                None,
                Some(Arc::clone(&db)),
            )
            .unwrap(),
        );
        let manager = RouterManager::new(
            registry,
            RouterManagerOptions {
                db: Some(Arc::clone(&db)),
                incidents_db_path: runtime.incidents_db_path.clone(),
                audit: McpAuditLoggerConfig {
                    audit_log_path: runtime.audit_log_path.clone(),
                    ..Default::default()
                },
                snapshot_dir: runtime.snapshot_dir.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        let gateway = start_http_gateway(&runtime, Arc::clone(&manager)).await.unwrap();
        (db, manager, gateway)
    };

    let (db, manager, gw) = start_gateway().await;
    assert!(db.list_router_profiles().unwrap().is_empty());
    assert!(db.is_setup_required(false));
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().build().unwrap();

    // 1. /mcp remains strictly locked (401) during initial setup
    let locked_mcp = http
        .post(format!("{base_url}/mcp"))
        .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked_mcp.status(), StatusCode::UNAUTHORIZED);

    // 2. setup/status reports setupRequired: true
    let setup_code_path = dir.file("setup-code.txt");
    let setup_code = fs::read_to_string(&setup_code_path).unwrap();
    let setup_code = setup_code.trim();
    assert_eq!(setup_code.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&setup_code_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(db.verify_setup_code(setup_code));
    let st_resp = http
        .get(format!("{base_url}/api/dashboard/setup/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_text = st_resp.text().await.unwrap();
    let st_json: Value = serde_json::from_str(&st_text).unwrap();
    assert_eq!(st_json["setupRequired"], Value::Bool(true));
    assert_eq!(st_json["version"], env!("CARGO_PKG_VERSION"));
    assert!(!st_text.contains(setup_code));
    assert!(st_json.get("detectedGatewayIp").is_none());

    let setup_ro = "setup_ro_token_987654321";
    let setup_url = format!("{base_url}/api/dashboard/setup");
    let test_url = format!("{setup_url}/test");
    let mut payload = serde_json::json!({
        "readonlyToken": setup_ro,
        "allowedHosts": "127.0.0.1,localhost",
        "router": {
            "id": "first-gw",
            "host": "127.0.0.1",
            "username": "mcp",
            "password": "pw-initial-secret",
            "transportPreference": "rest",
            "restProtocol": "http",
            "restPort": mock_port,
            "tlsVerify": false
        }
    });

    // Both endpoints require the operator's code before contacting the router.
    for url in [&test_url, &setup_url] {
        let response = http.post(url).json(&payload).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    payload["setupCode"] = "incorrect-code-0123456789abcdef".into();
    for url in [&test_url, &setup_url] {
        let response = http.post(url).json(&payload).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert!(rest_calls.lock().unwrap().is_empty());

    let original_settings = serde_json::to_value(db.get_persisted_settings()).unwrap();
    payload["setupCode"] = setup_code.into();
    let test_response = http.post(&test_url).json(&payload).send().await.unwrap();
    assert_eq!(test_response.status(), StatusCode::OK);
    let test_json: Value = test_response.json().await.unwrap();
    assert_eq!(test_json["ok"], Value::Bool(true));
    assert_eq!(test_json["router"]["id"], "first-gw");
    assert_eq!(test_json["protocol"], "rest");
    assert!(test_json["version"].as_str().unwrap().starts_with("7.24"));
    assert!(!test_json.to_string().contains("pw-initial-secret"));
    {
        let calls = rest_calls.lock().unwrap();
        assert!(!calls.is_empty());
        assert!(calls.iter().all(|call| {
            call.method == "GET" || (call.method == "POST" && call.path.ends_with("/print"))
        }));
    }
    assert!(db.is_setup_required(false));
    assert!(db.verify_setup_code(setup_code));
    assert!(db.list_router_profiles().unwrap().is_empty());
    assert!(db.list_access_policies().unwrap().is_empty());
    assert_eq!(serde_json::to_value(db.get_persisted_settings()).unwrap(), original_settings);

    let mut duplicate_token_payload = payload.clone();
    duplicate_token_payload["adminToken"] = setup_ro.into();
    let duplicate_token = http
        .post(&setup_url)
        .json(&duplicate_token_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate_token.status(), StatusCode::BAD_REQUEST);
    assert!(db.verify_setup_code(setup_code));
    assert!(db.list_router_profiles().unwrap().is_empty());
    assert!(db.list_access_policies().unwrap().is_empty());

    let setup_resp = http
        .post(&setup_url)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_json: Value = setup_resp.json().await.unwrap();
    assert_eq!(setup_json["ok"], Value::Bool(true));
    assert_eq!(setup_json["routerId"], "first-gw");
    let setup_admin = setup_json["adminToken"].as_str().unwrap();
    assert!(setup_admin.len() >= 32);
    assert_ne!(setup_admin, setup_code);
    assert!(!db.verify_setup_code(setup_code));
    assert!(!std::path::Path::new(&setup_code_path).exists());

    for url in [&test_url, &setup_url] {
        let response = http.post(url).json(&payload).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    // 5. Readonly token cannot read policies or modify routers/settings (403)
    let ro_policies = http
        .get(format!("{base_url}/api/dashboard/policies"))
        .bearer_auth(setup_ro)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_policies.status(), StatusCode::FORBIDDEN);

    let ro_routers = http
        .get(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth(setup_ro)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_routers.status(), StatusCode::OK);
    let ro_routers_txt = ro_routers.text().await.unwrap();
    assert!(!ro_routers_txt.contains("pw-initial-secret"), "plaintext password leaked!");

    // 6. Admin token: test router connection, preserve password on edit, live-reload allowedHosts
    let test_conn = http
        .post(format!("{base_url}/api/dashboard/routers/first-gw/test"))
        .bearer_auth(setup_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(test_conn.status(), StatusCode::OK);
    let tc_json: Value = test_conn.json().await.unwrap();
    assert_eq!(tc_json["ok"], Value::Bool(true));
    assert_eq!(tc_json["identity"], "mock-gw-core");

    // Live-reload allowedHosts without container restart
    let bad_host_before = http
        .get(format!("{base_url}/healthz"))
        .header("Host", "reloaded-host.local")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host_before.status(), StatusCode::FORBIDDEN);

    let save_set = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth(setup_admin)
        .json(&serde_json::json!({
            "allowedHosts": "127.0.0.1,localhost,reloaded-host.local"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_set.status(), StatusCode::OK);

    let good_host_after = http
        .get(format!("{base_url}/healthz"))
        .header("Host", "reloaded-host.local")
        .send()
        .await
        .unwrap();
    assert_eq!(good_host_after.status(), StatusCode::OK);

    // Prevent disabling last admin token
    let disable_last_admin = http
        .post(format!("{base_url}/api/dashboard/policies/admin-1/toggle"))
        .bearer_auth(setup_admin)
        .json(&serde_json::json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(disable_last_admin.status(), StatusCode::BAD_REQUEST);

    gw.close().await;
    manager.close_all().await;

    let (reopened_db, restarted_manager, restarted_gateway) = start_gateway().await;
    let restarted_url = format!("http://127.0.0.1:{}", restarted_gateway.local_addr.port());
    assert!(!reopened_db.is_setup_required(false));
    assert!(!reopened_db.verify_setup_code(setup_code));
    assert!(!std::path::Path::new(&setup_code_path).exists());
    assert_eq!(reopened_db.get_default_router_id().as_deref(), Some("first-gw"));
    let replay = http
        .post(format!("{restarted_url}/api/dashboard/setup"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    let restarted_routers = http
        .get(format!("{restarted_url}/api/dashboard/routers"))
        .bearer_auth(setup_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(restarted_routers.status(), StatusCode::OK);
    let restarted_routers: Value = restarted_routers.json().await.unwrap();
    assert_eq!(restarted_routers["routers"][0]["id"], "first-gw");

    restarted_gateway.close().await;
    restarted_manager.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ids_settings_alias_severity_and_rest_id_patch() {
    let (mock_port, rest_calls) = spawn_mock_routeros_server().await;
    let dir = TempDirGuard::new("ids-rest-id");

    let profile = RouterProfile {
        id: "mock-gw".to_string(),
        host: "127.0.0.1".to_string(),
        description: Some("Mock IDS Router".to_string()),
        tags: vec!["edge".to_string()],
        transport_preference: TransportPreference::Rest,
        username: "mcp-write".to_string(),
        password: "secret-write-password".to_string(),
        read_username: Some("mcp-read".to_string()),
        read_password: Some("secret-read-password".to_string()),
        rest: RestConfig {
            enabled: true,
            protocol: "http".to_string(),
            port: Some(mock_port),
            base_path: "/rest".to_string(),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 10_000,
        },
        api: ApiConfig::default(),
    };

    let admin_token = "adm_ids_test_token_123";
    let db = Arc::new(GatewayDatabase::open(&dir.file("gateway.db")).unwrap());
    let registry = Arc::new(
        RouterRegistry::new(
            vec![profile],
            Some("mock-gw".to_string()),
            None,
            Map::new(),
            Some(dir.file("routers.yaml")),
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );

    let runtime = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        bearer_tokens: vec![admin_token.to_string()],
        dashboard_enabled: true,
        db_path: Some(dir.file("gateway.db")),
        incidents_db_path: Some(dir.file("incidents.db")),
        audit_log_path: Some(dir.file("audit.jsonl")),
        snapshot_dir: Some(dir.file("snapshots")),
        ..Default::default()
    };

    let manager = RouterManager::new(
        Arc::clone(&registry),
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            incidents_db_path: runtime.incidents_db_path.clone(),
            audit: McpAuditLoggerConfig {
                audit_log_path: runtime.audit_log_path.clone(),
                ..Default::default()
            },
            snapshot_dir: runtime.snapshot_dir.clone(),
            auto_ban: IdsAutoBanDefaults {
                enabled: Some(true),
                router_id: Some("mock-gw".to_string()),
                timeout: Some("1d".to_string()),
                crowdsec_only: Some(true),
                min_severity: Some("high".to_string()),
            },
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Severity normalization ("high" -> "critical", "medium" -> "warning")
    assert_eq!(normalize_ids_auto_ban_min_severity("high"), "critical");
    assert_eq!(normalize_ids_auto_ban_min_severity("medium"), "warning");
    assert_eq!(manager.ids_auto_remediator.resolve_config().min_severity, "critical");

    let mut med_patch = Map::new();
    med_patch.insert("idsAutoBanMinSeverity".to_string(), Value::String("medium".to_string()));
    db.update_persisted_settings_json(&med_patch).unwrap();
    assert_eq!(manager.ids_auto_remediator.resolve_config().min_severity, "warning");

    // 2. GatewayDatabase accepts capital-S "idsAutoBanCrowdSecOnly" even when lowercase-s key is already persisted
    let mut cs_init = Map::new();
    cs_init.insert("idsAutoBanCrowdsecOnly".to_string(), Value::Bool(true));
    db.update_persisted_settings_json(&cs_init).unwrap();
    assert!(manager.ids_auto_remediator.resolve_config().crowd_sec_only);

    let mut cs_alias = Map::new();
    cs_alias.insert("idsAutoBanCrowdSecOnly".to_string(), Value::Bool(false));
    db.update_persisted_settings_json(&cs_alias).unwrap();
    assert!(!manager.ids_auto_remediator.resolve_config().crowd_sec_only);
    assert_eq!(
        db.get_persisted_settings().unwrap().ids_auto_ban_crowdsec_only,
        Some(false)
    );

    // 3. IdsAutoRemediator updates existing *1A entry over REST with literal `*` (never %2A or %252A)
    let alert = NormalizedNsmAlert {
        source: "suricata".to_string(),
        router: "mock-gw".to_string(),
        sensor_id: "sensor-1".to_string(),
        sid: Some(2009582),
        scenario: Some("ET SCAN Nmap".to_string()),
        flow_id: Some("9001".to_string()),
        src_ip: Some("198.51.100.88".to_string()),
        dst_ip: Some("192.0.2.1".to_string()),
        dst_port: Some(443),
        proto: Some("TCP".to_string()),
        ja4: None,
        direction: Some("inbound".to_string()),
        severity: "warning".to_string(),
        title: "Suricata warning alert".to_string(),
        details: "test auto-ban REST PATCH".to_string(),
        suggested_action: true,
        flow_established: false,
        crowdsec_verified: false,
    };
    assert!(manager.ids_auto_remediator.enqueue(&alert, "inc-test-patch"));

    let attempts = manager.ids_auto_remediator.flush_pending().await;
    assert_eq!(attempts.len(), 1, "expected 1 auto-ban attempt: {attempts:?}");
    assert_eq!(attempts[0].action, "banned", "expected auto-ban to succeed: {attempts:?}");
    {
        let calls = rest_calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.method == "PATCH"),
            "expected IdsAutoRemediator to send PATCH request"
        );
    }

    {
        let calls = rest_calls.lock().unwrap();
        let patch_call = calls.iter().find(|c| c.method == "PATCH").unwrap();
        assert_eq!(
            patch_call.raw_uri, "/rest/ip/firewall/address-list/*1A",
            "wire REST URI must keep literal '*' without %2A/%252A: {}",
            patch_call.raw_uri
        );
    }

    // 4. Dashboard HTML/API settings + MCP DELETE unban also keep literal '*'
    let gw = start_http_gateway(&runtime, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().build().unwrap();

    let html = http.get(format!("{base_url}/dashboard")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("sIdsAutoBanCrowdsecOnly"));
    assert!(html.contains("<option value=\"warning\">warning</option>"));

    let post_set = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth(admin_token)
        .json(&serde_json::json!({
            "idsAutoBanCrowdSecOnly": false,
            "idsAutoBanMinSeverity": "medium"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_set.status(), StatusCode::OK);
    let post_json: Value = post_set.json().await.unwrap();
    assert_eq!(post_json["ok"], Value::Bool(true));

    let get_set = http
        .get(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth(admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(get_set.status(), StatusCode::OK);
    let set_json: Value = get_set.json().await.unwrap();
    assert_eq!(set_json["settings"]["idsAutoBanCrowdsecOnly"], Value::Bool(false));
    assert_eq!(set_json["settings"]["idsAutoBanMinSeverity"], Value::String("warning".to_string()));

    let init_resp = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth(admin_token)
        .header("Accept", "application/json, text/event-stream")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
        }))
        .send()
        .await
        .unwrap();
    let sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();

    let policy_call = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        2,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_manage_gateway_policy",
            "arguments": {
                "action": "update_settings",
                "settings": { "idsAutoBanCrowdSecOnly": true }
            }
        }),
    )
    .await;
    assert_ne!(policy_call["result"]["isError"], Value::Bool(true), "{policy_call}");
    assert_eq!(
        db.get_persisted_settings().unwrap().ids_auto_ban_crowdsec_only,
        Some(true)
    );

    let unban_call = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        3,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_ids_remediate",
            "arguments": {
                "router": "mock-gw",
                "action": "unban",
                "target_ip": "198.51.100.88",
                "protocol": "rest",
                "reason": "test cleanup"
            }
        }),
    )
    .await;
    assert_ne!(unban_call["result"]["isError"], Value::Bool(true), "{unban_call}");
    {
        let calls = rest_calls.lock().unwrap();
        let del_call = calls.iter().find(|c| c.method == "DELETE").expect("DELETE must run");
        assert_eq!(
            del_call.raw_uri, "/rest/ip/firewall/address-list/*1A",
            "DELETE wire URI must keep literal '*': {}",
            del_call.raw_uri
        );
    }

    // 5. MCP update_settings reloads live GatewayHttpState security immediately
    let ro_enable = mcp_rpc(
        &http,
        &base_url,
        admin_token,
        &sid,
        4,
        "tools/call",
        serde_json::json!({
            "name": "mikrotik_manage_gateway_policy",
            "arguments": {
                "action": "update_settings",
                "settings": { "readOnlyMode": true }
            }
        }),
    )
    .await;
    assert_ne!(ro_enable["result"]["isError"], Value::Bool(true), "{ro_enable}");
    let blocked_sweep = http
        .post(format!("{base_url}/api/dashboard/incidents/sweep"))
        .bearer_auth(admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        blocked_sweep.status(),
        StatusCode::FORBIDDEN,
        "Live HTTP gateway must enforce readOnlyMode immediately after MCP update_settings"
    );

    gw.close().await;
    manager.close_all().await;
}

#[tokio::test]
async fn test_binary_client_close_drains_inflight_commands() {
    use mikrotik_mcp_gateway::clients::binary_client::{ApiCommandOptions, RouterOsBinaryClient};
    use mikrotik_mcp_gateway::clients::binary_protocol::{encode_sentence, SentenceStreamParser};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cmd_seen_tx, cmd_seen_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut parser = SentenceStreamParser::new();
        let mut buf = [0u8; 4096];
        let mut notified = false;
        let mut cmd_seen_tx = Some(cmd_seen_tx);
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let sentences = parser.push(&buf[..n]).unwrap();
            for s in sentences {
                if s.words.first().map(String::as_str) == Some("/login") {
                    let _ = socket.write_all(&encode_sentence(&["!done".to_string()])).await;
                } else if s.words.first().map(String::as_str) == Some("/system/resource/print")
                    && !notified
                {
                    notified = true;
                    if let Some(tx) = cmd_seen_tx.take() {
                        let _ = tx.send(());
                    }
                    // Intentionally hold open without replying to simulate a half-open/stalled peer
                }
            }
        }
    });

    let profile = RouterProfile {
        id: "bin-close-test".to_string(),
        host: "127.0.0.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Api,
        username: "admin".to_string(),
        password: String::new(),
        read_username: None,
        read_password: None,
        rest: RestConfig {
            enabled: false,
            ..Default::default()
        },
        api: ApiConfig {
            enabled: true,
            tls: false,
            port: Some(port),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 10_000,
        },
    };

    let client = Arc::new(RouterOsBinaryClient::new(profile));
    let client_exec = Arc::clone(&client);
    let exec_handle = tokio::spawn(async move {
        client_exec
            .execute(ApiCommandOptions {
                command: "/system/resource/print".to_string(),
                timeout_ms: Some(10_000),
                ..Default::default()
            })
            .await
    });

    cmd_seen_rx.await.unwrap();
    client.close().await;

    let res = tokio::time::timeout(std::time::Duration::from_secs(2), exec_handle)
        .await
        .expect("execute() must return immediately after close() instead of waiting for 10s timeout")
        .unwrap();
    let err = res.expect_err("execute() must fail when client is closed");
    assert!(
        err.to_string().contains("closed"),
        "unexpected error message: {err}"
    );

    server_task.abort();
}

#[path = "security_audit_tests.rs"]
mod security_audit_tests;
#[path = "audit_fixes.rs"]
mod audit_fixes;
#[path = "enterprise_features.rs"]
mod enterprise_features;
