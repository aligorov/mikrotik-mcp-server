use super::*;

#[tokio::test]
async fn test_phase1_crash_auth_rbac_and_power_guards() {
    use mikrotik_mcp_gateway::logging::{classify_tool_execution, is_power_action_invocation};
    use mikrotik_mcp_gateway::server::ip_filter::{
        is_loopback_ip, parse_ip, strip_ipv4_mapped_prefix,
    };
    use mikrotik_mcp_gateway::server::mcp_handler::{execute_audited_tool_call, McpSessionContext};
    use mikrotik_mcp_gateway::snapshots::{ConfigSnapshotStore, SaveSnapshotInput};

    // H2: UTF-8 non-ASCII strings must never panic in strip_ipv4_mapped_prefix / parse_ip,
    // and hex-form IPv4-mapped IPv6 addresses parse cleanly as IPv4.
    assert_eq!(strip_ipv4_mapped_prefix("€€€€"), "€€€€");
    assert_eq!(parse_ip("€€€"), None);
    assert_eq!(parse_ip("::ffff:7f00:0001").map(|p| p.version), Some(4));
    assert!(is_loopback_ip("::ffff:7f00:0001"));

    // H1: read_snapshot_chunk must saturate instead of wrapping/panicking on huge max_bytes.
    let dir = std::env::temp_dir().join(format!("mcp-phase1-guards-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let snap_dir = dir.join("snapshots");
    let store = Arc::new(ConfigSnapshotStore::new(
        Some(snap_dir.to_string_lossy().as_ref()),
        Some(10),
    ));
    let saved = store
        .save_snapshot(SaveSnapshotInput {
            router_id: "r1".to_string(),
            rsc: "/system identity set name=secret-router\n".to_string(),
            label: Some("sens".to_string()),
            menu_path: None,
            show_sensitive: true,
            router_version: None,
            board_name: None,
            retention: Some(10),
            truncated: false,
            incomplete: false,
            menu_errors: Vec::new(),
        })
        .unwrap();
    let chunk = store
        .read_snapshot_chunk("r1", &saved.id, 1, usize::MAX)
        .unwrap();
    assert_eq!(chunk.offset, 1);
    assert_eq!(chunk.bytes_read, chunk.total_bytes - 1);

    // H4: fleet flags on snapshot read/diff must not mask router_id as "fleet".
    let mut snap_args = Map::new();
    snap_args.insert("action".to_string(), Value::String("read".to_string()));
    snap_args.insert("all_routers".to_string(), Value::Bool(true));
    snap_args.insert("router".to_string(), Value::String("r1".to_string()));
    let snap_cls = classify_tool_execution("mikrotik_config_snapshots", Some(&snap_args));
    assert!(!snap_cls.multi_router);
    assert_eq!(snap_cls.router_id.as_deref(), Some("r1"));

    // Setup DB + RouterManager for H3/H4/H5 MCP dispatch checks.
    let db = Arc::new(GatewayDatabase::open(&dir.join("gateway.db").to_string_lossy()).unwrap());
    let rt = GatewayRuntimeConfig {
        http_port: 0,
        allow_insecure_no_auth: false,
        alert_webhook_secret: Some("super-secret-webhook-key".to_string()),
        alert_webhook_url: Some("https://hooks.example.test/services/T123/B456/secret".to_string()),
        snapshot_dir: Some(snap_dir.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let profile = RouterProfile {
        id: "r1".to_string(),
        host: "192.0.2.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig::default(),
        api: ApiConfig::default(),
    };
    db.bootstrap_and_load(&rt, true, || {
        Ok((vec![profile.clone()], Some("r1".to_string())))
    })
    .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(
            vec![profile],
            Some("r1".to_string()),
            None,
            Map::new(),
            None,
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );
    let mut settings = mikrotik_mcp_gateway::storage::PersistedGatewaySettings::from_runtime(&rt);
    settings.root_ca_pem =
        Some("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n".to_string());
    db.save_persisted_settings(&settings).unwrap();
    db.upsert_access_policy(
        "adm",
        None,
        "admin",
        Some("adm_tok_123456"),
        false,
        Some(true),
    )
    .unwrap();

    let manager = Arc::new(
        RouterManager::new(
            Arc::clone(&reg),
            RouterManagerOptions {
                db: Some(Arc::clone(&db)),
                snapshot_dir: Some(snap_dir.to_string_lossy().into_owned()),
                ..Default::default()
            },
        )
        .unwrap(),
    );

    let ro_session = McpSessionContext {
        access_mode: "readonly".to_string(),
        deny_power_actions: true,
        notify_tx: None,
        ..Default::default()
    };
    let adm_session = McpSessionContext {
        access_mode: "admin".to_string(),
        deny_power_actions: true,
        notify_tx: None,
        ..Default::default()
    };

    // H4: readonly cannot read sensitive snapshot even with all_routers=true.
    let read_args = serde_json::json!({
        "action": "read",
        "router": "r1",
        "snapshot_id": saved.id,
        "all_routers": true
    });
    let res = execute_audited_tool_call(
        &manager,
        &ro_session,
        "mikrotik_config_snapshots",
        Some(&read_args),
        None,
    )
    .await;
    assert_eq!(
        res.is_error,
        Some(true),
        "expected sensitive snapshot read denied: {res:?}"
    );

    // H5: readonly mikrotik_manage_gateway_policy(action='get') must not expose secrets or raw webhook URL/CA PEM.
    let get_args = serde_json::json!({"action": "get", "response_format": "json"});
    let res = execute_audited_tool_call(
        &manager,
        &ro_session,
        "mikrotik_manage_gateway_policy",
        Some(&get_args),
        None,
    )
    .await;
    let body = res.content[0].text.clone();
    assert!(
        !body.contains("super-secret-webhook-key"),
        "webhook secret leaked: {body}"
    );
    assert!(
        !body.contains("T123/B456/secret"),
        "webhook URL path leaked: {body}"
    );
    assert!(
        !body.contains("BEGIN CERTIFICATE"),
        "rootCaPem leaked: {body}"
    );
    assert!(
        !body.contains("gateway.db"),
        "db_path leaked to readonly: {body}"
    );
    assert!(
        body.contains("alertWebhookSecretConfigured"),
        "expected configured flag: {body}"
    );

    // H3: update_settings must reject allowInsecureNoAuth and manifest must omit it.
    let upd_args = serde_json::json!({
        "action": "update_settings",
        "settings": {"allowInsecureNoAuth": true}
    });
    let res = execute_audited_tool_call(
        &manager,
        &adm_session,
        "mikrotik_manage_gateway_policy",
        Some(&upd_args),
        None,
    )
    .await;
    assert_eq!(
        res.is_error,
        Some(true),
        "allowInsecureNoAuth update must be rejected"
    );
    let manifest = include_str!("../assets/mcp_manifest.json");
    assert!(
        !manifest.contains("allowInsecureNoAuth"),
        "manifest must not expose allowInsecureNoAuth"
    );

    // H8: power action guards cover backup/load, package update install, script/run, import, reset-conf, write_file.
    for (tool, json) in [
        (
            "mikrotik_rest_request",
            serde_json::json!({"method": "POST", "path": "system/backup/load"}),
        ),
        (
            "mikrotik_rest_request",
            serde_json::json!({"method": "POST", "path": "/rest/system/package/update/install"}),
        ),
        (
            "mikrotik_rest_request",
            serde_json::json!({"method": "POST", "path": "system/script/run"}),
        ),
        (
            "mikrotik_api_command",
            serde_json::json!({"command": "/import"}),
        ),
        (
            "mikrotik_execute_script",
            serde_json::json!({"script": "/system reset-conf no-defaults=yes"}),
        ),
        (
            "mikrotik_manage_files_and_backups",
            serde_json::json!({"action": "write_file", "contents": "/system reboot"}),
        ),
    ] {
        let map = json.as_object().unwrap();
        assert!(
            is_power_action_invocation(tool, Some(map)),
            "expected power-action block for {tool} {json}"
        );
    }

    // H6: validate_script with import_dry_run=true fails closed in readonly session.
    let val_args = serde_json::json!({
        "router": "r1",
        "script": ":put ok",
        "format": "rsc",
        "import_dry_run": true
    });
    let res = execute_audited_tool_call(
        &manager,
        &ro_session,
        "mikrotik_validate_script",
        Some(&val_args),
        None,
    )
    .await;
    assert_eq!(
        res.is_error,
        Some(true),
        "expected import_dry_run denied in readonly mode"
    );

    // H3 (reload): DB allow_insecure_no_auth=true must not disable auth when gateway started with auth enabled.
    let mut insecure_s = db.get_persisted_settings().unwrap();
    insecure_s.allow_insecure_no_auth = true;
    db.save_persisted_settings(&insecure_s).unwrap();
    let gw = start_http_gateway(&rt, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().no_proxy().build().unwrap();
    let unauth = http
        .post(format!("{base_url}/mcp"))
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    gw.close().await;
    manager.close_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_phase2_ssrf_tls_defaults_and_content_type() {
    use mikrotik_mcp_gateway::clients::rest_client::build_rest_path;
    use mikrotik_mcp_gateway::monitoring::validate_webhook_url;

    // SSRF & base_path validation
    assert!(validate_webhook_url(Some("http://[::ffff:169.254.169.254]/latest"), None).is_err());
    assert!(validate_webhook_url(Some("http://10.0.0.5/hook"), Some(false)).is_err());
    assert!(build_rest_path("/rest?inject=1", "system/resource").is_err());

    let dir = std::env::temp_dir().join(format!("mcp-phase2-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(GatewayDatabase::open(&dir.join("gateway.db").to_string_lossy()).unwrap());
    let rt = GatewayRuntimeConfig {
        http_port: 0,
        allow_insecure_no_auth: false,
        ..Default::default()
    };
    db.bootstrap_and_load(&rt, true, || Ok((Vec::new(), None)))
        .unwrap();
    db.upsert_access_policy(
        "adm",
        None,
        "admin",
        Some("adm_p2_token_12345"),
        false,
        Some(true),
    )
    .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(Vec::new(), None, None, Map::new(), None, Some(Arc::clone(&db)))
            .unwrap(),
    );
    let manager = Arc::new(
        RouterManager::new(
            Arc::clone(&reg),
            RouterManagerOptions {
                db: Some(Arc::clone(&db)),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let gw = start_http_gateway(&rt, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().no_proxy().build().unwrap();

    // New router created via dashboard without tlsVerify defaults to tlsVerify=true.
    let create = http
        .post(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth("adm_p2_token_12345")
        .json(&serde_json::json!({
            "id": "r-new",
            "host": "192.0.2.10",
            "username": "admin",
            "password": "secret-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);
    let created = reg.resolve(Some("r-new")).unwrap();
    assert!(created.rest.tls_verify);
    assert!(created.api.tls_verify);

    // Changing host without re-supplying password is rejected.
    let exfil = http
        .post(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth("adm_p2_token_12345")
        .json(&serde_json::json!({
            "id": "r-new",
            "host": "192.0.2.99",
            "username": "admin"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exfil.status(), StatusCode::BAD_REQUEST);

    // Setting caCertPath via dashboard is rejected.
    let ca_path_try = http
        .post(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth("adm_p2_token_12345")
        .json(&serde_json::json!({
            "id": "r-ca",
            "host": "192.0.2.11",
            "username": "admin",
            "caCertPath": "/etc/passwd"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ca_path_try.status(), StatusCode::BAD_REQUEST);

    // Authenticated POST /mcp with non-JSON Content-Type returns 415.
    let bad_ct = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm_p2_token_12345")
        .header("Content-Type", "text/plain")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    gw.close().await;
    manager.close_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_phase3_limits_transactional_policies_and_headers() {
    use mikrotik_mcp_gateway::clients::binary_protocol::{decode_word_length, SentenceStreamParser};
    use mikrotik_mcp_gateway::server::mcp_handler::is_initialize_request_payload;

    // Non-canonical word length rejected
    assert!(decode_word_length(&[0x80, 0x00], 0).is_err());

    // SentenceStreamParser caps word count at 4096
    let mut parser = SentenceStreamParser::new();
    let mut flood = Vec::new();
    for _ in 0..4097 {
        flood.extend_from_slice(&[0x01, b'a']);
    }
    flood.push(0x00);
    assert!(parser.push(&flood).is_err());

    // initialize notification without id does not allocate a session
    assert!(!is_initialize_request_payload(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": "initialize"
    })));
    assert!(is_initialize_request_payload(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize"
    })));

    // DB transactional last-admin invariant + strict dashboard validation + CSP without 'unsafe-inline' script-src
    let dir = std::env::temp_dir().join(format!("mcp-phase3-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(GatewayDatabase::open(&dir.join("gateway.db").to_string_lossy()).unwrap());
    let rt = GatewayRuntimeConfig {
        http_port: 0,
        allow_insecure_no_auth: false,
        ..Default::default()
    };
    db.bootstrap_and_load(&rt, true, || Ok((Vec::new(), None)))
        .unwrap();
    db.upsert_access_policy_checked(
        "adm1",
        None,
        "admin",
        Some("adm1_phase3_token_12345"),
        false,
        Some(true),
    )
    .unwrap();
    // Last active admin cannot be disabled, downgraded, or deleted
    assert!(db.set_access_policy_enabled("adm1", false).is_err());
    assert!(db
        .upsert_access_policy_checked("adm1", None, "readonly", None, false, Some(true))
        .is_err());
    assert!(db.delete_access_policy("adm1").is_err());

    let reg = Arc::new(
        RouterRegistry::new(Vec::new(), None, None, Map::new(), None, Some(Arc::clone(&db)))
            .unwrap(),
    );
    let manager = Arc::new(
        RouterManager::new(
            Arc::clone(&reg),
            RouterManagerOptions {
                db: Some(Arc::clone(&db)),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let gw = start_http_gateway(&rt, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().no_proxy().build().unwrap();

    // Global security headers + hashed script-src CSP on /dashboard
    let dash = http.get(format!("{base_url}/dashboard")).send().await.unwrap();
    assert_eq!(dash.status(), StatusCode::OK);
    let csp = dash
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'sha256-"), "CSP must hash inline script: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP missing frame-ancestors: {csp}");
    assert_eq!(
        dash.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        dash.headers().get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );

    // Wrong JSON type for allowedClientIps must return 400 (never wipe to [])
    let bad_list = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth("adm1_phase3_token_12345")
        .json(&serde_json::json!({ "allowedClientIps": 123 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_list.status(), StatusCode::BAD_REQUEST);

    // Initialize a stateful session, then verify oversized JSON-RPC batch (>32) returns -32600 error
    let init_resp = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm1_phase3_token_12345")
        .header("Accept", "application/json")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "audit-test", "version": "1.0"}
            }
        }))
        .send()
        .await
        .unwrap();
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let big_batch: Vec<Value> = (0..40)
        .map(|i| serde_json::json!({"jsonrpc": "2.0", "id": i, "method": "tools/list"}))
        .collect();
    let batch_resp: Value = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm1_phase3_token_12345")
        .header("Accept", "application/json")
        .header("mcp-session-id", &sid)
        .json(&big_batch)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch_resp["error"]["code"], Value::from(-32600));

    gw.close().await;
    manager.close_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_openspec_group1_gateway_security_controls() {
    use mikrotik_mcp_gateway::server::http_gateway::{
        start_http_gateway_with_timeouts, HttpTimeoutConfig,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let dir = std::env::temp_dir().join(format!("mtk-os-g1-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("gateway.db");
    let db = Arc::new(GatewayDatabase::open(db_path.to_str().unwrap()).unwrap());
    let mut router = RouterProfile {
        id: "r1".to_string(),
        host: "192.0.2.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig::default(),
        api: ApiConfig::default(),
    };
    router.rest.ca_cert_path = Some("/tmp/fake-ca.pem".to_string());
    let rt = GatewayRuntimeConfig {
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        dashboard_enabled: true,
        allow_insecure_no_auth: false,
        ..Default::default()
    };
    db.bootstrap_and_load(&rt, true, || Ok((vec![router.clone()], Some("r1".into()))))
        .unwrap();
    db.upsert_access_policy_checked(
        "adm1",
        Some("Admin"),
        "admin",
        Some("adm1_os_g1_token_123456"),
        false,
        Some(true),
    )
    .unwrap();
    db.upsert_access_policy_checked(
        "ro1",
        Some("RO"),
        "readonly",
        Some("ro1_os_g1_token_1234567"),
        true,
        Some(true),
    )
    .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(vec![router], Some("r1".into()), None, Map::new(), None, Some(Arc::clone(&db)))
            .unwrap(),
    );
    let manager = RouterManager::new(
        Arc::clone(&reg),
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            ..Default::default()
        },
    )
    .unwrap();
    let gw = start_http_gateway_with_timeouts(
        &rt,
        Arc::clone(&manager),
        HttpTimeoutConfig {
            header_read_timeout: Duration::from_millis(200),
            request_timeout: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    let base_url = format!("http://127.0.0.1:{}", gw.local_addr.port());
    let http = Client::builder().no_proxy().build().unwrap();

    // 1.1: Invalid MCP update_settings patches rejected without partial SQLite writes
    assert!(manager
        .apply_settings_patch(
            serde_json::json!({
                "watchIntervalSec": 5,
                "allowedClientIps": ["not-a-cidr"],
            })
            .as_object()
            .unwrap(),
            false
        )
        .is_err());
    assert!(manager
        .apply_settings_patch(
            serde_json::json!({ "idsAutoBanMinSeverity": "panic" })
                .as_object()
                .unwrap(),
            false
        )
        .is_err());
    assert!(manager
        .apply_settings_patch(
            serde_json::json!({ "allowedOrigins": ["ftp://evil.example"] })
                .as_object()
                .unwrap(),
            false
        )
        .is_err());
    assert_eq!(db.get_persisted_settings().unwrap().watch_interval_sec, 60);

    // 1.2a: Slow header read dropped by header_read_timeout while healthy /healthz still works
    let mut slow = TcpStream::connect(gw.local_addr).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
        .await
        .expect("header timeout must close stalled socket")
        .unwrap_or(0);
    assert_eq!(n, 0);
    let ok_hz = http.get(format!("{base_url}/healthz")).send().await.unwrap();
    assert_eq!(ok_hz.status(), StatusCode::OK);

    // 1.2a2: Healthy SSE stream opens cleanly and is not killed by non-streaming request timeout
    let sse_init = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm1_os_g1_token_123456")
        .header("Accept", "application/json")
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 100, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sse", "version": "1"}}
        }))
        .send()
        .await
        .unwrap();
    let sse_sid = sse_init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let sse_resp = http
        .get(format!("{base_url}/mcp"))
        .bearer_auth("adm1_os_g1_token_123456")
        .header("Accept", "text/event-stream")
        .header("mcp-session-id", &sse_sid)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/event-stream")));
    drop(sse_resp);

    // 1.3a: Router metadata redacted for mikrotik:read, visible for mikrotik:admin
    let ro_routers: Value = http
        .get(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth("ro1_os_g1_token_1234567")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ro_routers["detectedGatewayIp"].is_null());
    assert!(ro_routers["routers"][0]["username"].is_null());
    assert!(ro_routers["routers"][0]["rest"]["caCertPath"].is_null());
    let adm_routers: Value = http
        .get(format!("{base_url}/api/dashboard/routers"))
        .bearer_auth("adm1_os_g1_token_123456")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(adm_routers["routers"][0]["username"], "admin");

    // 1.3b: readOnlyMode blocks dashboard admin mutations except {"readOnlyMode": false}
    let set_ro = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth("adm1_os_g1_token_123456")
        .json(&serde_json::json!({ "readOnlyMode": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_ro.status(), StatusCode::OK);
    let blocked_def = http
        .post(format!("{base_url}/api/dashboard/routers/r1/default"))
        .bearer_auth("adm1_os_g1_token_123456")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_def.status(), StatusCode::FORBIDDEN);
    let blocked_mixed = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth("adm1_os_g1_token_123456")
        .json(&serde_json::json!({ "readOnlyMode": false, "watchIntervalSec": 120 }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_mixed.status(), StatusCode::FORBIDDEN);
    let unlock = http
        .post(format!("{base_url}/api/dashboard/settings"))
        .bearer_auth("adm1_os_g1_token_123456")
        .json(&serde_json::json!({ "readOnlyMode": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);

    // 1.4: Audit records emitted for router default, policy toggle/delete, and resources/read
    assert_eq!(
        http.post(format!("{base_url}/api/dashboard/routers/r1/default"))
            .bearer_auth("adm1_os_g1_token_123456")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base_url}/api/dashboard/policies/ro1/toggle"))
            .bearer_auth("adm1_os_g1_token_123456")
            .json(&serde_json::json!({ "enabled": false }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.delete(format!("{base_url}/api/dashboard/policies/ro1"))
            .bearer_auth("adm1_os_g1_token_123456")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let init_resp = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm1_os_g1_token_123456")
        .header("Accept", "application/json")
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
        }))
        .send()
        .await
        .unwrap();
    let sid = init_resp.headers().get("mcp-session-id").unwrap().to_str().unwrap().to_string();
    let _ = http
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm1_os_g1_token_123456")
        .header("Accept", "application/json")
        .header("mcp-session-id", &sid)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "mikrotik://routers"}}))
        .send()
        .await
        .unwrap();
    let audit_actions: Vec<String> = manager
        .audit_logger
        .query(None, false, None, None, false)
        .into_iter()
        .map(|e| e.action)
        .collect();
    for expected in ["router:set_default", "policy:disable", "policy:delete", "resources:read"] {
        assert!(audit_actions.iter().any(|a| a == expected), "missing audit action {expected}: {audit_actions:?}");
    }

    // 1.2b: Setup endpoint rate limit returns 429 after threshold
    let mut got_429_setup = false;
    for _ in 0..20 {
        let r = http
            .get(format!("{base_url}/api/dashboard/setup/status"))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429_setup = true;
            break;
        }
    }
    assert!(got_429_setup, "expected 429 on excessive /api/dashboard/setup/status calls");

    // 1.2c: Repeated invalid Bearer tokens trigger 429 while /healthz stays 200
    let mut got_429_auth = false;
    for _ in 0..25 {
        let r = http
            .post(format!("{base_url}/mcp"))
            .bearer_auth("invalid_token_value")
            .header("Accept", "application/json")
            .json(&serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429_auth = true;
            break;
        }
    }
    assert!(got_429_auth, "expected 429 on repeated invalid Bearer tokens");
    assert_eq!(
        http.get(format!("{base_url}/healthz")).send().await.unwrap().status(),
        StatusCode::OK
    );

    gw.close().await;
    manager.close_all().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn test_openspec_group2_async_storage_resilience() {
    use mikrotik_mcp_gateway::logging::{McpAuditEntry, McpAuditLogger, McpAuditLoggerConfig};
    use mikrotik_mcp_gateway::monitoring::{
        FleetWatcher, FleetWatcherConfig, RecordIncidentInput,
    };
    use mikrotik_mcp_gateway::storage::IncidentsDatabase;
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!("mtk-os-g2-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&base).unwrap();
    // Set pre-existing parent dir to 0o755 and verify opening DB inside it does NOT chmod it to 0o700.
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 2.1a: Pre-existing dir keeps 0o755; newly created subdir gets 0o700; DB file gets 0o600.
    let direct_db_path = base.join("direct.db");
    let direct_db = GatewayDatabase::open(direct_db_path.to_str().unwrap()).unwrap();
    assert_eq!(
        std::fs::metadata(&base).unwrap().permissions().mode() & 0o777,
        0o755,
        "pre-existing parent directory must not be chmodded"
    );
    assert_eq!(
        std::fs::metadata(&direct_db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    direct_db.close();

    let nested_dir = base.join("nested-new");
    let nested_db_path = nested_dir.join("gateway.db");
    let nested_db = GatewayDatabase::open(nested_db_path.to_str().unwrap()).unwrap();
    assert_eq!(
        std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&nested_db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 2.2: Corrupted gateway_settings JSON fails bootstrap_and_load closed (non-container mode too).
    let rt = GatewayRuntimeConfig::default();
    nested_db
        .bootstrap_and_load(&rt, false, || Ok((Vec::new(), None)))
        .unwrap();
    {
        let conn = rusqlite::Connection::open(&nested_db_path).unwrap();
        conn.execute(
            "UPDATE gateway_settings SET value_json = '{broken json' WHERE key = 'runtime_settings'",
            [],
        )
        .unwrap();
    }
    assert!(
        nested_db
            .bootstrap_and_load(&rt, false, || Ok((Vec::new(), None)))
            .is_err(),
        "corrupted persisted settings JSON must fail closed"
    );
    nested_db.close();

    // 2.1b: Symlink audit log path must be refused without writing to target.
    let victim = base.join("victim.txt");
    std::fs::write(&victim, "untouched").unwrap();
    let sym_log = base.join("audit-symlink.jsonl");
    std::os::unix::fs::symlink(&victim, &sym_log).unwrap();
    let sym_logger = McpAuditLogger::new(McpAuditLoggerConfig {
        audit_log_path: Some(sym_log.to_string_lossy().into_owned()),
        ..Default::default()
    });
    sym_logger.record(McpAuditEntry {
        ts: "2026-12-19T00:00:00Z".to_string(),
        router: Some("r1".to_string()),
        protocol: Some("rest".to_string()),
        tool: "test_tool".to_string(),
        action: "test".to_string(),
        target: None,
        mutating: false,
        status: "ok".to_string(),
        duration_ms: 0,
        args: None,
        error: None,
    }).await;
    sym_logger.flush().await;
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
    assert_eq!(sym_logger.writer_status()["pendingRetries"], 1);
    std::fs::remove_file(&sym_log).unwrap();
    sym_logger.flush().await;
    assert_eq!(sym_logger.writer_status()["pendingRetries"], 0);
    assert_eq!(std::fs::read_to_string(&sym_log).unwrap().lines().count(), 1);

    // 2.3a: Tail-based audit read returns latest entries from >2.5 MiB log file.
    let big_log = base.join("big-audit.jsonl");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&big_log).unwrap();
        let pad = "x".repeat(512);
        for i in 0..5200 {
            writeln!(
                f,
                "{{\"ts\":\"2026-12-19T00:00:00Z\",\"tool\":\"t\",\"action\":\"a{i}\",\"mutating\":false,\"status\":\"ok\",\"durationMs\":0,\"error\":\"{pad}\"}}"
            )
            .unwrap();
        }
    }
    let big_logger = McpAuditLogger::new(McpAuditLoggerConfig {
        audit_log_path: Some(big_log.to_string_lossy().into_owned()),
        ..Default::default()
    });
    let tailed = big_logger.query(None, false, None, None, true);
    assert!(!tailed.is_empty());
    assert_eq!(tailed[0].action, "a5199");

    // 2.3b: Batched incident persistence flushes all deferred cards atomically.
    let inc_path = base.join("incidents.db");
    let idb = Arc::new(IncidentsDatabase::open(inc_path.to_str().unwrap(), 100).unwrap());
    let watcher = FleetWatcher::new(FleetWatcherConfig::default(), Some(Arc::clone(&idb)), None).unwrap();
    for i in 0..5 {
        watcher.record_incident(RecordIncidentInput {
            dedup_key: format!("nsm:r1:s1:sid:{i}"),
            router: "r1".to_string(),
            severity: "warning".to_string(),
            category: "security".to_string(),
            title: format!("Alert {i}"),
            details: "d".to_string(),
            source: Some("suricata".to_string()),
            sensor_id: Some("s1".to_string()),
            sid: Some(i),
            flow_id: None,
            src_ip: Some("203.0.113.10".to_string()),
            dst_ip: None,
            dst_port: None,
            proto: None,
            ja4: None,
            direction: None,
            remediation_state: None,
            ban_list: None,
            ban_expires_at: None,
            defer_persist: true,
        });
    }
    assert_eq!(idb.load_all(100).len(), 0);
    watcher.flush_persisted_incidents();
    assert_eq!(idb.load_all(100).len(), 5);
    idb.close();

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_openspec_group3_ids_defense_hardening() {
    use mikrotik_mcp_gateway::monitoring::{
        normalize_alert_payload, AlertIngestor, AlertIngestorOptions, FleetWatcher,
        FleetWatcherConfig, IdsAutoBanDefaults, RecordIncidentInput,
    };

    let router = RouterProfile {
        id: "r1".to_string(),
        host: "192.0.2.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig::default(),
        api: ApiConfig::default(),
    };
    let reg = Arc::new(
        RouterRegistry::new(vec![router], Some("r1".into()), None, Map::new(), None, None).unwrap(),
    );

    // 3.2a: CrowdSec JSON shape alone must NOT set crowdsec_verified=true, and scenario is sanitized.
    let unverified = normalize_alert_payload(
        &serde_json::json!({
            "scenario": "crowdsec/udp-scan\r\n\"injected\"",
            "source": { "ip": "203.0.113.55" },
            "decisions": [{ "type": "ban" }],
            "meta": [{ "key": "proto", "value": "udp" }]
        }),
        &reg,
        Some("r1"),
        100,
    )
    .unwrap();
    assert!(!unverified[0].crowdsec_verified);
    assert_eq!(unverified[0].proto.as_deref(), Some("UDP"));
    let sc = unverified[0].scenario.as_deref().unwrap();
    assert!(!sc.contains('\r') && !sc.contains('\n') && !sc.contains('"'));

    let verified = normalize_alert_payload(
        &serde_json::json!({
            "scenario": "crowdsec/udp-scan",
            "source": { "ip": "203.0.113.56" },
            "decisions": [{ "type": "ban" }],
            "crowdsec_verified": true,
            "meta": [{ "key": "proto", "value": "udp" }]
        }),
        &reg,
        Some("r1"),
        100,
    )
    .unwrap();
    assert!(verified[0].crowdsec_verified);

    // 3.1a: Isolated NSM flood eviction keeps open critical watcher incidents intact.
    let watcher = FleetWatcher::new(
        FleetWatcherConfig {
            max_incidents: Some(5),
            ..Default::default()
        },
        None,
        None,
    )
    .unwrap();
    watcher.record_incident(RecordIncidentInput {
        dedup_key: "r1:health:disk".to_string(),
        router: "r1".to_string(),
        severity: "critical".to_string(),
        category: "health".to_string(),
        title: "Watcher disk critical".to_string(),
        details: "low space".to_string(),
        source: Some("watcher".to_string()),
        ..Default::default()
    });
    for i in 0..80 {
        watcher.record_incident(RecordIncidentInput {
            dedup_key: format!("nsm:r1:s1:sid:{i}"),
            router: "r1".to_string(),
            severity: "warning".to_string(),
            category: "security".to_string(),
            title: format!("NSM {i}"),
            details: "flood".to_string(),
            source: Some("suricata".to_string()),
            ..Default::default()
        });
    }
    let retained = watcher.list_incidents(None, None, None, None, None);
    assert_eq!(retained.len(), 50);
    assert!(
        retained.iter().any(|c| c.dedup_key == "r1:health:disk"),
        "NSM alert flood must not evict open watcher incident"
    );

    // 3.1b: AlertIngestor burst cache never exceeds 10_000 entries even inside dedup window.
    let ingestor = AlertIngestor::new(
        Arc::clone(&watcher),
        Arc::clone(&reg),
        AlertIngestorOptions {
            max_requests_per_minute: 200,
            max_events_per_request: 200,
            dedup_window_ms: 60_000,
            ..Default::default()
        },
        None,
    );
    for batch in 0..55 {
        let events: Vec<Value> = (0..200)
            .map(|i| {
                serde_json::json!({
                    "signature_id": batch * 200 + i,
                    "signature": "flood",
                    "src_ip": "198.51.100.1",
                    "severity": 3
                })
            })
            .collect();
        ingestor
            .ingest_payload(&serde_json::json!({ "events": events }), Some("r1"))
            .unwrap();
    }
    assert!(
        ingestor.burst_cache_len() <= 10_000,
        "burst cache exceeded cap: {}",
        ingestor.burst_cache_len()
    );
    ingestor.close();

    // 3.3: Auto-remediator rejects unverified CrowdSec UDP alert via anti-spoofing guardrail against mock router.
    let mock_app = Router::new().fallback(|| async {
        (StatusCode::OK, axum::Json(serde_json::json!([])))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let mock_router = RouterProfile {
        id: "r1".to_string(),
        host: "127.0.0.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig {
            enabled: true,
            protocol: "http".to_string(),
            port: Some(mock_port),
            base_path: "/rest".to_string(),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 5_000,
        },
        api: ApiConfig::default(),
    };
    let mock_reg = Arc::new(
        RouterRegistry::new(vec![mock_router], Some("r1".into()), None, Map::new(), None, None)
            .unwrap(),
    );
    let db = Arc::new(GatewayDatabase::open(":memory:").unwrap());
    let manager = RouterManager::new(
        Arc::clone(&mock_reg),
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            auto_ban: IdsAutoBanDefaults {
                enabled: Some(true),
                router_id: Some("r1".to_string()),
                timeout: Some("1h".to_string()),
                crowdsec_only: Some(true),
                min_severity: Some("warning".to_string()),
            },
            ..Default::default()
        },
    )
    .unwrap();
    let _ = manager
        .ids_auto_remediator
        .enqueue(&unverified[0], "inc-unverified-udp");
    let attempts = manager.ids_auto_remediator.flush_pending().await;
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].action, "rejected");

    // 3.3b: provision_static_guard_rules fails closed on HTTP 500 read error instead of assuming empty lists.
    let err_app = Router::new().fallback(|| async {
        (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({"error": "boom"})))
    });
    let err_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err_port = err_listener.local_addr().unwrap().port();
    let err_task = tokio::spawn(async move {
        let _ = axum::serve(err_listener, err_app).await;
    });
    let err_router = RouterProfile {
        id: "r-err".to_string(),
        host: "127.0.0.1".to_string(),
        description: None,
        tags: Vec::new(),
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig {
            enabled: true,
            protocol: "http".to_string(),
            port: Some(err_port),
            base_path: "/rest".to_string(),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 5_000,
        },
        api: ApiConfig::default(),
    };
    manager.registry.upsert(err_router, false).unwrap();
    let ctx = mikrotik_mcp_gateway::tools::helpers::ToolExecContext {
        manager: Arc::clone(&manager),
        access_mode: "admin".to_string(),
        deny_power_actions: false,
        progress: mikrotik_mcp_gateway::tools::helpers::ProgressReporter::disabled(),
    };
    let prov_res = mikrotik_mcp_gateway::tools::ids_remediation_tools::call(
        "mikrotik_ids_remediate",
        &serde_json::json!({ "action": "provision_rules", "router": "r-err" })
            .as_object()
            .unwrap()
            .clone(),
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(prov_res.is_error, Some(true), "provision_rules must fail closed on read error");
    assert!(prov_res.content[0].text.contains("500"), "{prov_res:?}");

    manager.close_all().await;
    mock_task.abort();
    err_task.abort();
}

#[tokio::test]
async fn test_openspec_group4_yaml_pem_and_schema_cache() {
    use mikrotik_mcp_gateway::server::schema_validator::prepare_and_validate_tool_args;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    // 4.3: YAML config loads cleanly with serde-saphyr, rejecting duplicate keys strictly.
    let dir = std::env::temp_dir().join(format!("mtk-os-g4-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("routers.yaml");
    std::fs::write(
        &cfg_path,
        "defaultRouter: lab\nrouters:\n  lab:\n    host: 192.0.2.10\n    username: admin\n    password: secret\n    tags:\n      - core\n    rest:\n      enabled: true\n      tlsVerify: true\n",
    )
    .unwrap();
    let rt = GatewayRuntimeConfig {
        config_path: Some(cfg_path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let reg = RouterRegistry::from_environment(&rt).unwrap();
    assert_eq!(reg.list().len(), 1);
    assert_eq!(reg.get_default_router_id().as_deref(), Some("lab"));
    assert!(reg.list()[0].rest.tls_verify);

    let dup_path = dir.join("dup.yaml");
    std::fs::write(
        &dup_path,
        "defaultRouter: a\ndefaultRouter: b\nrouters: {}\n",
    )
    .unwrap();
    let dup_rt = GatewayRuntimeConfig {
        config_path: Some(dup_path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert!(
        RouterRegistry::from_environment(&dup_rt).is_err(),
        "serde-saphyr must reject duplicate YAML mapping keys strictly"
    );

    // 4.2: Invalid PEM rejected by rustls-pki-types (no rustls-pemfile).
    assert!(
        CertificateDer::pem_slice_iter(
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"
        )
        .collect::<Result<Vec<_>, _>>()
        .is_err()
    );

    // 4.4: Repeated schema pattern validation returns consistent results through cached regexes.
    let bad = serde_json::json!({ "action": "add", "id": "bad id!" });
    let good = serde_json::json!({ "action": "set_default", "id": "good-id_1" });
    for _ in 0..5 {
        assert!(prepare_and_validate_tool_args("mikrotik_manage_router_profile", Some(&bad)).is_err());
        assert!(prepare_and_validate_tool_args("mikrotik_manage_router_profile", Some(&good)).is_ok());
    }

    let _ = std::fs::remove_dir_all(&dir);
}
