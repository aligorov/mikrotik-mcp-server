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
    };
    let adm_session = McpSessionContext {
        access_mode: "admin".to_string(),
        deny_power_actions: true,
        notify_tx: None,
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
