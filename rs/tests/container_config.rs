use super::*;
use std::sync::Arc;

#[tokio::test]
async fn container_uses_existing_database_with_conflicting_environment() {
    // Run the fixture in a child test process so environment injection cannot affect other tests.
    if std::env::var_os("ROUTEROS_MCP_TEST_CHILD").is_none() {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        let result = command
            .args([
                "--exact",
                "tests::container_uses_existing_database_with_conflicting_environment",
            ])
            .envs([
                ("ROUTEROS_MCP_TEST_CHILD", "1"),
                ("MCP_TRANSPORT", "stdio"),
                ("MCP_HOST", "203.0.113.1"),
                ("MCP_PORT", "39999"),
                ("MCP_PATH", "/ignored"),
                ("MCP_DB_PATH", "/ignored.db"),
                ("MCP_HEALTH_STATE_FILE", "/ignored.health"),
                ("MCP_ALLOW_INSECURE_NO_AUTH", "true"),
                ("MCP_BEARER_TOKEN", "ignored-token"),
                ("MCP_SESSION_MODE", "stateless"),
                ("MCP_JSON_RESPONSE", "true"),
                ("MCP_ALLOW_PRIVATE_WEBHOOKS", "true"),
                ("MIKROTIK_HOST", "198.51.100.1"),
                ("MIKROTIK_MCP_VERSION", "99.0.0"),
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }

    let mut defaults = initial_runtime(&["--stdio".into()]).unwrap();
    assert_eq!(defaults.transport, "http");
    assert_eq!(defaults.http_host, "0.0.0.0");
    assert_eq!(defaults.http_port, 3000);
    assert_eq!(defaults.http_path, "/mcp");
    assert_eq!(resolve_gateway_db_path(&defaults), "/app/data/gateway.db");
    assert_eq!(
        defaults.health_state_file.as_deref(),
        Some(CONTAINER_HEALTH_STATE_FILE)
    );
    assert_eq!(server_version(), env!("CARGO_PKG_VERSION"));

    let seq = rand::random::<u128>();
    let dir = std::env::temp_dir().join(format!("mcp-container-test-{seq:x}"));
    fs::create_dir(&dir).unwrap();
    struct FixtureDirectory(PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let fixture = FixtureDirectory(dir);
    let path = |name: &str| fixture.0.join(name).display().to_string();
    let db = GatewayDatabase::open(&path("gateway.db")).unwrap();
    db.bootstrap_and_load(&defaults, true, || Ok((Vec::new(), None)))
        .unwrap();
    let settings: serde_json::Value = serde_json::json!({
        "httpHost": "127.0.0.1", "httpPort": 0, "httpPath": "/stored-mcp",
        "sessionMode": "stateful", "jsonResponse": false,
        "incidentsDbPath": path("stored-incidents.db"),
        "auditLogPath": path("stored-audit.jsonl"), "snapshotDir": path("snapshots"),
    });
    db.update_persisted_settings_json(settings.as_object().unwrap())
        .unwrap();
    for invalid in ["healthz", "/healthz", "/api/dashboard/routers", "/mcp/{id}"] {
        let patch = serde_json::json!({"httpPath": invalid});
        assert!(db
            .update_persisted_settings_json(patch.as_object().unwrap())
            .is_err());
    }
    let profile = serde_json::from_value(serde_json::json!({
        "id": "stored-router", "host": "192.0.2.10", "username": "fixture"
    }))
    .unwrap();
    db.upsert_router_profile(&profile).unwrap();
    db.set_default_router_id(Some("stored-router")).unwrap();
    db.upsert_access_policy(
        "test-admin",
        None,
        "admin",
        Some("test-only-admin-token"),
        false,
        Some(true),
    )
    .unwrap();
    db.close();

    defaults.health_state_file = Some(path("health"));
    let (db, runtime, registry, created) =
        initialize_gateway_from_database(defaults, &path("gateway.db"), true).unwrap();
    assert!(!created);
    assert!(!runtime.allow_insecure_no_auth);
    assert!(runtime.bearer_tokens.is_empty());
    assert_eq!(runtime.session_mode.as_deref(), Some("stateful"));
    assert_eq!(runtime.json_response, Some(false));
    assert_eq!(runtime.http_host, "127.0.0.1");
    assert_eq!(runtime.http_port, 0);
    assert_eq!(runtime.http_path, "/stored-mcp");
    assert_eq!(runtime.snapshot_dir, Some(path("snapshots")));
    assert_eq!(runtime.audit_log_path, Some(path("stored-audit.jsonl")));
    assert_eq!(runtime.incidents_db_path, Some(path("stored-incidents.db")));
    assert_eq!(registry.list().len(), 1);
    assert_eq!(
        registry.get_default_router_id().as_deref(),
        Some("stored-router")
    );
    assert!(db.verify_bearer_token("test-only-admin-token").is_some());
    assert!(db.verify_bearer_token("ignored-token").is_none());

    let manager = RouterManager::new(
        registry,
        RouterManagerOptions {
            db: Some(db),
            incidents_db_path: runtime.incidents_db_path.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    let server = start_http_gateway(&runtime, Arc::clone(&manager))
        .await
        .unwrap();
    let marker = fs::read_to_string(path("health")).unwrap();
    let url = format!("http://{}", server.local_addr);
    assert_eq!(marker, format!("{url}/healthz"));
    assert!(
        tokio::task::spawn_blocking(move || probe_http(&marker, true))
            .await
            .unwrap()
    );
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    assert_eq!(
        client
            .post(format!("{url}/stored-mcp"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("{url}/ignored"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    server.close().await;
    assert!(!Path::new(&path("health")).exists());
    manager.close_all().await;

    write_health_state(&path("health"), "http://192.0.2.1:3000/healthz").unwrap();
    assert!(!probe_http(
        &fs::read_to_string(path("health")).unwrap(),
        true
    ));

    let defaults = initial_runtime(&[]).unwrap();
    let legacy = rusqlite::Connection::open(path("gateway.db")).unwrap();
    legacy
        .execute(
            "DELETE FROM gateway_settings WHERE key = 'runtime_settings'",
            [],
        )
        .unwrap();
    let (db, runtime, registry, _) =
        initialize_gateway_from_database(defaults.clone(), &path("gateway.db"), true).unwrap();
    assert_eq!(runtime.http_path, "/mcp");
    assert!(db.verify_bearer_token("test-only-admin-token").is_some());
    assert_eq!(registry.list().len(), 1);
    db.close();
    legacy
        .execute(
            "UPDATE gateway_settings SET value_json = 'invalid' WHERE key = 'runtime_settings'",
            [],
        )
        .unwrap();
    assert!(initialize_gateway_from_database(defaults, &path("gateway.db"), true).is_err());
}
