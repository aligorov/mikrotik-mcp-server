use super::*;
use mikrotik_mcp_gateway::monitoring::{FleetWatcher, FleetWatcherConfig, RecordIncidentInput};
use mikrotik_mcp_gateway::server::mcp_handler::{execute_audited_tool_call, McpSessionContext};
use mikrotik_mcp_gateway::storage::IncidentsDatabase;
use serde_json::json;
use std::time::Duration;
use tokio::sync::Notify;

#[tokio::test]
async fn webhooks_retry_transient_failure_and_notify_on_escalation_and_failover() {
    let received = Arc::new(Mutex::new(Vec::new()));
    let calls = received.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/hook",
        any(
            move |headers: HeaderMap, Json(body): Json<Value>| async move {
                let mut calls = calls.lock().unwrap();
                calls.push((
                    headers["idempotency-key"].to_str().unwrap().to_string(),
                    body,
                ));
                match calls.len() {
                    1 => StatusCode::SERVICE_UNAVAILABLE,
                    6 => StatusCode::BAD_REQUEST,
                    _ => StatusCode::NO_CONTENT,
                }
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let watcher = FleetWatcher::new(
        FleetWatcherConfig {
            webhook_url: Some(url),
            allow_private_webhooks: Some(true),
            ..Default::default()
        },
        None,
        None,
    )
    .unwrap();
    let send = |key: &str, severity: &str| {
        watcher.record_incident(RecordIncidentInput {
            dedup_key: key.into(),
            severity: severity.into(),
            router: "local".into(),
            category: if key.contains(":vrrp:") {
                "vrrp"
            } else {
                "health"
            }
            .into(),
            ..Default::default()
        });
    };
    send("disk", "warning");
    send("disk", "warning");
    send("disk", "critical");
    send("local:vrrp:transition:ha", "warning");
    send("local:vrrp:transition:ha", "warning");
    send("other", "warning");
    tokio::time::timeout(Duration::from_secs(5), watcher.flush_webhooks())
        .await
        .unwrap();
    let received = received.lock().unwrap();
    assert_eq!(received.len(), 6);
    assert_eq!(received[0].0, received[1].0);
    assert_ne!(received[1].0, received[2].0);
    assert_eq!(received[2].1["severity"], "critical");
    assert_ne!(received[3].0, received[4].0);
    assert_eq!(watcher.get_status()["webhook_failures"], 1);
    server.abort();
}

#[test]
fn power_policy_covers_transport_and_deferred_execution() {
    for (tool, input) in [
        (
            "mikrotik_rest_request",
            json!({"method":"POST", "path":"rest/system//reboot"}),
        ),
        (
            "mikrotik_api_command",
            json!({"command":"/system//shutdown"}),
        ),
        ("mikrotik_execute_script", json!({"script":":put 1"})),
        (
            "mikrotik_execute_script",
            json!({"mode":"saved_script", "script":"saved"}),
        ),
        (
            "mikrotik_fleet_execute",
            json!({"script":":put 1", "dry_run":false}),
        ),
        (
            "mikrotik_manage_files_and_backups",
            json!({"action":"upsert_scheduler", "params":{"on-event":"saved"}}),
        ),
        (
            "mikrotik_rest_request",
            json!({"method":"POST", "path":"execute", "body":{"script":":put 1"}}),
        ),
        (
            "mikrotik_diagnostics",
            json!({"tool":"netwatch_add", "params":{"down-script":"saved"}}),
        ),
        (
            "mikrotik_diagnostics",
            json!({"tool":"netwatch_set", "params":{"up-script":"saved"}}),
        ),
    ] {
        let args = prepare_and_validate_tool_args(tool, Some(&input)).unwrap();
        assert!(
            is_power_action_invocation(tool, Some(&args)),
            "{tool} {input}"
        );
    }
    for (tool, input) in [
        (
            "mikrotik_rest_request",
            json!({"method":"GET", "path":"system/resource"}),
        ),
        (
            "mikrotik_api_command",
            json!({"command":"/ip/address/print"}),
        ),
        (
            "mikrotik_fleet_execute",
            json!({"script":":put 1", "dry_run":true}),
        ),
    ] {
        let args = prepare_and_validate_tool_args(tool, Some(&input)).unwrap();
        assert!(
            !is_power_action_invocation(tool, Some(&args)),
            "{tool} {input}"
        );
    }
}

#[tokio::test]
async fn dashboard_checks_scope_before_json_and_fleet_diff_protects_source() {
    let runtime = GatewayRuntimeConfig {
        http_port: 0,
        bearer_tokens: vec!["local-admin-123".into()],
        read_only_tokens: vec!["local-read-123".into()],
        ..Default::default()
    };
    let reg = RouterRegistry::new(vec![], None, None, Map::new(), None, None).unwrap();
    let manager = RouterManager::new(Arc::new(reg), Default::default()).unwrap();
    let gw = start_http_gateway(&runtime, Arc::clone(&manager))
        .await
        .unwrap();
    let http = Client::new();
    let oversized = http
        .post(format!("http://{}/api/dashboard/settings", gw.local_addr))
        .bearer_auth("local-admin-123")
        .header("Content-Type", "application/json")
        .body(" ".repeat(256 * 1024 + 1))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    for route in ["settings", "routers", "ca", "policies", "snapshots/capture"] {
        for (token, expected) in [
            ("invalid", StatusCode::UNAUTHORIZED),
            ("local-read-123", StatusCode::FORBIDDEN),
            ("local-admin-123", StatusCode::BAD_REQUEST),
        ] {
            let response = http
                .post(format!("http://{}/api/dashboard/{route}", gw.local_addr))
                .bearer_auth(token)
                .header("Content-Type", "application/json")
                .body("{")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{route}");
        }
    }
    let ro = McpSessionContext {
        access_mode: "readonly".into(),
        deny_power_actions: true,
        notify_tx: None,
        ..Default::default()
    };
    let result = execute_audited_tool_call(
        &manager,
        &ro,
        "mikrotik_fleet_diff",
        Some(&json!({"baseline_router":"base", "generate_sync_script":true})),
        None,
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert!(result.content[0].text.contains("read-only"), "{result:?}");
    gw.close().await;
    manager.close_all().await;
}

#[test]
fn persisted_security_cannot_relax_startup_constraints() {
    let db = GatewayDatabase::open(":memory:").unwrap();
    let seed = GatewayRuntimeConfig {
        allow_insecure_no_auth: true,
        ..Default::default()
    };
    db.bootstrap_and_load(&seed, false, || Ok((vec![], None)))
        .unwrap();
    let mut legacy = db.get_persisted_settings().unwrap();
    assert!(!legacy.allow_insecure_no_auth);
    legacy.allow_insecure_no_auth = true;
    db.save_persisted_settings(&legacy).unwrap();
    let locked = GatewayRuntimeConfig {
        read_only_mode: true,
        deny_power_actions: true,
        ..Default::default()
    };
    let (rt, ..) = db
        .bootstrap_and_load(&locked, false, || unreachable!())
        .unwrap();
    assert!(!rt.allow_insecure_no_auth);
    assert!(rt.read_only_mode && rt.deny_power_actions);
    assert!(db.is_setup_required(false));
}

#[tokio::test]
async fn startup_restrictions_stay_in_force_after_reload() {
    use mikrotik_mcp_gateway::clients::StartupGuards;
    let db = Arc::new(GatewayDatabase::open(":memory:").unwrap());
    let seed = GatewayRuntimeConfig {
        bearer_tokens: vec!["local-admin-123".into()],
        http_port: 0,
        ..Default::default()
    };
    db.bootstrap_and_load(&seed, false, || Ok((vec![], None)))
        .unwrap();
    let rt = GatewayRuntimeConfig {
        read_only_mode: true,
        deny_power_actions: true,
        ..seed
    };
    let manager = RouterManager::new(
        Arc::new(RouterRegistry::new(vec![], None, None, Map::new(), None, None).unwrap()),
        RouterManagerOptions {
            db: Some(db),
            startup_guards: StartupGuards {
                read_only: true,
                deny_power: true,
            },
            ..Default::default()
        },
    )
    .unwrap();
    let gw = start_http_gateway(&rt, manager.clone()).await.unwrap();
    manager.reload_http_security().unwrap();
    let url = format!("http://{}/api/dashboard/settings", gw.local_addr);
    let http = Client::new();
    let reply: Value = http
        .get(&url)
        .bearer_auth("local-admin-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for key in ["readOnlyMode", "denyPowerActions"] {
        assert_eq!(reply["settings"][key], true);
        assert!(manager
            .apply_settings_patch(json!({key:false}).as_object().unwrap(), false)
            .is_err());
    }
    assert_eq!(manager.get_effective_access_mode("admin"), "readonly");
    assert!(manager.get_effective_deny_power_actions(false));
    assert_eq!(
        http.post(&url)
            .bearer_auth("local-admin-123")
            .json(&json!({"readOnlyMode":false}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    gw.close().await;
    manager.close_all().await;
}

#[tokio::test]
async fn audit_writer_preserves_a_burst_larger_than_its_queue() {
    use mikrotik_mcp_gateway::logging::{McpAuditEntry, McpAuditLogger};
    let dir = TempDirGuard::new("audit-pressure");
    let path = dir.file("audit.jsonl");
    let logger = McpAuditLogger::new(McpAuditLoggerConfig {
        audit_log_path: Some(path.clone()),
        ..Default::default()
    });
    for i in 0..1100 {
        logger
            .record(McpAuditEntry {
                ts: "2026-12-25T00:00:00.000Z".into(),
                router: None,
                protocol: None,
                tool: "test".into(),
                action: i.to_string(),
                target: None,
                mutating: true,
                status: "ok".into(),
                duration_ms: 0,
                args: None,
                error: None,
            })
            .await;
    }
    logger.flush().await;
    let log = fs::read_to_string(path).unwrap();
    assert_eq!(log.lines().count(), 1100);
    for (i, line) in log.lines().enumerate() {
        assert_eq!(
            serde_json::from_str::<Value>(line).unwrap()["action"],
            i.to_string()
        );
    }
    assert_eq!(logger.writer_status()["dropped"], 0);
}

#[test]
fn failed_incident_batch_is_retried_with_current_values() {
    let dir = TempDirGuard::new("retry");
    let path = dir.file("incidents.db");
    let db = Arc::new(IncidentsDatabase::open(&path, 100).unwrap());
    let watcher = FleetWatcher::new(FleetWatcherConfig::default(), Some(db.clone()), None).unwrap();
    let external = Connection::open(&path).unwrap();
    external.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON incidents BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
    for key in ["a", "b"] {
        watcher.record_incident(RecordIncidentInput {
            dedup_key: key.into(),
            defer_persist: true,
            ..Default::default()
        });
    }
    watcher.flush_persisted_incidents();
    assert!(db.load_all(10).is_empty());
    external.execute_batch("DROP TRIGGER fail_insert").unwrap();
    watcher.record_incident(RecordIncidentInput {
        dedup_key: "b".into(),
        defer_persist: true,
        ..Default::default()
    });
    watcher.flush_persisted_incidents();
    let saved = db.load_all(10);
    assert_eq!(saved.len(), 2);
    assert_eq!(
        saved
            .iter()
            .find(|c| c.dedup_key == "b")
            .unwrap()
            .occurrences,
        2
    );
}

fn local_profile(port: u16) -> RouterProfile {
    serde_json::from_value(json!({
        "id":"local", "host":"127.0.0.1", "username":"fixture",
        "rest":{"protocol":"http", "port":port}, "api":{"tls":false, "port":port}
    }))
    .unwrap()
}

#[tokio::test]
async fn http_deadline_keeps_operation_running_until_audited() {
    use mikrotik_mcp_gateway::server::http_gateway::{
        start_http_gateway_with_timeouts, HttpTimeoutConfig,
    };
    let release = Arc::new(Notify::new());
    let signal = release.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profile = local_profile(listener.local_addr().unwrap().port());
    let app = Router::new().route(
        "/rest/ip/firewall/filter",
        any(move || async move {
            signal.notified().await;
            Json(json!({".id":"*A"}))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let reg = RouterRegistry::new(vec![profile], None, None, Map::new(), None, None).unwrap();
    let manager = RouterManager::new(Arc::new(reg), Default::default()).unwrap();
    let rt = GatewayRuntimeConfig {
        http_port: 0,
        bearer_tokens: vec!["local-admin-123".into()],
        session_mode: Some("stateless".into()),
        ..Default::default()
    };
    let gw = start_http_gateway_with_timeouts(
        &rt,
        manager.clone(),
        HttpTimeoutConfig {
            request_timeout: Duration::from_millis(250),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let response = Client::new().post(format!("http://{}/mcp", gw.local_addr))
        .bearer_auth("local-admin-123").header("accept", "application/json")
        .json(&json!({"id":1,"method":"tools/call","jsonrpc":"2.0","params":{
            "name":"mikrotik_rest_request", "arguments":{"method":"PUT", "path":"ip/firewall/filter", "body":{"comment":"fixture"}}
        }})).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        response.json::<Value>().await.unwrap()["outcome"],
        "unknown"
    );
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(3), gw.close())
        .await
        .unwrap();
    let entries = manager.audit_logger.query(None, true, None, None, false);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, "ok");
    manager.close_all().await;
    server.abort();
}

#[tokio::test]
async fn binary_timeout_distinguishes_writes_and_opens_a_new_session() {
    use mikrotik_mcp_gateway::clients::binary_client::{ApiCommandOptions, RouterOsBinaryClient};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = RouterOsBinaryClient::new(local_profile(listener.local_addr().unwrap().port()));
    let peer = tokio::spawn(async move {
        let mut sockets = Vec::new();
        for expected in [
            "/system/identity/set",
            "/system/resource/print",
            "/system/resource/print",
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut parser = SentenceStreamParser::new();
            let mut bytes = [0; 1024];
            'connection: loop {
                let n = socket.read(&mut bytes).await.unwrap();
                assert_ne!(n, 0);
                for sentence in parser.push(&bytes[..n]).unwrap() {
                    if sentence.words[0] == "/login" {
                        socket
                            .write_all(&encode_sentence(&["!done".into()]))
                            .await
                            .unwrap();
                        continue;
                    }
                    assert_eq!(sentence.words[0], expected);
                    if sockets.len() == 2 {
                        let reply = ["!done".into(), format!(".tag={}", sentence.tag.unwrap())];
                        socket.write_all(&encode_sentence(&reply)).await.unwrap();
                    }
                    break 'connection;
                }
            }
            sockets.push(socket);
        }
    });
    for (command, write) in [
        ("/system/identity/set", true),
        ("/system/resource/print", false),
    ] {
        let err = client
            .execute(ApiCommandOptions {
                command: command.into(),
                timeout_ms: Some(100),
                ..Default::default()
            })
            .await
            .unwrap_err();
        let err = err.as_mikrotik().unwrap();
        assert!(err.timed_out);
        assert_eq!(err.ambiguous_write_outcome, write);
        if write {
            assert!(err.to_string().contains("Reconcile"));
        }
    }
    client
        .execute(ApiCommandOptions {
            command: "/system/resource/print".into(),
            timeout_ms: Some(1000),
            ..Default::default()
        })
        .await
        .unwrap();
    peer.await.unwrap();
    client.close().await;
}

#[tokio::test]
async fn dropping_a_binary_stream_cancels_the_matching_tag() {
    use mikrotik_mcp_gateway::clients::binary_client::{ApiStreamOptions, RouterOsBinaryClient};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Arc::new(RouterOsBinaryClient::new(local_profile(
        listener.local_addr().unwrap().port(),
    )));
    let started = Arc::new(Notify::new());
    let signal = started.clone();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut parser = SentenceStreamParser::new();
        let mut buf = [0; 1024];
        let mut stream_tag = None;
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            for sentence in parser.push(&buf[..n]).unwrap() {
                match sentence.words[0].as_str() {
                    "/login" => socket
                        .write_all(&encode_sentence(&["!done".into()]))
                        .await
                        .unwrap(),
                    "/log/listen" => {
                        stream_tag = sentence.tag;
                        signal.notify_one();
                    }
                    "/cancel" => {
                        assert!(stream_tag.is_some());
                        assert_eq!(sentence.attributes.get("tag"), stream_tag.as_ref());
                        return;
                    }
                    command => panic!("unexpected command: {command}"),
                }
            }
        }
    });
    let reader = Arc::clone(&client);
    let stream = tokio::spawn(async move {
        reader
            .stream(ApiStreamOptions {
                command: "/log/listen".into(),
                params: None,
                queries: None,
                proplist: None,
                order_by: None,
                duration_ms: 60_000,
                max_items: 5,
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), started.notified())
        .await
        .unwrap();
    stream.abort();
    assert!(stream.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
    client.close().await;
}

#[tokio::test]
async fn ids_requires_udp_evidence_and_recognizes_disabled_rules() {
    use mikrotik_mcp_gateway::monitoring::normalize_alert_payload;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profile = local_profile(listener.local_addr().unwrap().port());
    let app = Router::new().fallback(|uri: Uri| async move {
        Json(match uri.path() {
            "/rest/ip/firewall/raw" => json!([
                {"chain":"mcp-ids-raw", "comment":"[MCP-IDS] Exempt My_IP", "action":"return", "src-address-list":"My_IP", "disabled":"yes"},
                {"chain":"prerouting", "jump-target":"mcp-ids-raw", "action":"jump", "disabled":true}
            ]),
            "/rest/ip/firewall/filter" => json!([{"chain":"forward", "action":"drop", "src-address-list":"Suricata_Quarantine", "disabled":true}]),
            "/rest/interface/list" => json!([{"name":"LAN"},{"name":"WAN"}]),
            _ => json!([]),
        })
    });
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let reg =
        Arc::new(RouterRegistry::new(vec![profile], None, None, Map::new(), None, None).unwrap());
    let manager = RouterManager::new(
        reg.clone(),
        RouterManagerOptions {
            auto_ban: IdsAutoBanDefaults {
                enabled: Some(true),
                crowdsec_only: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let alerts = normalize_alert_payload(&json!([
        {"proto":"UDP", "flow_id":1, "src_ip":"198.51.100.41", "severity":1},
        {"proto":"UDP", "flow_id":2, "flow":{"pkts_toserver":4,"pkts_toclient":0},"src_ip":"198.51.100.42", "severity":1},
        {"proto":"UDP", "flow_id":3, "flow":{"pkts_toserver":4,"pkts_toclient":1},"src_ip":"198.51.100.43", "severity":1}
    ]), &reg, Some("local"), 10).unwrap();
    for (alert, expected) in alerts.iter().zip(["rejected", "rejected", "banned"]) {
        assert!(manager.ids_auto_remediator.enqueue(alert, "test-udp"));
        let attempts = manager.ids_auto_remediator.flush_pending().await;
        assert_eq!(attempts[0].action, expected, "{attempts:?}");
    }
    let ctx = ToolExecContext {
        manager: manager.clone(),
        access_mode: "admin".into(),
        deny_power_actions: false,
        progress: ProgressReporter::disabled(),
    };
    let args = prepare_and_validate_tool_args(
        "mikrotik_ids_remediate",
        Some(&json!({"action":"provision_rules", "dry_run":true, "response_format":"json"})),
    )
    .unwrap();
    let preview = dispatch_tool("mikrotik_ids_remediate", &args, &ctx).await;
    assert_ne!(preview.is_error, Some(true), "{preview:?}");
    let text = &preview.content[0].text;
    assert!(
        text.contains("disabled")
            && text.contains("My_IP")
            && text.contains("prerouting")
            && text.contains("Suricata_Quarantine"),
        "{text}"
    );
    let mut apply = args;
    apply.insert("dry_run".into(), Value::Bool(false));
    let result = dispatch_tool("mikrotik_ids_remediate", &apply, &ctx).await;
    assert_eq!(result.is_error, Some(true));
    assert!(result.content[0].text.contains("disabled"));
    manager.close_all().await;
    server.abort();
}
