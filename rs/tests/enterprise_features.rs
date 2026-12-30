use axum::http::{HeaderMap, StatusCode};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use mikrotik_mcp_gateway::clients::{RouterManager, RouterManagerOptions};
use mikrotik_mcp_gateway::config::{
    ApiConfig, GatewayRuntimeConfig, RestConfig, RouterProfile, RouterRegistry,
    TransportPreference,
};
use mikrotik_mcp_gateway::server::http_gateway::start_http_gateway;
use mikrotik_mcp_gateway::server::mcp_handler::{handle_jsonrpc_payload, McpSessionContext};
use mikrotik_mcp_gateway::storage::{sha256_hex, GatewayDatabase};
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Default)]
struct MockRosCounters {
    execute_calls: AtomicUsize,
    firewall_deletes: AtomicUsize,
    firewall_adds: AtomicUsize,
    wireguard_adds: AtomicUsize,
}

async fn spawn_mock_routeros_rest() -> (u16, Arc<MockRosCounters>, tokio::task::JoinHandle<()>) {
    let counters = Arc::new(MockRosCounters::default());
    let st = Arc::clone(&counters);

    let app = Router::new()
        .route(
            "/rest/system/resource",
            get(|| async {
                Json(json!({
                    "version": "7.24.2 (stable)",
                    "board-name": "RB5009UG+S+",
                    "uptime": "5d1h",
                    "free-memory": "700000000",
                    "total-memory": "1073741824"
                }))
            }),
        )
        .route(
            "/rest/system/identity",
            get(|| async { Json(json!({ "name": "mock-core" })) }),
        )
        .route(
            "/rest/export",
            post(|| async { Json(json!({})) }),
        )
        .route(
            "/rest/file/print",
            post(|Json(body): Json<Value>| async move {
                let name = body
                    .get(".query")
                    .and_then(Value::as_array)
                    .and_then(|q| q.first())
                    .and_then(Value::as_str)
                    .and_then(|s| s.strip_prefix("name="))
                    .unwrap_or("mcp-export.rsc");
                Json(json!([{
                    ".id": "*f1",
                    "name": name,
                    "size": "42",
                    "type": "script"
                }]))
            }),
        )
        .route(
            "/rest/file",
            get(|| async {
                Json(json!([{
                    ".id": "*f1",
                    "name": "mcp-export.rsc",
                    "size": "42",
                    "type": "script"
                }]))
            }),
        )
        .route(
            "/rest/file/read",
            post(|| async {
                Json(json!([{
                    "data": "# RouterOS 7.24.2\n/system identity set name=mock\n"
                }]))
            }),
        )
        .route("/rest/file/remove", post(|| async { Json(json!({})) }))
        .route(
            "/rest/tool/sniffer",
            get(|| async {
                Json(json!({
                    "running": "false",
                    "only-headers": "true",
                    "memory-limit": "1024",
                    "filter-interface": "",
                    "filter-ip-address": "",
                    "filter-port": "",
                    "filter-ip-protocol": "",
                    "filter-vlan": "",
                    "filter-direction": "any",
                    "filter-operator-between-entries": "and",
                    "streaming-enabled": "false"
                }))
            }),
        )
        .route("/rest/tool/sniffer/set", post(|| async { Json(json!({})) }))
        .route("/rest/tool/sniffer/start", post(|| async { Json(json!({})) }))
        .route("/rest/tool/sniffer/stop", post(|| async { Json(json!({})) }))
        .route(
            "/rest/tool/sniffer/packet",
            get(|| async {
                Json(json!([{
                    "number": "0",
                    "time": "0.100",
                    "interface": "ether1",
                    "direction": "rx",
                    "src-address": "192.0.2.10:53",
                    "dst-address": "192.0.2.1:51234",
                    "ip-protocol": "udp",
                    "size": "84"
                }]))
            }),
        )
        .route("/rest/tool/sniffer/protocol", get(|| async { Json(json!([])) }))
        .route("/rest/tool/sniffer/host", get(|| async { Json(json!([])) }))
        .route(
            "/rest/execute",
            post({
                let c = Arc::clone(&st);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.execute_calls.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "ret": "ok" }))
                    }
                }
            }),
        )
        .route(
            "/rest/ip/firewall/filter",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/rest/ip/firewall/filter/print",
            post(|| async { Json(json!([])) }),
        )
        .route(
            "/rest/ip/firewall/filter/{id}",
            delete({
                let c = Arc::clone(&st);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.firewall_deletes.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/rest/ip/firewall/address-list",
            axum::routing::put({
                let c = Arc::clone(&st);
                move |Json(body): Json<Value>| {
                    let c = Arc::clone(&c);
                    async move {
                        c.firewall_adds.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                ".id": "*a1",
                                "list": body.get("list").cloned().unwrap_or(json!("test")),
                                "address": body.get("address").cloned().unwrap_or(json!("198.51.100.9"))
                            })),
                        )
                    }
                }
            })
            .get(|| async { Json(json!([])) }),
        )
        .route(
            "/rest/ip/firewall/address-list/add",
            post({
                let c = Arc::clone(&st);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.firewall_adds.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "ret": "*a1" }))
                    }
                }
            }),
        )
        .route(
            "/rest/interface/wireguard",
            get(|| async {
                Json(json!([{
                    ".id": "*w1",
                    "name": "wg0",
                    "listen-port": "13231",
                    "public-key": "PUB_KEY_VISIBLE_123",
                    "private-key": "SUPER_SECRET_WG_PRIVKEY_999"
                }]))
            })
            .put({
                let c = Arc::clone(&st);
                move |Json(body): Json<Value>| {
                    let c = Arc::clone(&c);
                    async move {
                        c.wireguard_adds.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                ".id": "*w2",
                                "name": body.get("name").cloned().unwrap_or(json!("wg1")),
                                "public-key": "PUB_NEW_456",
                                "private-key": "SUPER_SECRET_NEW_PRIVKEY"
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/rest/interface/wireguard/add",
            post({
                let c = Arc::clone(&st);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.wireguard_adds.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "ret": "*w2" }))
                    }
                }
            }),
        )
        .fallback(any(|| async { Json(json!([])) }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, counters, handle)
}

fn mock_profile(port: u16) -> RouterProfile {
    RouterProfile {
        id: "r1".to_string(),
        host: "127.0.0.1".to_string(),
        description: Some("Mock ROS".to_string()),
        tags: vec!["core".to_string()],
        transport_preference: TransportPreference::Rest,
        username: "admin".to_string(),
        password: "pw".to_string(),
        read_username: None,
        read_password: None,
        rest: RestConfig {
            enabled: true,
            protocol: "http".to_string(),
            port: Some(port),
            base_path: "/rest".to_string(),
            tls_verify: false,
            ca_cert_path: None,
            timeout_ms: 5_000,
        },
        api: ApiConfig {
            enabled: false,
            ..Default::default()
        },
    }
}

#[tokio::test]
async fn test_export_config_and_packet_capture_progress_notifications() {
    let (port, _counters, server) = spawn_mock_routeros_rest().await;
    let reg = Arc::new(
        RouterRegistry::new(
            vec![mock_profile(port)],
            Some("r1".to_string()),
            None,
            Map::new(),
            None,
            None,
        )
        .unwrap(),
    );
    let manager = RouterManager::new(reg, RouterManagerOptions::default()).unwrap();

    // 1. Verify mikrotik_export_config emits staged notifications/progress
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let session = McpSessionContext {
        access_mode: "admin".to_string(),
        deny_power_actions: false,
        notify_tx: Some(tx),
        ..Default::default()
    };
    let reply = handle_jsonrpc_payload(
        &manager,
        &session,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_export_config",
                "arguments": { "response_format": "json" },
                "_meta": { "progressToken": "exp-tok-1" }
            }
        }),
    )
    .await
    .unwrap();
    assert_ne!(reply["result"]["isError"], Value::Bool(true), "{reply}");
    drop(session);

    let mut exp_progress = Vec::new();
    while let Some(msg) = rx.recv().await {
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            assert_eq!(msg["params"]["progressToken"], json!("exp-tok-1"));
            exp_progress.push(msg["params"]["progress"].as_f64().unwrap());
        }
    }
    assert!(
        exp_progress.len() >= 3,
        "expected >=3 progress events for export_config, got {exp_progress:?}"
    );
    assert_eq!(exp_progress.first().copied(), Some(0.0));
    assert_eq!(exp_progress.last().copied(), Some(3.0));

    // 2. Verify mikrotik_packet_capture emits per-second progress ticks
    let (tx2, mut rx2) = mpsc::unbounded_channel::<Value>();
    let session2 = McpSessionContext {
        access_mode: "admin".to_string(),
        deny_power_actions: false,
        notify_tx: Some(tx2),
        ..Default::default()
    };
    let cap_reply = handle_jsonrpc_payload(
        &manager,
        &session2,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_packet_capture",
                "arguments": { "duration_sec": 2, "response_format": "json" },
                "_meta": { "progressToken": 77 }
            }
        }),
    )
    .await
    .unwrap();
    assert_ne!(cap_reply["result"]["isError"], Value::Bool(true), "{cap_reply}");
    drop(session2);

    let mut cap_ticks = Vec::new();
    while let Some(msg) = rx2.recv().await {
        if msg.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            assert_eq!(msg["params"]["progressToken"], json!(77));
            cap_ticks.push(msg["params"]["progress"].as_f64().unwrap());
        }
    }
    assert!(
        cap_ticks.contains(&0.0) && cap_ticks.contains(&1.0) && cap_ticks.last() == Some(&2.0),
        "expected 0.0, 1.0, and final 2.0 ticks for 2s packet capture, got {cap_ticks:?}"
    );

    manager.close_all().await;
    server.abort();
}

async fn next_sse_json(resp: &mut reqwest::Response, buf: &mut String) -> Option<Value> {
    loop {
        if let Some(pos) = buf.find("\n\n") {
            let frame = buf[..pos].to_string();
            buf.drain(..pos + 2);
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if !trimmed.is_empty() {
                        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                            return Some(v);
                        }
                    }
                }
            }
            continue;
        }
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), resp.chunk())
            .await
            .ok()?
            .ok()??;
        buf.push_str(&String::from_utf8_lossy(&chunk));
    }
}

#[tokio::test]
async fn test_mcp_elicitation_over_http_sse_approve_decline_and_require_policy() {
    let (ros_port, counters, ros_server) = spawn_mock_routeros_rest().await;
    let db = Arc::new(GatewayDatabase::open(":memory:").unwrap());
    let admin_tok = "adm_elicit_token_123456";
    let rt = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        bearer_tokens: vec![admin_tok.to_string()],
        json_response: Some(false),
        ..Default::default()
    };
    let (merged_rt, _, _, _) = db
        .bootstrap_and_load(&rt, false, || {
            Ok((vec![mock_profile(ros_port)], Some("r1".to_string())))
        })
        .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(
            db.list_router_profiles().unwrap(),
            db.get_default_router_id(),
            None,
            Map::new(),
            None,
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );
    let manager = RouterManager::new(
        reg,
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            ..Default::default()
        },
    )
    .unwrap();
    let gw = start_http_gateway(&merged_rt, Arc::clone(&manager))
        .await
        .unwrap();
    let mcp_url = format!("http://{}/mcp", gw.local_addr);
    let client = reqwest::Client::new();

    // Initialize session advertising `capabilities.elicitation`
    let init_resp = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "elicitation": {} },
                "clientInfo": { "name": "elicit-test", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Case A: Call high-risk mikrotik_execute_script over SSE -> intercept elicitation/create -> approve
    let mut sse_resp = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_execute_script",
                "arguments": { "script": ":put hello" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_buf = String::new();

    let elicit_req = next_sse_json(&mut sse_resp, &mut sse_buf)
        .await
        .expect("expected elicitation/create SSE event");
    assert_eq!(elicit_req["method"], json!("elicitation/create"));
    let elicit_id = elicit_req["id"].clone();
    // Router must NOT have been mutated before approval
    assert_eq!(counters.execute_calls.load(Ordering::SeqCst), 0);

    // Send client approval response via POST /mcp -> must return 202 Accepted
    let approve_post = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": elicit_id,
            "result": {
                "action": "accept",
                "content": { "confirm": true }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(approve_post.status(), StatusCode::ACCEPTED);

    let tool_done = next_sse_json(&mut sse_resp, &mut sse_buf)
        .await
        .expect("expected final tools/call response after approval");
    assert_eq!(tool_done["id"], json!(2));
    assert_ne!(tool_done["result"]["isError"], Value::Bool(true), "{tool_done}");
    assert_eq!(counters.execute_calls.load(Ordering::SeqCst), 1);

    // Case B: High-risk firewall rule removal -> operator declines -> router NOT mutated
    let mut sse_resp2 = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_manage_firewall",
                "arguments": { "table": "filter", "action": "remove", "id": "*1" }
            }
        }))
        .send()
        .await
        .unwrap();
    let mut sse_buf2 = String::new();
    let elicit_req2 = next_sse_json(&mut sse_resp2, &mut sse_buf2)
        .await
        .expect("expected elicitation/create for firewall remove");
    assert_eq!(elicit_req2["method"], json!("elicitation/create"));

    let decline_post = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("mcp-session-id", &sid)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": elicit_req2["id"],
            "result": { "action": "decline" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(decline_post.status(), StatusCode::ACCEPTED);

    let declined_reply = next_sse_json(&mut sse_resp2, &mut sse_buf2)
        .await
        .expect("expected declined tool error");
    assert_eq!(declined_reply["result"]["isError"], Value::Bool(true));
    assert!(
        declined_reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("cancelled"),
        "{declined_reply}"
    );
    assert_eq!(counters.firewall_deletes.load(Ordering::SeqCst), 0);

    // Case C: Non-elicitation client + requireElicitationForRisky=true fails closed
    let init_legacy = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "legacy-client", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    let legacy_sid = init_legacy
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let mut strict_patch = Map::new();
    strict_patch.insert("requireElicitationForRisky".to_string(), Value::Bool(true));
    manager.apply_settings_patch(&strict_patch, false).unwrap();

    let blocked_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(admin_tok)
        .header("mcp-session-id", &legacy_sid)
        .header("Accept", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_execute_script",
                "arguments": { "script": ":put blocked" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blocked_resp["result"]["isError"], Value::Bool(true));
    assert!(
        blocked_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("requireElicitationForRisky"),
        "{blocked_resp}"
    );
    assert_eq!(counters.execute_calls.load(Ordering::SeqCst), 1);

    gw.close().await;
    manager.close_all().await;
    ros_server.abort();
}

#[tokio::test]
async fn test_granular_rbac_roles_and_sqlite_migration() {
    let (ros_port, counters, ros_server) = spawn_mock_routeros_rest().await;
    let tmp_dir = std::env::temp_dir().join(format!(
        "mcp_rbac_mig_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("gateway.db");
    let db_path_str = db_path.to_string_lossy().into_owned();

    let admin_tok = "adm_rbac_token_123456";
    // Pre-create legacy 3-role access_policies table to verify seamless upgrade to 6 roles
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
               role TEXT NOT NULL CHECK(role IN ('admin', 'readonly', 'ingest')),
               deny_power_actions INTEGER NOT NULL DEFAULT 0,
               enabled INTEGER NOT NULL DEFAULT 1,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
             );
             INSERT INTO schema_meta (key, value) VALUES ('bootstrap_completed', '2026-12-01T00:00:00Z');
             INSERT INTO schema_meta (key, value) VALUES ('setup_completed', '2026-12-01T00:00:00Z');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO access_policies (id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at)
             VALUES ('admin-1', 'Admin', ?1, 'admin', 0, 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            [sha256_hex(admin_tok)],
        )
        .unwrap();
    }

    let db = Arc::new(GatewayDatabase::open(&db_path_str).unwrap());
    db.upsert_router_profile(&mock_profile(ros_port)).unwrap();
    db.set_default_router_id(Some("r1")).unwrap();

    let reg = Arc::new(
        RouterRegistry::new(
            db.list_router_profiles().unwrap(),
            db.get_default_router_id(),
            None,
            Map::new(),
            None,
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );
    let manager = RouterManager::new(
        reg,
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            ..Default::default()
        },
    )
    .unwrap();

    let fw_tok = "fw_admin_token_123456";
    let vpn_tok = "vpn_oper_token_123456";
    let op_tok = "net_oper_token_123456";
    manager
        .upsert_token_policy("fw-1", Some("Firewall Team"), "firewall-admin", Some(fw_tok), true, Some(true))
        .unwrap();
    manager
        .upsert_token_policy("vpn-1", Some("VPN Team"), "vpn-operator", Some(vpn_tok), true, Some(true))
        .unwrap();
    manager
        .upsert_token_policy("op-1", Some("NOC Operator"), "operator", Some(op_tok), true, Some(true))
        .unwrap();

    let rt = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        session_mode: Some("stateless".to_string()),
        json_response: Some(true),
        ..Default::default()
    };
    let gw = start_http_gateway(&rt, Arc::clone(&manager)).await.unwrap();
    let mcp_url = format!("http://{}/mcp", gw.local_addr);
    let base_url = format!("http://{}", gw.local_addr);
    let client = reqwest::Client::new();

    let call_tool = |tok: &str, name: &str, args: Value| {
        let client = client.clone();
        let url = mcp_url.clone();
        let tok = tok.to_string();
        let name = name.to_string();
        async move {
            client
                .post(&url)
                .bearer_auth(tok)
                .header("Accept", "application/json")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };

    // 1. firewall-admin: allowed firewall mutation, blocked WireGuard mutation & raw REST escape, redacted WG secrets on read
    let fw_ok = call_tool(
        fw_tok,
        "mikrotik_manage_firewall",
        json!({
            "table": "address-list",
            "action": "add",
            "params": { "list": "Block", "address": "198.51.100.55" }
        }),
    )
    .await;
    assert_ne!(fw_ok["result"]["isError"], Value::Bool(true), "{fw_ok}");
    assert_eq!(counters.firewall_adds.load(Ordering::SeqCst), 1);

    let fw_wg_denied = call_tool(
        fw_tok,
        "mikrotik_manage_wireguard",
        json!({
            "target": "interface",
            "action": "add",
            "params": { "name": "wg-unauthorized" }
        }),
    )
    .await;
    assert_eq!(fw_wg_denied["result"]["isError"], Value::Bool(true));
    assert!(
        fw_wg_denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("firewall-admin"),
        "{fw_wg_denied}"
    );

    let fw_rest_escape = call_tool(
        fw_tok,
        "mikrotik_rest_request",
        json!({ "method": "POST", "path": "ip/firewall/address-list/add", "body": { "list": "x", "address": "1.2.3.4" } }),
    )
    .await;
    assert_eq!(fw_rest_escape["result"]["isError"], Value::Bool(true));

    let fw_wg_read = call_tool(
        fw_tok,
        "mikrotik_manage_wireguard",
        json!({ "target": "interface", "action": "list", "response_format": "json" }),
    )
    .await;
    let wg_read_txt = fw_wg_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(wg_read_txt.contains("PUB_KEY_VISIBLE_123"), "{wg_read_txt}");
    assert!(
        !wg_read_txt.contains("SUPER_SECRET_WG_PRIVKEY_999") && wg_read_txt.contains("[REDACTED]"),
        "private-key must be redacted for firewall-admin: {wg_read_txt}"
    );

    // 2. vpn-operator: allowed WireGuard mutation, blocked firewall mutation
    let vpn_ok = call_tool(
        vpn_tok,
        "mikrotik_manage_wireguard",
        json!({
            "target": "interface",
            "action": "add",
            "params": { "name": "wg-branch" }
        }),
    )
    .await;
    assert_ne!(vpn_ok["result"]["isError"], Value::Bool(true), "{vpn_ok}");
    assert_eq!(counters.wireguard_adds.load(Ordering::SeqCst), 1);

    let vpn_fw_denied = call_tool(
        vpn_tok,
        "mikrotik_manage_firewall",
        json!({
            "table": "address-list",
            "action": "add",
            "params": { "list": "Block", "address": "198.51.100.56" }
        }),
    )
    .await;
    assert_eq!(vpn_fw_denied["result"]["isError"], Value::Bool(true));

    // 3. operator: allowed both firewall & WireGuard, blocked from gateway policy, users/PKI, and /user raw REST
    let op_pol_denied = call_tool(
        op_tok,
        "mikrotik_manage_gateway_policy",
        json!({
            "action": "upsert_token_policy",
            "policy_id": "esc",
            "role": "admin"
        }),
    )
    .await;
    assert_eq!(op_pol_denied["result"]["isError"], Value::Bool(true));

    let op_user_rest_denied = call_tool(
        op_tok,
        "mikrotik_rest_request",
        json!({
            "method": "POST",
            "path": "user/add",
            "body": { "name": "backdoor", "group": "full" }
        }),
    )
    .await;
    assert_eq!(op_user_rest_denied["result"]["isError"], Value::Bool(true));

    // Dashboard read-only access works for scoped roles, while POST /api/dashboard/policies returns 403
    let dash_ov: Value = client
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(op_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dash_ov["accessMode"], json!("operator"));
    assert_eq!(dash_ov["canManageSettings"], json!(false));

    let dash_pol_write = client
        .post(format!("{base_url}/api/dashboard/policies"))
        .bearer_auth(op_tok)
        .json(&json!({ "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dash_pol_write.status(), StatusCode::FORBIDDEN);

    gw.close().await;
    manager.close_all().await;
    ros_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

type CapturedOtlpBatch = (Option<String>, Value);

#[tokio::test]
async fn test_otlp_http_tracing_exporter_and_w3c_traceparent() {
    let (ros_port, _counters, ros_server) = spawn_mock_routeros_rest().await;

    let captured_batches: Arc<Mutex<Vec<CapturedOtlpBatch>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_batches);
    let otlp_app = Router::new().route(
        "/v1/traces",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let auth_hdr = headers
                    .get("x-otlp-token")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                cap.lock().unwrap().push((auth_hdr, body));
                (StatusCode::OK, Json(json!({})))
            }
        }),
    );
    let otlp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_port = otlp_listener.local_addr().unwrap().port();
    let otlp_server = tokio::spawn(async move {
        let _ = axum::serve(otlp_listener, otlp_app).await;
    });

    let db = Arc::new(GatewayDatabase::open(":memory:").unwrap());
    let admin_tok = "adm_otlp_token_123456";
    let rt = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        bearer_tokens: vec![admin_tok.to_string()],
        session_mode: Some("stateless".to_string()),
        json_response: Some(true),
        ..Default::default()
    };
    let (merged_rt, _, _, _) = db
        .bootstrap_and_load(&rt, false, || {
            Ok((vec![mock_profile(ros_port)], Some("r1".to_string())))
        })
        .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(
            db.list_router_profiles().unwrap(),
            db.get_default_router_id(),
            None,
            Map::new(),
            None,
            Some(Arc::clone(&db)),
        )
        .unwrap(),
    );
    let manager = RouterManager::new(
        reg,
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            ..Default::default()
        },
    )
    .unwrap();

    // Live-enable OTLP via base URL (verifying automatic `/v1/traces` normalization and header redaction)
    let mut patch = Map::new();
    patch.insert(
        "otlpEndpoint".to_string(),
        Value::String(format!("http://127.0.0.1:{otlp_port}")),
    );
    patch.insert(
        "otlpServiceName".to_string(),
        Value::String("mikrotik-gw-test".to_string()),
    );
    patch.insert(
        "otlpHeaders".to_string(),
        Value::String("x-otlp-token=secret-otlp-key".to_string()),
    );
    let updated = manager.apply_settings_patch(&patch, false).unwrap();
    assert_eq!(
        updated.otlp_endpoint.as_deref(),
        Some(format!("http://127.0.0.1:{otlp_port}/v1/traces").as_str())
    );
    let sanitized = updated.sanitized_for_output();
    assert!(sanitized.get("otlpHeaders").is_none());
    assert_eq!(sanitized["otlpHeadersConfigured"], Value::Bool(true));

    let gw = start_http_gateway(&merged_rt, Arc::clone(&manager))
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let resp: Value = client
        .post(format!("http://{}/mcp", gw.local_addr))
        .bearer_auth(admin_tok)
        .header("Accept", "application/json")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "mikrotik_system_info",
                "arguments": { "response_format": "json" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(resp["result"]["isError"], Value::Bool(true), "{resp}");

    // Deterministic flush hook (no sleep loop)
    manager.flush_traces().await;

    let batches = captured_batches.lock().unwrap().clone();
    assert_eq!(batches.len(), 1, "expected 1 OTLP batch, got {batches:?}");
    let (hdr, payload) = &batches[0];
    assert_eq!(hdr.as_deref(), Some("secret-otlp-key"));

    let res_attrs = payload["resourceSpans"][0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    assert!(res_attrs.iter().any(|a| {
        a["key"] == "service.name" && a["value"]["stringValue"] == "mikrotik-gw-test"
    }));

    let span = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["traceId"], json!("4bf92f3577b34da6a3ce929d0e0e4736"));
    assert_eq!(span["parentSpanId"], json!("00f067aa0ba902b7"));
    assert_eq!(span["name"], json!("tools/call mikrotik_system_info"));
    let span_attrs = span["attributes"].as_array().unwrap();
    assert!(span_attrs.iter().any(|a| {
        a["key"] == "mcp.tool.name" && a["value"]["stringValue"] == "mikrotik_system_info"
    }));
    assert_eq!(manager.otlp_status().exported_spans, 1);

    gw.close().await;
    manager.close_all().await;
    otlp_server.abort();
    ros_server.abort();
}

#[test]
fn test_multi_client_plugin_manifests_valid() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let json_files = [
        "plugins/mikrotik-mcp/plugin.json",
        "plugins/mikrotik-mcp/mcp_config.json",
        "plugins/mikrotik-mcp/.mcp.json",
        "plugins/mikrotik-mcp/.claude-plugin/plugin.json",
        "plugins/mikrotik-mcp/.codex-plugin/plugin.json",
        "plugins/mikrotik-mcp/.cursor-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".agents/plugins/marketplace.json",
        ".cursor-plugin/marketplace.json",
        "gemini-extension.json",
    ];
    for rel in json_files {
        let p = root.join(rel);
        let raw = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("missing plugin manifest {}: {e}", p.display()));
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", p.display()));
        assert!(parsed.is_object(), "{} must be a JSON object", p.display());
    }

    // Strict Antigravity plugin.json schema check
    let agy_raw = std::fs::read_to_string(root.join("plugins/mikrotik-mcp/plugin.json")).unwrap();
    let agy_val: Value = serde_json::from_str(&agy_raw).unwrap();
    let allowed_agy_keys = [
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "logo",
        "suggestedPrompts",
        "disabled",
    ];
    for k in agy_val.as_object().unwrap().keys() {
        assert!(
            allowed_agy_keys.contains(&k.as_str()),
            "Unexpected top-level key '{k}' in Antigravity plugin.json"
        );
    }
    let logo_rel = agy_val["logo"].as_str().unwrap();
    assert!(root.join("plugins/mikrotik-mcp").join(logo_rel).is_file());
    assert!(root
        .join("plugins/mikrotik-mcp/skills/mikrotik-routeros/SKILL.md")
        .is_file());

    // Rules in plugins/mikrotik-mcp/rules/AGENTS.md must be plain markdown with no YAML frontmatter
    let rules_md =
        std::fs::read_to_string(root.join("plugins/mikrotik-mcp/rules/AGENTS.md")).unwrap();
    assert!(
        !rules_md.trim_start().starts_with("---"),
        "Plugin rules/AGENTS.md must not contain YAML frontmatter"
    );
    assert!(root
        .join("plugins/mikrotik-mcp/scripts/launch.sh")
        .is_file());
}

struct ResetTestDir(std::path::PathBuf);

impl ResetTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for ResetTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed_bootstrapped_db(
    db_path: &Path,
    router_port: u16,
    tokens: &[&str],
) -> (Arc<GatewayDatabase>, GatewayRuntimeConfig, Arc<RouterManager>) {
    let db_str = db_path.to_string_lossy().into_owned();
    let db = Arc::new(GatewayDatabase::open(&db_str).unwrap());
    let mut rt = GatewayRuntimeConfig {
        transport: "http".to_string(),
        http_host: "127.0.0.1".to_string(),
        http_port: 0,
        http_path: "/mcp".to_string(),
        db_path: Some(db_str),
        dashboard_enabled: true,
        bearer_tokens: tokens.iter().map(|s| (*s).to_string()).collect(),
        session_mode: Some("stateless".to_string()),
        json_response: Some(true),
        ..Default::default()
    };
    rt.allowed_hosts = vec!["127.0.0.1".to_string(), "localhost".to_string()];
    let profile = mock_profile(router_port);
    let (merged_rt, profiles, def_id, _) = db
        .bootstrap_and_load(&rt, false, || Ok((vec![profile], Some("r1".to_string()))))
        .unwrap();
    let reg = Arc::new(
        RouterRegistry::new(profiles, def_id, None, Map::new(), None, Some(Arc::clone(&db)))
            .unwrap(),
    );
    let manager = RouterManager::new(
        reg,
        RouterManagerOptions {
            db: Some(Arc::clone(&db)),
            ..Default::default()
        },
    )
    .unwrap();
    (db, merged_rt, manager)
}

#[tokio::test]
async fn test_cli_token_reset_live_reload_and_revoke() {
    let dir = ResetTestDir::new("mcp_cli_reset");
    let db_path = dir.path("gateway.db");
    let old_admin_1 = "old-admin-one-token-123";
    let old_admin_2 = "old-admin-two-token-456";
    let ro_tok = "readonly-token-keep-789";

    let (db, merged_rt, manager) = seed_bootstrapped_db(&db_path, 65001, &[old_admin_1, old_admin_2]);
    db.upsert_access_policy("readonly-1", Some("ReadOnly"), "readonly", Some(ro_tok), true, Some(true))
        .unwrap();

    let gw = start_http_gateway(&merged_rt, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://{}", gw.local_addr);
    let client = reqwest::Client::new();

    // Verify both admins work before reset
    for tok in [old_admin_1, old_admin_2] {
        let resp = client
            .get(format!("{base_url}/api/dashboard/overview"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Simulate separate CLI process (`docker exec ... --reset-admin-token --revoke-other-admins`)
    let db_path_str = db_path.to_string_lossy().into_owned();
    let ext_db = GatewayDatabase::open(&db_path_str).unwrap();
    let reset = ext_db.cli_reset_admin_token("admin-1", None, true).unwrap();
    ext_db.close();
    assert_eq!(reset.summary.id, "admin-1");
    assert_eq!(reset.revoked_other_admins, 1);
    assert_ne!(reset.token, old_admin_1);

    // Without restarting or manually notifying `gw`, new token works immediately and old admins fail
    for old_tok in [old_admin_1, old_admin_2] {
        let denied = client
            .get(format!("{base_url}/api/dashboard/overview"))
            .bearer_auth(old_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }

    let ro_ok = client
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(ro_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(ro_ok.status(), StatusCode::OK);

    let ov_resp = client
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(&reset.token)
        .send()
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), StatusCode::OK);
    let ov_json: Value = ov_resp.json().await.unwrap();
    assert_eq!(ov_json["defaultRouter"], "r1");
    assert_eq!(ov_json["routers"].as_array().map(Vec::len), Some(1));

    let mcp_ok = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&reset.token)
        .header("Accept", "application/json")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_ok.status(), StatusCode::OK);

    gw.close().await;
    manager.close_all().await;
}

#[tokio::test]
async fn test_volume_trigger_reset_code_and_dashboard_endpoint() {
    let dir = ResetTestDir::new("mcp_vol_reset");
    let db_path = dir.path("gateway.db");
    let old_tok = "old-admin-volume-reset-1";
    let (db, merged_rt, manager) = seed_bootstrapped_db(&db_path, 65002, &[old_tok]);
    let gw = start_http_gateway(&merged_rt, Arc::clone(&manager)).await.unwrap();
    let base_url = format!("http://{}", gw.local_addr);
    let client = reqwest::Client::new();

    let st0: Value = client
        .get(format!("{base_url}/api/dashboard/setup/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st0["setupRequired"], json!(false));
    assert_eq!(st0["resetRequired"], json!(false));

    // Symlink triggers must be rejected
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", dir.path("reset-admin-token")).unwrap();
        assert!(db.process_reset_trigger_file().is_err());
        assert!(!dir.path("reset-code.txt").exists());
        std::fs::remove_file(dir.path("reset-admin-token")).unwrap();
    }

    // Regular trigger file creates reset-code.txt (0600) and consumes trigger via status check
    std::fs::write(dir.path("reset-admin-token"), b"").unwrap();
    let st_resp = client
        .get(format!("{base_url}/api/dashboard/setup/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_text = st_resp.text().await.unwrap();
    let st1: Value = serde_json::from_str(&st_text).unwrap();
    assert_eq!(st1["setupRequired"], json!(false));
    assert_eq!(st1["resetRequired"], json!(true));
    assert!(!dir.path("reset-admin-token").exists());

    let reset_code_path = dir.path("reset-code.txt");
    let reset_code = std::fs::read_to_string(&reset_code_path).unwrap();
    let reset_code = reset_code.trim();
    assert_eq!(reset_code.len(), 32);
    assert!(!st_text.contains(reset_code));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&reset_code_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Cross-origin POST must be blocked before handling reset code
    let csrf_resp = client
        .post(format!("{base_url}/api/dashboard/reset-token"))
        .header("Origin", "https://evil.example")
        .json(&json!({ "resetCode": reset_code, "adminToken": "new-admin-token-123456" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);

    let same_origin = base_url.clone();
    // Invalid reset code returns 403 and preserves reset-code.txt
    let bad_code = client
        .post(format!("{base_url}/api/dashboard/reset-token"))
        .header("Origin", &same_origin)
        .json(&json!({ "resetCode": "00000000000000000000000000000000" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_code.status(), StatusCode::FORBIDDEN);
    assert!(reset_code_path.exists());

    // Valid code cannot equal new adminToken
    let same_tok = client
        .post(format!("{base_url}/api/dashboard/reset-token"))
        .header("Origin", &same_origin)
        .json(&json!({ "resetCode": reset_code, "adminToken": reset_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(same_tok.status(), StatusCode::BAD_REQUEST);

    // Redeem one-time reset code with custom token
    let new_tok = "recovered-admin-token-999";
    let ok_resp = client
        .post(format!("{base_url}/api/dashboard/reset-token"))
        .header("Origin", &same_origin)
        .json(&json!({ "resetCode": reset_code, "adminToken": new_tok }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["ok"], json!(true));
    assert_eq!(ok_json["adminToken"], json!(new_tok));
    assert_eq!(ok_json["restartRequired"], json!(false));
    assert!(!reset_code_path.exists());

    // Replay returns 409 Conflict
    let replay = client
        .post(format!("{base_url}/api/dashboard/reset-token"))
        .header("Origin", &same_origin)
        .json(&json!({ "resetCode": reset_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);

    // Old token denied, new token works & routers preserved
    let denied = client
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(old_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let ov: Value = client
        .get(format!("{base_url}/api/dashboard/overview"))
        .bearer_auth(new_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov["defaultRouter"], "r1");

    manager.audit_logger.flush().await;
    let logs: Value = client
        .get(format!("{base_url}/api/dashboard/audit-log"))
        .bearer_auth(new_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(logs["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "policy:reset_admin_token"));

    gw.close().await;
    manager.close_all().await;
}

#[test]
fn test_binary_cli_reset_admin_token_and_reset_code() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = ResetTestDir::new("mcp_bin_reset");
    let db_path = dir.path("gateway.db");
    let bin = env!("CARGO_BIN_EXE_mikrotik-mcp-gateway");

    // Seed initial router profile so DB is non-empty and ensure reset preserves it
    {
        let db = GatewayDatabase::open(db_path.to_str().unwrap()).unwrap();
        let mut profile = mock_profile(65003);
        profile.id = "keep-r1".to_string();
        db.upsert_router_profile(&profile).unwrap();
        db.upsert_access_policy("admin-1", Some("Admin"), "admin", Some("initial-secret-123"), false, Some(true))
            .unwrap();
        db.close();
    }

    // Passing secrets via CLI argv must be rejected
    let bad_cli = Command::new(bin)
        .args(["--db-path", db_path.to_str().unwrap(), "--reset-admin-token", "--token", "secret-on-argv"])
        .output()
        .unwrap();
    assert!(!bad_cli.status.success());

    // Reset via --token-stdin
    let mut child = Command::new(bin)
        .args(["--db-path", db_path.to_str().unwrap(), "--reset-admin-token", "--token-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"stdin-admin-token-456\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Issue one-time reset code file via --reset-token-code
    let code_cmd = Command::new(bin)
        .args(["--db-path", db_path.to_str().unwrap(), "--reset-token-code"])
        .output()
        .unwrap();
    assert!(
        code_cmd.status.success(),
        "{}",
        String::from_utf8_lossy(&code_cmd.stderr)
    );
    let reset_code = std::fs::read_to_string(dir.path("reset-code.txt")).unwrap();

    // Rotate admin-2 and revoke admin-1 cleanly via generated token
    let rotate_cmd = Command::new(bin)
        .args([
            "--db-path",
            db_path.to_str().unwrap(),
            "--reset-admin-token",
            "--policy-id",
            "admin-2",
            "--revoke-other-admins",
        ])
        .output()
        .unwrap();
    assert!(
        rotate_cmd.status.success(),
        "{}",
        String::from_utf8_lossy(&rotate_cmd.stderr)
    );
    let stdout = String::from_utf8_lossy(&rotate_cmd.stdout);
    let generated_tok = stdout
        .lines()
        .find_map(|l| l.strip_prefix("New Admin Bearer Token: "))
        .expect("missing generated token on stdout")
        .trim()
        .to_string();

    let reopened = GatewayDatabase::open(db_path.to_str().unwrap()).unwrap();
    assert!(!reopened.verify_reset_code(reset_code.trim()));
    assert!(!dir.path("reset-code.txt").exists());
    assert!(reopened.verify_bearer_token("stdin-admin-token-456").is_none());
    assert_eq!(
        reopened.verify_bearer_token(&generated_tok).map(|p| p.id),
        Some("admin-2".to_string())
    );
    assert_eq!(reopened.list_router_profiles().unwrap().len(), 1);
    assert_eq!(reopened.list_router_profiles().unwrap()[0].id, "keep-r1");
}
