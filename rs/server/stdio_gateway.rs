use crate::clients::RouterManager;
use crate::server::mcp_handler::{handle_jsonrpc_payload, McpSessionContext};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

pub async fn run_stdio_gateway(
    manager: Arc<RouterManager>,
    read_only_mode: bool,
    deny_power_actions: bool,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    let writer_task = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(msg) = out_rx.recv().await {
            if let Ok(mut line) = serde_json::to_vec(&msg) {
                line.push(b'\n');
                if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
                    break;
                }
            }
        }
    });

    let session = McpSessionContext {
        access_mode: if read_only_mode {
            "readonly".to_string()
        } else {
            "admin".to_string()
        },
        deny_power_actions,
        notify_tx: Some(out_tx.clone()),
    };

    let mut tasks = tokio::task::JoinSet::new();
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        while tasks.try_join_next().is_some() {}
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let _ = out_tx.send(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Parse error" },
                }));
                continue;
            }
        };

        let mgr = Arc::clone(&manager);
        let sess = session.clone();
        let reply_tx = out_tx.clone();
        tasks.spawn(async move {
            if let Some(reply) = handle_jsonrpc_payload(&mgr, &sess, parsed).await {
                let _ = reply_tx.send(reply);
            }
        });
    }

    drop(session);
    drop(out_tx);
    while tasks.join_next().await.is_some() {}
    let _ = writer_task.await;
}
