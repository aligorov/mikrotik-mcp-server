use crate::clients::RouterManager;
use crate::server::elicitation::ElicitationBroker;
use crate::server::mcp_handler::{handle_jsonrpc_payload, McpSessionContext};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Semaphore};

const MAX_STDIO_LINE_BYTES: usize = 1024 * 1024;
const MAX_STDIO_CONCURRENCY: usize = 32;
const STDIO_OUT_QUEUE: usize = 128;

pub async fn run_stdio_gateway(
    manager: Arc<RouterManager>,
    read_only_mode: bool,
    deny_power_actions: bool,
) {
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(STDIO_OUT_QUEUE);
    let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<Value>();
    let fwd_tx = out_tx.clone();
    let fwd_task = tokio::spawn(async move {
        while let Some(msg) = notify_rx.recv().await {
            if fwd_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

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

    let elicitation = Arc::new(ElicitationBroker::new());
    let session = McpSessionContext {
        access_mode: if read_only_mode {
            "readonly".to_string()
        } else {
            "admin".to_string()
        },
        deny_power_actions,
        notify_tx: Some(notify_tx),
        elicitation: Some(Arc::clone(&elicitation)),
        trace_parent: None,
    };

    let sem = Arc::new(Semaphore::new(MAX_STDIO_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let mut limited = (&mut reader).take((MAX_STDIO_LINE_BYTES + 1) as u64);
        let n = match limited.read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if n > MAX_STDIO_LINE_BYTES {
            // Drain remainder of oversized line
            let mut discard = Vec::new();
            let _ = reader.read_until(b'\n', &mut discard).await;
            let _ = out_tx
                .send(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Request line exceeds 1 MiB limit" },
                }))
                .await;
            continue;
        }
        while tasks.try_join_next().is_some() {}
        let Ok(trimmed) = std::str::from_utf8(&buf) else {
            let _ = out_tx
                .send(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Invalid UTF-8" },
                }))
                .await;
            continue;
        };
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let _ = out_tx
                    .send(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": "Parse error" },
                    }))
                    .await;
                continue;
            }
        };

        let Some(parsed) = elicitation.intercept_incoming_responses(parsed) else {
            continue;
        };

        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let mgr = Arc::clone(&manager);
        let sess = session.clone();
        let reply_tx = out_tx.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Some(reply) = handle_jsonrpc_payload(&mgr, &sess, parsed).await {
                let _ = reply_tx.send(reply).await;
            }
        });
    }

    drop(session);
    drop(out_tx);
    while tasks.join_next().await.is_some() {}
    let _ = fwd_task.await;
    let _ = writer_task.await;
}
