use crate::rbac::RiskyMutationPrompt;
use rand::RngCore;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_ELICITATION_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationOutcome {
    Approved,
    Declined(String),
    Unavailable,
}

/// Tracks client `elicitation` capability and correlates server-initiated
/// `elicitation/create` JSON-RPC requests with client responses over stdio or Streamable HTTP SSE.
#[derive(Default)]
pub struct ElicitationBroker {
    client_supported: AtomicBool,
    pending: Mutex<HashMap<String, oneshot::Sender<Value>>>,
}

struct PendingGuard<'a> {
    broker: &'a ElicitationBroker,
    id_key: String,
    disarmed: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut guard = self
                .broker
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.id_key);
        }
    }
}

fn canonical_rpc_id(id: &Value) -> Option<String> {
    match id {
        Value::String(s) if !s.is_empty() => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        _ => None,
    }
}

fn is_jsonrpc_response_object(obj: &serde_json::Map<String, Value>) -> bool {
    obj.contains_key("id")
        && !obj.contains_key("method")
        && (obj.contains_key("result") || obj.contains_key("error"))
}

impl ElicitationBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_supported(supported: bool) -> Self {
        Self {
            client_supported: AtomicBool::new(supported),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn record_initialize_capabilities(&self, init_params: Option<&Value>) {
        let supported = init_params
            .and_then(|p| p.get("capabilities"))
            .and_then(|c| c.get("elicitation"))
            .is_some_and(Value::is_object);
        self.client_supported.store(supported, Ordering::Relaxed);
    }

    pub fn supports_elicitation(&self) -> bool {
        self.client_supported.load(Ordering::Relaxed)
    }

    /// Inspects an incoming JSON-RPC payload (single object or batch).
    /// Resolves any matching pending `elicitation/create` requests and returns:
    /// - `None` if every item in `payload` was a client response (nothing left to dispatch as a request).
    /// - `Some(remaining)` if there are still JSON-RPC requests/notifications to process.
    pub fn intercept_incoming_responses(&self, payload: Value) -> Option<Value> {
        match payload {
            Value::Object(obj) => {
                if is_jsonrpc_response_object(&obj) {
                    self.resolve_single_response(Value::Object(obj));
                    None
                } else {
                    Some(Value::Object(obj))
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    return Some(Value::Array(items));
                }
                let mut remaining = Vec::new();
                for item in items {
                    if let Value::Object(obj) = item {
                        if is_jsonrpc_response_object(&obj) {
                            self.resolve_single_response(Value::Object(obj));
                            continue;
                        }
                        remaining.push(Value::Object(obj));
                    } else {
                        remaining.push(item);
                    }
                }
                if remaining.is_empty() {
                    None
                } else {
                    Some(Value::Array(remaining))
                }
            }
            other => Some(other),
        }
    }

    fn resolve_single_response(&self, msg: Value) -> bool {
        let Some(id_key) = msg.get("id").and_then(canonical_rpc_id) else {
            return false;
        };
        let tx_opt = {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&id_key)
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(msg);
            true
        } else {
            false
        }
    }

    pub async fn request_confirmation(
        &self,
        outbound_tx: Option<&mpsc::UnboundedSender<Value>>,
        prompt: &RiskyMutationPrompt,
        timeout: Duration,
    ) -> ElicitationOutcome {
        if !self.supports_elicitation() {
            return ElicitationOutcome::Unavailable;
        }
        let Some(tx_out) = outbound_tx else {
            return ElicitationOutcome::Unavailable;
        };

        let mut rand_b = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut rand_b);
        let req_id_str = format!("elicit-{}", hex::encode(rand_b));
        let id_val = Value::String(req_id_str.clone());
        let id_key = canonical_rpc_id(&id_val).expect("valid string id");

        let (resp_tx, resp_rx) = oneshot::channel::<Value>();
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= 256 {
                return ElicitationOutcome::Declined(
                    "Too many concurrent elicitation requests pending in this session.".to_string(),
                );
            }
            guard.insert(id_key.clone(), resp_tx);
        }
        let mut pending_guard = PendingGuard {
            broker: self,
            id_key,
            disarmed: false,
        };

        let request_payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "method": "elicitation/create",
            "params": {
                "message": prompt.format_message(),
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "confirm": {
                            "type": "boolean",
                            "title": "Confirm execution",
                            "description": prompt.summary,
                            "default": false
                        }
                    },
                    "required": ["confirm"]
                }
            }
        });

        if tx_out.send(request_payload).is_err() {
            return ElicitationOutcome::Unavailable;
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(resp)) => {
                pending_guard.disarmed = true;
                if let Some(err_obj) = resp.get("error") {
                    let msg = err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("Client returned JSON-RPC error for elicitation/create");
                    return ElicitationOutcome::Declined(format!(
                        "Operation cancelled: elicitation failed ({msg})."
                    ));
                }
                let Some(result) = resp.get("result") else {
                    return ElicitationOutcome::Declined(
                        "Operation cancelled: invalid elicitation response.".to_string(),
                    );
                };
                let action = result
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("cancel");
                let confirmed = result
                    .get("content")
                    .and_then(|c| c.get("confirm"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if action == "accept" && confirmed {
                    ElicitationOutcome::Approved
                } else if action == "accept" {
                    ElicitationOutcome::Declined(
                        "Operation cancelled: operator did not check 'confirm=true' in elicitation.".to_string(),
                    )
                } else {
                    ElicitationOutcome::Declined(format!(
                        "Operation cancelled by operator via MCP Elicitation (action='{action}')."
                    ))
                }
            }
            Ok(Err(_)) => ElicitationOutcome::Declined(
                "Operation cancelled: elicitation channel closed before confirmation.".to_string(),
            ),
            Err(_) => ElicitationOutcome::Declined(format!(
                "Operation cancelled: timed out after {}s waiting for MCP Elicitation approval.",
                timeout.as_secs()
            )),
        }
    }
}
