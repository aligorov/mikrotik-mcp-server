use crate::errors::AppResult;
pub use crate::net_safety::{normalize_otlp_traces_endpoint, parse_otlp_headers};
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use url::Url;

const OTLP_QUEUE_CAPACITY: usize = 512;
const OTLP_BATCH_MAX: usize = 64;
const OTLP_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const OTLP_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
}

impl TraceContext {
    /// Parses a W3C `traceparent` header (`00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>`).
    pub fn parse_traceparent(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 4 || parts[0].len() != 2 {
            return None;
        }
        let ver = u8::from_str_radix(parts[0], 16).ok()?;
        if ver == 0xff {
            return None;
        }
        let tid = parts[1].to_ascii_lowercase();
        let sid = parts[2].to_ascii_lowercase();
        if tid.len() != 32
            || !tid.bytes().all(|b| b.is_ascii_hexdigit())
            || tid.bytes().all(|b| b == b'0')
        {
            return None;
        }
        if sid.len() != 16
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
            || sid.bytes().all(|b| b == b'0')
        {
            return None;
        }
        let flags = u8::from_str_radix(parts[3], 16).ok()?;
        Some(Self {
            trace_id: tid,
            parent_span_id: Some(sid),
            sampled: (flags & 0x01) != 0,
        })
    }

    pub fn new_root() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        if bytes.iter().all(|&b| b == 0) {
            bytes[15] = 1;
        }
        Self {
            trace_id: hex::encode(bytes),
            parent_span_id: None,
            sampled: true,
        }
    }
}

pub fn generate_span_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    if bytes.iter().all(|&b| b == 0) {
        bytes[7] = 1;
    }
    hex::encode(bytes)
}

pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
pub struct OtlpExporterConfig {
    pub endpoint: Option<String>,
    pub service_name: String,
    pub headers: Vec<(String, String)>,
}

impl OtlpExporterConfig {
    pub fn normalized(
        raw_endpoint: Option<&str>,
        raw_service_name: Option<&str>,
        raw_headers: Option<&str>,
    ) -> AppResult<Self> {
        let endpoint = match raw_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ep) => Some(normalize_otlp_traces_endpoint(ep)?),
            None => None,
        };
        let service_name = raw_service_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("mikrotik-mcp-gateway")
            .to_string();
        let headers = match raw_headers.map(str::trim).filter(|s| !s.is_empty()) {
            Some(h) => parse_otlp_headers(h)?,
            None => Vec::new(),
        };
        Ok(Self {
            endpoint,
            service_name,
            headers,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum OtlpAttrValue {
    Str(String),
    Bool(bool),
    Int(i64),
}

impl OtlpAttrValue {
    fn to_otlp_json(&self) -> Value {
        match self {
            Self::Str(s) => serde_json::json!({ "stringValue": s }),
            Self::Bool(b) => serde_json::json!({ "boolValue": b }),
            Self::Int(i) => serde_json::json!({ "intValue": i.to_string() }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompletedSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    pub is_error: bool,
    pub status_message: Option<String>,
    pub attributes: Vec<(String, OtlpAttrValue)>,
}

impl CompletedSpan {
    fn to_otlp_json(&self) -> Value {
        let attrs: Vec<Value> = self
            .attributes
            .iter()
            .map(|(k, v)| {
                serde_json::json!({
                    "key": k,
                    "value": v.to_otlp_json(),
                })
            })
            .collect();
        let mut status = serde_json::Map::new();
        status.insert(
            "code".to_string(),
            Value::Number(if self.is_error { 2 } else { 1 }.into()),
        );
        if let Some(ref msg) = self.status_message {
            status.insert("message".to_string(), Value::String(msg.clone()));
        }
        let mut span = serde_json::Map::new();
        span.insert("traceId".to_string(), Value::String(self.trace_id.clone()));
        span.insert("spanId".to_string(), Value::String(self.span_id.clone()));
        if let Some(ref pid) = self.parent_span_id {
            if !pid.is_empty() {
                span.insert("parentSpanId".to_string(), Value::String(pid.clone()));
            }
        }
        span.insert("name".to_string(), Value::String(self.name.clone()));
        span.insert("kind".to_string(), Value::Number(2.into())); // SPAN_KIND_SERVER
        span.insert(
            "startTimeUnixNano".to_string(),
            Value::String(self.start_unix_ns.to_string()),
        );
        span.insert(
            "endTimeUnixNano".to_string(),
            Value::String(self.end_unix_ns.max(self.start_unix_ns).to_string()),
        );
        span.insert("attributes".to_string(), Value::Array(attrs));
        span.insert("status".to_string(), Value::Object(status));
        Value::Object(span)
    }
}

enum WorkerMsg {
    Span(CompletedSpan),
    Flush(oneshot::Sender<()>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtlpTracerStatus {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub service_name: String,
    pub exported_spans: u64,
    pub export_failures: u64,
    pub dropped_spans: u64,
}

/// Zero-dependency OpenTelemetry OTLP/HTTP JSON trace exporter (`POST /v1/traces`).
pub struct OtlpTracer {
    enabled: AtomicBool,
    config: Arc<RwLock<OtlpExporterConfig>>,
    tx: mpsc::Sender<WorkerMsg>,
    exported_spans: Arc<AtomicU64>,
    export_failures: Arc<AtomicU64>,
    dropped_spans: Arc<AtomicU64>,
}

impl OtlpTracer {
    pub fn new(initial: OtlpExporterConfig, server_version: String) -> Arc<Self> {
        let is_enabled = initial.endpoint.is_some();
        let config = Arc::new(RwLock::new(initial));
        let (tx, mut rx) = mpsc::channel::<WorkerMsg>(OTLP_QUEUE_CAPACITY);
        let exported_spans = Arc::new(AtomicU64::new(0));
        let export_failures = Arc::new(AtomicU64::new(0));
        let dropped_spans = Arc::new(AtomicU64::new(0));

        let cfg_worker = Arc::clone(&config);
        let exp_cnt = Arc::clone(&exported_spans);
        let fail_cnt = Arc::clone(&export_failures);
        let client = Client::builder()
            .timeout(OTLP_HTTP_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut batch: Vec<CompletedSpan> = Vec::with_capacity(OTLP_BATCH_MAX);
                let mut ticker = tokio::time::interval(OTLP_FLUSH_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                loop {
                    tokio::select! {
                        biased;
                        maybe_msg = rx.recv() => {
                            match maybe_msg {
                                Some(WorkerMsg::Span(span)) => {
                                    batch.push(span);
                                    if batch.len() >= OTLP_BATCH_MAX {
                                        Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                                    }
                                }
                                Some(WorkerMsg::Flush(ack)) => {
                                    while let Ok(queued) = rx.try_recv() {
                                        match queued {
                                            WorkerMsg::Span(s) => {
                                                batch.push(s);
                                                if batch.len() >= OTLP_BATCH_MAX {
                                                    Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                                                }
                                            }
                                            WorkerMsg::Flush(other_ack) => {
                                                Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                                                let _ = other_ack.send(());
                                            }
                                        }
                                    }
                                    Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                                    let _ = ack.send(());
                                }
                                None => {
                                    Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                                    break;
                                }
                            }
                        }
                        _ = ticker.tick(), if !batch.is_empty() => {
                            Self::export_batch(&client, &cfg_worker, &server_version, &mut batch, &exp_cnt, &fail_cnt).await;
                        }
                    }
                }
            });
        }

        Arc::new(Self {
            enabled: AtomicBool::new(is_enabled),
            config,
            tx,
            exported_spans,
            export_failures,
            dropped_spans,
        })
    }

    async fn export_batch(
        client: &Client,
        cfg_lock: &RwLock<OtlpExporterConfig>,
        server_version: &str,
        batch: &mut Vec<CompletedSpan>,
        exported_cnt: &AtomicU64,
        fail_cnt: &AtomicU64,
    ) {
        if batch.is_empty() {
            return;
        }
        let spans = std::mem::take(batch);
        let cfg = cfg_lock.read().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(endpoint) = cfg.endpoint else {
            return;
        };

        let count = spans.len() as u64;
        let span_vals: Vec<Value> = spans.iter().map(CompletedSpan::to_otlp_json).collect();
        let payload = serde_json::json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": cfg.service_name } },
                        { "key": "service.version", "value": { "stringValue": server_version } },
                    ]
                },
                "scopeSpans": [{
                    "scope": {
                        "name": "mikrotik-mcp-gateway",
                        "version": server_version,
                    },
                    "spans": span_vals,
                }]
            }]
        });

        let mut req = client
            .post(&endpoint)
            .header("content-type", "application/json");
        for (k, v) in &cfg.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        match req.json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                exported_cnt.fetch_add(count, Ordering::Relaxed);
            }
            _ => {
                fail_cnt.fetch_add(count, Ordering::Relaxed);
            }
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn reconfigure(&self, next: OtlpExporterConfig) {
        let en = next.endpoint.is_some();
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = next;
        self.enabled.store(en, Ordering::Relaxed);
    }

    pub fn record_span(&self, span: CompletedSpan) {
        if !self.is_enabled() {
            return;
        }
        if self.tx.try_send(WorkerMsg::Span(span)).is_err() {
            self.dropped_spans.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Deterministic flush hook for graceful shutdown and integration tests.
    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(WorkerMsg::Flush(ack_tx)).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(6), ack_rx).await;
        }
    }

    pub fn status(&self) -> OtlpTracerStatus {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner()).clone();
        let redacted_ep = cfg.endpoint.as_deref().map(|ep| {
            Url::parse(ep)
                .ok()
                .map(|u| format!("{}://{}{}", u.scheme(), u.host_str().unwrap_or(""), u.path()))
                .unwrap_or_else(|| "[configured]".to_string())
        });
        OtlpTracerStatus {
            enabled: self.is_enabled(),
            endpoint: redacted_ep,
            service_name: cfg.service_name,
            exported_spans: self.exported_spans.load(Ordering::Relaxed),
            export_failures: self.export_failures.load(Ordering::Relaxed),
            dropped_spans: self.dropped_spans.load(Ordering::Relaxed),
        }
    }
}
