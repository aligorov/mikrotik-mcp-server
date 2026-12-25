use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager, RunCommandOptions};
use crate::config::RouterRegistry;
use crate::errors::{AppError, AppResult};
use crate::logging::McpAuditEntry;
use crate::ros_val::{
    is_truthy_ros_bool, now_iso, parse_duration_str_sec, parse_router_os_duration_sec, RosMap,
    RosMapExt,
};
use crate::server::ip_filter::parse_ip;
use crate::storage::{GatewayDatabase, IncidentCard, IncidentsDatabase};
use jiff::{SignedDuration, Timestamp};
use futures_util::future::join_all;
use rand::RngCore;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VrrpRole {
    Master,
    Backup,
    Failure,
    Invalid,
    Unknown,
}

impl VrrpRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Master => "MASTER",
            Self::Backup => "BACKUP",
            Self::Failure => "FAILURE",
            Self::Invalid => "INVALID",
            Self::Unknown => "UNKNOWN",
        }
    }
}

pub fn classify_vrrp_role(row: &RosMap) -> VrrpRole {
    if is_truthy_ros_bool(row.get("failure")) {
        return VrrpRole::Failure;
    }
    if is_truthy_ros_bool(row.get("invalid")) {
        return VrrpRole::Invalid;
    }
    let is_master = is_truthy_ros_bool(row.get("master"));
    let is_backup = is_truthy_ros_bool(row.get("backup"));
    if is_master && !is_backup {
        return VrrpRole::Master;
    }
    if is_backup && !is_master {
        return VrrpRole::Backup;
    }
    VrrpRole::Unknown
}

pub fn validate_webhook_url(raw: Option<&str>, allow_private_override: Option<bool>) -> AppResult<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let allow_priv = allow_private_override.unwrap_or_else(|| {
        !cfg!(feature = "container")
            && std::env::var("MCP_ALLOW_PRIVATE_WEBHOOKS")
                .ok()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    });
    let parsed = crate::net_safety::validate_external_url_static(
        trimmed,
        allow_priv,
        false,
        "Alert webhook URL",
    )?;
    Ok(Some(parsed.to_string()))
}

#[derive(Debug, Clone)]
pub struct FleetWatcherConfig {
    pub enabled: bool,
    pub interval_sec: u64,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub allow_private_webhooks: Option<bool>,
    pub cooldown_ms: u64,
    pub max_incidents: Option<usize>,
}

impl Default for FleetWatcherConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_sec: 60,
            webhook_url: None,
            webhook_secret: None,
            allow_private_webhooks: None,
            cooldown_ms: 15 * 60_000,
            max_incidents: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RouterObservedState {
    #[allow(dead_code)]
    reachable: bool,
    vrrp_role: HashMap<String, VrrpRole>,
    bgp_established: HashMap<String, bool>,
    wg_recent: HashMap<String, bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepSummary {
    pub swept_at: String,
    pub routers_checked: usize,
    pub new_incidents: Vec<IncidentCard>,
    pub auto_resolved_count: usize,
    pub open_incidents_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RecordIncidentInput {
    pub dedup_key: String,
    pub router: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub details: String,
    pub source: Option<String>,
    pub sensor_id: Option<String>,
    pub sid: Option<i64>,
    pub flow_id: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub proto: Option<String>,
    pub ja4: Option<String>,
    pub direction: Option<String>,
    pub remediation_state: Option<String>,
    pub ban_list: Option<String>,
    pub ban_expires_at: Option<String>,
    pub defer_persist: bool,
}

enum WebhookJob {
    Deliver { card: Box<IncidentCard>, urgent: bool, generation: u64 },
    Flush(oneshot::Sender<()>),
}

struct WatcherState {
    running: bool,
    interval_sec: u64,
    webhook_url: Option<String>,
    webhook_secret: Option<String>,
    incidents: Vec<IncidentCard>,
    prev_states: HashMap<String, RouterObservedState>,
    webhook_sent_at: HashMap<String, Instant>,
    webhook_tx: Option<mpsc::Sender<WebhookJob>>,
    webhook_generation: u64,
    webhook_failures: u64,
    dirty_incident_ids: HashSet<String>,
    incident_flush_failures: u64,
    last_sweep_at: Option<String>,
    total_sweeps: u64,
    last_webhook_error: Option<String>,
    timer_handle: Option<JoinHandle<()>>,
}

pub struct FleetWatcher {
    manager_ref: Mutex<Weak<RouterManager>>,
    incidents_db: Option<Arc<IncidentsDatabase>>,
    allow_private_webhooks: bool,
    cooldown: Duration,
    max_incidents: usize,
    initial_enabled: bool,
    state: Mutex<WatcherState>,
    sweep_mutex: AsyncMutex<()>,
    persistence: Mutex<()>,
    flush_scheduled: AtomicBool,
}

impl FleetWatcher {
    pub fn new(
        cfg: FleetWatcherConfig,
        incidents_db: Option<Arc<IncidentsDatabase>>,
        db: Option<Arc<GatewayDatabase>>,
    ) -> AppResult<Arc<Self>> {
        crate::ensure_rustls_crypto_provider();
        let interval_sec = cfg.interval_sec.max(15);
        let max_inc = cfg
            .max_incidents
            .unwrap_or(if incidents_db.is_some() { 5000 } else { 200 })
            .max(50);
        let allow_priv = cfg.allow_private_webhooks.or_else(|| {
            db.as_ref()
                .and_then(|d| d.get_persisted_settings())
                .and_then(|s| s.allow_private_webhooks)
        });
        let webhook_url = validate_webhook_url(cfg.webhook_url.as_deref(), allow_priv)?;
        let initial_incidents = incidents_db
            .as_ref()
            .map(|idb| idb.load_all(max_inc))
            .unwrap_or_default();

        Ok(Arc::new(Self {
            manager_ref: Mutex::new(Weak::new()),
            incidents_db,
            allow_private_webhooks: allow_priv.unwrap_or(false),
            cooldown: Duration::from_millis(cfg.cooldown_ms),
            max_incidents: max_inc,
            initial_enabled: cfg.enabled,
            state: Mutex::new(WatcherState {
                running: false,
                interval_sec,
                webhook_url,
                webhook_secret: cfg.webhook_secret,
                incidents: initial_incidents,
                prev_states: HashMap::new(),
                webhook_sent_at: HashMap::new(),
                webhook_tx: None,
                webhook_generation: 0,
                webhook_failures: 0,
                dirty_incident_ids: HashSet::new(),
                incident_flush_failures: 0,
                last_sweep_at: None,
                total_sweeps: 0,
                last_webhook_error: None,
                timer_handle: None,
            }),
            sweep_mutex: AsyncMutex::new(()),
            persistence: Mutex::new(()),
            flush_scheduled: AtomicBool::new(false),
        }))
    }

    pub fn bind_manager(self: &Arc<Self>, manager: &Arc<RouterManager>) {
        *self.manager_ref.lock().unwrap() = Arc::downgrade(manager);
        if self.initial_enabled {
            self.start();
        }
    }

    fn upgrade_manager(&self) -> Option<Arc<RouterManager>> {
        self.manager_ref.lock().unwrap().upgrade()
    }

    pub fn start(self: &Arc<Self>) {
        let mut guard = self.state.lock().unwrap();
        if guard.running {
            return;
        }
        guard.running = true;
        let interval = Duration::from_secs(guard.interval_sec.max(15));
        let weak_self = Arc::downgrade(self);
        guard.timer_handle = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // skip immediate tick at t=0, match JS setInterval
            loop {
                ticker.tick().await;
                let Some(watcher) = weak_self.upgrade() else {
                    break;
                };
                let _ = watcher.run_check_now(None).await;
            }
        }));
    }

    pub fn stop(&self) {
        let handle = {
            let mut guard = self.state.lock().unwrap();
            guard.running = false;
            guard.timer_handle.take()
        };
        if let Some(h) = handle {
            h.abort();
        }
    }

    // Coalesce bursts into one blocking job. Periodic flush and shutdown also
    // drain the dirty set, including changes made while SQLite was busy.
    fn schedule_flush(self: &Arc<Self>) {
        if self.incidents_db.is_none() || self.flush_scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let watcher = Arc::clone(self);
        let flush = move || {
            watcher.flush_persisted_incidents();
            watcher.flush_scheduled.store(false, Ordering::Release);
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(flush);
        } else {
            flush();
        }
    }

    pub fn flush_persisted_incidents(&self) {
        let Some(idb) = &self.incidents_db else {
            return;
        };
        // Serialize snapshot + commit with clear and shutdown. An older batch
        // must never overwrite a newer remediation state after a slow write.
        let _writer = self.persistence.lock().unwrap_or_else(|e| e.into_inner());
        let to_flush: Vec<IncidentCard> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.dirty_incident_ids.is_empty() {
                return;
            }
            let ids: HashSet<String> = std::mem::take(&mut guard.dirty_incident_ids);
            guard
                .incidents
                .iter()
                .filter(|c| ids.contains(&c.id))
                .cloned()
                .collect()
        };
        // Lock ordering: watcher.state is dropped before acquiring incidents_db.conn inside upsert_batch.
        if let Err(err) = idb.upsert_batch(&to_flush) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.incident_flush_failures += 1;
            let failed: HashSet<_> = to_flush.iter().map(|card| &card.id).collect();
            let WatcherState { incidents, dirty_incident_ids, .. } = &mut *state;
            dirty_incident_ids.extend(incidents.iter().filter(|c| failed.contains(&c.id)).map(|c| c.id.clone()));
            drop(state);
            eprintln!("[mikrotik-mcp-gateway] Warning: batched incident flush failed: {err}");
        }
    }

    pub fn configure(
        self: &Arc<Self>,
        enabled: Option<bool>,
        interval_sec: Option<u64>,
        webhook_url: Option<Option<String>>,
        webhook_secret: Option<Option<String>>,
    ) -> AppResult<()> {
        let was_running = {
            let mut guard = self.state.lock().unwrap();
            if let Some(iv) = interval_sec {
                guard.interval_sec = iv.clamp(15, 3600);
            }
            if let Some(url_opt) = webhook_url {
                guard.webhook_url = match url_opt {
                    None => None,
                    Some(ref s) if s.is_empty() => None,
                    Some(ref s) => validate_webhook_url(Some(s), Some(self.allow_private_webhooks))?,
                };
                guard.webhook_sent_at.clear();
                guard.webhook_generation += 1;
            }
            if let Some(sec_opt) = webhook_secret {
                guard.webhook_secret = sec_opt.filter(|s| !s.is_empty());
                guard.webhook_generation += 1;
            }
            guard.running
        };

        match enabled {
            Some(false) => self.stop(),
            Some(true) => {
                self.stop();
                self.start();
            }
            None if was_running && interval_sec.is_some() => {
                self.stop();
                self.start();
            }
            _ => {}
        }
        Ok(())
    }

    pub fn get_status(&self) -> Value {
        let guard = self.state.lock().unwrap();
        let open = guard.incidents.iter().filter(|i| i.status == "open").count();
        let ack = guard
            .incidents
            .iter()
            .filter(|i| i.status == "acknowledged")
            .count();
        let res = guard
            .incidents
            .iter()
            .filter(|i| i.status == "resolved")
            .count();
        let mut obj = serde_json::json!({
            "running": guard.running,
            "interval_sec": guard.interval_sec,
            "webhook_configured": guard.webhook_url.is_some(),
            "webhook_failures": guard.webhook_failures,
            "last_sweep_at": guard.last_sweep_at,
            "total_sweeps": guard.total_sweeps,
            "pending_incident_writes": guard.dirty_incident_ids.len(),
            "incident_flush_failures": guard.incident_flush_failures,
            "incidents": {
                "total": guard.incidents.len(),
                "open": open,
                "acknowledged": ack,
                "resolved": res,
            }
        });
        if let Some(err) = &guard.last_webhook_error {
            if let Some(m) = obj.as_object_mut() {
                m.insert("last_webhook_error".to_string(), Value::String(err.clone()));
            }
        }
        obj
    }

    pub fn list_incidents(
        &self,
        router: Option<&str>,
        severity: Option<&str>,
        category: Option<&str>,
        source: Option<&str>,
        status: Option<&str>,
    ) -> Vec<IncidentCard> {
        let guard = self.state.lock().unwrap();
        let mut list: Vec<IncidentCard> = guard
            .incidents
            .iter()
            .filter(|i| {
                if let Some(r) = router.filter(|s| !s.is_empty()) {
                    if i.router != r {
                        return false;
                    }
                }
                if let Some(s) = severity.filter(|s| !s.is_empty()) {
                    if i.severity != s {
                        return false;
                    }
                }
                if let Some(c) = category.filter(|s| !s.is_empty()) {
                    if i.category != c {
                        return false;
                    }
                }
                if let Some(src) = source.filter(|s| !s.is_empty()) {
                    if i.source.as_deref().unwrap_or("watcher") != src {
                        return false;
                    }
                }
                if let Some(st) = status.filter(|s| !s.is_empty() && *s != "all") {
                    if i.status != st {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        list
    }

    pub fn get_incident(&self, id: &str) -> Option<IncidentCard> {
        self.state
            .lock()
            .unwrap()
            .incidents
            .iter()
            .find(|i| i.id == id)
            .cloned()
    }

    pub fn update_incident_status(self: &Arc<Self>, id: &str, status: &str) -> AppResult<IncidentCard> {
        let updated = {
            let mut guard = self.state.lock().unwrap();
            let found = guard
                .incidents
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| AppError::msg(format!("Incident '{id}' not found.")))?;
            found.status = status.to_string();
            if status == "resolved" {
                found.resolved_at = Some(now_iso());
                if matches!(found.remediation_state.as_deref(), None | Some("none" | "suggested")) {
                    found.remediation_state = Some("resolved".to_string());
                }
            }
            let c = found.clone();
            if self.incidents_db.is_some() {
                guard.dirty_incident_ids.insert(c.id.clone());
            }
            c
        };
        self.schedule_flush();
        Ok(updated)
    }

    pub fn update_incident_remediation(
        self: &Arc<Self>,
        id: &str,
        remediation_state: &str,
        ban_list: Option<String>,
        ban_expires_at: Option<String>,
        status: Option<&str>,
    ) -> AppResult<IncidentCard> {
        let updated = {
            let mut guard = self.state.lock().unwrap();
            let found = guard
                .incidents
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| AppError::msg(format!("Incident '{id}' not found.")))?;
            found.remediation_state = Some(remediation_state.to_string());
            if ban_list.is_some() {
                found.ban_list = ban_list;
            }
            if ban_expires_at.is_some() {
                found.ban_expires_at = ban_expires_at;
            }
            if let Some(st) = status {
                found.status = st.to_string();
                if st == "resolved" {
                    found.resolved_at = Some(now_iso());
                }
            }
            let c = found.clone();
            if self.incidents_db.is_some() {
                guard.dirty_incident_ids.insert(c.id.clone());
            }
            c
        };
        self.schedule_flush();
        Ok(updated)
    }

    pub fn clear_incidents(&self, only_resolved: bool) -> AppResult<usize> {
        let _writer = self.persistence.lock().unwrap_or_else(|e| e.into_inner());
        let ids: HashSet<String> = self.state.lock().unwrap().incidents.iter()
            .filter(|c| !only_resolved || c.status == "resolved").map(|c| c.id.clone()).collect();
        if let Some(idb) = &self.incidents_db {
            idb.delete_incidents(&ids)?;
        }
        let mut state = self.state.lock().unwrap();
        state.incidents.retain(|card| !ids.contains(&card.id));
        state.dirty_incident_ids.retain(|id| !ids.contains(id));
        Ok(ids.len())
    }

    pub fn record_incident(self: &Arc<Self>, input: RecordIncidentInput) -> (IncidentCard, bool) {
        let now = now_iso();
        let transition = input.category == "vrrp" && input.dedup_key.contains(":vrrp:transition:");
        let (card, is_new, escalated) = {
            let mut guard = self.state.lock().unwrap();
            if let Some(existing) = guard
                .incidents
                .iter_mut()
                .find(|i| i.dedup_key == input.dedup_key && i.status != "resolved")
            {
                let rank = |s: &str| match s { "critical" => 2, "warning" => 1, _ => 0 };
                let escalated = rank(&input.severity) > rank(&existing.severity);
                existing.last_seen = now;
                existing.occurrences += 1;
                existing.title = input.title;
                existing.details = input.details;
                existing.severity = input.severity;
                if input.flow_id.is_some() {
                    existing.flow_id = input.flow_id;
                }
                if input.ja4.is_some() {
                    existing.ja4 = input.ja4;
                }
                if input.ban_list.is_some() {
                    existing.ban_list = input.ban_list;
                }
                if input.ban_expires_at.is_some() {
                    existing.ban_expires_at = input.ban_expires_at;
                }
                if input.remediation_state.is_some() {
                    existing.remediation_state = input.remediation_state;
                }
                let cloned = existing.clone();
                if self.incidents_db.is_some() {
                    guard.dirty_incident_ids.insert(cloned.id.clone());
                }
                (cloned, false, escalated)
            } else {
                let mut rand_bytes = [0u8; 4];
                rand::thread_rng().fill_bytes(&mut rand_bytes);
                let id = format!("inc-{}", hex::encode(rand_bytes));
                let card = IncidentCard {
                    id: id.clone(),
                    dedup_key: input.dedup_key,
                    ts: now.clone(),
                    last_seen: now,
                    resolved_at: None,
                    router: input.router,
                    severity: input.severity,
                    category: input.category,
                    source: Some(input.source.unwrap_or_else(|| "watcher".to_string())),
                    sensor_id: input.sensor_id,
                    sid: input.sid,
                    flow_id: input.flow_id,
                    src_ip: input.src_ip,
                    dst_ip: input.dst_ip,
                    dst_port: input.dst_port,
                    proto: input.proto,
                    ja4: input.ja4,
                    direction: input.direction,
                    remediation_state: Some(
                        input.remediation_state.unwrap_or_else(|| "none".to_string()),
                    ),
                    ban_list: input.ban_list,
                    ban_expires_at: input.ban_expires_at,
                    title: input.title,
                    details: input.details,
                    status: "open".to_string(),
                    occurrences: 1,
                };
                guard.incidents.insert(0, card.clone());
                if guard.incidents.len() > self.max_incidents {
                    let evict_idx = guard
                        .incidents
                        .iter()
                        .rposition(|i| {
                            i.source.as_deref().unwrap_or("watcher") != "watcher"
                                && i.status == "resolved"
                        })
                        .or_else(|| {
                            guard
                                .incidents
                                .iter()
                                .rposition(|i| i.source.as_deref().unwrap_or("watcher") != "watcher")
                        })
                        .or_else(|| {
                            guard.incidents.iter().rposition(|i| i.status == "resolved")
                        })
                        .unwrap_or(guard.incidents.len() - 1);
                    let evicted = guard.incidents.remove(evict_idx);
                    guard.dirty_incident_ids.remove(&evicted.id);
                }
                if self.incidents_db.is_some() && guard.incidents.first().is_some_and(|c| c.id == id) {
                    guard.dirty_incident_ids.insert(id);
                }
                (card, true, false)
            }
        };

        if !input.defer_persist {
            self.schedule_flush();
        }

        if is_new || escalated || transition {
            self.enqueue_webhook(&card, escalated || transition);
        }

        (card, is_new)
    }

    pub fn auto_resolve(self: &Arc<Self>, dedup_key: &str) -> bool {
        {
            let mut guard = self.state.lock().unwrap();
            let Some(existing) = guard
                .incidents
                .iter_mut()
                .find(|i| i.dedup_key == dedup_key && i.status != "resolved")
            else {
                return false;
            };
            existing.status = "resolved".to_string();
            existing.resolved_at = Some(now_iso());
            if self.incidents_db.is_some() {
                let id = existing.id.clone();
                guard.dirty_incident_ids.insert(id);
            }
        }
        self.schedule_flush();
        true
    }

    fn enqueue_webhook(self: &Arc<Self>, card: &IncidentCard, bypass_cooldown: bool) {
        let mut state = self.state.lock().unwrap();
        if state.webhook_url.is_none() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            state.webhook_failures += 1;
            state.last_webhook_error = Some("Webhook runtime unavailable".into());
            return;
        };
        let generation = state.webhook_generation;
        let tx = state.webhook_tx.get_or_insert_with(|| {
            let (tx, mut rx) = mpsc::channel(256);
            let weak = Arc::downgrade(self);
            runtime.spawn(async move {
                while let Some(job) = rx.recv().await {
                    match job {
                        WebhookJob::Deliver { card, urgent, generation } => {
                            let Some(watcher) = weak.upgrade() else { break };
                            watcher.dispatch_webhook(&card, urgent, generation).await;
                        }
                        WebhookJob::Flush(ack) => { let _ = ack.send(()); }
                    }
                }
            });
            tx
        });
        if tx.try_send(WebhookJob::Deliver {
            card: Box::new(card.clone()), urgent: bypass_cooldown, generation,
        }).is_err() {
            state.webhook_failures += 1;
            state.last_webhook_error = Some("Webhook queue unavailable or full".into());
        }
    }

    pub async fn flush_webhooks(&self) {
        let sender = self.state.lock().unwrap().webhook_tx.clone();
        if let Some(tx) = sender {
            let (ack, done) = oneshot::channel();
            if tx.send(WebhookJob::Flush(ack)).await.is_err() || done.await.is_err() {
                eprintln!("[mikrotik-mcp-gateway] Webhook delivery worker unavailable");
            }
        }
    }

    async fn dispatch_webhook(&self, card: &IncidentCard, bypass_cooldown: bool, generation: u64) {
        let (url, secret) = {
            let guard = self.state.lock().unwrap();
            // A queued incident belongs to the endpoint configured when it occurred.
            if guard.webhook_generation != generation {
                return;
            }
            let Some(url) = guard.webhook_url.clone() else {
                return;
            };
            if !bypass_cooldown && guard.webhook_sent_at.get(&card.dedup_key).is_some_and(|last| last.elapsed() < self.cooldown) {
                return;
            }
            (url, guard.webhook_secret.clone())
        };

        let event_key = format!("{}-{}", card.id, card.occurrences);
        let body = serde_json::json!({
            "event": "mikrotik_incident",
            "incident_id": card.id,
            "occurrences": card.occurrences,
            "ts": card.last_seen,
            "router": card.router,
            "severity": card.severity,
            "category": card.category,
            "title": card.title,
            "details": card.details,
        });
        let deadline = Duration::from_secs(8);
        for attempt in 0..3 {
            let send = async {
                // Recheck the target and pin the resolved addresses on every attempt.
                let (parsed, host, addrs) = crate::net_safety::validate_and_resolve_external_url(
                    &url, self.allow_private_webhooks, secret.is_some() && !self.allow_private_webhooks,
                    "Alert webhook URL",
                ).await?;
                let client = crate::net_safety::build_pinned_http_client(&host, &addrs, deadline)?;
                let mut req = client.post(parsed).header("Idempotency-Key", &event_key).json(&body);
                if let Some(sec) = &secret {
                    req = req.bearer_auth(sec);
                }
                req.send().await.map_err(|e| AppError::msg(e.without_url().to_string()))
            };
            let mut delay = Duration::from_millis(250 << attempt);
            let (message, retry) = match tokio::time::timeout(deadline, send).await {
                Ok(Ok(resp)) if resp.status().is_success() => {
                    let mut state = self.state.lock().unwrap();
                    if state.webhook_generation != generation {
                        return;
                    }
                    state.last_webhook_error = None;
                    if state.webhook_sent_at.len() >= 1024 {
                        state.webhook_sent_at.retain(|_, ts| ts.elapsed() < self.cooldown);
                        if state.webhook_sent_at.len() >= 1024 {
                            state.webhook_sent_at.clear();
                        }
                    }
                    state.webhook_sent_at.insert(card.dedup_key.clone(), Instant::now());
                    return;
                }
                Ok(Ok(resp)) => {
                    let status = resp.status().as_u16();
                    if let Some(seconds) = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok()) {
                        delay = delay.max(Duration::from_secs(seconds));
                    }
                    (format!("Webhook HTTP {status}"), matches!(status, 408 | 429 | 500..=599))
                }
                Ok(Err(err)) => (err.to_string(), !matches!(err, AppError::Validation(_))),
                Err(_) => ("Webhook delivery timeout".into(), true),
            };
            if !retry || attempt == 2 || delay > deadline {
                let mut state = self.state.lock().unwrap();
                state.last_webhook_error = Some(message);
                state.webhook_failures += 1;
                return;
            }
            tokio::time::sleep(delay).await;
            let state = self.state.lock().unwrap();
            if state.webhook_generation != generation {
                return;
            }
        }
    }

    pub async fn run_check_now(
        self: &Arc<Self>,
        target_router_ids: Option<Vec<String>>,
    ) -> AppResult<SweepSummary> {
        let _guard = self.sweep_mutex.lock().await;
        let Some(manager) = self.upgrade_manager() else {
            return Err(AppError::msg("RouterManager not available"));
        };

        let profiles = match target_router_ids {
            Some(ids) if !ids.is_empty() => ids
                .into_iter()
                .filter(|id| manager.registry.has(id))
                .filter_map(|id| manager.registry.resolve(Some(&id)).ok())
                .collect(),
            _ => manager.registry.list(),
        };

        let routers_checked = profiles.len();
        let futs = profiles.into_iter().map(|profile| {
            let watcher = Arc::clone(self);
            let mgr = Arc::clone(&manager);
            async move { watcher.sweep_single_router(&mgr, profile).await }
        });

        let results = join_all(futs).await;
        let mut new_incidents = Vec::new();
        let mut auto_resolved_count = 0_usize;
        for (mut inc, res_cnt) in results {
            new_incidents.append(&mut inc);
            auto_resolved_count += res_cnt;
        }

        let swept_at = now_iso();
        let open_incidents_count = {
            let mut guard = self.state.lock().unwrap();
            guard.last_sweep_at = Some(swept_at.clone());
            guard.total_sweeps += 1;
            guard.incidents.iter().filter(|i| i.status == "open").count()
        };

        Ok(SweepSummary {
            swept_at,
            routers_checked,
            new_incidents,
            auto_resolved_count,
            open_incidents_count,
        })
    }

    async fn sweep_single_router(
        self: &Arc<Self>,
        manager: &RouterManager,
        profile: crate::config::RouterProfile,
    ) -> (Vec<IncidentCard>, usize) {
        let mut new_incidents = Vec::new();
        let mut resolved_cnt = 0_usize;

        let Ok(proto_str) = manager.resolve_protocol(&profile, RequestedProtocol::Auto) else {
            return (new_incidents, resolved_cnt);
        };
        let proto = RequestedProtocol::parse_opt(Some(proto_str));
        let prev = self
            .state
            .lock()
            .unwrap()
            .prev_states
            .get(&profile.id)
            .cloned();

        let safe_query = |menu: &str, props: &str| {
            let rid = profile.id.clone();
            let mp = menu.to_string();
            let pr = props.to_string();
            async move {
                manager
                    .query_menu(QueryMenuOptions {
                        router_id: Some(rid),
                        menu_path: mp,
                        proplist: Some(pr),
                        protocol: proto,
                        ..Default::default()
                    })
                    .await
                    .ok()
                    .map(|r| r.items)
            }
        };

        let resource = safe_query(
            "system/resource",
            "cpu-load,free-memory,total-memory,free-hdd-space,total-hdd-space,bad-blocks,version",
        )
        .await;

        let offline_key = format!("{}:connectivity:offline", profile.id);
        let Some(res_items) = resource.filter(|v| !v.is_empty()) else {
            let (card, is_new) = self.record_incident(RecordIncidentInput {
                dedup_key: offline_key,
                router: profile.id.clone(),
                severity: "critical".to_string(),
                category: "connectivity".to_string(),
                title: format!("Router '{}' is unreachable", profile.id),
                details: format!(
                    "Failed to query /system/resource on {} via {proto_str}.",
                    profile.host
                ),
                ..Default::default()
            });
            if is_new {
                new_incidents.push(card);
            }
            self.state.lock().unwrap().prev_states.insert(
                profile.id,
                RouterObservedState {
                    reachable: false,
                    vrrp_role: prev.as_ref().map(|p| p.vrrp_role.clone()).unwrap_or_default(),
                    bgp_established: prev
                        .as_ref()
                        .map(|p| p.bgp_established.clone())
                        .unwrap_or_default(),
                    wg_recent: prev.as_ref().map(|p| p.wg_recent.clone()).unwrap_or_default(),
                },
            );
            return (new_incidents, resolved_cnt);
        };

        if self.auto_resolve(&offline_key) {
            resolved_cnt += 1;
        }

        let r0 = &res_items[0];
        let cpu_load = r0.f64_field("cpu-load").unwrap_or(0.0);
        let cpu_key = format!("{}:resources:cpu_high", profile.id);
        if cpu_load.is_finite() && cpu_load >= 90.0 {
            let (card, is_new) = self.record_incident(RecordIncidentInput {
                dedup_key: cpu_key,
                router: profile.id.clone(),
                severity: "warning".to_string(),
                category: "resources".to_string(),
                title: format!("High CPU load on '{}' ({cpu_load}%)", profile.id),
                details: format!("CPU utilization is {cpu_load}%. Run mikrotik_diagnostics(tool='cpu_profile') to identify the culprit."),
                ..Default::default()
            });
            if is_new {
                new_incidents.push(card);
            }
        } else if self.auto_resolve(&cpu_key) {
            resolved_cnt += 1;
        }

        let free_mem = r0.f64_field("free-memory").unwrap_or(0.0);
        let total_mem = r0.f64_field("total-memory").unwrap_or(0.0);
        let ram_key = format!("{}:resources:ram_low", profile.id);
        if total_mem > 0.0 && (free_mem / total_mem) < 0.10 {
            let pct = (free_mem / total_mem) * 100.0;
            let (card, is_new) = self.record_incident(RecordIncidentInput {
                dedup_key: ram_key,
                router: profile.id.clone(),
                severity: "warning".to_string(),
                category: "resources".to_string(),
                title: format!("Low free RAM on '{}' ({pct:.1}%)", profile.id),
                details: format!(
                    "Only {:.1} MiB free of {:.1} MiB.",
                    free_mem / (1024.0 * 1024.0),
                    total_mem / (1024.0 * 1024.0)
                ),
                ..Default::default()
            });
            if is_new {
                new_incidents.push(card);
            }
        } else if self.auto_resolve(&ram_key) {
            resolved_cnt += 1;
        }

        let free_hdd = r0.f64_field("free-hdd-space").unwrap_or(0.0);
        let total_hdd = r0.f64_field("total-hdd-space").unwrap_or(0.0);
        let bad_blocks = r0.f64_field("bad-blocks").unwrap_or(0.0);
        let hdd_key = format!("{}:storage:hdd_low", profile.id);
        if total_hdd > 0.0 && (free_hdd / total_hdd) < 0.15 {
            let pct = (free_hdd / total_hdd) * 100.0;
            let sev = if (free_hdd / total_hdd) < 0.08 {
                "critical"
            } else {
                "warning"
            };
            let (card, is_new) = self.record_incident(RecordIncidentInput {
                dedup_key: hdd_key,
                router: profile.id.clone(),
                severity: sev.to_string(),
                category: "storage".to_string(),
                title: format!("Low storage on '{}' ({pct:.1}% free)", profile.id),
                details: format!(
                    "Free HDD {:.1} MiB / {:.1} MiB.",
                    free_hdd / (1024.0 * 1024.0),
                    total_hdd / (1024.0 * 1024.0)
                ),
                ..Default::default()
            });
            if is_new {
                new_incidents.push(card);
            }
        } else if self.auto_resolve(&hdd_key) {
            resolved_cnt += 1;
        }

        if bad_blocks > 0.0 {
            let bb_key = format!("{}:storage:bad_blocks", profile.id);
            let (card, is_new) = self.record_incident(RecordIncidentInput {
                dedup_key: bb_key,
                router: profile.id.clone(),
                severity: "critical".to_string(),
                category: "storage".to_string(),
                title: format!("NAND bad blocks detected on '{}' ({bad_blocks}%)", profile.id),
                details: format!("RouterOS reports {bad_blocks}% bad blocks on flash storage."),
                ..Default::default()
            });
            if is_new {
                new_incidents.push(card);
            }
        }

        let (vrrp, bgp, wg_peers, logs) = tokio::join!(
            safe_query(
                "interface/vrrp",
                "name,running,master,backup,failure,invalid,disabled,vrid"
            ),
            safe_query("routing/bgp/session", "name,remote.address,established"),
            safe_query(
                "interface/wireguard/peers",
                "name,interface,endpoint-address,last-handshake,disabled"
            ),
            safe_query("log", "time,topics,message"),
        );

        let mut next_vrrp = match &vrrp {
            None => prev.as_ref().map(|p| p.vrrp_role.clone()).unwrap_or_default(),
            Some(_) => HashMap::new(),
        };
        if let Some(vrrp_rows) = vrrp {
            for v in vrrp_rows {
                if v.bool_field("disabled") {
                    continue;
                }
                let name = v
                    .opt_string("name")
                    .or_else(|| v.opt_string("vrid"))
                    .unwrap_or_else(|| "vrrp".to_string());
                let role = classify_vrrp_role(&v);
                next_vrrp.insert(name.clone(), role);

                let fault_key = format!("{}:vrrp:fault:{name}", profile.id);
                let unknown_key = format!("{}:vrrp:unknown:{name}", profile.id);
                let prev_role = prev.as_ref().and_then(|p| p.vrrp_role.get(&name)).copied();

                if role == VrrpRole::Failure || role == VrrpRole::Invalid {
                    let (card, is_new) = self.record_incident(RecordIncidentInput {
                        dedup_key: fault_key,
                        router: profile.id.clone(),
                        severity: if role == VrrpRole::Failure {
                            "critical"
                        } else {
                            "warning"
                        }
                        .to_string(),
                        category: "vrrp".to_string(),
                        title: format!("VRRP '{name}' in {} state on '{}'", role.as_str(), profile.id),
                        details: format!(
                            "VRRP interface '{name}' (VRID {}) reports failure={}, invalid={}, running={}.",
                            v.opt_string("vrid").unwrap_or_else(|| "?".to_string()),
                            v.opt_string("failure").unwrap_or_else(|| "false".to_string()),
                            v.opt_string("invalid").unwrap_or_else(|| "false".to_string()),
                            v.opt_string("running").unwrap_or_else(|| "false".to_string()),
                        ),
                        ..Default::default()
                    });
                    if is_new {
                        new_incidents.push(card);
                    }
                } else if role == VrrpRole::Unknown {
                    let (card, is_new) = self.record_incident(RecordIncidentInput {
                        dedup_key: unknown_key,
                        router: profile.id.clone(),
                        severity: "warning".to_string(),
                        category: "vrrp".to_string(),
                        title: format!("VRRP '{name}' role UNKNOWN on '{}'", profile.id),
                        details: format!(
                            "VRRP interface '{name}' (VRID {}) reported neither master nor backup flag.",
                            v.opt_string("vrid").unwrap_or_else(|| "?".to_string()),
                        ),
                        ..Default::default()
                    });
                    if is_new {
                        new_incidents.push(card);
                    }
                } else {
                    if self.auto_resolve(&fault_key) {
                        resolved_cnt += 1;
                    }
                    if self.auto_resolve(&unknown_key) {
                        resolved_cnt += 1;
                    }
                    if let Some(pr) = prev_role {
                        if pr != role && matches!(pr, VrrpRole::Master | VrrpRole::Backup) {
                            let (card, is_new) = self.record_incident(RecordIncidentInput {
                                dedup_key: format!("{}:vrrp:transition:{name}", profile.id),
                                router: profile.id.clone(),
                                severity: "warning".to_string(),
                                category: "vrrp".to_string(),
                                title: format!(
                                    "VRRP '{name}' failover on '{}' -> {}",
                                    profile.id,
                                    role.as_str()
                                ),
                                details: format!(
                                    "VRRP interface '{name}' (VRID {}) transitioned from {} to {}.",
                                    v.opt_string("vrid").unwrap_or_else(|| "?".to_string()),
                                    pr.as_str(),
                                    role.as_str()
                                ),
                                ..Default::default()
                            });
                            if is_new {
                                new_incidents.push(card);
                            }
                        }
                    }
                }
            }
        }

        let mut next_bgp = match &bgp {
            None => prev
                .as_ref()
                .map(|p| p.bgp_established.clone())
                .unwrap_or_default(),
            Some(_) => HashMap::new(),
        };
        if let Some(bgp_rows) = bgp {
            for s in bgp_rows {
                let name = s
                    .opt_string("name")
                    .or_else(|| s.opt_string("remote.address"))
                    .unwrap_or_else(|| "bgp".to_string());
                let established = s.bool_field("established");
                next_bgp.insert(name.clone(), established);
                let bgp_key = format!("{}:bgp:down:{name}", profile.id);
                let prev_est = prev.as_ref().and_then(|p| p.bgp_established.get(&name)).copied();
                if !established && prev_est != Some(false) {
                    let (card, is_new) = self.record_incident(RecordIncidentInput {
                        dedup_key: bgp_key,
                        router: profile.id.clone(),
                        severity: "critical".to_string(),
                        category: "bgp".to_string(),
                        title: format!("BGP session '{name}' down on '{}'", profile.id),
                        details: format!(
                            "Remote {} is not established.",
                            s.opt_string("remote.address")
                                .unwrap_or_else(|| "unknown".to_string())
                        ),
                        ..Default::default()
                    });
                    if is_new {
                        new_incidents.push(card);
                    }
                } else if established && self.auto_resolve(&bgp_key) {
                    resolved_cnt += 1;
                }
            }
        }

        let mut next_wg = match &wg_peers {
            None => prev.as_ref().map(|p| p.wg_recent.clone()).unwrap_or_default(),
            Some(_) => HashMap::new(),
        };
        if let Some(wg_rows) = wg_peers {
            for peer in wg_rows {
                if peer.bool_field("disabled") {
                    continue;
                }
                let peer_name = peer
                    .opt_string("name")
                    .or_else(|| peer.opt_string("endpoint-address"))
                    .or_else(|| peer.opt_string("interface"))
                    .unwrap_or_else(|| "peer".to_string());
                let age_sec = parse_router_os_duration_sec(peer.get("last-handshake"));
                let healthy = age_sec.is_some_and(|a| a <= 600.0);
                next_wg.insert(peer_name.clone(), healthy);
                let wg_key = format!("{}:wireguard:stale:{peer_name}", profile.id);
                if prev
                    .as_ref()
                    .and_then(|p| p.wg_recent.get(&peer_name))
                    .copied()
                    == Some(true)
                    && !healthy
                {
                    let (card, is_new) = self.record_incident(RecordIncidentInput {
                        dedup_key: wg_key,
                        router: profile.id.clone(),
                        severity: "warning".to_string(),
                        category: "wireguard".to_string(),
                        title: format!(
                            "WireGuard peer '{peer_name}' handshake stale on '{}'",
                            profile.id
                        ),
                        details: format!(
                            "Interface {}: last-handshake='{}'.",
                            peer.opt_string("interface").unwrap_or_else(|| "?".to_string()),
                            peer.opt_string("last-handshake")
                                .unwrap_or_else(|| "never".to_string())
                        ),
                        ..Default::default()
                    });
                    if is_new {
                        new_incidents.push(card);
                    }
                } else if healthy && self.auto_resolve(&wg_key) {
                    resolved_cnt += 1;
                }
            }
        }

        if let Some(log_rows) = logs {
            let start = log_rows.len().saturating_sub(150);
            let failures: Vec<&RosMap> = log_rows[start..]
                .iter()
                .filter(|l| {
                    l.str_field("message")
                        .to_ascii_lowercase()
                        .contains("login failure for user")
                })
                .collect();
            let bf_key = format!("{}:security:bruteforce", profile.id);
            if failures.len() >= 5 {
                let latest_msg = failures
                    .last()
                    .map(|l| crate::net_safety::sanitize_single_line_text(l.str_field("message"), 300))
                    .unwrap_or_default();
                let (card, is_new) = self.record_incident(RecordIncidentInput {
                    dedup_key: bf_key,
                    router: profile.id.clone(),
                    severity: "warning".to_string(),
                    category: "security".to_string(),
                    title: format!(
                        "Login failure spike on '{}' ({} recent)",
                        profile.id,
                        failures.len()
                    ),
                    details: format!("Latest: {latest_msg}"),
                    ..Default::default()
                });
                if is_new {
                    new_incidents.push(card);
                }
            } else if self.auto_resolve(&bf_key) {
                resolved_cnt += 1;
            }
        }

        self.state.lock().unwrap().prev_states.insert(
            profile.id,
            RouterObservedState {
                reachable: true,
                vrrp_role: next_vrrp,
                bgp_established: next_bgp,
                wg_recent: next_wg,
            },
        );

        (new_incidents, resolved_cnt)
    }
}

// ============================================================================
// Alert Ingestor (Suricata EVE & CrowdSec Webhook Normalizer)
// ============================================================================

#[derive(Debug, Clone)]
pub struct NormalizedNsmAlert {
    pub source: String,
    pub router: String,
    pub sensor_id: String,
    pub sid: Option<i64>,
    pub scenario: Option<String>,
    pub flow_id: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub proto: Option<String>,
    pub ja4: Option<String>,
    pub direction: Option<String>,
    pub severity: String,
    pub title: String,
    pub details: String,
    pub suggested_action: bool,
    pub flow_established: bool,
    pub crowdsec_verified: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestResultSummary {
    pub accepted: usize,
    pub created: usize,
    pub deduplicated: usize,
    pub coalesced: usize,
    pub auto_ban_queued: usize,
    pub incident_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IngestValidationError {
    pub message: String,
    pub status_code: u16,
}

impl IngestValidationError {
    pub fn new(msg: impl Into<String>, code: u16) -> Self {
        Self {
            message: msg.into(),
            status_code: code,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AlertIngestorOptions {
    pub dedup_window_ms: u64,
    pub db_flush_interval_ms: u64,
    pub max_events_per_request: usize,
    pub max_requests_per_minute: usize,
}

impl Default for AlertIngestorOptions {
    fn default() -> Self {
        Self {
            dedup_window_ms: 60_000,
            db_flush_interval_ms: 1500,
            max_events_per_request: 200,
            max_requests_per_minute: 3000,
        }
    }
}

fn to_opt_int(val: Option<&Value>) -> Option<i64> {
    match val? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                t.parse::<i64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn to_opt_str(val: Option<&Value>, max_len: usize) -> Option<String> {
    let raw = match val? {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty() {
        None
    } else {
        Some(raw.chars().take(max_len).collect())
    }
}

fn extract_meta_value(meta_list: Option<&Value>, keys: &[&str]) -> Option<String> {
    let arr = meta_list?.as_array()?;
    for item in arr {
        let Some(rec) = item.as_object() else { continue };
        let k = rec.str_field("key").trim();
        if keys.contains(&k) {
            if let Some(v) = to_opt_str(rec.get("value"), 512) {
                return Some(v);
            }
        }
    }
    None
}

fn map_numeric_severity(raw: Option<&Value>) -> String {
    if let Some(num) = to_opt_int(raw) {
        if num <= 1 {
            return "critical".to_string();
        }
        if num == 2 {
            return "warning".to_string();
        }
        return "info".to_string();
    }
    let s = raw
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match s.as_str() {
        "critical" | "high" | "major" => "critical".to_string(),
        "warning" | "medium" => "warning".to_string(),
        _ => "info".to_string(),
    }
}

fn resolve_target_router(
    explicit_router: Option<&str>,
    registry: &RouterRegistry,
    sensor_fallback: &str,
) -> String {
    if let Some(exp) = explicit_router.map(str::trim).filter(|s| !s.is_empty()) {
        return exp.to_string();
    }
    if let Some(def) = registry.get_default_router_id() {
        return def;
    }
    let list = registry.list();
    if list.len() == 1 {
        return list[0].id.clone();
    }
    sensor_fallback.to_string()
}

fn is_crowdsec_alert(obj: &RosMap) -> bool {
    obj.get("scenario").is_some_and(Value::is_string)
        || obj.get("decisions").is_some_and(Value::is_array)
        || (obj.get("source").is_some_and(Value::is_object)
            && obj.get("message").is_some_and(Value::is_string))
}

fn normalize_crowdsec_item(
    obj: &RosMap,
    registry: &RouterRegistry,
    header_router: Option<&str>,
) -> NormalizedNsmAlert {
    let scenario = to_opt_str(obj.get("scenario"), 160)
        .map(|s| crate::net_safety::sanitize_single_line_text(&s, 160))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "crowdsec/alert".to_string());
    let src_rec = obj.obj_field("source");
    let first_evt = obj
        .arr_field("events")
        .and_then(|e| e.first())
        .and_then(Value::as_object);
    let evt_meta = first_evt.and_then(|e| e.get("meta"));
    let root_meta = obj.get("meta");

    let src_ip = src_rec
        .and_then(|r| to_opt_str(r.get("ip").or_else(|| r.get("value")), 128))
        .or_else(|| extract_meta_value(evt_meta, &["source_ip", "src_ip"]))
        .or_else(|| extract_meta_value(root_meta, &["source_ip", "src_ip"]));
    let dst_ip = extract_meta_value(evt_meta, &["dest_ip", "dst_ip"])
        .or_else(|| extract_meta_value(root_meta, &["dest_ip", "dst_ip"]));
    let dst_port = extract_meta_value(evt_meta, &["dest_port", "dst_port"])
        .or_else(|| extract_meta_value(root_meta, &["dest_port", "dst_port"]))
        .and_then(|s| s.parse::<i64>().ok());
    let proto = extract_meta_value(evt_meta, &["proto", "protocol"])
        .or_else(|| extract_meta_value(root_meta, &["proto", "protocol"]))
        .or_else(|| to_opt_str(obj.get("proto").or_else(|| obj.get("protocol")), 32));
    let flow_id = extract_meta_value(evt_meta, &["flow_id"])
        .or_else(|| extract_meta_value(root_meta, &["flow_id"]));
    let sid = extract_meta_value(evt_meta, &["suricata_alert_signature_id", "sid"])
        .or_else(|| extract_meta_value(root_meta, &["suricata_alert_signature_id", "sid"]))
        .and_then(|s| s.parse::<i64>().ok());
    let suri_sev = extract_meta_value(evt_meta, &["suricata_rule_severity"])
        .or_else(|| extract_meta_value(root_meta, &["suricata_rule_severity"]));
    let ja4 = extract_meta_value(evt_meta, &["ja4", "tls_ja4"])
        .or_else(|| extract_meta_value(root_meta, &["ja4", "tls_ja4"]));

    let sensor_id = to_opt_str(
        obj.get("machine_id").or_else(|| obj.get("sensor_id")),
        96,
    )
    .or_else(|| extract_meta_value(root_meta, &["sensor_id", "machine_id"]))
    .unwrap_or_else(|| "crowdsec".to_string());

    let decisions = obj.arr_field("decisions").cloned().unwrap_or_default();
    let has_ban_decision = decisions.iter().any(|d| {
        d.as_object()
            .is_some_and(|r| r.str_field("type").eq_ignore_ascii_case("ban"))
    });

    let mut severity = match suri_sev {
        Some(ref s) => map_numeric_severity(Some(&Value::String(s.clone()))),
        None => "warning".to_string(),
    };
    if scenario.contains("major-severity") || (has_ban_decision && scenario.contains("suricata")) {
        severity = "critical".to_string();
    } else if has_ban_decision && severity == "info" {
        severity = "warning".to_string();
    }

    let exp_router = to_opt_str(obj.get("router"), 64);
    let router = resolve_target_router(
        exp_router.as_deref().or(header_router),
        registry,
        &sensor_id,
    );

    let decision_note = if !decisions.is_empty() {
        let items: Vec<String> = decisions
            .iter()
            .filter_map(|d| {
                let r = d.as_object()?;
                let typ = r.opt_str("type").unwrap_or("action");
                let val = r
                    .opt_str("value")
                    .or(src_ip.as_deref())
                    .unwrap_or("?");
                let dur = r.opt_str("duration").unwrap_or("?");
                Some(format!("{typ}:{val}({dur})"))
            })
            .collect();
        if items.is_empty() {
            String::new()
        } else {
            format!(" | decisions={}", items.join(", "))
        }
    } else {
        String::new()
    };

    let message = to_opt_str(obj.get("message"), 500)
        .map(|s| crate::net_safety::sanitize_single_line_text(&s, 500))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| scenario.clone());
    let cn = src_rec.and_then(|r| to_opt_str(r.get("cn"), 16));
    let asn = src_rec.and_then(|r| to_opt_str(r.get("as_name"), 96));

    let mut ctx_parts = Vec::new();
    if let Some(ref sip) = src_ip {
        let mut s = format!("src={sip}");
        if let Some(ref dip) = dst_ip {
            s.push_str(&format!(" -> dst={dip}"));
        }
        if let Some(dp) = dst_port {
            s.push_str(&format!(":{dp}"));
        }
        ctx_parts.push(s);
    }
    if let Some(ref p) = proto {
        ctx_parts.push(format!("proto={p}"));
    }
    if let Some(s) = sid {
        ctx_parts.push(format!("sid={s}"));
    }
    if let Some(ref f) = flow_id {
        ctx_parts.push(format!("flow={f}"));
    }
    if let Some(ref j) = ja4 {
        ctx_parts.push(format!("ja4={j}"));
    }
    if cn.is_some() || asn.is_some() {
        let geo: Vec<&str> = [cn.as_deref(), asn.as_deref()].into_iter().flatten().collect();
        ctx_parts.push(format!("geo={}", geo.join("/")));
    }
    let net_ctx = ctx_parts.join(" ");
    let raw_details = format!(
        "{message}{}{decision_note}",
        if net_ctx.is_empty() {
            String::new()
        } else {
            format!(" | {net_ctx}")
        }
    );
    let details: String = raw_details.chars().take(1200).collect();

    NormalizedNsmAlert {
        source: "crowdsec".to_string(),
        router,
        sensor_id,
        sid,
        scenario: Some(scenario.clone()),
        flow_id,
        src_ip: src_ip.clone(),
        dst_ip,
        dst_port,
        proto: proto.map(|p| p.to_ascii_uppercase()),
        ja4,
        direction: None,
        suggested_action: has_ban_decision || severity == "critical",
        flow_established: false,
        crowdsec_verified: has_ban_decision
            && obj.get("crowdsec_verified").and_then(Value::as_bool) == Some(true),
        severity,
        title: format!(
            "[CrowdSec] {scenario}{}",
            src_ip.map(|ip| format!(" ({ip})")).unwrap_or_default()
        ),
        details,
    }
}

fn normalize_suricata_item(
    obj: &RosMap,
    registry: &RouterRegistry,
    header_router: Option<&str>,
) -> NormalizedNsmAlert {
    let alert_rec = obj.obj_field("alert");
    let tls_rec = obj.obj_field("tls");
    let http_rec = obj.obj_field("http");
    let dns_rec = obj.obj_field("dns");

    let sid = to_opt_int(
        alert_rec
            .and_then(|a| a.get("signature_id"))
            .or_else(|| obj.get("sid")),
    );
    let signature = to_opt_str(
        alert_rec
            .and_then(|a| a.get("signature"))
            .or_else(|| obj.get("signature"))
            .or_else(|| obj.get("title")),
        300,
    )
    .map(|s| crate::net_safety::sanitize_single_line_text(&s, 300))
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| match sid {
        Some(s) => format!("Suricata SID {s}"),
        None => "Suricata Alert".to_string(),
    });
    let raw_sev = alert_rec
        .and_then(|a| a.get("severity"))
        .or_else(|| obj.get("severity"));
    let severity = map_numeric_severity(raw_sev);

    let sensor_id = to_opt_str(
        obj.get("sensor_id")
            .or_else(|| obj.get("sensorId"))
            .or_else(|| obj.get("host"))
            .or_else(|| obj.get("in_iface")),
        96,
    )
    .unwrap_or_else(|| "suricata".to_string());

    let exp_router = to_opt_str(obj.get("router"), 64);
    let router = resolve_target_router(
        exp_router.as_deref().or(header_router),
        registry,
        &sensor_id,
    );

    let src_ip = to_opt_str(obj.get("src_ip").or_else(|| obj.get("srcIp")), 128);
    let dst_ip = to_opt_str(
        obj.get("dest_ip")
            .or_else(|| obj.get("dst_ip"))
            .or_else(|| obj.get("dstIp")),
        128,
    );
    let dst_port = to_opt_int(
        obj.get("dest_port")
            .or_else(|| obj.get("dst_port"))
            .or_else(|| obj.get("dstPort")),
    );
    let proto = to_opt_str(obj.get("proto").or_else(|| obj.get("protocol")), 32)
        .map(|p| p.to_ascii_uppercase());
    // A flow identifier is assigned even for a single datagram. Require evidence
    // from both directions of the same sensor flow, never a caller-supplied flag.
    let flow_established = obj.obj_field("flow").is_some_and(|flow| {
        ["pkts_toserver", "pkts_toclient"].iter().all(|key| {
            flow.get(*key).and_then(Value::as_u64).is_some_and(|count| count > 0)
        })
    });
    let flow_id = to_opt_str(obj.get("flow_id").or_else(|| obj.get("flowId")), 64);
    let ja4 = to_opt_str(
        tls_rec
            .and_then(|t| t.get("ja4"))
            .or_else(|| obj.get("ja4")),
        128,
    );
    let category = to_opt_str(
        alert_rec
            .and_then(|a| a.get("category"))
            .or_else(|| obj.get("category")),
        120,
    );
    let raw_dir = obj.str_field("direction").trim().to_ascii_lowercase();
    let direction = matches!(
        raw_dir.as_str(),
        "inbound" | "outbound" | "lateral" | "unknown"
    )
    .then_some(raw_dir);

    let mut extra_parts = Vec::new();
    if let Some(ref sip) = src_ip {
        let mut s = format!("src={sip}");
        if let Some(ref dip) = dst_ip {
            s.push_str(&format!(" -> dst={dip}"));
        }
        if let Some(dp) = dst_port {
            s.push_str(&format!(":{dp}"));
        }
        extra_parts.push(s);
    }
    if let Some(ref p) = proto {
        extra_parts.push(format!("proto={p}"));
    }
    if let Some(s) = sid {
        extra_parts.push(format!("sid={s}"));
    }
    if let Some(ref f) = flow_id {
        extra_parts.push(format!("flow={f}"));
    }
    if let Some(ref j) = ja4 {
        extra_parts.push(format!("ja4={j}"));
    }
    if let Some(h) = http_rec.and_then(|r| r.opt_str("hostname")) {
        extra_parts.push(format!("http_host={h}"));
    }
    if let Some(d) = dns_rec.and_then(|r| r.opt_str("rrname")) {
        extra_parts.push(format!("dns={d}"));
    }
    let extra = extra_parts.join(" ");
    let body_str = if extra.is_empty() {
        signature.clone()
    } else {
        extra
    };
    let raw_details = match category {
        Some(cat) => format!("[{cat}] {body_str}"),
        None => body_str,
    };
    let details: String = raw_details.chars().take(1200).collect();

    NormalizedNsmAlert {
        source: "suricata".to_string(),
        router,
        sensor_id,
        sid,
        scenario: None,
        flow_id,
        src_ip: src_ip.clone(),
        dst_ip,
        dst_port,
        proto,
        ja4,
        direction,
        suggested_action: severity == "critical",
        flow_established,
        crowdsec_verified: false,
        severity,
        title: format!(
            "[Suricata] {signature}{}",
            src_ip.map(|ip| format!(" ({ip})")).unwrap_or_default()
        ),
        details,
    }
}

pub fn normalize_alert_payload(
    payload: &Value,
    registry: &RouterRegistry,
    router_override: Option<&str>,
    max_events: usize,
) -> Result<Vec<NormalizedNsmAlert>, IngestValidationError> {
    let items: Vec<&Value> = if let Some(arr) = payload.as_array() {
        arr.iter().collect()
    } else if let Some(rec) = payload.as_object() {
        if let Some(arr) = rec.get("alerts").and_then(Value::as_array) {
            arr.iter().collect()
        } else if let Some(arr) = rec.get("events").and_then(Value::as_array) {
            arr.iter().collect()
        } else {
            vec![payload]
        }
    } else {
        return Err(IngestValidationError::new(
            "Alert payload must be a JSON object or non-empty array.",
            400,
        ));
    };

    if items.is_empty() {
        return Err(IngestValidationError::new(
            "Alert payload contains zero alert items.",
            400,
        ));
    }
    if items.len() > max_events {
        return Err(IngestValidationError::new(
            format!(
                "Alert batch exceeds maximum of {max_events} items per request (received {}).",
                items.len()
            ),
            413,
        ));
    }

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let Some(rec) = item.as_object() else {
            return Err(IngestValidationError::new(
                format!("Invalid alert item at index {idx}: expected JSON object."),
                400,
            ));
        };
        if is_crowdsec_alert(rec) {
            out.push(normalize_crowdsec_item(rec, registry, router_override));
        } else {
            out.push(normalize_suricata_item(rec, registry, router_override));
        }
    }
    Ok(out)
}

struct IngestState {
    request_timestamps_ms: VecDeque<u64>,
    burst_seen_at_ms: HashMap<String, u64>,
    flush_handle: Option<JoinHandle<()>>,
}

pub struct AlertIngestor {
    watcher: Arc<FleetWatcher>,
    registry: Arc<RouterRegistry>,
    dedup_window_ms: u64,
    db_flush_interval_ms: u64,
    max_events_per_request: usize,
    max_requests_per_minute: usize,
    auto_remediator: Option<Arc<IdsAutoRemediator>>,
    state: Mutex<IngestState>,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl AlertIngestor {
    pub fn new(
        watcher: Arc<FleetWatcher>,
        registry: Arc<RouterRegistry>,
        opts: AlertIngestorOptions,
        auto_remediator: Option<Arc<IdsAutoRemediator>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            watcher,
            registry,
            dedup_window_ms: opts.dedup_window_ms.max(1000),
            db_flush_interval_ms: opts.db_flush_interval_ms.max(250),
            max_events_per_request: opts.max_events_per_request.max(1),
            max_requests_per_minute: opts.max_requests_per_minute.max(10),
            auto_remediator,
            state: Mutex::new(IngestState {
                request_timestamps_ms: VecDeque::new(),
                burst_seen_at_ms: HashMap::new(),
                flush_handle: None,
            }),
        })
    }

    pub fn start_background_flush(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        if guard.flush_handle.is_some() {
            return;
        }
        let interval = Duration::from_millis(self.db_flush_interval_ms);
        let weak = Arc::downgrade(self);
        guard.flush_handle = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(ing) = weak.upgrade() else {
                    break;
                };
                let ing_bg = Arc::clone(&ing);
                let _ = tokio::task::spawn_blocking(move || {
                    ing_bg.watcher.flush_persisted_incidents();
                })
                .await;
                ing.prune_burst_cache(epoch_ms());
            }
        }));
    }

    pub fn close(&self) {
        let handle = self.state.lock().unwrap().flush_handle.take();
        if let Some(h) = handle {
            h.abort();
        }
        self.watcher.flush_persisted_incidents();
    }

    pub fn burst_cache_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .burst_seen_at_ms
            .len()
    }

    fn prune_burst_cache(&self, now_ms: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let win = self.dedup_window_ms;
        guard
            .burst_seen_at_ms
            .retain(|_, ts| now_ms.saturating_sub(*ts) <= win);
    }

    pub fn ingest_payload(
        &self,
        payload: &Value,
        router_override: Option<&str>,
    ) -> Result<IngestResultSummary, IngestValidationError> {
        let now_ms = epoch_ms();
        {
            let mut guard = self.state.lock().unwrap();
            let cutoff = now_ms.saturating_sub(60_000);
            while guard
                .request_timestamps_ms
                .front()
                .is_some_and(|&ts| ts < cutoff)
            {
                guard.request_timestamps_ms.pop_front();
            }
            if guard.request_timestamps_ms.len() >= self.max_requests_per_minute {
                return Err(IngestValidationError::new(
                    format!(
                        "Ingest rate limit exceeded (max {} requests/minute).",
                        self.max_requests_per_minute
                    ),
                    429,
                ));
            }
            guard.request_timestamps_ms.push_back(now_ms);
        }

        let alerts = normalize_alert_payload(
            payload,
            &self.registry,
            router_override,
            self.max_events_per_request,
        )?;

        let mut created = 0;
        let mut deduplicated = 0;
        let mut coalesced = 0;
        let mut auto_ban_queued = 0;
        let mut incident_ids = Vec::new();
        let mut seen_ids = HashSet::new();

        for a in alerts.iter() {
            let sig_part = match a.sid {
                Some(s) => format!("sid:{s}"),
                None => format!("sc:{}", a.scenario.as_deref().unwrap_or("alert")),
            };
            let dedup_key = format!(
                "nsm:{}:{}:{sig_part}:{}:{}",
                a.router,
                a.sensor_id,
                a.src_ip.as_deref().unwrap_or("none"),
                a.dst_ip.as_deref().unwrap_or("none")
            );
            const MAX_BURST_CACHE_ENTRIES: usize = 10_000;
            let in_burst = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.burst_seen_at_ms.contains_key(&dedup_key)
                    && guard.burst_seen_at_ms.len() >= MAX_BURST_CACHE_ENTRIES
                {
                    let win = self.dedup_window_ms;
                    guard
                        .burst_seen_at_ms
                        .retain(|_, ts| now_ms.saturating_sub(*ts) <= win);
                    if guard.burst_seen_at_ms.len() >= MAX_BURST_CACHE_ENTRIES {
                        if let Some(oldest_key) = guard
                            .burst_seen_at_ms
                            .iter()
                            .min_by_key(|(_, ts)| **ts)
                            .map(|(k, _)| k.clone())
                        {
                            guard.burst_seen_at_ms.remove(&oldest_key);
                        }
                    }
                }
                let prev = guard.burst_seen_at_ms.insert(dedup_key.clone(), now_ms);
                prev.is_some_and(|p| now_ms.saturating_sub(p) < self.dedup_window_ms)
            };

            let (card, is_new) = self.watcher.record_incident(RecordIncidentInput {
                dedup_key,
                router: a.router.clone(),
                severity: a.severity.clone(),
                category: "security".to_string(),
                title: a.title.clone(),
                details: a.details.clone(),
                source: Some(a.source.clone()),
                sensor_id: Some(a.sensor_id.clone()),
                sid: a.sid,
                flow_id: a.flow_id.clone(),
                src_ip: a.src_ip.clone(),
                dst_ip: a.dst_ip.clone(),
                dst_port: a.dst_port,
                proto: a.proto.clone(),
                ja4: a.ja4.clone(),
                direction: a.direction.clone(),
                remediation_state: Some(
                    if a.suggested_action {
                        "suggested"
                    } else {
                        "none"
                    }
                    .to_string(),
                ),
                ban_list: None,
                ban_expires_at: None,
                defer_persist: in_burst,
            });

            if seen_ids.insert(card.id.clone()) {
                incident_ids.push(card.id.clone());
            }
            if let Some(rem) = &self.auto_remediator {
                if rem.enqueue(a, &card.id) {
                    auto_ban_queued += 1;
                }
            }
            if is_new {
                created += 1;
            } else {
                deduplicated += 1;
                if in_burst {
                    coalesced += 1;
                }
            }
        }

        if self.state.lock().unwrap().burst_seen_at_ms.len() > 10_000 {
            self.prune_burst_cache(now_ms);
        }

        Ok(IngestResultSummary {
            accepted: alerts.len(),
            created,
            deduplicated,
            coalesced,
            auto_ban_queued,
            incident_ids,
        })
    }
}

// ============================================================================
// Guarded IDS Auto-Remediator
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct IdsAutoBanDefaults {
    pub enabled: Option<bool>,
    pub router_id: Option<String>,
    pub timeout: Option<String>,
    pub crowdsec_only: Option<bool>,
    pub min_severity: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveIdsAutoBanConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub timeout: String,
    pub crowd_sec_only: bool,
    pub min_severity: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoBanAttempt {
    pub incident_id: String,
    pub router_id: String,
    pub target_ip: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections_killed: Option<usize>,
}

static VALID_TIMEOUT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:\d+[smhdw])+$").expect("timeout re"));

fn normalize_timeout(raw: Option<&str>) -> String {
    if let Some(cand) = raw.map(str::trim).filter(|s| VALID_TIMEOUT_RE.is_match(s)) {
        if parse_duration_str_sec(cand).is_some_and(|s| s > 0.0 && s <= 7.0 * 86_400.0) {
            return cand.to_string();
        }
    }
    "1h".to_string()
}

pub fn extract_endpoint_host_ip(endpoint: Option<&str>) -> Option<String> {
    let trimmed = endpoint?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let inner = &rest[..close];
            return parse_ip(inner).map(|_| inner.to_string());
        }
    }
    let clean = trimmed.split('/').next().unwrap_or(trimmed);
    if parse_ip(clean).is_some() {
        return Some(clean.to_string());
    }
    if let Some(colon) = clean.rfind(':') {
        let port_part = &clean[colon + 1..];
        if !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
            let host = &clean[..colon];
            if parse_ip(host).is_some() {
                return Some(host.to_string());
            }
        }
    }
    None
}

pub fn normalize_list_address_host(addr: Option<&str>) -> Option<String> {
    let trimmed = addr?.trim();
    let host = trimmed.split('/').next().unwrap_or(trimmed);
    parse_ip(host).map(|_| host.to_string())
}

/// Normalizes configured IDS auto-ban severity strings (including legacy UI aliases
/// `"high"` and `"medium"`) to `"critical"` or `"warning"`.
pub fn normalize_ids_auto_ban_min_severity(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "warning" | "medium" => "warning",
        "critical" | "high" => "critical",
        _ => "critical",
    }
}

pub struct IdsAutoRemediator {
    manager_ref: Mutex<Weak<RouterManager>>,
    defaults: IdsAutoBanDefaults,
    cooldown_until_ms: Mutex<HashMap<String, u64>>,
    pending_tasks: Mutex<Vec<JoinHandle<AutoBanAttempt>>>,
}

impl IdsAutoRemediator {
    pub fn new(defaults: IdsAutoBanDefaults) -> Arc<Self> {
        Arc::new(Self {
            manager_ref: Mutex::new(Weak::new()),
            defaults,
            cooldown_until_ms: Mutex::new(HashMap::new()),
            pending_tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn bind_manager(&self, manager: &Arc<RouterManager>) {
        *self.manager_ref.lock().unwrap() = Arc::downgrade(manager);
    }

    fn upgrade_manager(&self) -> Option<Arc<RouterManager>> {
        self.manager_ref.lock().unwrap().upgrade()
    }

    pub fn resolve_config(&self) -> EffectiveIdsAutoBanConfig {
        let db_settings = self
            .upgrade_manager()
            .and_then(|m| m.db.clone())
            .and_then(|d| d.get_persisted_settings());

        let enabled = db_settings
            .as_ref()
            .and_then(|s| s.ids_auto_ban_enabled)
            .or(self.defaults.enabled)
            .unwrap_or(false);
        let router_id = db_settings
            .as_ref()
            .and_then(|s| s.ids_auto_ban_router.clone())
            .or_else(|| self.defaults.router_id.clone())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let timeout = normalize_timeout(
            db_settings
                .as_ref()
                .and_then(|s| s.ids_auto_ban_timeout.as_deref())
                .or(self.defaults.timeout.as_deref()),
        );
        let crowd_sec_only = db_settings
            .as_ref()
            .and_then(|s| s.ids_auto_ban_crowdsec_only)
            .or(self.defaults.crowdsec_only)
            .unwrap_or(true);
        let min_severity = db_settings
            .as_ref()
            .and_then(|s| s.ids_auto_ban_min_severity.as_deref())
            .or(self.defaults.min_severity.as_deref())
            .map(normalize_ids_auto_ban_min_severity)
            .unwrap_or("critical")
            .to_string();

        EffectiveIdsAutoBanConfig {
            enabled,
            router_id,
            timeout,
            crowd_sec_only,
            min_severity,
        }
    }

    pub fn enqueue(self: &Arc<Self>, alert: &NormalizedNsmAlert, incident_id: &str) -> bool {
        let Some(manager) = self.upgrade_manager() else {
            return false;
        };
        let cfg = self.resolve_config();
        if !cfg.enabled || manager.get_effective_access_mode("admin") == "readonly" {
            return false;
        }
        let Some(raw_src) = alert.src_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        if parse_ip(raw_src).is_none() {
            return false;
        }
        if cfg.crowd_sec_only && (alert.source != "crowdsec" || !alert.suggested_action) {
            return false;
        }
        if cfg.min_severity == "critical" && alert.severity != "critical" {
            return false;
        }
        if cfg.min_severity == "warning"
            && alert.severity != "critical"
            && alert.severity != "warning"
        {
            return false;
        }

        let target_router_id = cfg
            .router_id
            .clone()
            .unwrap_or_else(|| alert.router.clone());
        if !manager.registry.has(&target_router_id) {
            return false;
        }

        let canon_ip = crate::net_safety::canonicalize_ip(raw_src)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| raw_src.to_string());
        let now = epoch_ms();
        let cooldown_key = format!("{target_router_id}:{canon_ip}");
        {
            let mut cd = self.cooldown_until_ms.lock().unwrap_or_else(|e| e.into_inner());
            if cd.get(&cooldown_key).is_some_and(|&exp| exp > now) {
                return false;
            }
            if cd.len() >= 5000 {
                cd.retain(|_, exp| *exp > now);
                if cd.len() >= 5000 {
                    // Reject new entries instead of allowing unbounded active-map growth under flood.
                    return false;
                }
            }
            let sec = parse_duration_str_sec(&cfg.timeout).unwrap_or(3600.0);
            let cd_ms = ((sec * 500.0) as u64).clamp(60_000, 15 * 60_000);
            cd.insert(cooldown_key, now + cd_ms);
        }

        let rem = Arc::clone(self);
        let alert_owned = alert.clone();
        let inc_owned = incident_id.to_string();
        let ip_owned = raw_src.to_string();

        let handle = tokio::spawn(async move {
            rem.execute_auto_ban(manager, alert_owned, inc_owned, target_router_id, ip_owned, cfg)
                .await
        });

        let mut pending = self.pending_tasks.lock().unwrap();
        pending.retain(|h| !h.is_finished());
        pending.push(handle);
        true
    }

    pub async fn flush_pending(&self) -> Vec<AutoBanAttempt> {
        let handles: Vec<JoinHandle<AutoBanAttempt>> = {
            let mut guard = self.pending_tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(res) = h.await {
                out.push(res);
            }
        }
        out
    }

    async fn execute_auto_ban(
        &self,
        manager: Arc<RouterManager>,
        alert: NormalizedNsmAlert,
        incident_id: String,
        router_id: String,
        target_ip: String,
        _cfg: EffectiveIdsAutoBanConfig,
    ) -> AutoBanAttempt {
        let started = Instant::now();
        let mgr_inner = Arc::clone(&manager);
        let rid_inner = router_id.clone();
        let tip_inner = target_ip.clone();
        let inc_inner = incident_id.clone();
        let alert_src_outer = alert.source.clone();
        let res: AppResult<AutoBanAttempt> = manager
            .with_router_lock(&router_id, move || {
                let manager = mgr_inner;
                let router_id = rid_inner;
                let target_ip = tip_inner;
                let incident_id = inc_inner;
                async move {
                let cfg = manager.ids_auto_remediator.resolve_config();
                if manager.get_effective_access_mode("admin") == "readonly" {
                    return Ok(AutoBanAttempt {
                        incident_id: incident_id.clone(),
                        router_id: router_id.clone(),
                        target_ip: target_ip.clone(),
                        action: "skipped".to_string(),
                        reason: Some("Gateway switched to readOnlyMode.".to_string()),
                        list: None,
                        connections_killed: None,
                    });
                }
                if !cfg.enabled
                    || cfg.router_id.as_deref().unwrap_or(&alert.router) != router_id
                    || (cfg.crowd_sec_only && (alert.source != "crowdsec" || !alert.suggested_action))
                    || (cfg.min_severity == "critical" && alert.severity != "critical")
                    || (cfg.min_severity == "warning"
                        && alert.severity != "critical"
                        && alert.severity != "warning")
                {
                    return Ok(AutoBanAttempt {
                        incident_id: incident_id.clone(),
                        router_id: router_id.clone(),
                        target_ip: target_ip.clone(),
                        action: "skipped".to_string(),
                        reason: Some("IDS auto-ban configuration changed while queued.".to_string()),
                        list: None,
                        connections_killed: None,
                    });
                }

                let profile = manager.registry.resolve(Some(&router_id))?;
                let proto_str = manager.resolve_protocol(&profile, RequestedProtocol::Auto)?;
                let proto = RequestedProtocol::parse_opt(Some(proto_str));

                let eval_res = crate::tools::ids_remediation_tools::evaluate_ids_guardrails(
                    &manager,
                    crate::tools::ids_remediation_tools::IdsGuardrailInput {
                        router_id: router_id.clone(),
                        action: "ban_external".to_string(),
                        target_ip: target_ip.clone(),
                        protocol: proto,
                        proto_hint: alert.proto.clone(),
                        flow_established: alert.flow_established,
                        crowdsec_verified: alert.crowdsec_verified,
                        allow_stateless_udp: false,
                    },
                )
                .await?;

                if !eval_res.allowed {
                    let reason = eval_res.reasons.join("; ");
                    if manager.fleet_watcher.get_incident(&incident_id).is_some() {
                        let _ = manager.fleet_watcher.update_incident_remediation(
                            &incident_id,
                            "rejected",
                            None,
                            None,
                            None,
                        );
                    }
                    let mut args_map = Map::new();
                    args_map.insert("incidentId".to_string(), Value::String(incident_id.clone()));
                    args_map.insert("alertSource".to_string(), Value::String(alert.source.clone()));
                    if let Some(sid) = alert.sid {
                        args_map.insert("sid".to_string(), Value::Number(sid.into()));
                    }
                    if let Some(sc) = &alert.scenario {
                        args_map.insert("scenario".to_string(), Value::String(sc.clone()));
                    }
                    args_map.insert(
                        "reasons".to_string(),
                        Value::Array(eval_res.reasons.into_iter().map(Value::String).collect()),
                    );
                    manager.audit_logger.record(McpAuditEntry {
                        ts: now_iso(),
                        router: Some(router_id.clone()),
                        protocol: Some(proto_str.to_string()),
                        tool: "ids_auto_remediate".to_string(),
                        action: "auto_ban:guardrail_rejected".to_string(),
                        target: Some(target_ip.clone()),
                        mutating: false,
                        status: "error".to_string(),
                        duration_ms: started.elapsed().as_millis() as u64,
                        args: Some(args_map),
                        error: Some(reason.clone()),
                    }).await;
                    return Ok(AutoBanAttempt {
                        incident_id,
                        router_id,
                        target_ip,
                        action: "rejected".to_string(),
                        reason: Some(reason),
                        list: None,
                        connections_killed: None,
                    });
                }

                let family = eval_res.family;
                let list_name = "Suricata_Drop";
                let addr_menu = format!("{family}/firewall/address-list");
                let conn_menu = format!("{family}/firewall/connection");
                let tag = crate::net_safety::sanitize_single_line_text(
                    &alert
                        .scenario
                        .clone()
                        .or_else(|| alert.sid.map(|s| format!("sid:{s}")))
                        .unwrap_or_else(|| "alert".to_string()),
                    96,
                );
                let src_tag = crate::net_safety::sanitize_single_line_text(&alert.source, 32);
                let comment = format!("[MCP-IDS] Auto-ban ({src_tag}/{tag}) inc={incident_id}");

                // 1. Upsert RAM-only address-list rule FIRST
                let existing_list = manager
                    .query_menu(QueryMenuOptions {
                        router_id: Some(router_id.clone()),
                        menu_path: addr_menu.clone(),
                        proplist: Some(".id,list,address".to_string()),
                        rest_query: Some(vec![format!("list={list_name}")]),
                        api_queries: Some(vec![format!("?list={list_name}")]),
                        protocol: proto,
                        timeout_ms: Some(60_000),
                        ..Default::default()
                    })
                    .await?;

                let existing_id = existing_list
                    .items
                    .iter()
                    .find(|row| {
                        normalize_list_address_host(row.opt_str("address")).as_deref()
                            == Some(eval_res.target_ip.as_str())
                    })
                    .and_then(|row| row.opt_str(".id"))
                    .map(ToString::to_string);

                if let Some(id_str) = existing_id {
                    let mut patch = Map::new();
                    patch.insert("timeout".to_string(), Value::String(cfg.timeout.clone()));
                    patch.insert("comment".to_string(), Value::String(comment));
                    patch.insert("disabled".to_string(), Value::String("false".to_string()));
                    if proto_str == "rest" {
                        let (_, client) =
                            manager.get_rest_client(Some(&router_id), RouterAccountRole::Write)?;
                        let patch_path =
                            crate::tools::helpers::build_url_path_with_id(&addr_menu, &id_str)?;
                        client.patch(&patch_path, patch).await?;
                    } else {
                        patch.insert("numbers".to_string(), Value::String(id_str));
                        manager
                            .run_command(RunCommandOptions {
                                router_id: Some(router_id.clone()),
                                command_path: format!("{addr_menu}/set"),
                                params: Some(patch),
                                protocol: RequestedProtocol::Api,
                                ..Default::default()
                            })
                            .await?;
                    }
                } else {
                    let mut payload = Map::new();
                    payload.insert("list".to_string(), Value::String(list_name.to_string()));
                    payload.insert(
                        "address".to_string(),
                        Value::String(eval_res.target_ip.clone()),
                    );
                    payload.insert("timeout".to_string(), Value::String(cfg.timeout.clone()));
                    payload.insert("comment".to_string(), Value::String(comment));
                    payload.insert("disabled".to_string(), Value::String("false".to_string()));
                    if proto_str == "rest" {
                        let (_, client) =
                            manager.get_rest_client(Some(&router_id), RouterAccountRole::Write)?;
                        client.put(&addr_menu, payload).await?;
                    } else {
                        manager
                            .run_command(RunCommandOptions {
                                router_id: Some(router_id.clone()),
                                command_path: format!("{addr_menu}/add"),
                                params: Some(payload),
                                protocol: RequestedProtocol::Api,
                                ..Default::default()
                            })
                            .await?;
                    }
                }

                // 2. Kill active/FastTrack conntrack flows strictly SECOND (best-effort after address-list upsert)
                let mut connections_killed = 0_usize;
                if let Ok(active_conns) = manager
                    .query_menu(QueryMenuOptions {
                        router_id: Some(router_id.clone()),
                        menu_path: conn_menu.clone(),
                        proplist: Some(
                            ".id,src-address,dst-address,reply-src-address,reply-dst-address"
                                .to_string(),
                        ),
                        protocol: proto,
                        ..Default::default()
                    })
                    .await
                {
                    let matched_ids: Vec<String> = active_conns
                        .items
                        .iter()
                        .filter_map(|conn| {
                            let cid = conn.opt_str(".id")?;
                            let sh = extract_endpoint_host_ip(conn.opt_str("src-address"));
                            let dh = extract_endpoint_host_ip(conn.opt_str("dst-address"));
                            let rsh = extract_endpoint_host_ip(conn.opt_str("reply-src-address"));
                            let rdh = extract_endpoint_host_ip(conn.opt_str("reply-dst-address"));
                            if sh.as_deref() == Some(eval_res.target_ip.as_str())
                                || dh.as_deref() == Some(eval_res.target_ip.as_str())
                                || rsh.as_deref() == Some(eval_res.target_ip.as_str())
                                || rdh.as_deref() == Some(eval_res.target_ip.as_str())
                            {
                                Some(cid.to_string())
                            } else {
                                None
                            }
                        })
                        .collect();

                    for chunk in matched_ids.chunks(50) {
                        let mut batch_p = Map::new();
                        batch_p.insert("numbers".to_string(), Value::String(chunk.join(",")));
                        if manager
                            .run_command(RunCommandOptions {
                                router_id: Some(router_id.clone()),
                                command_path: format!("{conn_menu}/remove"),
                                params: Some(batch_p),
                                protocol: proto,
                                ..Default::default()
                            })
                            .await
                            .is_ok()
                        {
                            connections_killed += chunk.len();
                        } else {
                            for cid in chunk {
                                let mut single_p = Map::new();
                                single_p.insert("numbers".to_string(), Value::String(cid.clone()));
                                if manager
                                    .run_command(RunCommandOptions {
                                        router_id: Some(router_id.clone()),
                                        command_path: format!("{conn_menu}/remove"),
                                        params: Some(single_p),
                                        protocol: proto,
                                        ..Default::default()
                                    })
                                    .await
                                    .is_ok()
                                {
                                    connections_killed += 1;
                                }
                            }
                        }
                    }
                }

                let dur_sec = parse_duration_str_sec(&cfg.timeout).unwrap_or(3600.0) as i64;
                let expires_at = format!("{:.3}", Timestamp::now() + SignedDuration::from_secs(dur_sec));
                if manager.fleet_watcher.get_incident(&incident_id).is_some() {
                    let _ = manager.fleet_watcher.update_incident_remediation(
                        &incident_id,
                        "quarantined",
                        Some(list_name.to_string()),
                        Some(expires_at),
                        None,
                    );
                }

                let mut args_map = Map::new();
                args_map.insert("incidentId".to_string(), Value::String(incident_id.clone()));
                args_map.insert("alertSource".to_string(), Value::String(alert.source.clone()));
                if let Some(sid) = alert.sid {
                    args_map.insert("sid".to_string(), Value::Number(sid.into()));
                }
                if let Some(sc) = &alert.scenario {
                    args_map.insert("scenario".to_string(), Value::String(sc.clone()));
                }
                args_map.insert("family".to_string(), Value::String(family.to_string()));
                args_map.insert(
                    "connectionsKilled".to_string(),
                    Value::Number(connections_killed.into()),
                );

                manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id.clone()),
                    protocol: Some(proto_str.to_string()),
                    tool: "ids_auto_remediate".to_string(),
                    action: format!("auto_ban:{list_name}"),
                    target: Some(format!("{} ({})", eval_res.target_ip, cfg.timeout)),
                    mutating: true,
                    status: "ok".to_string(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    args: Some(args_map),
                    error: None,
                }).await;

                Ok(AutoBanAttempt {
                    incident_id,
                    router_id,
                    target_ip: eval_res.target_ip,
                    action: "banned".to_string(),
                    reason: None,
                    list: Some(list_name.to_string()),
                    connections_killed: Some(connections_killed),
                })
                }
            })
            .await;

        match res {
            Ok(attempt) => attempt,
            Err(err) => {
                let err_text = err.to_string();
                self.cooldown_until_ms
                    .lock()
                    .unwrap()
                    .remove(&format!("{router_id}:{target_ip}"));
                let mut args_map = Map::new();
                args_map.insert("incidentId".to_string(), Value::String(incident_id.clone()));
                args_map.insert("alertSource".to_string(), Value::String(alert_src_outer));
                manager.audit_logger.record(McpAuditEntry {
                    ts: now_iso(),
                    router: Some(router_id.clone()),
                    protocol: Some("gateway".to_string()),
                    tool: "ids_auto_remediate".to_string(),
                    action: "auto_ban:error".to_string(),
                    target: Some(target_ip.clone()),
                    mutating: true,
                    status: "error".to_string(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    args: Some(args_map),
                    error: Some(err_text.clone()),
                }).await;
                AutoBanAttempt {
                    incident_id,
                    router_id,
                    target_ip,
                    action: "error".to_string(),
                    reason: Some(err_text),
                    list: None,
                    connections_killed: None,
                }
            }
        }
    }
}
