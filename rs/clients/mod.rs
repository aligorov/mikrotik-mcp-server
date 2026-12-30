pub mod binary_client;
pub mod binary_protocol;
pub mod rest_client;

use crate::clients::binary_client::{ApiCommandOptions, ApiStreamOptions, RouterOsBinaryClient};
use crate::clients::rest_client::{value_to_ros_maps, RestPrintOptions, RouterOsRestClient};
use crate::config::{RouterProfile, RouterRegistry, TransportPreference};
use crate::errors::{AppError, AppResult, MikroTikError, MikroTikProtocol};
use crate::logging::{McpAuditLogger, McpAuditLoggerConfig};
use crate::monitoring::{
    AlertIngestor, AlertIngestorOptions, FleetWatcher, FleetWatcherConfig, IdsAutoBanDefaults,
    IdsAutoRemediator,
};
use crate::ros_val::{sort_items_by_order_by, val_to_str, RosMap};
use crate::snapshots::ConfigSnapshotStore;
use crate::storage::{
    resolve_incidents_db_path, AccessPolicySummary, GatewayDatabase, IncidentsDatabase,
    PersistedGatewaySettings,
};
use crate::telemetry::{CompletedSpan, OtlpExporterConfig, OtlpTracer, OtlpTracerStatus};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestedProtocol {
    #[default]
    Auto,
    Rest,
    Api,
}

impl RequestedProtocol {
    pub fn parse_opt(raw: Option<&str>) -> Self {
        match raw.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
            "rest" => Self::Rest,
            "api" => Self::Api,
            _ => Self::Auto,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rest => "rest",
            Self::Api => "api",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterAccountRole {
    Read,
    Write,
}

impl RouterAccountRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

fn resolve_profile_for_account(
    profile: &RouterProfile,
    account: RouterAccountRole,
) -> (RouterProfile, RouterAccountRole) {
    if account == RouterAccountRole::Read {
        if let Some(read_user) = profile.read_username.as_deref().filter(|s| !s.is_empty()) {
            let mut cloned = profile.clone();
            cloned.username = read_user.to_string();
            cloned.password = profile.read_password.clone().unwrap_or_default();
            return (cloned, RouterAccountRole::Read);
        }
    }
    (profile.clone(), RouterAccountRole::Write)
}

#[derive(Debug, Clone, Default)]
pub struct QueryMenuOptions {
    pub router_id: Option<String>,
    pub menu_path: String,
    pub proplist: Option<String>,
    pub rest_query: Option<Vec<String>>,
    pub api_queries: Option<Vec<String>>,
    pub filter_params: Option<BTreeMap<String, String>>,
    pub order_by: Option<String>,
    pub extra_print_args: Option<RosMap>,
    pub protocol: RequestedProtocol,
    pub timeout_ms: Option<u64>,
    /// Defaults to true (uses read_username when configured); pass Some(false) to force write account.
    pub read_only: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct QueryMenuResult {
    pub router_id: String,
    pub protocol: &'static str,
    pub items: Vec<RosMap>,
}

#[derive(Debug, Clone, Default)]
pub struct RunCommandOptions {
    pub router_id: Option<String>,
    pub command_path: String,
    pub params: Option<RosMap>,
    pub protocol: RequestedProtocol,
    pub timeout_ms: Option<u64>,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct RunCommandResult {
    pub router_id: String,
    pub protocol: &'static str,
    pub data: Value,
}

#[derive(Default)]
pub struct RouterManagerOptions {
    pub startup_guards: StartupGuards,
    pub audit: McpAuditLoggerConfig,
    pub snapshot_dir: Option<String>,
    pub watcher: FleetWatcherConfig,
    pub db: Option<Arc<GatewayDatabase>>,
    pub incidents_db_path: Option<String>,
    pub incidents_db: Option<Arc<IncidentsDatabase>>,
    pub ingest: AlertIngestorOptions,
    pub auto_ban: IdsAutoBanDefaults,
    pub otlp: OtlpExporterConfig,
}

/// Process-level restrictions survive live policy reloads and also apply to background work.
#[derive(Default)]
pub struct StartupGuards {
    pub read_only: bool,
    pub deny_power: bool,
}

pub type SecurityReloadHook = Arc<dyn Fn() -> AppResult<()> + Send + Sync>;

#[derive(Debug, Clone)]
struct RuntimeSecurityContext {
    base_http_host: String,
    allow_insecure_no_auth: bool,
    has_auth_tokens: bool,
}

impl Default for RuntimeSecurityContext {
    fn default() -> Self {
        Self {
            base_http_host: "127.0.0.1".to_string(),
            allow_insecure_no_auth: false,
            has_auth_tokens: false,
        }
    }
}

pub struct RouterManager {
    pub(crate) startup_guards: StartupGuards,
    pub registry: Arc<RouterRegistry>,
    pub audit_logger: Arc<McpAuditLogger>,
    pub snapshot_store: Arc<ConfigSnapshotStore>,
    pub fleet_watcher: Arc<FleetWatcher>,
    pub ids_auto_remediator: Arc<IdsAutoRemediator>,
    pub alert_ingestor: Arc<AlertIngestor>,
    pub db: Option<Arc<GatewayDatabase>>,
    pub incidents_db: Option<Arc<IncidentsDatabase>>,
    tracer: Arc<OtlpTracer>,
    rest_clients: Mutex<HashMap<String, Arc<RouterOsRestClient>>>,
    binary_clients: Mutex<HashMap<String, Arc<RouterOsBinaryClient>>>,
    mutation_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    security_reload_hook: Mutex<Option<SecurityReloadHook>>,
    runtime_security_ctx: Mutex<RuntimeSecurityContext>,
}

impl RouterManager {
    pub fn new(registry: Arc<RouterRegistry>, opts: RouterManagerOptions) -> AppResult<Arc<Self>> {
        crate::ensure_rustls_crypto_provider();
        if let Some(db) = &opts.db {
            registry.attach_database(Arc::clone(db));
        }

        let incidents_db = if let Some(inc) = opts.incidents_db {
            Some(inc)
        } else if let Some(db) = &opts.db {
            let inc_path =
                resolve_incidents_db_path(Some(&db.db_path), opts.incidents_db_path.as_deref());
            Some(Arc::new(IncidentsDatabase::open(&inc_path, 5000)?))
        } else {
            None
        };

        let audit_logger = Arc::new(McpAuditLogger::new(opts.audit.clone()));
        let default_snap_dir = opts.snapshot_dir.or_else(|| {
            opts.audit.audit_log_path.as_deref().and_then(|ap| {
                Path::new(ap)
                    .parent()
                    .map(|p| p.join("snapshots").to_string_lossy().into_owned())
            })
        });
        let snapshot_store = Arc::new(ConfigSnapshotStore::new(default_snap_dir.as_deref(), None));

        let fleet_watcher = FleetWatcher::new(opts.watcher, incidents_db.clone(), opts.db.clone())?;
        let ids_auto_remediator = IdsAutoRemediator::new(opts.auto_ban);
        let alert_ingestor = AlertIngestor::new(
            Arc::clone(&fleet_watcher),
            Arc::clone(&registry),
            opts.ingest,
            Some(Arc::clone(&ids_auto_remediator)),
        );
        let initial_otlp = if opts.otlp.endpoint.is_some() {
            opts.otlp
        } else if let Some(s) = opts.db.as_ref().and_then(|d| d.get_persisted_settings()) {
            OtlpExporterConfig::normalized(
                s.otlp_endpoint.as_deref(),
                s.otlp_service_name.as_deref(),
                s.otlp_headers.as_deref(),
            )
            .unwrap_or_default()
        } else {
            opts.otlp
        };
        let tracer = OtlpTracer::new(initial_otlp, crate::server_version());

        let mgr = Arc::new(Self {
            startup_guards: opts.startup_guards,
            registry,
            audit_logger,
            snapshot_store,
            fleet_watcher: Arc::clone(&fleet_watcher),
            ids_auto_remediator: Arc::clone(&ids_auto_remediator),
            alert_ingestor: Arc::clone(&alert_ingestor),
            db: opts.db,
            incidents_db,
            tracer,
            rest_clients: Mutex::new(HashMap::new()),
            binary_clients: Mutex::new(HashMap::new()),
            mutation_locks: Mutex::new(HashMap::new()),
            security_reload_hook: Mutex::new(None),
            runtime_security_ctx: Mutex::new(RuntimeSecurityContext::default()),
        });

        fleet_watcher.bind_manager(&mgr);
        ids_auto_remediator.bind_manager(&mgr);
        alert_ingestor.start_background_flush();

        Ok(mgr)
    }

    pub fn set_security_reload_hook(&self, hook: SecurityReloadHook) {
        *self
            .security_reload_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    pub fn set_runtime_security_context(
        &self,
        base_http_host: &str,
        allow_insecure_no_auth: bool,
        has_auth_tokens: bool,
    ) {
        let mut ctx = self
            .runtime_security_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *ctx = RuntimeSecurityContext {
            base_http_host: base_http_host.to_string(),
            allow_insecure_no_auth,
            has_auth_tokens,
        };
    }

    pub fn reload_http_security(&self) -> AppResult<()> {
        let hook = self
            .security_reload_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = hook {
            f()?;
        }
        Ok(())
    }

    /// Single owning mutation path for persisted gateway settings (validation -> DB commit -> runtime refresh).
    pub fn apply_settings_patch(
        &self,
        raw_patch: &Map<String, Value>,
        mark_setup_completed: bool,
    ) -> AppResult<PersistedGatewaySettings> {
        let db = self
            .db
            .as_ref()
            .ok_or_else(|| AppError::msg("Gateway SQLite DB is not available."))?;
        let ctx = self
            .runtime_security_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let normalized = crate::net_safety::validate_and_normalize_settings_patch(
            raw_patch,
            &ctx.base_http_host,
            ctx.allow_insecure_no_auth,
            ctx.has_auth_tokens,
        )?;
        if (self.startup_guards.read_only && normalized.get("readOnlyMode") == Some(&Value::Bool(false)))
            || (self.startup_guards.deny_power && normalized.get("denyPowerActions") == Some(&Value::Bool(false)))
        {
            return Err(AppError::validation("Cannot disable a restriction enforced at process startup."));
        }
        let updated = db.update_persisted_settings_json(&normalized)?;
        if mark_setup_completed {
            let _ = db.set_setup_completed();
        }
        self.audit_logger.refresh_router_logging_from_db(db);
        let _ = self.fleet_watcher.configure(
            Some(updated.watch_enabled),
            Some(updated.watch_interval_sec.clamp(15, 3600)),
            None,
            None,
        );
        if let Ok(otlp_cfg) = OtlpExporterConfig::normalized(
            updated.otlp_endpoint.as_deref(),
            updated.otlp_service_name.as_deref(),
            updated.otlp_headers.as_deref(),
        ) {
            self.tracer.reconfigure(otlp_cfg);
        }
        self.reload_http_security()?;
        Ok(updated)
    }

    /// Single owning mutation path for Bearer access policies (validation -> DB commit -> runtime security reload).
    pub fn upsert_token_policy(
        &self,
        id: &str,
        label: Option<&str>,
        role: &str,
        token: Option<&str>,
        deny_power_actions: bool,
        enabled: Option<bool>,
    ) -> AppResult<(AccessPolicySummary, Option<String>)> {
        let db = self
            .db
            .as_ref()
            .ok_or_else(|| AppError::msg("Gateway SQLite DB is not available."))?;
        let res =
            db.upsert_access_policy_checked(id, label, role, token, deny_power_actions, enabled)?;
        let _ = db.set_setup_completed();
        self.reload_http_security()?;
        Ok(res)
    }

    pub fn set_token_policy_enabled(&self, id: &str, enabled: bool) -> AppResult<bool> {
        let db = self
            .db
            .as_ref()
            .ok_or_else(|| AppError::msg("Gateway SQLite DB is not available."))?;
        let updated = db.set_access_policy_enabled(id, enabled)?;
        if updated {
            self.reload_http_security()?;
        }
        Ok(updated)
    }

    pub fn revoke_token_policy(&self, id: &str) -> AppResult<bool> {
        let db = self
            .db
            .as_ref()
            .ok_or_else(|| AppError::msg("Gateway SQLite DB is not available."))?;
        let removed = db.delete_access_policy(id)?;
        if removed {
            self.reload_http_security()?;
        }
        Ok(removed)
    }

    pub fn is_otlp_enabled(&self) -> bool {
        self.tracer.is_enabled()
    }

    pub fn record_trace_span(&self, span: CompletedSpan) {
        self.tracer.record_span(span);
    }

    pub async fn flush_traces(&self) {
        self.tracer.flush().await;
    }

    pub fn otlp_status(&self) -> OtlpTracerStatus {
        self.tracer.status()
    }

    /// Returns `(elicitation_enabled, require_elicitation_for_risky)`.
    pub fn elicitation_policy(&self) -> (bool, bool) {
        if let Some(db) = &self.db {
            if let Ok(Some(s)) = db.get_persisted_settings_checked() {
                return (
                    s.elicitation_enabled.unwrap_or(true),
                    s.require_elicitation_for_risky.unwrap_or(false),
                );
            }
        }
        (true, false)
    }

    /// Serialize mutating operations targeting the same router (FIFO via Tokio's fair Mutex)
    /// while allowing concurrent operations on different routers to run in parallel.
    pub async fn with_router_lock<F, Fut, T>(&self, router_id: &str, f: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let lock = {
            let mut guard = self.mutation_locks.lock().unwrap();
            guard
                .entry(router_id.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _permit = lock.lock().await;
        f().await
    }

    pub fn warm_audit_logging(self: &Arc<Self>) {
        if !self.audit_logger.is_router_audit_log_enabled() {
            return;
        }
        for profile in self.registry.list() {
            let mgr = Arc::clone(self);
            let rid = profile.id;
            tokio::spawn(async move {
                mgr.audit_logger
                    .ensure_router_audit_logging(&mgr, Some(&rid))
                    .await;
            });
        }
    }

    pub fn get_rest_client(
        &self,
        router_id: Option<&str>,
        account: RouterAccountRole,
    ) -> AppResult<(RouterProfile, Arc<RouterOsRestClient>)> {
        let profile = self.registry.resolve(router_id)?;
        if !profile.rest.enabled {
            return Err(MikroTikError::new(
                format!("REST API is disabled in profile '{}'.", profile.id),
                MikroTikProtocol::Rest,
            )
            .with_router(&profile.id)
            .with_hint("Enable rest.enabled=true or use protocol='api'.")
            .into());
        }
        let (effective, resolved_role) = resolve_profile_for_account(&profile, account);
        let cache_key = format!("{}:{}", profile.id, resolved_role.as_str());
        let mut guard = self.rest_clients.lock().unwrap();
        if let Some(existing) = guard.get(&cache_key) {
            return Ok((profile, Arc::clone(existing)));
        }
        let root_ca = self.default_root_ca();
        let client = Arc::new(RouterOsRestClient::with_root_ca(effective, root_ca.as_deref())?);
        guard.insert(cache_key, Arc::clone(&client));
        Ok((profile, client))
    }

    pub fn get_binary_client(
        &self,
        router_id: Option<&str>,
        account: RouterAccountRole,
    ) -> AppResult<(RouterProfile, Arc<RouterOsBinaryClient>)> {
        let profile = self.registry.resolve(router_id)?;
        if !profile.api.enabled {
            return Err(MikroTikError::new(
                format!("Binary API is disabled in profile '{}'.", profile.id),
                MikroTikProtocol::Api,
            )
            .with_router(&profile.id)
            .with_hint("Enable api.enabled=true or use protocol='rest'.")
            .into());
        }
        let (effective, resolved_role) = resolve_profile_for_account(&profile, account);
        let cache_key = format!("{}:{}", profile.id, resolved_role.as_str());
        let mut guard = self.binary_clients.lock().unwrap();
        if let Some(existing) = guard.get(&cache_key) {
            return Ok((profile, Arc::clone(existing)));
        }
        let client = Arc::new(RouterOsBinaryClient::with_root_ca(effective, self.default_root_ca()));
        guard.insert(cache_key, Arc::clone(&client));
        Ok((profile, client))
    }

    pub(crate) fn default_root_ca(&self) -> Option<String> {
        self.db
            .as_ref()
            .and_then(|db| db.get_persisted_settings())
            .and_then(|settings| settings.root_ca_pem)
    }

    pub async fn invalidate_router(&self, router_id: &str) {
        self.audit_logger.invalidate_router(router_id);
        let prefix = format!("{router_id}:");
        {
            let mut rest_guard = self.rest_clients.lock().unwrap();
            rest_guard.retain(|k, c| {
                if k == router_id || k.starts_with(&prefix) {
                    c.close();
                    false
                } else {
                    true
                }
            });
        }
        let to_close: Vec<Arc<RouterOsBinaryClient>> = {
            let mut bin_guard = self.binary_clients.lock().unwrap();
            let keys: Vec<String> = bin_guard
                .keys()
                .filter(|k| *k == router_id || k.starts_with(&prefix))
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| bin_guard.remove(&k))
                .collect()
        };
        for bin in to_close {
            bin.close().await;
        }
    }

    pub fn resolve_protocol(
        &self,
        profile: &RouterProfile,
        requested: RequestedProtocol,
    ) -> AppResult<&'static str> {
        match requested {
            RequestedProtocol::Rest => {
                if !profile.rest.enabled {
                    return Err(MikroTikError::new(
                        format!("REST API is disabled for router '{}'.", profile.id),
                        MikroTikProtocol::Rest,
                    )
                    .with_router(&profile.id)
                    .into());
                }
                Ok("rest")
            }
            RequestedProtocol::Api => {
                if !profile.api.enabled {
                    return Err(MikroTikError::new(
                        format!("Binary API is disabled for router '{}'.", profile.id),
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id)
                    .into());
                }
                Ok("api")
            }
            RequestedProtocol::Auto => {
                if profile.transport_preference == TransportPreference::Api && profile.api.enabled {
                    return Ok("api");
                }
                if profile.rest.enabled {
                    return Ok("rest");
                }
                if profile.api.enabled {
                    return Ok("api");
                }
                Err(MikroTikError::gateway(format!(
                    "Neither REST nor Binary API is enabled for router '{}'.",
                    profile.id
                ))
                .with_router(&profile.id)
                .into())
            }
        }
    }

    pub async fn query_menu(&self, opts: QueryMenuOptions) -> AppResult<QueryMenuResult> {
        let profile = self.registry.resolve(opts.router_id.as_deref())?;
        let proto = self.resolve_protocol(&profile, opts.protocol)?;
        let clean_menu = opts.menu_path.trim_matches('/').to_string();
        let account = if opts.read_only == Some(false) {
            RouterAccountRole::Write
        } else {
            RouterAccountRole::Read
        };

        if proto == "rest" {
            let (_, client) = self.get_rest_client(Some(&profile.id), account)?;
            let use_post_print = opts.rest_query.as_ref().is_some_and(|q| !q.is_empty())
                || opts.order_by.as_deref().is_some_and(|s| !s.trim().is_empty())
                || opts.extra_print_args.as_ref().is_some_and(|m| !m.is_empty());

            if use_post_print {
                let mut merged_query = opts.rest_query.unwrap_or_default();
                if let Some(fp) = &opts.filter_params {
                    let mut added = Vec::new();
                    for (k, v) in fp {
                        added.push(format!("{k}={v}"));
                    }
                    if !added.is_empty() {
                        let had_existing = !merged_query.is_empty();
                        let added_len = added.len();
                        merged_query.extend(added);
                        let and_ops = added_len - 1 + usize::from(had_existing);
                        for _ in 0..and_ops {
                            merged_query.push("#&".to_string());
                        }
                    }
                }

                let items = client
                    .print(RestPrintOptions {
                        menu_path: clean_menu,
                        proplist: opts.proplist,
                        query: (!merged_query.is_empty()).then_some(merged_query),
                        order_by: opts.order_by,
                        extra_params: opts.extra_print_args,
                        timeout_ms: opts.timeout_ms,
                    })
                    .await?;
                return Ok(QueryMenuResult {
                    router_id: profile.id,
                    protocol: "rest",
                    items,
                });
            }

            let mut qp: Vec<(String, String)> = Vec::new();
            if let Some(fp) = opts.filter_params {
                for (k, v) in fp {
                    qp.push((k, v));
                }
            }
            if let Some(prop) = opts.proplist.filter(|s| !s.trim().is_empty()) {
                qp.push((".proplist".to_string(), prop));
            }
            let raw = client
                .get(&clean_menu, (!qp.is_empty()).then_some(qp), opts.timeout_ms)
                .await?;
            return Ok(QueryMenuResult {
                router_id: profile.id,
                protocol: "rest",
                items: value_to_ros_maps(raw),
            });
        }

        // Binary API path
        let (_, client) = self.get_binary_client(Some(&profile.id), account)?;
        let mut queries = opts.api_queries.unwrap_or_default();
        if let Some(fp) = opts.filter_params {
            for (k, v) in fp {
                queries.push(format!("?{k}={v}"));
            }
        }
        let extra_params: Option<BTreeMap<String, String>> = opts.extra_print_args.map(|m| {
            m.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, val_to_str(&v)))
                .collect()
        });

        let cmd = format!("/{clean_menu}/print");
        let exec_res = client
            .execute(ApiCommandOptions {
                command: cmd.clone(),
                params: extra_params.clone().filter(|m| !m.is_empty()),
                queries: (!queries.is_empty()).then(|| queries.clone()),
                proplist: opts.proplist.clone(),
                order_by: opts.order_by.clone(),
                timeout_ms: opts.timeout_ms,
            })
            .await;

        let items = match exec_res {
            Ok(r) => btree_items_to_ros_maps(r.items),
            Err(err) => {
                let lower = err.raw_message().to_ascii_lowercase();
                if let Some(ob) = &opts.order_by {
                    if err.as_mikrotik().is_some()
                        && (lower.contains("unknown parameter")
                            || lower.contains("expected end of command"))
                    {
                        let r2 = client
                            .execute(ApiCommandOptions {
                                command: cmd,
                                params: extra_params.filter(|m| !m.is_empty()),
                                queries: (!queries.is_empty()).then_some(queries),
                                proplist: opts.proplist,
                                order_by: None,
                                timeout_ms: opts.timeout_ms,
                            })
                            .await?;
                        sort_items_by_order_by(&btree_items_to_ros_maps(r2.items), ob)
                    } else {
                        return Err(err);
                    }
                } else {
                    return Err(err);
                }
            }
        };

        Ok(QueryMenuResult {
            router_id: profile.id,
            protocol: "api",
            items,
        })
    }

    pub async fn run_command(&self, opts: RunCommandOptions) -> AppResult<RunCommandResult> {
        let profile = self.registry.resolve(opts.router_id.as_deref())?;
        let proto = self.resolve_protocol(&profile, opts.protocol)?;
        let clean_cmd = opts.command_path.trim_matches('/').to_string();
        let account = if opts.read_only {
            RouterAccountRole::Read
        } else {
            RouterAccountRole::Write
        };

        if proto == "rest" {
            let (_, client) = self.get_rest_client(Some(&profile.id), account)?;
            let data = client
                .post(&clean_cmd, opts.params, opts.timeout_ms)
                .await?;
            return Ok(RunCommandResult {
                router_id: profile.id,
                protocol: "rest",
                data,
            });
        }

        let (_, client) = self.get_binary_client(Some(&profile.id), account)?;
        let mut flat = BTreeMap::new();
        if let Some(params) = opts.params {
            for (k, v) in params {
                if v.is_null() {
                    continue;
                }
                let val_s = match v {
                    Value::Array(arr) => arr.iter().map(val_to_str).collect::<Vec<_>>().join(","),
                    other => val_to_str(&other),
                };
                flat.insert(k, val_s);
            }
        }
        let res = client
            .execute(ApiCommandOptions {
                command: format!("/{clean_cmd}"),
                params: (!flat.is_empty()).then_some(flat),
                queries: None,
                proplist: None,
                order_by: None,
                timeout_ms: opts.timeout_ms,
            })
            .await?;

        let data = if !res.items.is_empty() {
            Value::Array(
                btree_items_to_ros_maps(res.items)
                    .into_iter()
                    .map(Value::Object)
                    .collect(),
            )
        } else if !res.done_attributes.is_empty() {
            let mut m = Map::new();
            for (k, v) in res.done_attributes {
                m.insert(k, Value::String(v));
            }
            Value::Object(m)
        } else {
            serde_json::json!({ "ok": true, "empty": res.empty })
        };

        Ok(RunCommandResult {
            router_id: profile.id,
            protocol: "api",
            data,
        })
    }

    pub async fn stream_binary(
        &self,
        router_id: Option<&str>,
        opts: ApiStreamOptions,
    ) -> AppResult<(String, Vec<RosMap>, bool)> {
        let (profile, client) = self.get_binary_client(router_id, RouterAccountRole::Write)?;
        let res = client.stream(opts).await?;
        Ok((
            profile.id,
            btree_items_to_ros_maps(res.items),
            res.cancelled,
        ))
    }

    pub fn get_effective_access_mode(&self, session_mode: &str) -> &'static str {
        if self.startup_guards.read_only || session_mode == "readonly" {
            return "readonly";
        }
        if let Some(db) = &self.db {
            match db.get_persisted_settings_checked() {
                Ok(Some(s)) if s.read_only_mode => return "readonly",
                Ok(_) => {}
                Err(_) => return "readonly",
            }
        }
        match session_mode {
            "admin" => "admin",
            "operator" => "operator",
            "firewall-admin" => "firewall-admin",
            "vpn-operator" => "vpn-operator",
            "ingest" => "ingest",
            _ => "readonly",
        }
    }

    pub fn get_effective_deny_power_actions(&self, default_deny: bool) -> bool {
        if self.startup_guards.deny_power || default_deny {
            return true;
        }
        if let Some(db) = &self.db {
            match db.get_persisted_settings_checked() {
                Ok(Some(s)) => return s.deny_power_actions,
                Ok(None) => return false,
                Err(_) => return true,
            }
        }
        false
    }

    pub async fn close_all(&self) {
        self.fleet_watcher.stop();
        let _ = self.ids_auto_remediator.flush_pending().await;
        let ingestor = Arc::clone(&self.alert_ingestor);
        if let Err(err) = tokio::task::spawn_blocking(move || ingestor.close()).await {
            eprintln!("[mikrotik-mcp-gateway] Incident shutdown flush failed: {err}");
        }
        if tokio::time::timeout(std::time::Duration::from_secs(8), self.fleet_watcher.flush_webhooks()).await.is_err() {
            eprintln!("[mikrotik-mcp-gateway] Pending webhook delivery exceeded shutdown deadline");
        }

        let bins: Vec<Arc<RouterOsBinaryClient>> = {
            let mut guard = self.binary_clients.lock().unwrap();
            guard.drain().map(|(_, v)| v).collect()
        };
        for b in bins {
            b.close().await;
        }
        {
            let mut rest_guard = self.rest_clients.lock().unwrap();
            for (_, r) in rest_guard.drain() {
                r.close();
            }
        }
        let incidents = self.incidents_db.clone();
        let gateway = self.db.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            if let Some(db) = incidents {
                db.close();
            }
            if let Some(db) = gateway {
                db.close();
            }
        }).await {
            eprintln!("[mikrotik-mcp-gateway] SQLite shutdown failed: {err}");
        }
        self.audit_logger.flush().await;
        self.tracer.flush().await;
    }
}

pub fn btree_items_to_ros_maps(items: Vec<BTreeMap<String, String>>) -> Vec<RosMap> {
    items
        .into_iter()
        .map(|b| {
            let mut m = Map::with_capacity(b.len());
            for (k, v) in b {
                m.insert(k, Value::String(v));
            }
            m
        })
        .collect()
}
