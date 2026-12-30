use crate::config::{validate_container_listener, GatewayRuntimeConfig, RouterProfile};
use crate::errors::{AppError, AppResult};
use crate::ros_val::now_iso;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

const SETUP_CODE_FILE: &str = "setup-code.txt";
const SETUP_CODE_META_KEY: &str = "setup_code_sha256";
const RESET_CODE_FILE: &str = "reset-code.txt";
const RESET_TRIGGER_FILE: &str = "reset-admin-token";
const RESET_CODE_META_KEY: &str = "reset_code_sha256";

pub fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PersistedGatewaySettings {
    #[serde(default)]
    pub read_only_mode: bool,
    #[serde(default)]
    pub deny_power_actions: bool,
    #[serde(default)]
    pub allow_insecure_no_auth: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub allowed_client_ips: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest_allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    pub dashboard_allowed_ips: Vec<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub watch_enabled: bool,
    #[serde(default = "default_watch_interval")]
    pub watch_interval_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_webhook_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_webhook_secret: Option<String>,
    #[serde(default = "default_true")]
    pub dashboard_enabled: bool,
    #[serde(default)]
    pub router_audit_log: bool,
    #[serde(default)]
    pub router_log_markers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_log_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incidents_db_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persist_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_ca_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_response: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_private_webhooks: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_feed_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changelog_cdn_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids_auto_ban_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids_auto_ban_router: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids_auto_ban_timeout: Option<String>,
    #[serde(alias = "idsAutoBanCrowdSecOnly")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids_auto_ban_crowdsec_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids_auto_ban_min_severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elicitation_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_elicitation_for_risky: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_service_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_headers: Option<String>,
}

fn default_watch_interval() -> u64 {
    60
}
fn default_true() -> bool {
    true
}

impl PersistedGatewaySettings {
    pub fn from_runtime(rt: &GatewayRuntimeConfig) -> Self {
        Self {
            read_only_mode: rt.read_only_mode,
            deny_power_actions: rt.deny_power_actions,
            // The local testing opt-out is valid for one process only.
            allow_insecure_no_auth: false,
            allowed_hosts: rt.allowed_hosts.clone(),
            allowed_origins: rt.allowed_origins.clone(),
            allowed_client_ips: rt.allowed_client_ips.clone(),
            ingest_allowed_ips: Some(rt.ingest_allowed_ips.clone()),
            dashboard_allowed_ips: rt.dashboard_allowed_ips.clone(),
            trusted_proxies: rt.trusted_proxies.clone(),
            watch_enabled: rt.watch_enabled,
            watch_interval_sec: rt.watch_interval_sec.max(15),
            alert_webhook_url: rt.alert_webhook_url.clone(),
            alert_webhook_secret: rt.alert_webhook_secret.clone(),
            dashboard_enabled: rt.dashboard_enabled,
            router_audit_log: rt.router_audit_log,
            router_log_markers: rt.router_log_markers,
            transport: Some(rt.transport.clone()),
            http_host: Some(rt.http_host.clone()),
            http_port: Some(rt.http_port),
            http_path: Some(rt.http_path.clone()),
            audit_log_path: rt.audit_log_path.clone(),
            incidents_db_path: rt.incidents_db_path.clone(),
            snapshot_dir: rt.snapshot_dir.clone(),
            persist_path: rt.persist_path.clone(),
            root_ca_pem: None,
            session_mode: rt.session_mode.clone(),
            json_response: rt.json_response,
            allow_private_webhooks: rt.allow_private_webhooks,
            upgrade_feed_url: rt.upgrade_feed_url.clone(),
            changelog_cdn_url: rt.changelog_cdn_url.clone(),
            timezone: rt.timezone.clone(),
            ids_auto_ban_enabled: rt.ids_auto_ban_enabled,
            ids_auto_ban_router: rt.ids_auto_ban_router.clone(),
            ids_auto_ban_timeout: rt.ids_auto_ban_timeout.clone(),
            ids_auto_ban_crowdsec_only: rt.ids_auto_ban_crowdsec_only,
            ids_auto_ban_min_severity: rt.ids_auto_ban_min_severity.clone(),
            elicitation_enabled: rt.elicitation_enabled,
            require_elicitation_for_risky: rt.require_elicitation_for_risky,
            otlp_endpoint: rt.otlp_endpoint.clone(),
            otlp_service_name: rt.otlp_service_name.clone(),
            otlp_headers: rt.otlp_headers.clone(),
        }
    }

    pub fn sanitized_for_output(&self) -> serde_json::Value {
        let mut val = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(obj) = val.as_object_mut() {
            let secret_configured = obj
                .remove("alertWebhookSecret")
                .and_then(|v| v.as_str().map(|s| !s.is_empty()))
                .unwrap_or(false);
            obj.insert(
                "alertWebhookSecretConfigured".to_string(),
                serde_json::Value::Bool(secret_configured),
            );
            if let Some(raw_url) = obj.get("alertWebhookUrl").and_then(|v| v.as_str()) {
                let redacted = match url::Url::parse(raw_url) {
                    Ok(u)
                        if u.username().is_empty()
                            && u.password().is_none()
                            && u.query().is_none()
                            && (u.path().is_empty() || u.path() == "/") =>
                    {
                        format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""))
                    }
                    Ok(u) => format!("{}://{}/[redacted]", u.scheme(), u.host_str().unwrap_or("")),
                    Err(_) => "[redacted]".to_string(),
                };
                obj.insert(
                    "alertWebhookUrl".to_string(),
                    serde_json::Value::String(redacted),
                );
            }
            let ca_configured = obj
                .remove("rootCaPem")
                .and_then(|v| v.as_str().map(|s| !s.trim().is_empty()))
                .unwrap_or(false);
            obj.insert(
                "caCertConfigured".to_string(),
                serde_json::Value::Bool(ca_configured),
            );
            let otlp_headers_configured = obj
                .remove("otlpHeaders")
                .and_then(|v| v.as_str().map(|s| !s.trim().is_empty()))
                .unwrap_or(false);
            obj.insert(
                "otlpHeadersConfigured".to_string(),
                serde_json::Value::Bool(otlp_headers_configured),
            );
            if let Some(raw_ep) = obj.get("otlpEndpoint").and_then(|v| v.as_str()) {
                let redacted = match url::Url::parse(raw_ep) {
                    Ok(u) => format!("{}://{}{}", u.scheme(), u.host_str().unwrap_or(""), u.path()),
                    Err(_) => "[configured]".to_string(),
                };
                obj.insert(
                    "otlpEndpoint".to_string(),
                    serde_json::Value::String(redacted),
                );
            }
        }
        val
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessPolicySummary {
    pub id: String,
    pub label: String,
    pub role: String,
    pub deny_power_actions: bool,
    pub enabled: bool,
    pub token_hash_prefix: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedAccessPolicy {
    pub id: String,
    pub label: String,
    pub role: String,
    pub deny_power_actions: bool,
}

pub struct InitialGatewaySetup<'a> {
    pub router: Option<&'a RouterProfile>,
    pub settings_patch: &'a serde_json::Map<String, serde_json::Value>,
    pub admin_token: &'a str,
    pub readonly_token: Option<&'a str>,
    pub ingest_token: Option<&'a str>,
    pub setup_code: &'a str,
}

pub enum InitialSetupResult {
    Complete,
    AlreadyComplete,
    InvalidCode,
}

#[derive(Debug, Clone)]
pub struct CliResetTokenResult {
    pub summary: AccessPolicySummary,
    pub token: String,
    pub revoked_other_admins: usize,
}

pub enum TokenResetResult {
    Complete {
        summary: AccessPolicySummary,
        revoked_other_admins: usize,
    },
    NotPending,
    InvalidCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetTriggerOutcome {
    NoTrigger,
    ResetCodeIssued,
    SetupCodeRefreshed,
}

fn harden_db_files(db_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let base = db_path.to_string_lossy();
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{base}{suffix}");
            if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
}

pub type PolicyDigestRow = (String, String, bool, [u8; 32]);

pub struct GatewayDatabase {
    pub db_path: String,
    conn: Mutex<Option<Connection>>,
    last_data_version: AtomicI64,
}

impl GatewayDatabase {
    pub fn open(db_path: &str) -> AppResult<Self> {
        let conn = if db_path == ":memory:" {
            Connection::open_in_memory().map_err(|e| AppError::msg(e.to_string()))?
        } else {
            let resolved = PathBuf::from(db_path);
            crate::net_safety::precreate_private_file(&resolved)?;
            let c = Connection::open(&resolved).map_err(|e| AppError::msg(e.to_string()))?;
            harden_db_files(&resolved);
            c
        };

        conn.execute_batch(
            "PRAGMA busy_timeout = 15000;
             PRAGMA foreign_keys = ON;
             PRAGMA cache_size = -512;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|e| AppError::msg(e.to_string()))?;

        if db_path != ":memory:" {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA journal_size_limit = 524288;
                 PRAGMA synchronous = NORMAL;",
            )
            .map_err(|e| AppError::msg(e.to_string()))?;
            harden_db_files(Path::new(db_path));
        }

        let db = Self {
            db_path: db_path.to_string(),
            conn: Mutex::new(Some(conn)),
            last_data_version: AtomicI64::new(0),
        };
        db.init_schema()?;
        if db_path != ":memory:" {
            if let Ok(dv) = db.with_conn(|c| {
                c.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
                    .map_err(|e| AppError::msg(e.to_string()))
            }) {
                db.last_data_version.store(dv, Ordering::Release);
            }
        }
        Ok(db)
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> AppResult<T>) -> AppResult<T> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| AppError::msg("GatewayDatabase mutex poisoned"))?;
        let conn = guard
            .as_ref()
            .ok_or_else(|| AppError::msg("GatewayDatabase is closed"))?;
        f(conn)
    }

    fn init_schema(&self) -> AppResult<()> {
        self.with_conn(|conn| {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gateway_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS router_profiles (
                    id TEXT PRIMARY KEY,
                    profile_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS access_policies (
                    id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'firewall-admin', 'vpn-operator', 'readonly', 'ingest')),
                    deny_power_actions INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );",
            )
            .map_err(|e| AppError::msg(e.to_string()))?;

            let sql: Option<String> = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'access_policies'",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| AppError::msg(e.to_string()))?;
            if let Some(table_sql) = sql {
                if !table_sql.contains("'firewall-admin'")
                    || !table_sql.contains("'vpn-operator'")
                    || !table_sql.contains("'operator'")
                    || !table_sql.contains("'ingest'")
                {
                    conn.execute_batch(
                        "BEGIN IMMEDIATE;
                         CREATE TABLE access_policies_new (
                           id TEXT PRIMARY KEY,
                           label TEXT NOT NULL,
                           token_hash TEXT UNIQUE NOT NULL,
                           role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'firewall-admin', 'vpn-operator', 'readonly', 'ingest')),
                           deny_power_actions INTEGER NOT NULL DEFAULT 0,
                           enabled INTEGER NOT NULL DEFAULT 1,
                           created_at TEXT NOT NULL,
                           updated_at TEXT NOT NULL
                         );
                         INSERT INTO access_policies_new (id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at)
                           SELECT id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at FROM access_policies;
                         DROP TABLE access_policies;
                         ALTER TABLE access_policies_new RENAME TO access_policies;
                         COMMIT;",
                    )
                    .map_err(|e| AppError::msg(e.to_string()))?;
                }
            }

            conn.execute(
                "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '2')",
                [],
            )
            .map_err(|e| AppError::msg(e.to_string()))?;
            Ok(())
        })
    }

    pub fn close(&self) {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.take() {
            if self.db_path != ":memory:" {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            drop(conn);
        }
    }

    fn read_schema_meta(conn: &Connection, key: &str) -> AppResult<Option<String>> {
        conn.query_row("SELECT value FROM schema_meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(|e| AppError::msg(e.to_string()))
    }

    pub fn get_schema_meta(&self, key: &str) -> Option<String> {
        self.with_conn(|conn| Self::read_schema_meta(conn, key))
            .ok()
            .flatten()
    }

    fn write_schema_meta(conn: &Connection, key: &str, value: &str) -> AppResult<()> {
        conn.execute(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;
        Ok(())
    }

    fn set_schema_meta(&self, key: &str, value: &str) -> AppResult<()> {
        self.with_conn(|conn| Self::write_schema_meta(conn, key, value))
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.get_schema_meta("bootstrap_completed").is_some()
    }

    pub fn set_setup_completed(&self) -> AppResult<()> {
        self.set_schema_meta("setup_completed", &now_iso())
    }

    pub fn is_setup_required(&self, allow_insecure_no_auth: bool) -> bool {
        !allow_insecure_no_auth
            && self
                .with_conn(|conn| self.setup_pending(conn))
                .unwrap_or(false)
    }

    fn legacy_setup_digest(&self) -> Option<String> {
        if self.db_path == ":memory:" {
            return None;
        }
        let path = Path::new(&self.db_path).parent()?.join(".bearer_token");
        let raw = fs::read_to_string(path).ok()?;
        let token = raw.trim();
        (!token.is_empty()).then(|| sha256_hex(token))
    }

    fn setup_pending(&self, conn: &Connection) -> AppResult<bool> {
        if Self::read_schema_meta(conn, "setup_completed")?.is_some() {
            return Ok(false);
        }
        let has_router: bool = conn
            .query_row("SELECT EXISTS(SELECT 1 FROM router_profiles)", [], |r| r.get(0))
            .map_err(|e| AppError::msg(e.to_string()))?;
        if has_router {
            return Ok(false);
        }
        let policy_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM access_policies", [], |r| r.get(0))
            .map_err(|e| AppError::msg(e.to_string()))?;
        match policy_count {
            0 => Ok(true),
            1 => {
                let Some(legacy_digest) = self.legacy_setup_digest() else {
                    return Ok(false);
                };
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM access_policies
                     WHERE id = 'admin-1' AND role = 'admin' AND enabled = 1 AND token_hash = ?1)",
                    [legacy_digest],
                    |r| r.get(0),
                )
                .map_err(|e| AppError::msg(e.to_string()))
            }
            _ => Ok(false),
        }
    }

    pub fn external_data_version_if_changed(&self) -> Option<i64> {
        if self.db_path == ":memory:" {
            return None;
        }
        self.with_conn(|conn| {
            let dv: i64 = conn.query_row("PRAGMA data_version", [], |r| r.get(0)).map_err(|e| AppError::msg(e.to_string()))?;
            Ok((dv != self.last_data_version.load(Ordering::Acquire)).then_some(dv))
        })
        .ok()
        .flatten()
    }

    pub fn mark_data_version_synced(&self, dv: i64) {
        self.last_data_version.store(dv, Ordering::Release);
    }

    pub fn validate_policy_id(id: &str) -> AppResult<()> {
        let valid = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        valid.then_some(()).ok_or_else(|| AppError::validation("Policy ID must match [A-Za-z0-9._-]{1,64}."))
    }

    pub fn validate_bearer_token(raw: &str) -> AppResult<()> {
        let trimmed = raw.trim();
        let valid = (12..=256).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_graphic());
        valid.then_some(()).ok_or_else(|| AppError::validation("Bearer tokens must contain 12–256 visible ASCII characters."))
    }

    fn db_sibling_path(&self, file_name: &str) -> Option<PathBuf> {
        (self.db_path != ":memory:")
            .then(|| Path::new(&self.db_path).parent().map(|p| p.join(file_name)))
            .flatten()
    }

    pub fn reset_trigger_path(&self) -> Option<PathBuf> {
        self.db_sibling_path(RESET_TRIGGER_FILE)
    }

    pub fn reset_code_path(&self) -> Option<PathBuf> {
        self.db_sibling_path(RESET_CODE_FILE)
    }

    fn remove_sibling_file(&self, file_name: &str, label: &str) {
        if let Some(path) = self.db_sibling_path(file_name) {
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("[mikrotik-mcp-gateway] Could not remove {label}: {e}");
                }
            }
        }
    }

    fn write_private_code_file<F>(&self, file_name: &str, label: &str, record_in_db: F) -> AppResult<()>
    where
        F: FnOnce(&str) -> AppResult<()>,
    {
        let path = self.db_sibling_path(file_name).ok_or_else(|| {
            AppError::validation("Operation requires a persistent gateway SQLite database.")
        })?;
        crate::net_safety::reject_symlink(&path)?;
        let mut random = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut random);
        let code = hex::encode(&random[..16]);
        let staging = path.with_extension(format!("tmp.{}", hex::encode(&random[16..])));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&staging).map_err(|e| AppError::msg(format!("Could not create temporary {label}: {e}")))?;
        let result = (|| {
            writeln!(file, "{code}").and_then(|_| file.sync_all())
                .map_err(|e| AppError::msg(format!("Could not write {label}: {e}")))?;
            record_in_db(&code)?;
            fs::rename(&staging, &path).map_err(|e| AppError::msg(format!("Could not publish {label}: {e}")))
        })();
        if result.is_err() {
            let _ = fs::remove_file(staging);
        }
        result
    }

    pub(crate) fn publish_setup_code(&self) -> AppResult<()> {
        self.write_private_code_file(SETUP_CODE_FILE, "setup code file", |code| {
            self.issue_meta_code(SETUP_CODE_META_KEY, true, code)
        })
    }

    pub(crate) fn remove_setup_code_file(&self) {
        self.remove_sibling_file(SETUP_CODE_FILE, "expired setup code file");
    }

    pub fn publish_reset_code(&self) -> AppResult<()> {
        self.write_private_code_file(RESET_CODE_FILE, "reset code file", |code| {
            self.issue_meta_code(RESET_CODE_META_KEY, false, code)
        })
    }

    pub fn remove_reset_code_file(&self) {
        self.remove_sibling_file(RESET_CODE_FILE, "reset code file");
    }

    fn issue_meta_code(&self, meta_key: &str, expect_setup_pending: bool, raw_code: &str) -> AppResult<()> {
        let code = raw_code.trim();
        if code.len() < 24 {
            return Err(AppError::validation("Code must be at least 24 characters."));
        }
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            let pending = self.setup_pending(&tx)?;
            if pending != expect_setup_pending {
                let msg = if expect_setup_pending {
                    "Initial setup is already complete."
                } else {
                    "Initial setup is still pending; use setup-code.txt or --reset-admin-token."
                };
                return Err(AppError::validation(msg));
            }
            Self::write_schema_meta(&tx, meta_key, &sha256_hex(code))?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))
        })
    }

    fn check_meta_code(conn: &Connection, meta_key: &str, raw_code: &str) -> AppResult<bool> {
        let Some(stored) = Self::read_schema_meta(conn, meta_key)? else {
            return Ok(false);
        };
        let candidate = sha256_hex(raw_code.trim());
        Ok(bool::from(stored.as_bytes().ct_eq(candidate.as_bytes())))
    }

    pub fn verify_setup_code(&self, raw_code: &str) -> bool {
        self.with_conn(|conn| Ok(self.setup_pending(conn)? && Self::check_meta_code(conn, SETUP_CODE_META_KEY, raw_code)?))
            .unwrap_or(false)
    }

    pub fn is_reset_required(&self, allow_insecure_no_auth: bool) -> bool {
        !allow_insecure_no_auth
            && self
                .with_conn(|conn| Ok(!self.setup_pending(conn)? && Self::read_schema_meta(conn, RESET_CODE_META_KEY)?.is_some()))
                .unwrap_or(false)
    }

    pub fn verify_reset_code(&self, raw_code: &str) -> bool {
        self.with_conn(|conn| Ok(!self.setup_pending(conn)? && Self::check_meta_code(conn, RESET_CODE_META_KEY, raw_code)?))
            .unwrap_or(false)
    }

    pub fn process_reset_trigger_file(&self) -> AppResult<ResetTriggerOutcome> {
        let Some(trigger) = self.reset_trigger_path() else {
            return Ok(ResetTriggerOutcome::NoTrigger);
        };
        let meta = match fs::symlink_metadata(&trigger) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ResetTriggerOutcome::NoTrigger),
            Err(e) => return Err(AppError::msg(format!("Failed inspecting reset trigger: {e}"))),
        };
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!("Refusing to follow symlink reset trigger '{}'", trigger.display())));
        }
        if !meta.is_file() {
            return Err(AppError::validation(format!("Reset trigger '{}' must be a regular file.", trigger.display())));
        }
        let mut suffix = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut suffix);
        let claimed = trigger.with_extension(format!("claimed.{}", hex::encode(suffix)));
        match fs::rename(&trigger, &claimed) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ResetTriggerOutcome::NoTrigger),
            Err(e) => return Err(AppError::msg(format!("Failed claiming reset trigger: {e}"))),
        }
        let _ = fs::remove_file(&claimed);

        if self.with_conn(|conn| self.setup_pending(conn))? {
            self.publish_setup_code()?;
            return Ok(ResetTriggerOutcome::SetupCodeRefreshed);
        }
        self.publish_reset_code()?;
        Ok(ResetTriggerOutcome::ResetCodeIssued)
    }

    fn apply_admin_token_reset(
        tx: &Transaction<'_>,
        policy_id: &str,
        new_token: Option<&str>,
        revoke_other_admins: bool,
    ) -> AppResult<(AccessPolicySummary, String, usize)> {
        Self::validate_policy_id(policy_id)?;
        let effective_token = match new_token.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                Self::validate_bearer_token(raw)?;
                raw.to_string()
            }
            None => {
                let mut bytes = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut bytes);
                hex::encode(bytes)
            }
        };
        let existing: Option<(String, String, i64)> = tx
            .query_row("SELECT role, label, deny_power_actions FROM access_policies WHERE id = ?1", [policy_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(|e| AppError::msg(e.to_string()))?;
        if let Some((ref role, _, _)) = existing {
            if role != "admin" {
                return Err(AppError::validation(format!("Policy '{policy_id}' has role '{role}', not 'admin'.")));
            }
        }
        let label = existing.as_ref().map(|(_, l, _)| l.as_str()).or_else(|| (policy_id == "admin-1").then_some("Admin Token"));
        let deny_power = existing.as_ref().is_some_and(|(_, _, deny)| *deny == 1);
        let (summary, _) = Self::write_access_policy(tx, policy_id, label, "admin", Some(&effective_token), deny_power, Some(true))?;
        let revoked_other_admins = if revoke_other_admins {
            tx.execute("UPDATE access_policies SET enabled = 0, updated_at = ?1 WHERE role = 'admin' AND id != ?2 AND enabled = 1", params![now_iso(), policy_id])
                .map_err(|e| AppError::msg(e.to_string()))?
        } else {
            0
        };
        Self::write_schema_meta(tx, "setup_completed", &now_iso())?;
        tx.execute("DELETE FROM schema_meta WHERE key IN (?1, ?2)", params![SETUP_CODE_META_KEY, RESET_CODE_META_KEY])
            .map_err(|e| AppError::msg(e.to_string()))?;
        Ok((summary, effective_token, revoked_other_admins))
    }

    pub fn cli_reset_admin_token(
        &self,
        policy_id: &str,
        admin_token: Option<&str>,
        revoke_other_admins: bool,
    ) -> AppResult<CliResetTokenResult> {
        let res = self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(|e| AppError::msg(e.to_string()))?;
            let (summary, token, revoked_other_admins) = Self::apply_admin_token_reset(&tx, policy_id, admin_token, revoke_other_admins)?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(CliResetTokenResult { summary, token, revoked_other_admins })
        })?;
        self.remove_reset_code_file();
        self.remove_setup_code_file();
        Ok(res)
    }

    pub fn complete_admin_token_reset(
        &self,
        reset_code: &str,
        policy_id: &str,
        admin_token: &str,
        revoke_other_admins: bool,
    ) -> AppResult<TokenResetResult> {
        Self::validate_policy_id(policy_id)?;
        Self::validate_bearer_token(admin_token)?;
        if admin_token.trim() == reset_code.trim() {
            return Err(AppError::validation("Use different values for the reset code and the new administrator token."));
        }
        let outcome = self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(|e| AppError::msg(e.to_string()))?;
            if self.setup_pending(&tx)? || Self::read_schema_meta(&tx, RESET_CODE_META_KEY)?.is_none() {
                return Ok(TokenResetResult::NotPending);
            }
            if !Self::check_meta_code(&tx, RESET_CODE_META_KEY, reset_code)? {
                return Ok(TokenResetResult::InvalidCode);
            }
            let (summary, _, revoked_other_admins) = Self::apply_admin_token_reset(&tx, policy_id, Some(admin_token), revoke_other_admins)?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(TokenResetResult::Complete { summary, revoked_other_admins })
        })?;
        if matches!(outcome, TokenResetResult::Complete { .. }) {
            self.remove_reset_code_file();
            self.remove_setup_code_file();
        }
        Ok(outcome)
    }

    pub fn complete_initial_setup(&self, setup: InitialGatewaySetup<'_>) -> AppResult<InitialSetupResult> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            if !self.setup_pending(&tx)? {
                return Ok(InitialSetupResult::AlreadyComplete);
            }
            if !Self::check_meta_code(&tx, SETUP_CODE_META_KEY, setup.setup_code)? {
                return Ok(InitialSetupResult::InvalidCode);
            }

            if setup.admin_token.trim().is_empty() {
                return Err(AppError::validation("Admin Bearer token is required."));
            }
            if let Some(router) = setup.router {
                Self::write_router_profile(&tx, router)?;
                Self::write_default_router(&tx, Some(&router.id))?;
            }
            Self::patch_persisted_settings(&tx, setup.settings_patch)?;
            Self::write_access_policy(&tx, "admin-1", Some("Admin Token"), "admin", Some(setup.admin_token), false, Some(true))?;
            if let Some(token) = setup.readonly_token {
                Self::write_access_policy(&tx, "readonly-1", Some("Read-Only Token"), "readonly", Some(token), true, Some(true))?;
            }
            if let Some(token) = setup.ingest_token {
                Self::write_access_policy(&tx, "ingest-1", Some("IDS Ingest Token"), "ingest", Some(token), true, Some(true))?;
            }
            Self::write_schema_meta(&tx, "setup_completed", &now_iso())?;
            tx.execute("DELETE FROM schema_meta WHERE key = 'setup_code_sha256'", [])
                .map_err(|e| AppError::msg(e.to_string()))?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(InitialSetupResult::Complete)
        })
    }

    pub fn get_default_router_id(&self) -> Option<String> {
        let raw: Option<String> = self
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT value_json FROM gateway_settings WHERE key = 'default_router'",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| AppError::msg(e.to_string()))
            })
            .ok()
            .flatten();
        raw.and_then(|s| serde_json::from_str::<Option<String>>(&s).ok().flatten())
            .filter(|s| !s.trim().is_empty())
    }

    fn write_default_router(conn: &Connection, router_id: Option<&str>) -> AppResult<()> {
        let now = now_iso();
        let json_str =
            serde_json::to_string(&router_id).map_err(|e| AppError::msg(e.to_string()))?;
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('default_router', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![json_str, now],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;
        Ok(())
    }

    pub fn set_default_router_id(&self, router_id: Option<&str>) -> AppResult<()> {
        self.with_conn(|conn| Self::write_default_router(conn, router_id))
    }

    fn read_persisted_settings(conn: &Connection) -> AppResult<Option<PersistedGatewaySettings>> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM gateway_settings WHERE key = 'runtime_settings'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| AppError::msg(e.to_string()))?;
        raw.map(|s| serde_json::from_str(&s).map_err(|e| AppError::msg(e.to_string())))
            .transpose()
    }

    pub fn get_persisted_settings(&self) -> Option<PersistedGatewaySettings> {
        self.with_conn(Self::read_persisted_settings).ok().flatten()
    }

    pub fn get_persisted_settings_checked(&self) -> AppResult<Option<PersistedGatewaySettings>> {
        self.with_conn(Self::read_persisted_settings)
    }

    fn write_persisted_settings(conn: &Connection, settings: &PersistedGatewaySettings) -> AppResult<()> {
        let now = now_iso();
        let json_str = serde_json::to_string(settings).map_err(|e| AppError::msg(e.to_string()))?;
        conn.execute(
            "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('runtime_settings', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![json_str, now],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;
        Ok(())
    }

    pub fn save_persisted_settings(&self, settings: &PersistedGatewaySettings) -> AppResult<()> {
        self.with_conn(|conn| Self::write_persisted_settings(conn, settings))
    }

    pub fn update_persisted_settings_json(
        &self,
        patch: &serde_json::Map<String, serde_json::Value>,
    ) -> AppResult<PersistedGatewaySettings> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            let merged = Self::patch_persisted_settings(&tx, patch)?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(merged)
        })
    }

    fn patch_persisted_settings(
        conn: &Connection,
        patch: &serde_json::Map<String, serde_json::Value>,
    ) -> AppResult<PersistedGatewaySettings> {
        let current = Self::read_persisted_settings(conn)?
            .unwrap_or_else(|| PersistedGatewaySettings::from_runtime(&GatewayRuntimeConfig::default()));
        let mut val = serde_json::to_value(&current).map_err(|e| AppError::msg(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            for (k, v) in patch {
                let canonical_key = match k.as_str() {
                    "idsAutoBanCrowdSecOnly" => "idsAutoBanCrowdsecOnly",
                    other => other,
                };
                if canonical_key == "idsAutoBanCrowdsecOnly" {
                    obj.remove("idsAutoBanCrowdSecOnly");
                }
                if v.is_null() {
                    obj.remove(canonical_key);
                } else {
                    obj.insert(canonical_key.to_string(), v.clone());
                }
            }
        }
        let mut merged: PersistedGatewaySettings =
            serde_json::from_value(val).map_err(|e| AppError::validation(e.to_string()))?;
        merged.watch_interval_sec = merged.watch_interval_sec.clamp(15, 3600);
        if merged.http_path.is_some() || merged.transport.is_some() || cfg!(feature = "container") {
            validate_container_listener(
                merged.transport.as_deref().unwrap_or("http"),
                merged.http_path.as_deref().unwrap_or("/mcp"),
            )?;
        }
        Self::write_persisted_settings(conn, &merged)?;
        Ok(merged)
    }

    pub fn list_router_profiles(&self) -> AppResult<Vec<RouterProfile>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare("SELECT profile_json FROM router_profiles ORDER BY id ASC")
                .map_err(|e| AppError::msg(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| AppError::msg(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                let raw = row.map_err(|e| AppError::msg(e.to_string()))?;
                let p: RouterProfile =
                    serde_json::from_str(&raw).map_err(|e| AppError::msg(e.to_string()))?;
                p.validate()?;
                out.push(p);
            }
            Ok(out)
        })
    }

    fn write_router_profile(conn: &Connection, profile: &RouterProfile) -> AppResult<()> {
        profile.validate()?;
        let now = now_iso();
        let json_str = serde_json::to_string(profile).map_err(|e| AppError::msg(e.to_string()))?;
        conn.execute(
            "INSERT INTO router_profiles (id, profile_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET profile_json = excluded.profile_json, updated_at = excluded.updated_at",
            params![profile.id, json_str, now],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_router_profile(&self, profile: &RouterProfile) -> AppResult<()> {
        self.with_conn(|conn| Self::write_router_profile(conn, profile))
    }

    pub fn delete_router_profile(&self, router_id: &str) -> AppResult<bool> {
        let deleted = self.with_conn(|conn| {
            let ch = conn
                .execute("DELETE FROM router_profiles WHERE id = ?1", [router_id])
                .map_err(|e| AppError::msg(e.to_string()))?;
            Ok(ch > 0)
        })?;
        if self.get_default_router_id().as_deref() == Some(router_id) {
            let rem = self.list_router_profiles()?;
            let next = (rem.len() == 1).then(|| rem[0].id.as_str());
            self.set_default_router_id(next)?;
        }
        Ok(deleted)
    }

    pub fn list_access_policies(&self) -> AppResult<Vec<AccessPolicySummary>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at
                     FROM access_policies ORDER BY created_at ASC, id ASC",
                )
                .map_err(|e| AppError::msg(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    let hash: String = r.get(2)?;
                    let prefix = format!("{}...", &hash[..hash.len().min(10)]);
                    Ok(AccessPolicySummary {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        role: r.get(3)?,
                        deny_power_actions: r.get::<_, i64>(4)? == 1,
                        enabled: r.get::<_, i64>(5)? == 1,
                        token_hash_prefix: prefix,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                })
                .map_err(|e| AppError::msg(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| AppError::msg(e.to_string()))?);
            }
            Ok(out)
        })
    }

    pub fn upsert_access_policy(
        &self,
        id: &str,
        label: Option<&str>,
        role: &str,
        token: Option<&str>,
        deny_power_actions: bool,
        enabled: Option<bool>,
    ) -> AppResult<(AccessPolicySummary, Option<String>)> {
        self.with_conn(|conn| {
            Self::write_access_policy(conn, id, label, role, token, deny_power_actions, enabled)
        })
    }

    fn write_access_policy(
        conn: &Connection,
        id: &str,
        label: Option<&str>,
        role: &str,
        token: Option<&str>,
        deny_power_actions: bool,
        enabled: Option<bool>,
    ) -> AppResult<(AccessPolicySummary, Option<String>)> {
        if !crate::rbac::is_valid_policy_role(role) {
            return Err(AppError::validation(format!("Invalid policy role '{role}'")));
        }
        let now = now_iso();
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT label, token_hash, created_at FROM access_policies WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| AppError::msg(e.to_string()))?;

        let mut generated_token = None;
        let raw_tok = token.map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string);
        let final_raw = if existing.is_none() && raw_tok.is_none() {
            let mut bytes = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut bytes);
            let g = hex::encode(bytes);
            generated_token = Some(g.clone());
            Some(g)
        } else {
            raw_tok
        };

        let token_hash = match (&final_raw, &existing) {
            (Some(t), _) => sha256_hex(t),
            (None, Some((_, old_hash, _))) => old_hash.clone(),
            (None, None) => unreachable!(),
        };
        let eff_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| existing.as_ref().map(|(l, _, _)| l.clone()))
            .unwrap_or_else(|| id.to_string());
        let deny_i = i64::from(deny_power_actions);
        let enabled_i = i64::from(enabled.unwrap_or(true));
        let created_at = existing
            .map(|(_, _, c)| c)
            .unwrap_or_else(|| now.clone());

        conn.execute(
            "INSERT INTO access_policies (id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               label = excluded.label,
               token_hash = excluded.token_hash,
               role = excluded.role,
               deny_power_actions = excluded.deny_power_actions,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![id, eff_label, token_hash, role, deny_i, enabled_i, created_at, now],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;

        let summary = AccessPolicySummary {
            id: id.to_string(),
            label: eff_label,
            role: role.to_string(),
            deny_power_actions,
            enabled: enabled_i == 1,
            token_hash_prefix: format!("{}...", &token_hash[..token_hash.len().min(10)]),
            created_at,
            updated_at: now,
        };
        Ok((summary, generated_token))
    }

    pub fn upsert_access_policy_checked(
        &self,
        id: &str,
        label: Option<&str>,
        role: &str,
        token: Option<&str>,
        deny_power_actions: bool,
        enabled: Option<bool>,
    ) -> AppResult<(AccessPolicySummary, Option<String>)> {
        Self::validate_policy_id(id)?;
        if let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) {
            Self::validate_bearer_token(raw)?;
        }
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT role, enabled FROM access_policies WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| AppError::msg(e.to_string()))?;
            let eff_enabled = enabled.unwrap_or(true);
            if let Some((cur_role, cur_enabled)) = existing {
                if cur_role == "admin" && cur_enabled == 1 && (role != "admin" || !eff_enabled) {
                    let other_admins: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM access_policies WHERE enabled = 1 AND role = 'admin' AND id != ?1",
                            [id],
                            |r| r.get(0),
                        )
                        .map_err(|e| AppError::msg(e.to_string()))?;
                    if other_admins == 0 {
                        return Err(AppError::validation(
                            "Cannot disable or downgrade the last active admin token.",
                        ));
                    }
                }
            }
            let res = Self::write_access_policy(&tx, id, label, role, token, deny_power_actions, enabled)?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(res)
        })
    }

    pub fn set_access_policy_enabled(&self, id: &str, enabled: bool) -> AppResult<bool> {
        let now = now_iso();
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            if !enabled {
                let target: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT role, enabled FROM access_policies WHERE id = ?1",
                        [id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| AppError::msg(e.to_string()))?;
                if let Some((role, cur_en)) = target {
                    if role == "admin" && cur_en == 1 {
                        let others: i64 = tx
                            .query_row(
                                "SELECT COUNT(*) FROM access_policies WHERE enabled = 1 AND role = 'admin' AND id != ?1",
                                [id],
                                |r| r.get(0),
                            )
                            .map_err(|e| AppError::msg(e.to_string()))?;
                        if others == 0 {
                            return Err(AppError::validation(
                                "Cannot disable the last active admin token.",
                            ));
                        }
                    }
                }
            }
            let ch = tx
                .execute(
                    "UPDATE access_policies SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                    params![i64::from(enabled), now, id],
                )
                .map_err(|e| AppError::msg(e.to_string()))?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(ch > 0)
        })
    }

    pub fn delete_access_policy(&self, id: &str) -> AppResult<bool> {
        self.with_conn(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(|e| AppError::msg(e.to_string()))?;
            let target: Option<(String, i64)> = tx
                .query_row(
                    "SELECT role, enabled FROM access_policies WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| AppError::msg(e.to_string()))?;
            if let Some((role, cur_en)) = target {
                if role == "admin" && cur_en == 1 {
                    let others: i64 = tx
                        .query_row(
                            "SELECT COUNT(*) FROM access_policies WHERE enabled = 1 AND role = 'admin' AND id != ?1",
                            [id],
                            |r| r.get(0),
                        )
                        .map_err(|e| AppError::msg(e.to_string()))?;
                    if others == 0 {
                        return Err(AppError::validation(
                            "Cannot delete the last active admin token.",
                        ));
                    }
                }
            }
            let ch = tx
                .execute("DELETE FROM access_policies WHERE id = ?1", [id])
                .map_err(|e| AppError::msg(e.to_string()))?;
            tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
            Ok(ch > 0)
        })
    }

    pub fn list_enabled_policy_digests(&self) -> AppResult<Vec<PolicyDigestRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, role, deny_power_actions, token_hash FROM access_policies WHERE enabled = 1",
                )
                .map_err(|e| AppError::msg(e.to_string()))?;
            let iter = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? == 1,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| AppError::msg(e.to_string()))?;
            let mut out = Vec::new();
            for row in iter {
                let (id, role, deny, hash_hex) = row.map_err(|e| AppError::msg(e.to_string()))?;
                if let Ok(bytes) = hex::decode(&hash_hex) {
                    if bytes.len() == 32 {
                        let mut digest = [0u8; 32];
                        digest.copy_from_slice(&bytes);
                        out.push((id, role, deny, digest));
                    }
                }
            }
            Ok(out)
        })
    }

    pub fn has_any_access_policy(&self) -> bool {
        self.with_conn(|conn| {
            let cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM access_policies WHERE enabled = 1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| AppError::msg(e.to_string()))?;
            Ok(cnt > 0)
        })
        .unwrap_or(false)
    }

    pub fn verify_bearer_token(&self, candidate_token: &str) -> Option<VerifiedAccessPolicy> {
        let mut hasher = Sha256::new();
        hasher.update(candidate_token.as_bytes());
        let cand_digest = hasher.finalize();

        let rows: Vec<(String, String, String, String, i64)> = self
            .with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, label, token_hash, role, deny_power_actions FROM access_policies WHERE enabled = 1",
                    )
                    .map_err(|e| AppError::msg(e.to_string()))?;
                let iter = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                    .map_err(|e| AppError::msg(e.to_string()))?;
                let mut v = Vec::new();
                for item in iter {
                    v.push(item.map_err(|e| AppError::msg(e.to_string()))?);
                }
                Ok(v)
            })
            .ok()?;

        let mut matched: Option<VerifiedAccessPolicy> = None;
        for (id, label, hash_hex, role, deny_i) in rows {
            if let Ok(digest) = hex::decode(&hash_hex) {
                if digest.len() == cand_digest.len()
                    && bool::from(digest.as_slice().ct_eq(cand_digest.as_slice()))
                    && matched.is_none()
                {
                    matched = Some(VerifiedAccessPolicy {
                        id,
                        label,
                        role,
                        deny_power_actions: deny_i == 1,
                    });
                }
            }
        }
        matched
    }

    pub fn bootstrap_and_load<F>(
        &self,
        runtime: &GatewayRuntimeConfig,
        apply_stored_transport_paths: bool,
        load_env_and_file: F,
    ) -> AppResult<(GatewayRuntimeConfig, Vec<RouterProfile>, Option<String>, bool)>
    where
        F: FnOnce() -> AppResult<(Vec<RouterProfile>, Option<String>)>,
    {
        let bootstrapped = self
            .with_conn(|conn| Self::read_schema_meta(conn, "bootstrap_completed"))?
            .is_some();
        if !bootstrapped {
            let (seeded_profiles, seeded_default) = load_env_and_file()?;
            let now = now_iso();
            let initial_settings = PersistedGatewaySettings::from_runtime(runtime);
            let effective_default = runtime
                .default_router
                .clone()
                .or(seeded_default)
                .or_else(|| (seeded_profiles.len() == 1).then(|| seeded_profiles[0].id.clone()));

            for p in &seeded_profiles {
                self.upsert_router_profile(p)?;
            }
            self.set_default_router_id(effective_default.as_deref())?;
            self.save_persisted_settings(&initial_settings)?;

            let mut seen_hashes = HashSet::new();
            for (idx, tok) in runtime.bearer_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("admin-{}", idx + 1),
                        Some(&format!("Seeded Admin Token #{}", idx + 1)),
                        "admin",
                        Some(tok),
                        runtime.deny_power_actions,
                        Some(true),
                    )?;
                }
            }
            for (idx, tok) in runtime.operator_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("operator-{}", idx + 1),
                        Some(&format!("Seeded Operator Token #{}", idx + 1)),
                        "operator",
                        Some(tok),
                        true,
                        Some(true),
                    )?;
                }
            }
            for (idx, tok) in runtime.firewall_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("firewall-{}", idx + 1),
                        Some(&format!("Seeded Firewall-Admin Token #{}", idx + 1)),
                        "firewall-admin",
                        Some(tok),
                        true,
                        Some(true),
                    )?;
                }
            }
            for (idx, tok) in runtime.vpn_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("vpn-{}", idx + 1),
                        Some(&format!("Seeded VPN-Operator Token #{}", idx + 1)),
                        "vpn-operator",
                        Some(tok),
                        true,
                        Some(true),
                    )?;
                }
            }
            for (idx, tok) in runtime.read_only_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("readonly-{}", idx + 1),
                        Some(&format!("Seeded Read-Only Token #{}", idx + 1)),
                        "readonly",
                        Some(tok),
                        true,
                        Some(true),
                    )?;
                }
            }
            for (idx, tok) in runtime.ingest_tokens.iter().enumerate() {
                let h = sha256_hex(tok);
                if seen_hashes.insert(h) {
                    self.upsert_access_policy(
                        &format!("ingest-{}", idx + 1),
                        Some(&format!("Seeded Ingest Token #{}", idx + 1)),
                        "ingest",
                        Some(tok),
                        true,
                        Some(true),
                    )?;
                }
            }

            let boot_src = runtime
                .config_path
                .as_ref()
                .map(|c| format!("file:{c}"))
                .unwrap_or_else(|| if cfg!(feature = "container") { "defaults" } else { "env" }.to_string());
            self.set_schema_meta("bootstrap_completed", &now)?;
            self.set_schema_meta("bootstrap_source", &boot_src)?;
            let has_legacy_fallback = runtime.bearer_tokens.len() == 1
                && self.legacy_setup_digest().is_some_and(|digest| {
                    digest == sha256_hex(&runtime.bearer_tokens[0])
                });
            let has_explicit_seed = !seeded_profiles.is_empty()
                || !runtime.operator_tokens.is_empty()
                || !runtime.firewall_tokens.is_empty()
                || !runtime.vpn_tokens.is_empty()
                || !runtime.read_only_tokens.is_empty()
                || !runtime.ingest_tokens.is_empty()
                || (!runtime.bearer_tokens.is_empty() && !has_legacy_fallback);
            if has_explicit_seed {
                self.set_schema_meta("setup_completed", &now)?;
            }

            if self.db_path != ":memory:" {
                harden_db_files(Path::new(&self.db_path));
            }

            let mut rt_out = runtime.clone();
            rt_out.default_router = effective_default;
            rt_out.db_path = Some(self.db_path.clone());
            return Ok((
                rt_out,
                self.list_router_profiles()?,
                self.get_default_router_id(),
                true,
            ));
        }

        let db_settings = {
            let settings = self.with_conn(Self::read_persisted_settings)?;
            if let Some(settings) = settings {
                settings
            } else {
                // Compatibility with an older database whose bootstrap marker predates runtime_settings.
                let defaults = PersistedGatewaySettings::from_runtime(runtime);
                self.save_persisted_settings(&defaults)?;
                defaults
            }
        };
        let db_profiles = self.list_router_profiles()?;
        let db_default = self.get_default_router_id();

        let mut merged = runtime.clone();
        if apply_stored_transport_paths {
            if let Some(t) = db_settings.transport {
                merged.transport = t;
            }
            if let Some(h) = db_settings.http_host {
                merged.http_host = h;
            }
            if let Some(p) = db_settings.http_port {
                merged.http_port = p;
            }
            if let Some(hp) = db_settings.http_path {
                merged.http_path = hp;
            }
            if db_settings.audit_log_path.is_some() {
                merged.audit_log_path = db_settings.audit_log_path;
            }
            if db_settings.incidents_db_path.is_some() {
                merged.incidents_db_path = db_settings.incidents_db_path;
            }
            if db_settings.snapshot_dir.is_some() {
                merged.snapshot_dir = db_settings.snapshot_dir;
            }
            if db_settings.persist_path.is_some() {
                merged.persist_path = db_settings.persist_path;
            }
        }
        if db_settings.allow_insecure_no_auth {
            eprintln!("[mikrotik-mcp-gateway] Ignoring legacy allowInsecureNoAuth in SQLite; authentication is controlled at startup.");
        }
        if (runtime.read_only_mode && !db_settings.read_only_mode)
            || (runtime.deny_power_actions && !db_settings.deny_power_actions)
        {
            eprintln!("[mikrotik-mcp-gateway] Enforcing stricter startup restrictions over SQLite settings.");
        }
        merged.read_only_mode |= db_settings.read_only_mode;
        merged.deny_power_actions |= db_settings.deny_power_actions;
        merged.allowed_hosts = db_settings.allowed_hosts;
        merged.allowed_origins = db_settings.allowed_origins;
        merged.allowed_client_ips = db_settings.allowed_client_ips;
        if let Some(ing_ips) = db_settings.ingest_allowed_ips {
            merged.ingest_allowed_ips = ing_ips;
        }
        merged.dashboard_allowed_ips = db_settings.dashboard_allowed_ips;
        merged.trusted_proxies = db_settings.trusted_proxies;
        merged.watch_enabled = db_settings.watch_enabled;
        merged.watch_interval_sec = db_settings.watch_interval_sec.max(15);
        merged.alert_webhook_url = db_settings.alert_webhook_url;
        merged.alert_webhook_secret = db_settings.alert_webhook_secret;
        merged.dashboard_enabled = db_settings.dashboard_enabled;
        merged.router_audit_log = db_settings.router_audit_log;
        merged.router_log_markers = db_settings.router_log_markers;
        if db_settings.session_mode.is_some() {
            merged.session_mode = db_settings.session_mode;
        }
        if db_settings.json_response.is_some() {
            merged.json_response = db_settings.json_response;
        }
        if db_settings.allow_private_webhooks.is_some() {
            merged.allow_private_webhooks = db_settings.allow_private_webhooks;
        }
        if db_settings.upgrade_feed_url.is_some() {
            merged.upgrade_feed_url = db_settings.upgrade_feed_url;
        }
        if db_settings.changelog_cdn_url.is_some() {
            merged.changelog_cdn_url = db_settings.changelog_cdn_url;
        }
        if db_settings.timezone.is_some() {
            merged.timezone = db_settings.timezone;
        }
        if db_settings.ids_auto_ban_enabled.is_some() {
            merged.ids_auto_ban_enabled = db_settings.ids_auto_ban_enabled;
        }
        if db_settings.ids_auto_ban_router.is_some() {
            merged.ids_auto_ban_router = db_settings.ids_auto_ban_router;
        }
        if db_settings.ids_auto_ban_timeout.is_some() {
            merged.ids_auto_ban_timeout = db_settings.ids_auto_ban_timeout;
        }
        if db_settings.ids_auto_ban_crowdsec_only.is_some() {
            merged.ids_auto_ban_crowdsec_only = db_settings.ids_auto_ban_crowdsec_only;
        }
        if db_settings.ids_auto_ban_min_severity.is_some() {
            merged.ids_auto_ban_min_severity = db_settings.ids_auto_ban_min_severity;
        }
        if db_settings.elicitation_enabled.is_some() {
            merged.elicitation_enabled = db_settings.elicitation_enabled;
        }
        if db_settings.require_elicitation_for_risky.is_some() {
            merged.require_elicitation_for_risky = db_settings.require_elicitation_for_risky;
        }
        if db_settings.otlp_endpoint.is_some() {
            merged.otlp_endpoint = db_settings.otlp_endpoint;
        }
        if db_settings.otlp_service_name.is_some() {
            merged.otlp_service_name = db_settings.otlp_service_name;
        }
        if db_settings.otlp_headers.is_some() {
            merged.otlp_headers = db_settings.otlp_headers;
        }
        merged.default_router = db_default.clone();
        merged.db_path = Some(self.db_path.clone());

        Ok((merged, db_profiles, db_default, false))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentCard {
    pub id: String,
    pub dedup_key: String,
    pub ts: String,
    pub last_seen: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    pub router: String,
    pub severity: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_list: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_expires_at: Option<String>,
    pub title: String,
    pub details: String,
    pub status: String,
    pub occurrences: u64,
}

pub fn resolve_incidents_db_path(gateway_db_path: Option<&str>, explicit_path: Option<&str>) -> String {
    if let Some(exp) = explicit_path.map(str::trim).filter(|s| !s.is_empty()) {
        return exp.to_string();
    }
    let Some(gw) = gateway_db_path.filter(|s| *s != ":memory:") else {
        return ":memory:".to_string();
    };
    let parent = Path::new(gw).parent().unwrap_or_else(|| Path::new("."));
    parent.join("incidents.db").to_string_lossy().into_owned()
}

pub struct IncidentsDatabase {
    pub db_path: String,
    max_incidents: usize,
    conn: Mutex<Option<Connection>>,
}

impl IncidentsDatabase {
    pub fn open(db_path: &str, max_incidents: usize) -> AppResult<Self> {
        let max_inc = max_incidents.clamp(1, 100_000);
        let conn = if db_path == ":memory:" {
            Connection::open_in_memory().map_err(|e| AppError::msg(e.to_string()))?
        } else {
            let resolved = PathBuf::from(db_path);
            crate::net_safety::precreate_private_file(&resolved)?;
            let c = Connection::open(&resolved).map_err(|e| AppError::msg(e.to_string()))?;
            harden_db_files(&resolved);
            c
        };

        conn.execute_batch(
            "PRAGMA busy_timeout = 15000;
             PRAGMA cache_size = -512;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|e| AppError::msg(e.to_string()))?;

        if db_path != ":memory:" {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA journal_size_limit = 524288;
                 PRAGMA synchronous = NORMAL;",
            )
            .map_err(|e| AppError::msg(e.to_string()))?;
            harden_db_files(Path::new(db_path));
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                dedup_key TEXT NOT NULL,
                ts TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                resolved_at TEXT,
                router TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'watcher',
                sensor_id TEXT,
                sid INTEGER,
                flow_id TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                proto TEXT,
                ja4 TEXT,
                direction TEXT,
                remediation_state TEXT NOT NULL DEFAULT 'none',
                ban_list TEXT,
                ban_expires_at TEXT,
                title TEXT NOT NULL,
                details TEXT NOT NULL,
                status TEXT NOT NULL,
                occurrences INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen ON incidents (status, last_seen DESC);
            CREATE INDEX IF NOT EXISTS idx_incidents_dedup_status ON incidents (dedup_key, status);
            CREATE INDEX IF NOT EXISTS idx_incidents_src_ip ON incidents (src_ip);",
        )
        .map_err(|e| AppError::msg(e.to_string()))?;

        Ok(Self {
            db_path: db_path.to_string(),
            max_incidents: max_inc,
            conn: Mutex::new(Some(conn)),
        })
    }

    pub fn close(&self) {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.take() {
            if self.db_path != ":memory:" {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            drop(conn);
        }
    }

    pub fn load_all(&self, limit: usize) -> Vec<IncidentCard> {
        let Ok(guard) = self.conn.lock() else {
            return Vec::new();
        };
        let Some(conn) = guard.as_ref() else {
            return Vec::new();
        };
        let eff_limit = limit.min(self.max_incidents) as i64;
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, dedup_key, ts, last_seen, resolved_at, router, severity, category,
                    source, sensor_id, sid, flow_id, src_ip, dst_ip, dst_port, proto, ja4,
                    direction, remediation_state, ban_list, ban_expires_at, title, details,
                    status, occurrences
             FROM incidents ORDER BY last_seen DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([eff_limit], |r| {
            Ok(IncidentCard {
                id: r.get(0)?,
                dedup_key: r.get(1)?,
                ts: r.get(2)?,
                last_seen: r.get(3)?,
                resolved_at: r.get(4)?,
                router: r.get(5)?,
                severity: r.get(6)?,
                category: r.get(7)?,
                source: Some(r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "watcher".to_string())),
                sensor_id: r.get(9)?,
                sid: r.get(10)?,
                flow_id: r.get(11)?,
                src_ip: r.get(12)?,
                dst_ip: r.get(13)?,
                dst_port: r.get(14)?,
                proto: r.get(15)?,
                ja4: r.get(16)?,
                direction: r.get(17)?,
                remediation_state: Some(
                    r.get::<_, Option<String>>(18)?
                        .unwrap_or_else(|| "none".to_string()),
                ),
                ban_list: r.get(19)?,
                ban_expires_at: r.get(20)?,
                title: r.get(21)?,
                details: r.get(22)?,
                status: r.get(23)?,
                occurrences: r.get::<_, i64>(24).unwrap_or(1).max(1) as u64,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    fn upsert_row(conn: &Connection, card: &IncidentCard) -> AppResult<()> {
        conn.execute(
            "INSERT INTO incidents (
                id, dedup_key, ts, last_seen, resolved_at, router, severity, category,
                source, sensor_id, sid, flow_id, src_ip, dst_ip, dst_port, proto, ja4,
                direction, remediation_state, ban_list, ban_expires_at, title, details,
                status, occurrences
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)
             ON CONFLICT(id) DO UPDATE SET
                 last_seen = excluded.last_seen,
                 flow_id = excluded.flow_id,
                 ja4 = excluded.ja4,
                resolved_at = excluded.resolved_at,
                severity = excluded.severity,
                remediation_state = excluded.remediation_state,
                ban_list = excluded.ban_list,
                ban_expires_at = excluded.ban_expires_at,
                title = excluded.title,
                details = excluded.details,
                status = excluded.status,
                occurrences = excluded.occurrences",
            params![
                card.id,
                card.dedup_key,
                card.ts,
                card.last_seen,
                card.resolved_at,
                card.router,
                card.severity,
                card.category,
                card.source.as_deref().unwrap_or("watcher"),
                card.sensor_id,
                card.sid,
                card.flow_id,
                card.src_ip,
                card.dst_ip,
                card.dst_port,
                card.proto,
                card.ja4,
                card.direction,
                card.remediation_state.as_deref().unwrap_or("none"),
                card.ban_list,
                card.ban_expires_at,
                card.title,
                card.details,
                card.status,
                card.occurrences as i64,
            ],
        )
        .map_err(|e| AppError::msg(e.to_string()))?;
        Ok(())
    }

    fn prune_excess(conn: &Connection, max_incidents: usize) -> AppResult<()> {
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM incidents", [], |r| r.get(0))
            .map_err(|e| AppError::msg(e.to_string()))?;
        if total as usize > max_incidents {
            let excess = (total as usize - max_incidents) as i64;
            conn.execute(
                "DELETE FROM incidents WHERE id IN (
                    SELECT id FROM incidents
                    ORDER BY CASE WHEN source != 'watcher' AND status = 'resolved' THEN 0
                                  WHEN source != 'watcher' THEN 1 WHEN status = 'resolved' THEN 2 ELSE 3 END,
                             last_seen ASC
                    LIMIT ?1
                )",
                [excess],
            ).map_err(|e| AppError::msg(e.to_string()))?;
        }
        Ok(())
    }

    pub fn upsert(&self, card: &IncidentCard) -> AppResult<usize> {
        self.upsert_batch(std::slice::from_ref(card))
    }

    pub fn upsert_batch(&self, cards: &[IncidentCard]) -> AppResult<usize> {
        if cards.is_empty() {
            return Ok(0);
        }
        let guard = self
            .conn
            .lock()
            .map_err(|_| AppError::msg("IncidentsDatabase mutex poisoned"))?;
        let Some(conn) = guard.as_ref() else {
            return Err(AppError::msg("IncidentsDatabase is closed"));
        };
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|e| AppError::msg(e.to_string()))?;
        for card in cards {
            Self::upsert_row(&tx, card)?;
        }
        Self::prune_excess(&tx, self.max_incidents)?;
        tx.commit().map_err(|e| AppError::msg(e.to_string()))?;
        Ok(cards.len())
    }

    pub(crate) fn delete_incidents(&self, ids: &HashSet<String>) -> AppResult<()> {
        let guard = self.conn.lock().map_err(|_| AppError::msg("IncidentsDatabase mutex poisoned"))?;
        let conn = guard.as_ref().ok_or_else(|| AppError::msg("IncidentsDatabase is closed"))?;
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|e| AppError::msg(e.to_string()))?;
        for id in ids {
            tx.execute("DELETE FROM incidents WHERE id = ?1", [id]).map_err(|e| AppError::msg(e.to_string()))?;
        }
        tx.commit().map_err(|e| AppError::msg(e.to_string()))
    }
}
