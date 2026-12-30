pub mod clients;
pub mod config;
pub mod errors;
pub mod logging;
pub mod monitoring;
pub mod net_safety;
pub mod rbac;
pub mod ros_val;
pub mod server;
pub mod snapshots;
pub mod storage;
pub mod telemetry;
pub mod tools;

pub const SERVER_NAME: &str = "mikrotik-mcp-gateway";

static CRYPTO_INIT: std::sync::Once = std::sync::Once::new();

pub fn ensure_rustls_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn server_version() -> String {
    if let Some(v) = (!cfg!(feature = "container"))
        .then(|| std::env::var("MIKROTIK_MCP_VERSION").ok())
        .flatten()
    {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    env!("CARGO_PKG_VERSION").to_string()
}
