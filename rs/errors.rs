use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MikroTikProtocol {
    Rest,
    Api,
    Gateway,
}

impl MikroTikProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rest => "rest",
            Self::Api => "api",
            Self::Gateway => "gateway",
        }
    }

    pub fn upper(&self) -> &'static str {
        match self {
            Self::Rest => "REST",
            Self::Api => "API",
            Self::Gateway => "GATEWAY",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MikroTikError {
    pub message: String,
    pub router_id: Option<String>,
    pub protocol: MikroTikProtocol,
    pub status_code: Option<u16>,
    pub detail: Option<String>,
    pub category: Option<u32>,
    pub hint: Option<String>,
    pub timed_out: bool,
    pub ambiguous_write_outcome: bool,
}

impl MikroTikError {
    pub fn new(message: impl Into<String>, protocol: MikroTikProtocol) -> Self {
        Self {
            message: message.into(),
            router_id: None,
            protocol,
            status_code: None,
            detail: None,
            category: None,
            hint: None,
            timed_out: false,
            ambiguous_write_outcome: false,
        }
    }

    pub fn gateway(message: impl Into<String>) -> Self {
        Self::new(message, MikroTikProtocol::Gateway)
    }

    pub fn with_router(mut self, router_id: impl Into<String>) -> Self {
        self.router_id = Some(router_id.into());
        self
    }

    pub fn with_opt_router(mut self, router_id: Option<String>) -> Self {
        self.router_id = router_id;
        self
    }

    pub fn with_status(mut self, code: u16) -> Self {
        self.status_code = Some(code);
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        let d = detail.into();
        if !d.is_empty() {
            self.detail = Some(d);
        }
        self
    }

    pub fn with_opt_detail(mut self, detail: Option<String>) -> Self {
        self.detail = detail.filter(|s| !s.is_empty());
        self
    }

    pub fn with_category(mut self, cat: Option<u32>) -> Self {
        self.category = cat;
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        let h = hint.into();
        if !h.is_empty() {
            self.hint = Some(h);
        }
        self
    }

    pub fn with_timeout(mut self, timed_out: bool, ambiguous: bool) -> Self {
        self.timed_out = timed_out;
        self.ambiguous_write_outcome = ambiguous;
        self
    }

    pub fn to_actionable_string(&self) -> String {
        let mut parts = Vec::with_capacity(5);
        let target = match &self.router_id {
            Some(r) if !r.is_empty() => format!("[router={r}] "),
            _ => String::new(),
        };
        parts.push(format!(
            "Error {target}[{}] {}",
            self.protocol.upper(),
            self.message
        ));
        if let Some(code) = self.status_code {
            parts.push(format!("HTTP/Status: {code}"));
        }
        if let Some(cat) = self.category {
            parts.push(format!("ROS Category: {cat}"));
        }
        if let Some(detail) = &self.detail {
            parts.push(format!("Detail: {detail}"));
        }
        if let Some(hint) = &self.hint {
            parts.push(format!("Hint: {hint}"));
        }
        parts.join(" | ")
    }
}

impl fmt::Display for MikroTikError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_actionable_string())
    }
}

impl std::error::Error for MikroTikError {}

#[derive(Debug, Clone)]
pub enum AppError {
    MikroTik(MikroTikError),
    Validation(String),
    Other(String),
}

impl AppError {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Other(s.into())
    }

    pub fn validation(s: impl Into<String>) -> Self {
        Self::Validation(s.into())
    }

    pub fn format_for_mcp(&self) -> String {
        match self {
            Self::MikroTik(e) => e.to_actionable_string(),
            Self::Validation(msg) => format!("Validation error: {msg}"),
            Self::Other(msg) => {
                if msg.starts_with("Error") || msg.starts_with("Validation error:") {
                    msg.clone()
                } else {
                    format!("Error: {msg}")
                }
            }
        }
    }

    pub fn raw_message(&self) -> &str {
        match self {
            Self::MikroTik(e) => &e.message,
            Self::Validation(m) | Self::Other(m) => m,
        }
    }

    pub fn as_mikrotik(&self) -> Option<&MikroTikError> {
        match self {
            Self::MikroTik(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MikroTik(e) => f.write_str(&e.message),
            Self::Validation(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AppError {}

impl From<MikroTikError> for AppError {
    fn from(e: MikroTikError) -> Self {
        Self::MikroTik(e)
    }
}

impl From<String> for AppError {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

impl From<&str> for AppError {
    fn from(s: &str) -> Self {
        Self::Other(s.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;

pub fn hint_for_rest_status(status: u16, detail: Option<&str>, message: Option<&str>) -> &'static str {
    let combined = format!("{} {}", message.unwrap_or(""), detail.unwrap_or("")).to_lowercase();
    if combined.contains("session closed") {
        return "RouterOS REST API enforces a strict 60-second request limit. Run long operations asynchronously via mikrotik_execute_script (async=true) or use Binary API.";
    }
    match status {
        400 => "Check parameter names, RouterOS menu path, or whether a record .id is required (singleton menus like /ip/dns use POST .../set instead of PATCH). Use mikrotik_console_inspect to verify ROS 7.24+ syntax.",
        401 => "Verify username/password and ensure the user's RouterOS group has BOTH 'rest-api' and 'api' policies (plus 'read'/'write'/'test'/'ftp'/'sensitive' as needed).",
        403 => "Check /ip/service/webserver (rest-plain / rest-secure) and /ip/service available-from address restrictions.",
        404 => "Menu path or item .id does not exist on this RouterOS device/version. Use mikrotik_console_inspect to check available menus.",
        415 => "RouterOS requires 'Content-Type: application/json' on requests with a body.",
        503 => "RouterOS web/API queue busy or request timed out (>60s). Retry or use Binary API.",
        _ => "Verify router reachability, /ip/service (www/www-ssl), and TLS certificate settings.",
    }
}

pub fn describe_trap_category(category: Option<u32>) -> Option<&'static str> {
    match category? {
        0 => Some("missing item or command"),
        1 => Some("argument value failure"),
        2 => Some("execution of command interrupted"),
        3 => Some("scripting related failure"),
        4 => Some("general failure"),
        5 => Some("API related failure"),
        6 => Some("TTY related failure"),
        7 => Some("value generated with :return command"),
        _ => None,
    }
}
