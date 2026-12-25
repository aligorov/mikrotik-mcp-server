use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterAccountRole, RouterManager, RunCommandOptions};
use crate::ros_val::{RosMap, RosMapExt};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

pub const MCP_AUDIT_ACTION_NAME: &str = "mcpdisk";
pub const MCP_AUDIT_COMMENT_PREFIX: &str = "[MCP-LOG]";

const MAX_MEMORY_ENTRIES: usize = 500;
const MAX_AUDIT_FILE_BYTES: u64 = 5 * 1024 * 1024;
const MAX_AUDIT_ROTATIONS: usize = 2;
const FAILURE_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_STRING_LEN: usize = 280;
const MAX_ARRAY_ITEMS: usize = 20;
const MAX_OBJECT_KEYS: usize = 25;
const MAX_DEPTH: usize = 4;

static SENSITIVE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)password|passwd|pwd|passcode|secret|private[-_]?key|priv[-_]?key|wg[-_]?key|wep[-_]?key|wpa2?[-_]?key|encryption[-_]?key|signing[-_]?key|shared[-_]?key|hmac[-_]?key|pre[-_]?shared[-_]?key|passphrase|token|api[-_]?key|md5[-_]?key|eab[-_]?hmac[-_]?key|psk|credential|auth|sensitive|community|webhook[-_]?url|cookie|session[-_]?id|setup[-_]?code|recovery[-_]?code|jwt|totp|(?:^|[-_])(?:pin|otp|session)(?:$|[-_])")
        .expect("sensitive re")
});

static PEM_PRIVKEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("pem privkey re")
});

static COOKIE_HDR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((?:Set-)?Cookie)\s*:\s*[^\r\n]+").expect("cookie hdr re")
});

static OPAQUE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:script|per[-_]?router[-_]?scripts|per[-_]?router[-_]?vars|source|input|contents?|on[-_]?event|(?:up|down|test)[-_]script|file[-_]contents?|script[-_]source)$")
        .expect("opaque re")
});

static ASSIGNMENT_CAND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']?([\w.-]+)["']?\s*(?:=|:)\s*"#).expect("assign re"));

static AUTH_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(Bearer|Basic)\s+\S+").expect("auth header re"));

static URL_USERINFO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/]*@").expect("userinfo re"));

static REGEX_META_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[.*+?^${}()|\[\]\\]").expect("regex meta"));

static FILE_APPEND_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[?=]*(?:file|append)$").expect("file append key re"));

static FILE_APPEND_QUERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[?=]*(?:file|append)=").expect("file append q re"));

pub static POWER_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[/\s;{":])sys(?:tem)?(?:/|\s+)(?:reb(?:oot)?|shut(?:down)?|reset-c(?:onf(?:iguration)?)?)\b"#)
        .expect("power cmd re")
});

fn is_power_inducing_endpoint(raw_path: &str, mutating: bool) -> bool {
    // Match the slash folding used by both RouterOS transports before authorization.
    let normalized = crate::clients::binary_protocol::normalize_api_command(raw_path).to_ascii_lowercase();
    let path = normalized.trim_matches('/');
    let path = path.strip_prefix("rest/").unwrap_or(path);
    if POWER_CMD_RE.is_match(path) || matches!(path,
        "system/backup/load" | "system/package/update/install" | "system/script/run" | "import" | "execute"
    ) {
        return true;
    }
    mutating && (path.contains('%') || path.chars().any(char::is_whitespace)
        || ["system/script", "system/scheduler", "tool/netwatch", "file"]
            .iter().any(|menu| path == *menu || path.strip_prefix(menu).is_some_and(|s| s.starts_with('/'))))
}

static ROS_DISK_LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z]{3}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
        .expect("ros disk log re")
});

static ISO_DISK_LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
        .expect("iso disk log re")
});

fn is_protected_key(k: &str) -> bool {
    SENSITIVE_KEY_RE.is_match(k) || OPAQUE_KEY_RE.is_match(k)
}

/// Returns byte index immediately after `key=` / `key:` if a protected assignment is found.
fn find_protected_assignment_end(value: &str) -> Option<usize> {
    for caps in ASSIGNMENT_CAND_RE.captures_iter(value) {
        let full = caps.get(0)?;
        if full.start() > 0 {
            if let Some(prev) = value[..full.start()].chars().next_back() {
                if prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '-') {
                    continue;
                }
            }
        }
        let key = caps.get(1)?.as_str();
        if is_protected_key(key) {
            return Some(full.end());
        }
    }
    None
}

fn redact_audit_text(raw: &str) -> String {
    let mut text = if let Some(end_idx) = find_protected_assignment_end(raw) {
        format!("{}[REDACTED]", &raw[..end_idx])
    } else {
        raw.to_string()
    };
    text = AUTH_HEADER_RE
        .replace_all(&text, "$1 [REDACTED]")
        .into_owned();
    text = COOKIE_HDR_RE
        .replace_all(&text, "$1: [REDACTED]")
        .into_owned();
    text = PEM_PRIVKEY_RE
        .replace_all(&text, "[REDACTED PEM PRIVATE KEY]")
        .into_owned();
    text = URL_USERINFO_RE
        .replace_all(&text, "${1}[REDACTED]@")
        .into_owned();
    text
}

fn collect_audit_secrets(
    value: &Value,
    secrets: &mut HashSet<String>,
    key_name: Option<&str>,
    depth: usize,
    mut protected_value: bool,
) {
    if let Some(k) = key_name {
        if is_protected_key(k) {
            protected_value = true;
        }
    }
    match value {
        Value::String(s) => {
            if protected_value && !s.is_empty() {
                secrets.insert(s.clone());
            }
            if let Some(end_idx) = find_protected_assignment_end(s) {
                let suffix = &s[end_idx..];
                if !suffix.is_empty() {
                    secrets.insert(suffix.to_string());
                }
            }
        }
        Value::Array(arr) if depth < MAX_DEPTH => {
            for item in arr.iter().take(MAX_ARRAY_ITEMS) {
                collect_audit_secrets(item, secrets, None, depth + 1, protected_value);
            }
        }
        Value::Object(map) if depth < MAX_DEPTH => {
            for (k, v) in map.iter().take(MAX_OBJECT_KEYS) {
                collect_audit_secrets(v, secrets, Some(k), depth + 1, protected_value);
            }
        }
        _ => {}
    }
}

pub fn sanitize_audit_value(value: &Value, key_name: Option<&str>, depth: usize) -> Value {
    let mut secrets_set = HashSet::new();
    collect_audit_secrets(value, &mut secrets_set, key_name, depth, false);
    let mut secrets: Vec<String> = secrets_set.into_iter().collect();
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    sanitize_value_inner(value, key_name, depth, &secrets)
}

fn sanitize_value_inner(
    value: &Value,
    key_name: Option<&str>,
    depth: usize,
    secrets: &[String],
) -> Value {
    if let Some(k) = key_name {
        if is_protected_key(k) {
            return Value::String("[REDACTED]".to_string());
        }
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(s) => {
            let mut text = s.clone();
            for sec in secrets {
                if !sec.is_empty() && text.contains(sec) {
                    text = text.replace(sec, "[REDACTED]");
                }
            }
            text = redact_audit_text(&text);
            if text.chars().count() > MAX_STRING_LEN {
                let char_len = text.chars().count();
                let prefix: String = text.chars().take(MAX_STRING_LEN).collect();
                Value::String(format!("{prefix}... ({char_len} chars)"))
            } else {
                Value::String(text)
            }
        }
        Value::Array(arr) => {
            if depth >= MAX_DEPTH {
                return Value::String("[truncated]".to_string());
            }
            let mut out: Vec<Value> = arr
                .iter()
                .take(MAX_ARRAY_ITEMS)
                .map(|item| sanitize_value_inner(item, None, depth + 1, secrets))
                .collect();
            if arr.len() > MAX_ARRAY_ITEMS {
                out.push(Value::String(format!(
                    "... (+{} more)",
                    arr.len() - MAX_ARRAY_ITEMS
                )));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            if depth >= MAX_DEPTH {
                return Value::String("[truncated]".to_string());
            }
            let mut out = Map::new();
            for (k, v) in map.iter().take(MAX_OBJECT_KEYS) {
                out.insert(k.clone(), sanitize_value_inner(v, Some(k), depth + 1, secrets));
            }
            if map.len() > MAX_OBJECT_KEYS {
                out.insert(
                    "_truncatedKeys".to_string(),
                    Value::Number((map.len() - MAX_OBJECT_KEYS).into()),
                );
            }
            Value::Object(out)
        }
    }
}

pub fn escape_posix_regex(literal: &str) -> String {
    REGEX_META_RE.replace_all(literal, r"\$0").into_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuditEntry {
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub tool: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub mutating: bool,
    pub status: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<RosMap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ToolClassification {
    pub router_id: Option<String>,
    pub multi_router: bool,
    pub action: String,
    pub target: Option<String>,
    pub mutating: bool,
    pub skip_router_provisioning: bool,
    pub skip_router_marker: bool,
    pub skip_router_lock: bool,
}

pub fn classify_tool_execution(tool_name: &str, raw_args: Option<&RosMap>) -> ToolClassification {
    let empty = Map::new();
    let args = raw_args.unwrap_or(&empty);
    let router_id = args
        .opt_str("router")
        .or_else(|| args.opt_str("router_id"))
        .or_else(|| args.opt_str("routerId"))
        .map(ToString::to_string);

    if tool_name == "mikrotik_manage_router_profile" {
        return ToolClassification {
            router_id: args.opt_str("id").map(ToString::to_string).or(router_id),
            action: args.opt_str("action").unwrap_or("manage").to_string(),
            target: Some("gateway_profile".to_string()),
            mutating: true,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_fleet_execute" {
        let dry_run = args.bool_field("dry_run");
        let target = if let Some(arr) = args.arr_field("routers") {
            arr.iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(",")
        } else if let Some(tag) = args.opt_str("tag") {
            format!("tag:{tag}")
        } else {
            "all".to_string()
        };
        return ToolClassification {
            router_id: Some("fleet".to_string()),
            multi_router: true,
            action: if dry_run { "fleet_dry_run" } else { "fleet_execute" }.to_string(),
            target: Some(target),
            mutating: !dry_run,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
        };
    }

    if tool_name == "mikrotik_safe_mode" {
        let action = args.opt_str("action").unwrap_or("status");
        let mutating = action != "status";
        return ToolClassification {
            router_id,
            action: format!("safe_mode:{action}"),
            target: Some("safe-mode".to_string()),
            mutating,
            skip_router_provisioning: false,
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_discover_routers" {
        let auto_reg = args.bool_field("auto_register");
        let probe = args.bool_field("probe");
        let mutating = auto_reg || probe;
        let is_fleet = args.bool_field("all_routers");
        return ToolClassification {
            router_id: if is_fleet {
                Some("fleet".to_string())
            } else {
                router_id
            },
            multi_router: is_fleet,
            action: if auto_reg {
                "discover_register"
            } else if probe {
                "discover_probe"
            } else {
                "discover"
            }
            .to_string(),
            target: Some(if mutating { "probe" } else { "passive" }.to_string()),
            mutating,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
        };
    }

    if tool_name == "mikrotik_fleet_updates" {
        let check_online = args.bool_field("check_online");
        return ToolClassification {
            router_id: Some("fleet".to_string()),
            multi_router: true,
            action: if check_online {
                "fleet_updates:check_online"
            } else {
                "fleet_updates"
            }
            .to_string(),
            target: None,
            mutating: check_online,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
        };
    }

    if tool_name == "mikrotik_config_snapshots" {
        let action = args.opt_str("action").unwrap_or("list");
        let is_fleet = matches!(action, "capture" | "list")
            && (args.bool_field("all_routers")
                || args.opt_str("tag").is_some()
                || args.arr_field("routers").is_some_and(|a| !a.is_empty()));
        let to_snap = args.opt_str("to_snapshot");
        let is_live_diff = action == "diff" && (to_snap.is_none() || to_snap == Some("live"));
        let mutating = action == "capture" || action == "delete" || is_live_diff;
        return ToolClassification {
            router_id: if is_fleet {
                Some("fleet".to_string())
            } else {
                router_id
            },
            multi_router: is_fleet,
            action: format!("snapshot:{action}"),
            target: args
                .opt_str("snapshot_id")
                .or_else(|| args.opt_str("label"))
                .map(ToString::to_string),
            mutating,
            skip_router_provisioning: action != "capture" && !is_live_diff,
            skip_router_marker: true,
            skip_router_lock: action == "delete" || is_fleet,
        };
    }

    if tool_name == "mikrotik_fleet_incidents" {
        let action = args.opt_str("action").unwrap_or("list");
        let mutating = matches!(
            action,
            "check_now" | "acknowledge" | "resolve" | "clear" | "configure"
        );
        return ToolClassification {
            router_id: Some(router_id.unwrap_or_else(|| "fleet".to_string())),
            multi_router: true,
            action: format!("incidents:{action}"),
            target: args.opt_str("incident_id").map(ToString::to_string),
            mutating,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
        };
    }

    if tool_name == "mikrotik_manage_gateway_policy" {
        let action = args.opt_str("action").unwrap_or("get");
        let mutating = action != "get";
        return ToolClassification {
            router_id: Some("gateway".to_string()),
            multi_router: false,
            action: format!("gateway_policy:{action}"),
            target: args.opt_str("policy_id").map(ToString::to_string),
            mutating,
            skip_router_provisioning: true,
            skip_router_marker: true,
            skip_router_lock: true,
        };
    }

    if matches!(
        tool_name,
        "mikrotik_list_routers"
            | "mikrotik_test_connection"
            | "mikrotik_router_snapshot"
            | "mikrotik_fleet_overview"
            | "mikrotik_validate_script"
            | "mikrotik_watch_logs"
            | "mikrotik_analyze_logs"
            | "mikrotik_compare_routers"
            | "mikrotik_console_inspect"
            | "mikrotik_system_info"
            | "mikrotik_get_logs"
            | "mikrotik_list_interfaces"
            | "mikrotik_diagnose_route"
            | "mikrotik_diagnose_bridge_vlan"
            | "mikrotik_ping"
            | "mikrotik_traceroute"
            | "mikrotik_monitor_traffic"
            | "mikrotik_torch"
            | "mikrotik_security_audit"
            | "mikrotik_fleet_diff"
            | "mikrotik_topology_map"
            | "mikrotik_analyze_firmware_changelog"
    ) {
        let is_fleet = matches!(
            tool_name,
            "mikrotik_fleet_overview"
                | "mikrotik_compare_routers"
                | "mikrotik_fleet_diff"
                | "mikrotik_topology_map"
        ) || (tool_name == "mikrotik_analyze_firmware_changelog"
            && (args.bool_field("all_routers")
                || args.arr_field("routers").is_some_and(|a| !a.is_empty())
                || (args.opt_str("installed_version").is_some() && router_id.is_none())))
            || (tool_name == "mikrotik_analyze_logs" && args.bool_field("all_routers"))
            || (matches!(
                tool_name,
                "mikrotik_test_connection" | "mikrotik_security_audit"
            ) && (args.bool_field("all_routers")
                || args.opt_str("tag").is_some()
                || args.arr_field("routers").is_some_and(|a| !a.is_empty())));

        let eff_router = if tool_name == "mikrotik_compare_routers" {
            match (args.opt_str("primary_router"), args.opt_str("secondary_router")) {
                (Some(p), Some(s)) => Some(format!("{p} vs {s}")),
                _ => Some("fleet".to_string()),
            }
        } else if is_fleet {
            Some("fleet".to_string())
        } else {
            router_id
        };

        return ToolClassification {
            router_id: eff_router,
            multi_router: is_fleet,
            action: tool_name.strip_prefix("mikrotik_").unwrap_or(tool_name).to_string(),
            target: args
                .opt_str("menu_path")
                .or_else(|| args.opt_str("kind"))
                .or_else(|| args.opt_str("prefix"))
                .map(ToString::to_string),
            mutating: false,
            skip_router_provisioning: tool_name == "mikrotik_list_routers" || is_fleet,
            skip_router_marker: true,
            skip_router_lock: false,
        };
    }

    if tool_name == "mikrotik_export_config" {
        return ToolClassification {
            router_id,
            action: "export_config".to_string(),
            target: args.opt_str("menu_path").map(ToString::to_string),
            mutating: true,
            skip_router_provisioning: false,
            skip_router_marker: false,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_manage_files_and_backups" {
        let action = args.opt_str("action").unwrap_or("unknown");
        let mutating = !matches!(action, "list_files" | "list_scripts" | "list_scheduler");
        return ToolClassification {
            router_id,
            action: action.to_string(),
            target: args.opt_str("name").map(ToString::to_string),
            mutating,
            skip_router_provisioning: false,
            skip_router_marker: !mutating || matches!(action, "reboot" | "shutdown" | "read_file"),
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_item_action" {
        let action = args.opt_str("action").unwrap_or("get");
        let mutating = action != "get";
        let menu_path = args.opt_str("menu_path");
        return ToolClassification {
            router_id,
            action: action.to_string(),
            target: menu_path.map(|mp| format!("{mp}/{}", args.str_field("id"))),
            mutating,
            skip_router_provisioning: menu_path.is_some_and(|mp| mp.contains("system/logging")),
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_diagnostics" {
        let tool = args.opt_str("tool").unwrap_or("unknown");
        let mutating = matches!(
            tool,
            "netwatch_add"
                | "netwatch_set"
                | "netwatch_remove"
                | "netwatch_enable"
                | "netwatch_disable"
                | "poe_set"
                | "cable_test"
        );
        return ToolClassification {
            router_id,
            action: tool.to_string(),
            target: args.opt_str("target").map(ToString::to_string),
            mutating,
            skip_router_provisioning: false,
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_rest_request" {
        let method = args.opt_str("method").unwrap_or("GET").to_ascii_uppercase();
        let clean_path = args.str_field("path").trim().trim_matches('/').to_string();
        let writes_file = args
            .obj_field("body")
            .is_some_and(|b| b.keys().any(|k| FILE_APPEND_KEY_RE.is_match(k.trim())))
            || args
                .obj_field("query_params")
                .is_some_and(|q| q.keys().any(|k| FILE_APPEND_KEY_RE.is_match(k.trim())));
        let is_read_only = method == "GET"
            || (method == "POST"
                && !writes_file
                && (clean_path == "print"
                    || clean_path.ends_with("/print")
                    || clean_path == "console/inspect"));
        return ToolClassification {
            router_id,
            action: method,
            target: (!clean_path.is_empty()).then_some(clean_path.clone()),
            mutating: !is_read_only,
            skip_router_provisioning: clean_path.starts_with("system/logging"),
            skip_router_marker: is_read_only || clean_path.starts_with("log/"),
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_api_command" {
        let clean_cmd = args.str_field("command").trim().trim_matches('/').to_string();
        let writes_params = args
            .obj_field("params")
            .is_some_and(|p| p.keys().any(|k| FILE_APPEND_KEY_RE.is_match(k.trim())));
        let writes_queries = args.arr_field("queries").is_some_and(|qs| {
            qs.iter()
                .filter_map(|v| v.as_str())
                .any(|q| FILE_APPEND_QUERY_RE.is_match(q.trim()))
        });
        let is_read_only = !writes_params
            && !writes_queries
            && (clean_cmd == "print"
                || clean_cmd.ends_with("/print")
                || clean_cmd == "listen"
                || clean_cmd.ends_with("/listen")
                || clean_cmd == "console/inspect");
        return ToolClassification {
            router_id,
            action: clean_cmd.clone(),
            target: None,
            mutating: !is_read_only,
            skip_router_provisioning: clean_cmd.starts_with("system/logging"),
            skip_router_marker: is_read_only || clean_cmd.starts_with("log/"),
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_ids_remediate" {
        let dry_run = args.bool_field("dry_run");
        let action = args.opt_str("action").unwrap_or("ban_external");
        let target = args
            .opt_str("target_ip")
            .map(ToString::to_string)
            .or_else(|| {
                (action == "provision_rules")
                    .then(|| args.opt_str("family").unwrap_or("ip").to_string())
            });
        return ToolClassification {
            router_id,
            action: if dry_run {
                format!("ids:{action}:dry_run")
            } else {
                format!("ids:{action}")
            },
            target,
            mutating: !dry_run,
            skip_router_provisioning: dry_run,
            skip_router_marker: dry_run,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_execute_script" {
        let mode = args.opt_str("mode").unwrap_or("inline");
        return ToolClassification {
            router_id,
            action: format!("execute:{mode}"),
            target: Some(if mode == "saved_script" {
                args.str_field("script").to_string()
            } else {
                "inline".to_string()
            }),
            mutating: true,
            skip_router_provisioning: false,
            skip_router_marker: false,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_manage_certificates" {
        let action = args.opt_str("action").unwrap_or("audit_expiry");
        let mutating = !matches!(action, "audit_expiry" | "list" | "list_crl");
        return ToolClassification {
            router_id,
            action: format!("certificates:{action}"),
            target: args
                .opt_str("id")
                .or_else(|| args.opt_str("cert_name"))
                .or_else(|| args.opt_str("dns_name"))
                .map(ToString::to_string),
            mutating,
            skip_router_provisioning: !mutating,
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    if tool_name == "mikrotik_packet_capture" {
        let action = args.opt_str("action").unwrap_or("capture");
        let mutating = matches!(action, "capture" | "read_packets");
        return ToolClassification {
            router_id,
            action: format!("sniffer:{action}"),
            target: args.opt_str("interface").map(ToString::to_string),
            mutating,
            skip_router_provisioning: !mutating,
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    if matches!(
        tool_name,
        "mikrotik_manage_aaa_radius"
            | "mikrotik_manage_telemetry_export"
            | "mikrotik_manage_ipv6_nd_dhcp"
    ) {
        let action = args.opt_str("action").unwrap_or("status");
        let target = args.opt_str("target");
        let mutating = action != "status" && action != "list";
        let is_snmp_comm =
            tool_name == "mikrotik_manage_telemetry_export" && target == Some("snmp_community");
        let full_target = match (target, args.opt_str("id")) {
            (Some(t), Some(id)) if !is_snmp_comm => Some(format!("{t}:{id}")),
            (Some(t), _) => Some(t.to_string()),
            _ => None,
        };
        return ToolClassification {
            router_id,
            action: action.to_string(),
            target: full_target,
            mutating,
            skip_router_provisioning: !mutating,
            skip_router_marker: !mutating,
            ..Default::default()
        };
    }

    let action = args.opt_str("action").unwrap_or("list");
    let target = args
        .opt_str("target")
        .or_else(|| args.opt_str("table"))
        .or_else(|| args.opt_str("submenu"));
    let mutating = action != "list";
    let is_logging = tool_name == "mikrotik_manage_logging";
    let full_target = match (target, args.opt_str("id")) {
        (Some(t), Some(id)) => Some(format!("{t}:{id}")),
        (Some(t), None) => Some(t.to_string()),
        (None, Some(id)) => Some(id.to_string()),
        (None, None) => None,
    };
    ToolClassification {
        router_id,
        action: action.to_string(),
        target: full_target,
        mutating,
        skip_router_provisioning: is_logging,
        skip_router_marker: !mutating || is_logging,
        ..Default::default()
    }
}

pub fn is_power_action_invocation(tool_name: &str, raw_args: Option<&RosMap>) -> bool {
    let Some(args) = raw_args else {
        return false;
    };
    // Arbitrary RouterOS code may construct commands at execution time, or call a
    // stored script whose source changes between inspection and execution.
    match tool_name {
        "mikrotik_execute_script" => return true,
        "mikrotik_fleet_execute" => return !args.bool_field("dry_run"),
        "mikrotik_manage_files_and_backups" if matches!(args.str_field("action"),
            "reboot" | "shutdown" | "upsert_script" | "upsert_scheduler" | "write_file") => return true,
        "mikrotik_diagnostics" if matches!(args.str_field("tool"), "netwatch_enable" | "netwatch_set") => return true,
        "mikrotik_item_action" if args.str_field("action") == "enable" => {
            return is_power_inducing_endpoint(args.str_field("menu_path"), true);
        }
        "mikrotik_rest_request" | "mikrotik_api_command" => {
            let path = if tool_name == "mikrotik_rest_request" { "path" } else { "command" };
            let mutating = classify_tool_execution(tool_name, Some(args)).mutating;
            if is_power_inducing_endpoint(args.str_field(path), mutating)
                || args.arr_field("queries").is_some_and(|qs| qs.iter().filter_map(Value::as_str).any(|q| POWER_CMD_RE.is_match(q)))
            {
                return true;
            }
        }
        _ => {}
    }
    // Script-valued RouterOS properties are also exposed by typed CRUD tools.
    ["params", "body", "query_params"].iter().filter_map(|k| args.obj_field(k)).any(|params| {
        params.iter().any(|(key, value)| {
            let key = key.trim().trim_start_matches(['=', '?']).to_ascii_lowercase();
            let key = key.split('=').next().unwrap_or_default();
            key == "source" || key == "script" || key.ends_with("-script") || key.starts_with("on-")
                || POWER_CMD_RE.is_match(&value.to_string())
        })
    })
}

#[derive(Debug, Clone)]
pub struct AuditDiskTarget {
    pub file_prefix: String,
    pub lines_per_file: u32,
    pub file_count: u32,
    pub storage_kind: &'static str,
}

pub fn select_audit_disk_target(disks: &[RosMap], root_files: &[RosMap]) -> AuditDiskTarget {
    let candidates: Vec<&RosMap> = disks
        .iter()
        .filter(|d| {
            let disabled = d.bool_field("disabled");
            let mounted = d.bool_field("mounted");
            let read_only = d.bool_field("mount-read-only");
            let fs_type = d.str_field("fs").to_ascii_lowercase();
            let mp = d.str_field("mount-point").trim();
            let free_bytes = d.u64_field("free").unwrap_or(0);
            !disabled
                && mounted
                && !read_only
                && !mp.is_empty()
                && fs_type != "tmpfs"
                && (free_bytes == 0 || free_bytes >= 5 * 1024 * 1024)
        })
        .collect();

    if let Some(local) = candidates.iter().find(|d| {
        let iface = d.str_field("interface").to_ascii_lowercase();
        let typ = d.str_field("type").to_ascii_lowercase();
        iface != "network" && typ != "iscsi"
    }) {
        return AuditDiskTarget {
            file_prefix: format!("{}/mcpaudit", local.str_field("mount-point").trim()),
            lines_per_file: 5000,
            file_count: 5,
            storage_kind: "mounted_local",
        };
    }

    if let Some(first) = candidates.first() {
        return AuditDiskTarget {
            file_prefix: format!("{}/mcpaudit", first.str_field("mount-point").trim()),
            lines_per_file: 5000,
            file_count: 5,
            storage_kind: "mounted_network",
        };
    }

    let has_flash = root_files
        .iter()
        .any(|f| f.str_field("name") == "flash" && f.str_field("type") == "directory");
    if has_flash {
        return AuditDiskTarget {
            file_prefix: "flash/mcpaudit".to_string(),
            lines_per_file: 1000,
            file_count: 3,
            storage_kind: "flash",
        };
    }

    AuditDiskTarget {
        file_prefix: "mcpaudit".to_string(),
        lines_per_file: 1000,
        file_count: 3,
        storage_kind: "root",
    }
}

#[derive(Debug, Clone)]
pub struct RouterLoggingRuleSpec {
    pub topics: &'static str,
    pub regex: String,
    pub action: &'static str,
    pub comment: String,
}

pub fn build_router_mcp_logging_rules(username: &str) -> Vec<RouterLoggingRuleSpec> {
    let escaped = escape_posix_regex(username);
    vec![
        RouterLoggingRuleSpec {
            topics: "info,!account",
            regex: format!(r"by [a-z-]+:{escaped}(@|/| |$)|\[MCP\]"),
            action: MCP_AUDIT_ACTION_NAME,
            comment: format!("{MCP_AUDIT_COMMENT_PREFIX} MCP config changes & [MCP] markers"),
        },
        RouterLoggingRuleSpec {
            topics: "warning",
            regex: format!(r"(^|[^a-zA-Z0-9_-]){escaped}([^a-zA-Z0-9_-]|$)|\[MCP\]"),
            action: MCP_AUDIT_ACTION_NAME,
            comment: format!("{MCP_AUDIT_COMMENT_PREFIX} MCP warnings"),
        },
        RouterLoggingRuleSpec {
            topics: "error",
            regex: format!(r"(^|[^a-zA-Z0-9_-]){escaped}([^a-zA-Z0-9_-]|$)|\[MCP\]"),
            action: MCP_AUDIT_ACTION_NAME,
            comment: format!("{MCP_AUDIT_COMMENT_PREFIX} MCP errors & auth failures"),
        },
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskLogRow {
    pub time: String,
    pub topics: String,
    pub message: String,
}

pub fn parse_router_disk_log_lines(raw_text: &str) -> Vec<DiskLogRow> {
    let mut rows = Vec::new();
    for line in raw_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(c) = ROS_DISK_LOG_RE.captures(trimmed) {
            rows.push(DiskLogRow {
                time: c[1].to_string(),
                topics: c[2].to_string(),
                message: c[3].to_string(),
            });
            continue;
        }
        if let Some(c) = ISO_DISK_LOG_RE.captures(trimmed) {
            rows.push(DiskLogRow {
                time: c[1].to_string(),
                topics: c[2].to_string(),
                message: c[3].to_string(),
            });
            continue;
        }
        rows.push(DiskLogRow {
            time: String::new(),
            topics: String::new(),
            message: trimmed.to_string(),
        });
    }
    rows
}

#[derive(Debug, Clone, Default)]
pub struct McpAuditLoggerConfig {
    pub audit_log_path: Option<String>,
    pub router_audit_log: bool,
    pub router_log_markers: bool,
}

const MAX_AUDIT_TAIL_BYTES: u64 = 2 * 1024 * 1024;
const AUDIT_WRITER_QUEUE_CAP: usize = 1024;

enum AuditWriteCmd {
    Line(String),
    Flush(tokio::sync::oneshot::Sender<()>),
}

#[derive(Default)]
struct WriterStats {
    failed_writes: AtomicU64,
    pending_retries: AtomicU64,
    dropped: AtomicU64,
}

struct LoggerInner {
    memory_entries: Vec<McpAuditEntry>,
    ensured_routers: HashSet<String>,
    failed_cooldown_until: HashMap<String, Instant>,
}

pub struct RouterLogMarker<'a> {
    pub router_id: Option<&'a str>,
    pub tool: &'a str,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub status: &'a str,
    pub error: Option<&'a str>,
}

pub struct McpAuditLogger {
    pub audit_log_path: Option<String>,
    router_audit_log: std::sync::atomic::AtomicBool,
    router_log_markers: std::sync::atomic::AtomicBool,
    inner: Mutex<LoggerInner>,
    ensure_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    writer_tx: Option<tokio::sync::mpsc::Sender<AuditWriteCmd>>,
    writer_stats: Arc<WriterStats>,
}

impl McpAuditLogger {
    pub fn new(cfg: McpAuditLoggerConfig) -> Self {
        let writer_stats = Arc::new(WriterStats::default());
        let writer_tx = cfg.audit_log_path.clone().map(|log_path| {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<AuditWriteCmd>(AUDIT_WRITER_QUEUE_CAP);
            let stats = Arc::clone(&writer_stats);
            let writer = std::thread::Builder::new()
                .name("mtk-audit-writer".to_string())
                .spawn(move || {
                    let mut pending = VecDeque::new();
                    while let Some(cmd) = rx.blocking_recv() {
                        let ack = match cmd {
                            AuditWriteCmd::Line(line) => { pending.push_back(line); None }
                            AuditWriteCmd::Flush(ack) => Some(ack),
                        };
                        // Keep failed lines in order. Retry on the next write or flush,
                        // without spinning on a full disk or following a symlink.
                        while let Some(line) = pending.front() {
                            if let Err(err) = Self::append_line_safe(&log_path, line) {
                                let failures = stats.failed_writes.fetch_add(1, Ordering::Relaxed) + 1;
                                if failures.is_power_of_two() {
                                    eprintln!("[mikrotik-mcp-gateway] Audit write failed ({failures}): {err}");
                                }
                                if pending.len() > AUDIT_WRITER_QUEUE_CAP {
                                    pending.pop_front();
                                    let lost = stats.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                                    if lost.is_power_of_two() {
                                        eprintln!("[mikrotik-mcp-gateway] Audit retry buffer full; {lost} records lost");
                                    }
                                }
                                break;
                            }
                            pending.pop_front();
                        }
                        stats.pending_retries.store(pending.len() as u64, Ordering::Release);
                        if let Some(ack) = ack {
                            let _ = ack.send(());
                        }
                    }
                    if !pending.is_empty() {
                        eprintln!("[mikrotik-mcp-gateway] {} audit records still unwritten at shutdown", pending.len());
                    }
                });
            if let Err(e) = writer {
                eprintln!("[mikrotik-mcp-gateway] Failed to start audit writer: {e}");
            }
            tx
        });
        Self {
            audit_log_path: cfg.audit_log_path,
            router_audit_log: std::sync::atomic::AtomicBool::new(cfg.router_audit_log),
            router_log_markers: std::sync::atomic::AtomicBool::new(cfg.router_log_markers),
            inner: Mutex::new(LoggerInner {
                memory_entries: Vec::new(),
                ensured_routers: HashSet::new(),
                failed_cooldown_until: HashMap::new(),
            }),
            ensure_locks: Mutex::new(HashMap::new()),
            writer_tx,
            writer_stats,
        }
    }

    pub fn writer_status(&self) -> Value {
        serde_json::json!({
            "configured": self.writer_tx.is_some(),
            "failedWrites": self.writer_stats.failed_writes.load(Ordering::Relaxed),
            "pendingRetries": self.writer_stats.pending_retries.load(Ordering::Acquire),
            "dropped": self.writer_stats.dropped.load(Ordering::Relaxed),
        })
    }

    /// Wait for all earlier entries and one last retry of failed writes.
    pub async fn flush(&self) {
        if let Some(tx) = &self.writer_tx {
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            if tx.send(AuditWriteCmd::Flush(ack_tx)).await.is_err() || ack_rx.await.is_err() {
                eprintln!("[mikrotik-mcp-gateway] Audit writer unavailable during flush");
            }
        }
    }

    fn append_line_safe(log_path: &str, line: &str) -> crate::errors::AppResult<()> {
        let p = Path::new(log_path);
        crate::net_safety::reject_symlink(p)?;
        Self::rotate_if_oversized(log_path);
        let mut file = crate::net_safety::open_private_append(p)?;
        file.write_all(line.as_bytes()).map_err(|e| crate::errors::AppError::msg(e.to_string()))
    }

    pub fn invalidate_router(&self, router_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ensured_routers.remove(router_id);
        guard.failed_cooldown_until.remove(router_id);
        self.ensure_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(router_id);
    }

    pub fn is_router_audit_log_enabled(&self) -> bool {
        self.router_audit_log
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn refresh_router_logging_from_db(&self, db: &crate::storage::GatewayDatabase) {
        if let Ok(Some(s)) = db.get_persisted_settings_checked() {
            self.router_audit_log
                .store(s.router_audit_log, std::sync::atomic::Ordering::Release);
            self.router_log_markers
                .store(s.router_log_markers, std::sync::atomic::Ordering::Release);
        }
    }

    pub async fn record(&self, mut entry: McpAuditEntry) -> McpAuditEntry {
        if entry.tool == "mikrotik_manage_telemetry_export" {
            if let Some(args) = &mut entry.args {
                if args.str_field("target") == "snmp_community" {
                    if let Some(id_str) = args.get("id").and_then(|v| v.as_str()) {
                        if !id_str.starts_with('*') {
                            args.insert("id".to_string(), Value::String("[REDACTED]".to_string()));
                        }
                    }
                    if let Some(params) = args.get_mut("params").and_then(|v| v.as_object_mut()) {
                        if params.get("name").is_some_and(|v| v.is_string()) {
                            params.insert(
                                "name".to_string(),
                                Value::String("[REDACTED]".to_string()),
                            );
                        }
                    }
                }
            }
        }

        let trusted_status = entry.status.clone();
        let entry_val = serde_json::to_value(&entry).unwrap_or(Value::Null);
        let sanitized_val = sanitize_audit_value(&entry_val, None, 0);
        let mut safe_entry: McpAuditEntry =
            serde_json::from_value(sanitized_val).unwrap_or_else(|_| McpAuditEntry {
                ts: entry.ts,
                router: entry.router,
                protocol: entry.protocol,
                tool: entry.tool,
                action: entry.action,
                target: Some("[REDACTED]".to_string()),
                mutating: entry.mutating,
                status: trusted_status.clone(),
                duration_ms: entry.duration_ms,
                args: None,
                error: Some("[REDACTED: audit sanitization fallback]".to_string()),
            });
        safe_entry.status = trusted_status;

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.memory_entries.push(safe_entry.clone());
            if guard.memory_entries.len() > MAX_MEMORY_ENTRIES {
                let excess = guard.memory_entries.len() - MAX_MEMORY_ENTRIES;
                guard.memory_entries.drain(..excess);
            }
        }

        if let Some(tx) = &self.writer_tx {
            let queued = match serde_json::to_string(&safe_entry) {
                Ok(mut line) => {
                    line.push('\n');
                    tx.send(AuditWriteCmd::Line(line)).await.is_ok()
                }
                Err(_) => false,
            };
            if !queued {
                let lost = self.writer_stats.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if lost.is_power_of_two() {
                    eprintln!("[mikrotik-mcp-gateway] Audit writer unavailable; {lost} records lost");
                }
            }
        }

        safe_entry
    }

    fn rotate_if_oversized(file_path: &str) {
        if crate::net_safety::reject_symlink(Path::new(file_path)).is_err() {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(file_path) else {
            return;
        };
        if !meta.is_file() || meta.len() < MAX_AUDIT_FILE_BYTES {
            return;
        }
        for i in (1..MAX_AUDIT_ROTATIONS).rev() {
            let older = format!("{file_path}.{i}");
            let target = format!("{file_path}.{}", i + 1);
            if Path::new(&older).exists() && crate::net_safety::reject_symlink(Path::new(&older)).is_ok() {
                let _ = fs::rename(&older, &target);
            }
        }
        let _ = fs::rename(file_path, format!("{file_path}.1"));
    }

    pub fn query(
        &self,
        router_id: Option<&str>,
        mutations_only: bool,
        status: Option<&str>,
        contains: Option<&str>,
        tail: bool,
    ) -> Vec<McpAuditEntry> {
        let mut entries: Vec<McpAuditEntry> = if let Some(p) = &self.audit_log_path {
            if let Ok(lines) = crate::net_safety::read_tail_lines(Path::new(p), MAX_AUDIT_TAIL_BYTES) {
                lines
                    .into_iter()
                    .filter_map(|l| serde_json::from_str::<McpAuditEntry>(&l).ok())
                    .collect()
            } else {
                self.inner.lock().unwrap_or_else(|e| e.into_inner()).memory_entries.clone()
            }
        } else {
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).memory_entries.clone()
        };

        if let Some(rid) = router_id.filter(|s| !s.is_empty()) {
            entries.retain(|e| e.router.as_deref() == Some(rid));
        }
        if mutations_only {
            entries.retain(|e| e.mutating);
        }
        if let Some(st) = status.filter(|s| !s.is_empty()) {
            entries.retain(|e| e.status == st);
        }
        if let Some(needle) = contains.filter(|s| !s.is_empty()) {
            let lower = needle.to_ascii_lowercase();
            entries.retain(|e| {
                serde_json::to_string(e)
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains(&lower)
            });
        }
        if tail {
            entries.reverse();
        }
        entries
    }

    pub async fn ensure_router_audit_logging(
        &self,
        manager: &RouterManager,
        router_id: Option<&str>,
    ) {
        if !self.is_router_audit_log_enabled() || manager.get_effective_access_mode("admin") == "readonly"
        {
            return;
        }
        let Ok(profile) = manager.registry.resolve(router_id) else {
            return;
        };

        {
            let guard = self.inner.lock().unwrap();
            if guard.ensured_routers.contains(&profile.id) {
                return;
            }
            if let Some(&until) = guard.failed_cooldown_until.get(&profile.id) {
                if Instant::now() < until {
                    return;
                }
            }
        }

        let router_lock = {
            let mut lguard = self.ensure_locks.lock().unwrap();
            lguard
                .entry(profile.id.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _permit = router_lock.lock().await;

        {
            let guard = self.inner.lock().unwrap();
            if guard.ensured_routers.contains(&profile.id) {
                return;
            }
        }

        match self
            .provision_on_router(manager, &profile.id, &profile.username)
            .await
        {
            Ok(()) => {
                let mut guard = self.inner.lock().unwrap();
                guard.ensured_routers.insert(profile.id.clone());
                guard.failed_cooldown_until.remove(&profile.id);
            }
            Err(err) => {
                let mut guard = self.inner.lock().unwrap();
                guard
                    .failed_cooldown_until
                    .insert(profile.id.clone(), Instant::now() + FAILURE_COOLDOWN);
                let msg = sanitize_audit_value(
                    &Value::String(format!(
                        "[mikrotik-mcp-server] Audit log setup skipped for '{}': {err}",
                        profile.id
                    )),
                    None,
                    0,
                );
                eprintln!("{}", msg.as_str().unwrap_or_default());
            }
        }
    }

    async fn provision_on_router(
        &self,
        manager: &RouterManager,
        router_id: &str,
        username: &str,
    ) -> crate::errors::AppResult<()> {
        let actions_res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "system/logging/action".to_string(),
                proplist: Some(".id,name,target,disk-file-name".to_string()),
                ..Default::default()
            })
            .await?;

        let has_mcp_disk = actions_res
            .items
            .iter()
            .any(|a| a.str_field("name") == MCP_AUDIT_ACTION_NAME);

        let mut created_action = false;
        let mut disk_prefix = "mcpaudit".to_string();
        let profile = manager.registry.resolve(Some(router_id))?;
        let proto = manager.resolve_protocol(&profile, RequestedProtocol::Auto)?;

        if !has_mcp_disk {
            let disks_fut = manager.query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "disk".to_string(),
                proplist: Some(
                    ".id,name,slot,type,interface,fs,mounted,mount-point,mount-read-only,disabled,free"
                        .to_string(),
                ),
                ..Default::default()
            });
            let mut flash_filter = BTreeMap::new();
            flash_filter.insert("name".to_string(), "flash".to_string());
            let files_fut = manager.query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "file".to_string(),
                proplist: Some(".id,name,type".to_string()),
                filter_params: Some(flash_filter),
                ..Default::default()
            });
            let (disks_res, files_res) = tokio::join!(disks_fut, files_fut);
            let disks = disks_res.map(|r| r.items).unwrap_or_default();
            let files = files_res.map(|r| r.items).unwrap_or_default();

            let target = select_audit_disk_target(&disks, &files);
            disk_prefix = target.file_prefix.clone();

            let mut action_params = Map::new();
            action_params.insert("target".to_string(), Value::String("disk".to_string()));
            action_params.insert(
                "name".to_string(),
                Value::String(MCP_AUDIT_ACTION_NAME.to_string()),
            );
            action_params.insert(
                "disk-file-name".to_string(),
                Value::String(target.file_prefix),
            );
            action_params.insert(
                "disk-lines-per-file".to_string(),
                Value::Number(target.lines_per_file.into()),
            );
            action_params.insert(
                "disk-file-count".to_string(),
                Value::Number(target.file_count.into()),
            );
            action_params.insert(
                "disk-stop-on-full".to_string(),
                Value::String("no".to_string()),
            );
            action_params.insert(
                "comment".to_string(),
                Value::String(format!(
                    "{MCP_AUDIT_COMMENT_PREFIX} Dedicated disk audit log for MCP activity"
                )),
            );

            if proto == "rest" {
                let (_, client) =
                    manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
                client.put("system/logging/action", action_params).await?;
            } else {
                manager
                    .run_command(RunCommandOptions {
                        router_id: Some(router_id.to_string()),
                        command_path: "system/logging/action/add".to_string(),
                        params: Some(action_params),
                        protocol: RequestedProtocol::Api,
                        ..Default::default()
                    })
                    .await?;
            }
            created_action = true;
        }

        let rules_res = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "system/logging".to_string(),
                proplist: Some(".id,topics,regex,action,comment,disabled".to_string()),
                ..Default::default()
            })
            .await?;

        let desired_rules = build_router_mcp_logging_rules(username);
        let mut changed_rules = 0_usize;

        for rule in desired_rules {
            let owned: Vec<&RosMap> = rules_res
                .items
                .iter()
                .filter(|ex| {
                    ex.str_field("action") == MCP_AUDIT_ACTION_NAME
                        && ex.str_field("topics") == rule.topics
                        && ex.str_field("comment").starts_with(MCP_AUDIT_COMMENT_PREFIX)
                })
                .collect();

            if !owned.is_empty() {
                for ex in owned {
                    let is_enabled = matches!(
                        ex.str_field("disabled").to_ascii_lowercase().as_str(),
                        "" | "false" | "no" | "0"
                    );
                    if ex.str_field("regex") == rule.regex
                        && ex.str_field("comment") == rule.comment
                        && is_enabled
                    {
                        continue;
                    }
                    let id = ex.str_field(".id");
                    if id.is_empty() {
                        continue;
                    }
                    let mut patch = Map::new();
                    patch.insert("regex".to_string(), Value::String(rule.regex.clone()));
                    patch.insert("disabled".to_string(), Value::String("false".to_string()));
                    patch.insert("comment".to_string(), Value::String(rule.comment.clone()));
                    if proto == "rest" {
                        let (_, client) =
                            manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
                        let patch_path =
                            crate::tools::helpers::build_url_path_with_id("system/logging", id)?;
                        client.patch(&patch_path, patch).await?;
                    } else {
                        patch.insert("numbers".to_string(), Value::String(id.to_string()));
                        manager
                            .run_command(RunCommandOptions {
                                router_id: Some(router_id.to_string()),
                                command_path: "system/logging/set".to_string(),
                                params: Some(patch),
                                protocol: RequestedProtocol::Api,
                                ..Default::default()
                            })
                            .await?;
                    }
                    changed_rules += 1;
                }
                continue;
            }

            let mut params = Map::new();
            params.insert("topics".to_string(), Value::String(rule.topics.to_string()));
            params.insert("regex".to_string(), Value::String(rule.regex));
            params.insert("action".to_string(), Value::String(rule.action.to_string()));
            params.insert("comment".to_string(), Value::String(rule.comment));
            params.insert("disabled".to_string(), Value::String("false".to_string()));

            if proto == "rest" {
                let (_, client) =
                    manager.get_rest_client(Some(router_id), RouterAccountRole::Write)?;
                client.put("system/logging", params).await?;
            } else {
                manager
                    .run_command(RunCommandOptions {
                        router_id: Some(router_id.to_string()),
                        command_path: "system/logging/add".to_string(),
                        params: Some(params),
                        protocol: RequestedProtocol::Api,
                        ..Default::default()
                    })
                    .await?;
            }
            changed_rules += 1;
        }

        if created_action || changed_rules > 0 {
            let mut p = Map::new();
            let suffix = if created_action {
                format!(", file={disk_prefix}")
            } else {
                String::new()
            };
            p.insert(
                "message".to_string(),
                Value::String(format!(
                    "[MCP] Dedicated MCP audit log active (action={MCP_AUDIT_ACTION_NAME}{suffix})"
                )),
            );
            let _ = manager
                .run_command(RunCommandOptions {
                    router_id: Some(router_id.to_string()),
                    command_path: "log/info".to_string(),
                    params: Some(p),
                    ..Default::default()
                })
                .await;
        }

        Ok(())
    }

    pub async fn emit_router_marker(
        &self,
        manager: &RouterManager,
        marker: RouterLogMarker<'_>,
    ) {
        let RouterLogMarker {
            router_id,
            tool,
            action,
            target,
            status,
            error,
        } = marker;
        if !self
            .router_log_markers
            .load(std::sync::atomic::Ordering::Acquire)
            || manager.get_effective_access_mode("admin") == "readonly"
        {
            return;
        }
        let meta_obj = serde_json::json!({
            "tool": tool,
            "action": action,
            "target": target,
            "status": status,
            "error": error,
        });
        let safe = sanitize_audit_value(&meta_obj, None, 0);
        let safe_map = safe.as_object();
        let mut parts = vec![
            format!(
                "[MCP] tool={}",
                safe_map.map(|m| m.str_field("tool")).unwrap_or(tool)
            ),
            format!(
                "action={}",
                safe_map.map(|m| m.str_field("action")).unwrap_or(action)
            ),
        ];
        if let Some(t) = safe_map.and_then(|m| m.opt_str("target")) {
            parts.push(format!("target={t}"));
        }
        parts.push(format!("status={status}"));
        if let Some(e) = safe_map.and_then(|m| m.opt_str("error")) {
            parts.push(format!("err={e}"));
        }

        let mut message: String = parts
            .join(" ")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if message.chars().count() > 240 {
            let pref: String = message.chars().take(237).collect();
            message = format!("{pref}...");
        }

        let mut p = Map::new();
        p.insert("message".to_string(), Value::String(message));
        let cmd = if status == "ok" {
            "log/info"
        } else {
            "log/warning"
        };
        let _ = manager
            .run_command(RunCommandOptions {
                router_id: router_id.map(ToString::to_string),
                command_path: cmd.to_string(),
                params: Some(p),
                ..Default::default()
            })
            .await;
    }
}
