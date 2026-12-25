use crate::clients::{QueryMenuOptions, RequestedProtocol, RouterManager, RunCommandOptions};
use crate::errors::{AppError, AppResult};
use crate::ros_val::{val_to_str, RosMapExt};
use rand::RngCore;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub const SAFE_MODE_MAX_CHANGES: usize = 100;
const SAFE_MODE_WARN_THRESHOLD: usize = 80;

static MENU_WITH_NO_VERB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/[a-zA-Z0-9/_-]+(?:\s+#.*)?$").expect("menu no verb re"));
static RELATIVE_CMD_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:add|set|remove|enable|disable|print|move|reset|unset)\b")
        .expect("relative cmd re")
});
static RSC_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^#\s*(?:\d{4}-\d{2}-\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)/\d{2}/\d{4})\b.*\bby RouterOS\b")
        .expect("rsc header re")
});
static RSC_SYSID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^#\s*system id\s*=").expect("sysid re"));
static MUTATION_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:add|set|remove|enable|disable|move|unset|reset|comment)\b")
        .expect("mutation verb re")
});
static LOOP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)(?:^|[\s;{]):(?:for|foreach|while)\b").expect("loop re")
});
static IMPORT_CLEAN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)No syntax errors found in the import file").expect("clean re"));
static IMPORT_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:syntax error|expected end of command|bad command name|no such item|invalid value|script error)")
        .expect("import err re")
});
static SYNTAX_ERR_MSG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:syntax error|expected end of command|bad command name)")
        .expect("syntax err msg re")
});

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightIssue {
    pub style: String,
    pub from: usize,
    pub to: usize,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightValidationResult {
    pub status: String,
    pub raw_highlight_length: usize,
    pub input_length: usize,
    pub issues: Vec<HighlightIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportDryRunResult {
    pub ran: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeModeChangeEstimate {
    pub estimated_changes: usize,
    pub safe_mode_limit: usize,
    pub exceeds_limit: bool,
    pub near_limit: bool,
    pub loops_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptValidationReport {
    pub router: String,
    pub protocol: String,
    pub detected_format: String,
    pub status: String,
    pub valid: bool,
    pub highlight: HighlightValidationResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_dry_run: Option<ImportDryRunResult>,
    pub safe_mode_estimate: SafeModeChangeEstimate,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub fn looks_like_rsc_script(script: &str) -> bool {
    if RSC_HEADER_RE.is_match(script) || RSC_SYSID_RE.is_match(script) {
        return true;
    }
    let lines: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.len() < 2 {
        return false;
    }
    let mut seen_menu_header = false;
    for line in lines {
        if seen_menu_header && RELATIVE_CMD_START_RE.is_match(line) {
            return true;
        }
        seen_menu_header = MENU_WITH_NO_VERB_RE.is_match(line);
    }
    false
}

pub fn estimate_safe_mode_changes(script: &str) -> SafeModeChangeEstimate {
    let lines = script
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));

    let mut estimated_changes = 0_usize;
    for line in lines {
        if line.starts_with(":if ") || line.starts_with(":onerror ") || line.starts_with(":local ") {
            continue;
        }
        if line.contains("/safe-mode/take")
            || line.contains("/safe-mode/release")
            || line.contains("/safe-mode/unroll")
        {
            continue;
        }
        if MUTATION_VERB_RE.is_match(line) {
            estimated_changes += 1;
        }
    }

    let loops_detected = LOOP_RE.is_match(script);
    let exceeds_limit = estimated_changes > SAFE_MODE_MAX_CHANGES;
    let near_limit = estimated_changes >= SAFE_MODE_WARN_THRESHOLD;

    let warning = if exceeds_limit {
        Some(format!(
            "Estimated {estimated_changes} configuration mutations exceeds RouterOS Safe Mode limit ({SAFE_MODE_MAX_CHANGES} changes). Once >100 changes occur, RouterOS exits Safe Mode and leaves earlier changes unrecoverable; split into smaller batches."
        ))
    } else if loops_detected {
        Some(format!(
            "Script contains loop constructs (:for/:foreach/:while). RouterOS Safe Mode tracks at most {SAFE_MODE_MAX_CHANGES} changes; verify loop iteration count stays well below {SAFE_MODE_MAX_CHANGES}."
        ))
    } else if near_limit {
        Some(format!(
            "Estimated {estimated_changes} mutations is close to RouterOS Safe Mode limit ({SAFE_MODE_MAX_CHANGES} changes)."
        ))
    } else {
        None
    };

    SafeModeChangeEstimate {
        estimated_changes,
        safe_mode_limit: SAFE_MODE_MAX_CHANGES,
        exceeds_limit,
        near_limit,
        loops_detected,
        warning,
    }
}

fn line_column_at(chars: &[char], offset: usize) -> (usize, usize) {
    let mut line = 1_usize;
    let mut last_break: isize = -1;
    let limit = offset.min(chars.len());
    for (idx, &ch) in chars.iter().take(limit).enumerate() {
        if ch == '\n' {
            line += 1;
            last_break = idx as isize;
        }
    }
    (line, ((offset as isize) - last_break) as usize)
}

fn is_invalid_style(style: &str) -> bool {
    matches!(
        style,
        "error" | "obj-inactive" | "syntax-obsolete" | "ambiguous"
    )
}

pub fn parse_highlight_result(input: &str, raw_data: &Value) -> HighlightValidationResult {
    let rows: Vec<&Value> = match raw_data {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![raw_data],
        _ => Vec::new(),
    };

    let mut highlight_str = String::new();
    for row in rows {
        if let Some(m) = row.as_object() {
            if let Some(hl) = m.opt_str("highlight") {
                highlight_str = hl.to_string();
                break;
            }
        }
    }

    let chars: Vec<char> = input.chars().collect();
    let input_len = chars.len();

    if highlight_str.is_empty() {
        return HighlightValidationResult {
            status: "unknown".to_string(),
            raw_highlight_length: 0,
            input_length: input_len,
            issues: Vec::new(),
            reason: Some(
                "RouterOS /console/inspect request=highlight returned no highlight tokens; syntax validity cannot be confirmed.".to_string(),
            ),
        };
    }

    let tokens: Vec<&str> = highlight_str.split(',').map(str::trim).collect();
    let mut issues = Vec::new();
    let mut i = 0_usize;

    while i < tokens.len() {
        let style = tokens[i];
        if is_invalid_style(style) {
            let start = i;
            while i + 1 < tokens.len() && tokens[i + 1] == style {
                i += 1;
            }
            let end = i + 1;
            let (line, column) = line_column_at(&chars, start);
            let direct_snip: String = chars[start.min(input_len)..end.min(input_len)]
                .iter()
                .collect();
            let snippet = if !direct_snip.trim().is_empty() {
                direct_snip.trim().to_string()
            } else {
                let s_idx = start.saturating_sub(8).min(input_len);
                let e_idx = (end + 8).min(input_len);
                chars[s_idx..e_idx].iter().collect::<String>().trim().to_string()
            };
            issues.push(HighlightIssue {
                style: style.to_string(),
                from: start,
                to: end,
                line,
                column,
                snippet,
            });
        }
        i += 1;
    }

    if !issues.is_empty() {
        let reason = issues
            .iter()
            .map(|iss| format!("[{}] line {}:{} near \"{}\"", iss.style, iss.line, iss.column, iss.snippet))
            .collect::<Vec<_>>()
            .join("; ");
        return HighlightValidationResult {
            status: "invalid".to_string(),
            raw_highlight_length: tokens.len(),
            input_length: input_len,
            issues,
            reason: Some(reason),
        };
    }

    HighlightValidationResult {
        status: "valid".to_string(),
        raw_highlight_length: tokens.len(),
        input_length: input_len,
        issues: Vec::new(),
        reason: None,
    }
}

fn extract_command_text(data: &Value) -> String {
    match data {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| {
                if let Some(s) = item.as_str() {
                    return (!s.is_empty()).then(|| s.to_string());
                }
                if let Some(m) = item.as_object() {
                    let t = m
                        .opt_str("ret")
                        .or_else(|| m.opt_str("message"))
                        .or_else(|| m.opt_str("data"));
                    return t.map(ToString::to_string);
                }
                None
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(m) => m
            .get("ret")
            .or_else(|| m.get("message"))
            .or_else(|| m.get("data"))
            .map(val_to_str)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub async fn run_import_dry_run(
    manager: &RouterManager,
    router_id: &str,
    script: &str,
    protocol: RequestedProtocol,
) -> ImportDryRunResult {
    let mut rb = [0u8; 3];
    rand::thread_rng().fill_bytes(&mut rb);
    let temp_name = format!(
        "mcp-dryrun-{}-{}.rsc",
        jiff::Timestamp::now().as_millisecond(),
        hex::encode(rb)
    );
    let mut file_created = false;

    let mut add_p = Map::new();
    add_p.insert("name".to_string(), Value::String(temp_name.clone()));
    add_p.insert("contents".to_string(), Value::String(script.to_string()));

    let result = match manager
        .run_command(RunCommandOptions {
            router_id: Some(router_id.to_string()),
            command_path: "file/add".to_string(),
            params: Some(add_p),
            protocol,
            timeout_ms: Some(30_000),
            read_only: false,
        })
        .await
    {
        Ok(_) => {
            file_created = true;
            let mut imp_p = Map::new();
            imp_p.insert("file-name".to_string(), Value::String(temp_name.clone()));
            imp_p.insert("verbose".to_string(), Value::String("yes".to_string()));
            imp_p.insert("dry-run".to_string(), Value::String(String::new()));

            match manager
                .run_command(RunCommandOptions {
                    router_id: Some(router_id.to_string()),
                    command_path: "import".to_string(),
                    params: Some(imp_p),
                    protocol,
                    timeout_ms: Some(30_000),
                    read_only: false,
                })
                .await
            {
                Ok(imp_res) => {
                    let out = extract_command_text(&imp_res.data).trim().to_string();
                    if IMPORT_CLEAN_RE.is_match(&out) {
                        ImportDryRunResult {
                            ran: true,
                            status: "valid".to_string(),
                            file_name: Some(temp_name.clone()),
                            output: Some(out),
                            error: None,
                            reason: None,
                        }
                    } else if IMPORT_ERR_RE.is_match(&out) {
                        ImportDryRunResult {
                            ran: true,
                            status: "invalid".to_string(),
                            file_name: Some(temp_name.clone()),
                            reason: Some(format!(
                                "RouterOS /import verbose=yes dry-run reported syntax error: {out}"
                            )),
                            output: Some(out),
                            error: None,
                        }
                    } else {
                        let reason = if out.is_empty() {
                            "RouterOS /import verbose=yes dry-run returned empty output; cannot confirm .rsc validity.".to_string()
                        } else {
                            format!("RouterOS /import verbose=yes dry-run returned unrecognized output: {out}")
                        };
                        ImportDryRunResult {
                            ran: true,
                            status: "unknown".to_string(),
                            file_name: Some(temp_name.clone()),
                            output: Some(out),
                            error: None,
                            reason: Some(reason),
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    let looks_syntax = SYNTAX_ERR_MSG_RE.is_match(&msg);
                    ImportDryRunResult {
                        ran: true,
                        status: if looks_syntax { "invalid" } else { "unknown" }.to_string(),
                        file_name: Some(temp_name.clone()),
                        output: None,
                        error: Some(msg.clone()),
                        reason: Some(if looks_syntax {
                            format!("RouterOS /import verbose=yes dry-run rejected script syntax: {msg}")
                        } else {
                            format!("Failed to complete /import verbose=yes dry-run ({msg}); failing closed.")
                        }),
                    }
                }
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let looks_syntax = SYNTAX_ERR_MSG_RE.is_match(&msg);
            ImportDryRunResult {
                ran: false,
                status: if looks_syntax { "invalid" } else { "unknown" }.to_string(),
                file_name: Some(temp_name.clone()),
                output: None,
                error: Some(msg.clone()),
                reason: Some(if looks_syntax {
                    format!("RouterOS /import verbose=yes dry-run rejected script syntax: {msg}")
                } else {
                    format!("Failed to complete /import verbose=yes dry-run ({msg}); failing closed.")
                }),
            }
        }
    };

    if file_created {
        let mut fp = BTreeMap::new();
        fp.insert("name".to_string(), temp_name);
        if let Ok(files) = manager
            .query_menu(QueryMenuOptions {
                router_id: Some(router_id.to_string()),
                menu_path: "file".to_string(),
                proplist: Some(".id,name".to_string()),
                filter_params: Some(fp),
                protocol,
                ..Default::default()
            })
            .await
        {
            if let Some(fid) = files.items.first().and_then(|m| m.opt_str(".id")) {
                let mut rm = Map::new();
                rm.insert("numbers".to_string(), Value::String(fid.to_string()));
                let _ = manager
                    .run_command(RunCommandOptions {
                        router_id: Some(router_id.to_string()),
                        command_path: "file/remove".to_string(),
                        params: Some(rm),
                        protocol,
                        timeout_ms: Some(10_000),
                        read_only: false,
                    })
                    .await;
            }
        }
    }

    result
}

pub struct ValidateScriptInput<'a> {
    pub router_id: Option<&'a str>,
    pub script: &'a str,
    pub raw_script: Option<&'a str>,
    pub format: &'a str,
    pub import_dry_run: Option<bool>,
    pub protocol: RequestedProtocol,
    pub prefer_read_account: bool,
    pub allow_import_dry_run: bool,
}

pub async fn validate_router_os_script(
    manager: &RouterManager,
    opts: ValidateScriptInput<'_>,
) -> AppResult<ScriptValidationReport> {
    let profile = manager.registry.resolve(opts.router_id)?;
    let proto_str = manager.resolve_protocol(&profile, opts.protocol)?;
    let proto = RequestedProtocol::parse_opt(Some(proto_str));
    let script_for_detection = opts.raw_script.unwrap_or(opts.script);

    let detected_format = if opts.format == "rsc" {
        "rsc"
    } else if opts.format == "inline" {
        "inline"
    } else if looks_like_rsc_script(script_for_detection) {
        "rsc"
    } else {
        "inline"
    };

    let safe_mode_estimate = estimate_safe_mode_changes(script_for_detection);

    let mut hl_params = Map::new();
    hl_params.insert("request".to_string(), Value::String("highlight".to_string()));
    hl_params.insert("input".to_string(), Value::String(opts.script.to_string()));

    let highlight = match manager
        .run_command(RunCommandOptions {
            router_id: Some(profile.id.clone()),
            command_path: "console/inspect".to_string(),
            params: Some(hl_params),
            protocol: proto,
            read_only: opts.prefer_read_account,
            ..Default::default()
        })
        .await
    {
        Ok(res) => parse_highlight_result(opts.script, &res.data),
        Err(err) => HighlightValidationResult {
            status: "unknown".to_string(),
            raw_highlight_length: 0,
            input_length: opts.script.chars().count(),
            issues: Vec::new(),
            reason: Some(format!(
                "RouterOS /console/inspect request=highlight failed ({err}); failing closed."
            )),
        },
    };

    if !opts.allow_import_dry_run && opts.import_dry_run == Some(true) {
        return Err(AppError::validation(
            "Access denied: 'import_dry_run=true' writes a temporary file to the router and requires admin scope.",
        ));
    }
    let should_run_import = opts.allow_import_dry_run
        && (opts.import_dry_run == Some(true)
            || (detected_format == "rsc" && opts.import_dry_run != Some(false)));
    let import_dry_run = if should_run_import {
        Some(run_import_dry_run(manager, &profile.id, script_for_detection, proto).await)
    } else {
        None
    };

    let mut status = "valid";
    let mut reasons = Vec::new();
    if highlight.status == "invalid"
        || import_dry_run
            .as_ref()
            .is_some_and(|d| d.status == "invalid")
    {
        status = "invalid";
        if highlight.status == "invalid" {
            if let Some(r) = &highlight.reason {
                reasons.push(r.clone());
            }
        }
        if let Some(d) = import_dry_run.as_ref().filter(|d| d.status == "invalid") {
            if let Some(r) = &d.reason {
                reasons.push(r.clone());
            }
        }
    } else if highlight.status == "unknown"
        || import_dry_run
            .as_ref()
            .is_some_and(|d| d.status == "unknown")
    {
        status = "unknown";
        if highlight.status == "unknown" {
            if let Some(r) = &highlight.reason {
                reasons.push(r.clone());
            }
        }
        if let Some(d) = import_dry_run.as_ref().filter(|d| d.status == "unknown") {
            if let Some(r) = &d.reason {
                reasons.push(r.clone());
            }
        }
    }

    Ok(ScriptValidationReport {
        router: profile.id,
        protocol: proto_str.to_string(),
        detected_format: detected_format.to_string(),
        status: status.to_string(),
        valid: status == "valid",
        highlight,
        import_dry_run,
        safe_mode_estimate,
        reason: (!reasons.is_empty()).then(|| reasons.join(" | ")),
    })
}
