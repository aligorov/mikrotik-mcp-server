use crate::errors::{AppError, AppResult};
use crate::ros_val::natural_cmp;
use regex::Regex;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_UPGRADE_FEED_BASE: &str = "https://upgrade.mikrotik.com/routeros";
const DEFAULT_CDN_BASE: &str = "https://cdn.mikrotik.com/routeros";
const CACHE_TTL: Duration = Duration::from_secs(15 * 60);

struct CachedString {
    value: String,
    expires_at: Instant,
}

static VERSION_CACHE: LazyLock<Mutex<HashMap<String, CachedString>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static CHANGELOG_CACHE: LazyLock<Mutex<HashMap<String, CachedString>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^What's new in ([^\s(]+)(?:\s*\(([^)]+)\))?:").expect("hdr re"));
static CVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").expect("cve re"));
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(\d+)\.(\d+)(?:\.(\d+))?(?:(alpha|beta|rc)(\d+))?").expect("ver re")
});
static ROUTERBOOT_SUB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)routerboot").expect("rb sub re"));
static ROUTERBOOT_SUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)routerboard|upgrade-firmware").expect("rb sum re"));

#[derive(Debug, Clone)]
pub struct ParsedRouterOsVersion {
    pub raw: String,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub prerelease_kind: &'static str,
    pub prerelease_num: u32,
}

pub fn parse_router_os_version(raw: &str) -> Option<ParsedRouterOsVersion> {
    let token = raw
        .split_whitespace()
        .next()?
        .trim_start_matches(['v', 'V']);
    let caps = VERSION_RE.captures(token)?;
    let kind = match caps.get(4).map(|m| m.as_str().to_ascii_lowercase()).as_deref() {
        Some("alpha") => "alpha",
        Some("beta") => "beta",
        Some("rc") => "rc",
        _ => "final",
    };
    Some(ParsedRouterOsVersion {
        raw: token.to_string(),
        major: caps[1].parse().ok()?,
        minor: caps[2].parse().ok()?,
        patch: caps.get(3).and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
        prerelease_kind: kind,
        prerelease_num: caps.get(5).and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
    })
}

fn prerelease_rank(kind: &str) -> u8 {
    match kind {
        "alpha" => 0,
        "beta" => 1,
        "rc" => 2,
        _ => 3,
    }
}

pub fn compare_router_os_versions(a_raw: &str, b_raw: &str) -> i8 {
    let (Some(a), Some(b)) = (parse_router_os_version(a_raw), parse_router_os_version(b_raw)) else {
        return match natural_cmp(a_raw, b_raw) {
            Ordering::Less => -1,
            Ordering::Greater => 1,
            Ordering::Equal => 0,
        };
    };
    let cmp = a
        .major
        .cmp(&b.major)
        .then(a.minor.cmp(&b.minor))
        .then(a.patch.cmp(&b.patch))
        .then(prerelease_rank(a.prerelease_kind).cmp(&prerelease_rank(b.prerelease_kind)))
        .then(a.prerelease_num.cmp(&b.prerelease_num));
    match cmp {
        Ordering::Less => -1,
        Ordering::Greater => 1,
        Ordering::Equal => 0,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangelogEntry {
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    pub subsystem: String,
    pub summary: String,
    pub cves: Vec<String>,
    pub is_routerboot_notice: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangelogReleaseSection {
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    pub entries: Vec<ChangelogEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogSummary {
    pub fixed_releases_checked: usize,
    pub fixed_entries_count: usize,
    pub pending_releases_count: usize,
    pub pending_entries_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routerboot_upgrade_needed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routerboot_current_firmware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routerboot_upgrade_firmware: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogComparisonReport {
    pub installed_version: String,
    pub compared_target_version: String,
    pub channel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_preview_version: Option<String>,
    pub fixed_cves: Vec<String>,
    pub pending_cves: Vec<String>,
    pub fixed_in_current_firmware: Vec<ChangelogReleaseSection>,
    pub unfixed_on_current_firmware: Vec<ChangelogReleaseSection>,
    pub summary: ChangelogSummary,
    pub warnings: Vec<String>,
}

pub fn parse_router_os_changelog(raw_text: &str) -> Vec<ChangelogReleaseSection> {
    let normalized = raw_text.replace("\r\n", "\n");
    let mut sections: Vec<ChangelogReleaseSection> = Vec::new();
    let mut current: Option<ChangelogReleaseSection> = None;
    let mut current_bullet: Vec<String> = Vec::new();

    let flush_bullet = |curr: &mut Option<ChangelogReleaseSection>, lines: &mut Vec<String>| {
        let Some(sec) = curr.as_mut() else {
            lines.clear();
            return;
        };
        if lines.is_empty() {
            return;
        }
        let collapsed = lines.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        lines.clear();
        let trimmed = collapsed
            .strip_prefix("*)")
            .unwrap_or(&collapsed)
            .trim()
            .trim_end_matches(';')
            .trim();
        if trimmed.is_empty() {
            return;
        }

        let (subsystem, summary) = match trimmed.find(" - ") {
            Some(idx) if idx > 0 && idx < 40 => (
                trimmed[..idx].trim().to_ascii_lowercase(),
                trimmed[idx + 3..].trim().to_string(),
            ),
            _ => ("general".to_string(), trimmed.to_string()),
        };

        let mut seen = HashSet::new();
        let mut cves = Vec::new();
        for m in CVE_RE.find_iter(trimmed) {
            let up = m.as_str().to_ascii_uppercase();
            if seen.insert(up.clone()) {
                cves.push(up);
            }
        }
        let is_rb = ROUTERBOOT_SUB_RE.is_match(&subsystem) || ROUTERBOOT_SUM_RE.is_match(&summary);
        sec.entries.push(ChangelogEntry {
            version: sec.version.clone(),
            release_date: sec.release_date.clone(),
            subsystem,
            summary,
            cves,
            is_routerboot_notice: is_rb,
        });
    };

    for line in normalized.lines() {
        let trimmed = line.trim();
        if let Some(caps) = HEADER_RE.captures(trimmed) {
            flush_bullet(&mut current, &mut current_bullet);
            if let Some(prev) = current.take() {
                sections.push(prev);
            }
            current = Some(ChangelogReleaseSection {
                version: caps[1].trim().to_string(),
                release_date: caps.get(2).map(|m| m.as_str().trim().to_string()),
                entries: Vec::new(),
            });
            continue;
        }
        if current.is_none() {
            continue;
        }
        if trimmed.starts_with("*)") {
            flush_bullet(&mut current, &mut current_bullet);
            current_bullet.push(trimmed.to_string());
        } else if trimmed.is_empty() {
            flush_bullet(&mut current, &mut current_bullet);
        } else if !current_bullet.is_empty() {
            current_bullet.push(trimmed.to_string());
        }
    }

    flush_bullet(&mut current, &mut current_bullet);
    if let Some(last) = current.take() {
        sections.push(last);
    }
    sections
}

#[derive(Debug, Clone, Default)]
pub struct ChangelogFetcherOptions {
    pub upgrade_feed_base_url: Option<String>,
    pub cdn_base_url: Option<String>,
    pub changelog_text_override: Option<String>,
    pub timeout_ms: Option<u64>,
}

const MAX_FEED_BYTES: usize = 64 * 1024;
const MAX_CHANGELOG_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 128;

fn insert_bounded_cache(cache: &mut HashMap<String, CachedString>, key: String, value: String) {
    let now = Instant::now();
    cache.retain(|_, v| v.expires_at > now);
    if cache.len() >= MAX_CACHE_ENTRIES {
        if let Some(oldest_key) = cache
            .iter()
            .min_by_key(|(_, v)| v.expires_at)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
    }
    cache.insert(
        key,
        CachedString {
            value,
            expires_at: now + CACHE_TTL,
        },
    );
}

pub async fn fetch_latest_version_for_channel(
    channel: &str,
    opts: &ChangelogFetcherOptions,
) -> AppResult<String> {
    let safe_channel = crate::net_safety::validate_changelog_channel(channel)?;
    let base = opts
        .upgrade_feed_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            (!cfg!(feature = "container"))
                .then(|| std::env::var("MIKROTIK_UPGRADE_FEED_URL").ok())
                .flatten()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_UPGRADE_FEED_BASE.to_string());
    let url = format!("{}/NEWESTa7.{safe_channel}", base.trim_end_matches('/'));

    {
        let guard = VERSION_CACHE.lock().unwrap();
        if let Some(c) = guard.get(&url) {
            if c.expires_at > Instant::now() {
                return Ok(c.value.clone());
            }
        }
    }

    let (parsed_url, host, addrs) = crate::net_safety::validate_and_resolve_external_url(
        &url,
        false,
        true,
        "Upgrade feed URL",
    )
    .await?;
    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(8000).clamp(500, 30_000));
    let client = crate::net_safety::build_pinned_http_client(&host, &addrs, timeout)?;
    let resp = client
        .get(parsed_url)
        .send()
        .await
        .map_err(|e| AppError::msg(e.without_url().to_string()))?;
    if !resp.status().is_success() {
        return Err(AppError::msg(format!(
            "HTTP {} fetching release feed",
            resp.status().as_u16()
        )));
    }
    let bytes = crate::net_safety::read_response_bytes_capped(resp, MAX_FEED_BYTES).await?;
    let body = String::from_utf8_lossy(&bytes);
    let version = body
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if version.is_empty() {
        return Err(AppError::msg("Empty response from RouterOS release feed"));
    }

    insert_bounded_cache(&mut VERSION_CACHE.lock().unwrap(), url, version.clone());
    Ok(version)
}

pub async fn fetch_changelog_for_version(
    version: &str,
    opts: &ChangelogFetcherOptions,
) -> AppResult<String> {
    if let Some(ref ov) = opts.changelog_text_override {
        return Ok(ov.clone());
    }
    let clean_ver = version.split_whitespace().next().unwrap_or("").trim();
    if clean_ver.is_empty() || clean_ver.len() > 64 {
        return Err(AppError::validation("Invalid RouterOS version string"));
    }
    let base = opts
        .cdn_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            (!cfg!(feature = "container"))
                .then(|| std::env::var("MIKROTIK_CHANGELOG_CDN_URL").ok())
                .flatten()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| DEFAULT_CDN_BASE.to_string());
    let url = format!(
        "{}/{}/CHANGELOG",
        base.trim_end_matches('/'),
        urlencoding::encode(clean_ver)
    );

    {
        let guard = CHANGELOG_CACHE.lock().unwrap();
        if let Some(c) = guard.get(&url) {
            if c.expires_at > Instant::now() {
                return Ok(c.value.clone());
            }
        }
    }

    let (parsed_url, host, addrs) = crate::net_safety::validate_and_resolve_external_url(
        &url,
        false,
        true,
        "Changelog CDN URL",
    )
    .await?;
    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(12000).clamp(500, 30_000));
    let client = crate::net_safety::build_pinned_http_client(&host, &addrs, timeout)?;
    let resp = client
        .get(parsed_url)
        .send()
        .await
        .map_err(|e| AppError::msg(e.without_url().to_string()))?;
    if !resp.status().is_success() {
        return Err(AppError::msg(format!(
            "HTTP {} fetching changelog",
            resp.status().as_u16()
        )));
    }
    let bytes = crate::net_safety::read_response_bytes_capped(resp, MAX_CHANGELOG_BYTES).await?;
    let body = String::from_utf8_lossy(&bytes).into_owned();
    if body.trim().is_empty() {
        return Err(AppError::msg("Empty RouterOS changelog response"));
    }

    insert_bounded_cache(&mut CHANGELOG_CACHE.lock().unwrap(), url, body.clone());
    Ok(body)
}

pub fn clear_changelog_analyzer_caches() {
    VERSION_CACHE.lock().unwrap().clear();
    CHANGELOG_CACHE.lock().unwrap().clear();
}

pub struct AnalyzeChangelogOptions {
    pub installed_version: String,
    pub channel: Option<String>,
    pub target_version: Option<String>,
    pub board_name: Option<String>,
    pub current_firmware: Option<String>,
    pub upgrade_firmware: Option<String>,
    pub include_upstream_preview: bool,
    pub keywords: Vec<String>,
    pub lookback_releases: usize,
    pub fetcher: ChangelogFetcherOptions,
}

fn matches_filter(entry: &ChangelogEntry, keywords: &[String], _board_name: Option<&str>) -> bool {
    if keywords.is_empty() {
        return true;
    }
    let hay = format!(
        "{} {} {}",
        entry.subsystem,
        entry.summary,
        entry.cves.join(" ")
    )
    .to_ascii_lowercase();
    keywords
        .iter()
        .any(|kw| hay.contains(&kw.to_ascii_lowercase()))
}

pub async fn analyze_firmware_changelog(
    opts: AnalyzeChangelogOptions,
) -> ChangelogComparisonReport {
    let mut warnings = Vec::new();
    let installed = opts
        .installed_version
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();
    let channel_norm = opts
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stable")
        .to_ascii_lowercase();
    let keywords: Vec<String> = opts
        .keywords
        .into_iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    let lookback = opts.lookback_releases.clamp(1, 20);

    let mut compared_target = opts
        .target_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut upstream_preview: Option<String> = None;

    if opts.fetcher.changelog_text_override.is_none() {
        if compared_target.is_none() {
            match fetch_latest_version_for_channel(&channel_norm, &opts.fetcher).await {
                Ok(v) => compared_target = Some(v),
                Err(err) => {
                    warnings.push(format!(
                        "Failed to query RouterOS release feed for channel '{channel_norm}': {err}"
                    ));
                    compared_target = Some(installed.clone());
                }
            }
        }
        let target_cur = compared_target.clone().unwrap_or_else(|| installed.clone());
        if opts.include_upstream_preview
            && compare_router_os_versions(&target_cur, &installed) <= 0
            && channel_norm != "development"
        {
            for up_chan in ["testing", "development"] {
                if up_chan == channel_norm {
                    continue;
                }
                if let Ok(preview) = fetch_latest_version_for_channel(up_chan, &opts.fetcher).await
                {
                    if compare_router_os_versions(&preview, &target_cur) > 0 {
                        upstream_preview = Some(preview.clone());
                        compared_target = Some(preview);
                        break;
                    }
                }
            }
        }
    }

    let mut compared_target_str = compared_target.unwrap_or_else(|| installed.clone());
    let mut try_versions = Vec::new();
    for v in [&compared_target_str, &installed] {
        if !v.is_empty() && v != "unknown" && !try_versions.contains(&v.to_string()) {
            try_versions.push(v.to_string());
        }
    }

    let mut raw_changelog = String::new();
    for ver in try_versions {
        match fetch_changelog_for_version(&ver, &opts.fetcher).await {
            Ok(body) => {
                if ver != compared_target_str {
                    warnings.push(format!(
                        "Changelog for target '{compared_target_str}' was unavailable; fell back to '{ver}'."
                    ));
                    compared_target_str = ver;
                }
                raw_changelog = body;
                break;
            }
            Err(err) => {
                warnings.push(format!("Unable to fetch RouterOS {ver} changelog: {err}"));
            }
        }
    }

    let sections = if raw_changelog.is_empty() {
        Vec::new()
    } else {
        parse_router_os_changelog(&raw_changelog)
    };
    let mut fixed_sections = Vec::new();
    let mut pending_sections = Vec::new();

    for sec in sections {
        let filtered: Vec<ChangelogEntry> = sec
            .entries
            .into_iter()
            .filter(|e| matches_filter(e, &keywords, opts.board_name.as_deref()))
            .collect();
        if !keywords.is_empty() && filtered.is_empty() {
            continue;
        }
        let cmp = compare_router_os_versions(&sec.version, &installed);
        let out_sec = ChangelogReleaseSection {
            version: sec.version,
            release_date: sec.release_date,
            entries: filtered,
        };
        if cmp <= 0 {
            if fixed_sections.len() < lookback {
                fixed_sections.push(out_sec);
            }
        } else {
            pending_sections.push(out_sec);
        }
    }

    let mut seen_fixed = HashSet::new();
    let mut fixed_cves = Vec::new();
    for sec in &fixed_sections {
        for e in &sec.entries {
            for cve in &e.cves {
                if seen_fixed.insert(cve.clone()) {
                    fixed_cves.push(cve.clone());
                }
            }
        }
    }

    let mut seen_pending = HashSet::new();
    let mut pending_cves = Vec::new();
    for sec in &pending_sections {
        for e in &sec.entries {
            for cve in &e.cves {
                if seen_pending.insert(cve.clone()) {
                    pending_cves.push(cve.clone());
                }
            }
        }
    }

    let rb_needed = match (&opts.current_firmware, &opts.upgrade_firmware) {
        (Some(c), Some(u)) if !c.is_empty() && !u.is_empty() => Some(c != u),
        _ => None,
    };
    if rb_needed == Some(true) {
        warnings.push(format!(
            "RouterBOARD BIOS firmware mismatch: current='{}' vs upgrade='{}'. Run '/system/routerboard/upgrade' + reboot to complete BIOS update.",
            opts.current_firmware.as_deref().unwrap_or(""),
            opts.upgrade_firmware.as_deref().unwrap_or("")
        ));
    }

    let has_rb_fields = opts.current_firmware.is_some() || opts.upgrade_firmware.is_some();
    ChangelogComparisonReport {
        installed_version: installed,
        compared_target_version: compared_target_str,
        channel: channel_norm,
        upstream_preview_version: upstream_preview,
        fixed_cves,
        pending_cves,
        summary: ChangelogSummary {
            fixed_releases_checked: fixed_sections.len(),
            fixed_entries_count: fixed_sections.iter().map(|s| s.entries.len()).sum(),
            pending_releases_count: pending_sections.len(),
            pending_entries_count: pending_sections.iter().map(|s| s.entries.len()).sum(),
            routerboot_upgrade_needed: has_rb_fields.then(|| rb_needed.unwrap_or(false)),
            routerboot_current_firmware: opts.current_firmware,
            routerboot_upgrade_firmware: opts.upgrade_firmware,
        },
        fixed_in_current_firmware: fixed_sections,
        unfixed_on_current_firmware: pending_sections,
        warnings,
    }
}
