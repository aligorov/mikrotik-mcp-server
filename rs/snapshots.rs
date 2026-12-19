use crate::errors::{AppError, AppResult};
use crate::storage::sha256_hex;
use chrono::{SecondsFormat, Utc};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

const DEFAULT_RETENTION: usize = 30;
const MAX_LCS_MATRIX: usize = 2_000_000;

static SAFE_SEGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]+$").expect("safe segment re"));
static EXPORT_BANNER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^#\s*(?:\d{4}-\d{2}-\d{2}|[a-z]{3}/\d{2}/\d{4})\s+\d{2}:\d{2}:\d{2}\s+by\s+RouterOS\b")
        .expect("banner re")
});

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotMeta {
    pub id: String,
    pub router_id: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub menu_path: Option<String>,
    pub show_sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board_name: Option<String>,
    pub bytes: usize,
    pub lines: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_from_previous: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub menu_errors: Option<Vec<String>>,
}

pub struct SaveSnapshotInput {
    pub router_id: String,
    pub rsc: String,
    pub label: Option<String>,
    pub menu_path: Option<String>,
    pub show_sensitive: bool,
    pub router_version: Option<String>,
    pub board_name: Option<String>,
    pub retention: Option<usize>,
    pub truncated: bool,
    pub incomplete: bool,
    pub menu_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffResult {
    pub identical: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hunk_count: usize,
    pub unified_diff: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotChunk {
    pub meta: SnapshotMeta,
    pub offset: usize,
    pub bytes_read: usize,
    pub total_bytes: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub data: String,
}

fn assert_safe_segment<'a>(value: &'a str, label: &str) -> AppResult<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 128
        || !SAFE_SEGMENT_RE.is_match(trimmed)
    {
        return Err(AppError::msg(format!("Invalid {label} '{value}'.")));
    }
    Ok(trimmed)
}

fn sanitize_label(label: Option<&str>) -> Option<String> {
    let raw = label?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while cleaned.contains("--") {
        cleaned = cleaned.replace("--", "-");
    }
    let cleaned: String = cleaned.trim_matches('-').chars().take(40).collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

pub fn normalize_rsc_for_diff(rsc: &str) -> String {
    let normalized = rsc.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if let Some(first) = lines.first() {
        if EXPORT_BANNER_RE.is_match(first.trim()) {
            lines.remove(0);
        }
    }
    let joined = lines.join("\n");
    format!("{}\n", joined.trim_end())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Equal,
    Add,
    Del,
}

fn compute_line_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<(OpKind, &'a str)> {
    let mut start = 0;
    while start < old_lines.len() && start < new_lines.len() && old_lines[start] == new_lines[start] {
        start += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > start && new_end > start && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    let mut ops = Vec::with_capacity(old_lines.len().max(new_lines.len()));
    for l in &old_lines[..start] {
        ops.push((OpKind::Equal, *l));
    }

    let mid_old = &old_lines[start..old_end];
    let mid_new = &new_lines[start..new_end];

    if mid_old.is_empty() {
        for l in mid_new {
            ops.push((OpKind::Add, *l));
        }
    } else if mid_new.is_empty() {
        for l in mid_old {
            ops.push((OpKind::Del, *l));
        }
    } else if mid_old.len().saturating_mul(mid_new.len()) <= MAX_LCS_MATRIX {
        let m = mid_old.len();
        let n = mid_new.len();
        let stride = n + 1;
        let mut dp = vec![0_u32; (m + 1) * stride];
        for i in (0..m).rev() {
            let row = i * stride;
            let next_row = (i + 1) * stride;
            for j in (0..n).rev() {
                if mid_old[i] == mid_new[j] {
                    dp[row + j] = dp[next_row + j + 1] + 1;
                } else {
                    dp[row + j] = dp[next_row + j].max(dp[row + j + 1]);
                }
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m && j < n {
            if mid_old[i] == mid_new[j] {
                ops.push((OpKind::Equal, mid_old[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + j + 1] {
                ops.push((OpKind::Del, mid_old[i]));
                i += 1;
            } else {
                ops.push((OpKind::Add, mid_new[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push((OpKind::Del, mid_old[i]));
            i += 1;
        }
        while j < n {
            ops.push((OpKind::Add, mid_new[j]));
            j += 1;
        }
    } else {
        let mut new_counts: HashMap<&str, usize> = HashMap::new();
        for &l in mid_new {
            *new_counts.entry(l).or_insert(0) += 1;
        }
        let mut old_counts: HashMap<&str, usize> = HashMap::new();
        for &l in mid_old {
            *old_counts.entry(l).or_insert(0) += 1;
        }
        for &l in mid_old {
            if let Some(c) = new_counts.get_mut(l) {
                if *c > 0 {
                    *c -= 1;
                    continue;
                }
            }
            ops.push((OpKind::Del, l));
        }
        for &l in mid_new {
            if let Some(c) = old_counts.get_mut(l) {
                if *c > 0 {
                    *c -= 1;
                    continue;
                }
            }
            ops.push((OpKind::Add, l));
        }
    }

    for l in &old_lines[old_end..] {
        ops.push((OpKind::Equal, *l));
    }
    ops
}

pub fn compute_unified_diff(
    old_rsc: &str,
    new_rsc: &str,
    from_label: &str,
    to_label: &str,
    context_lines: usize,
    max_output_chars: usize,
) -> DiffResult {
    let norm_old = normalize_rsc_for_diff(old_rsc);
    let norm_new = normalize_rsc_for_diff(new_rsc);
    if norm_old == norm_new {
        return DiffResult {
            identical: true,
            added_lines: 0,
            removed_lines: 0,
            hunk_count: 0,
            unified_diff: String::new(),
            truncated: false,
        };
    }

    let old_lines: Vec<&str> = norm_old.split('\n').collect();
    let new_lines: Vec<&str> = norm_new.split('\n').collect();
    let ops = compute_line_ops(&old_lines, &new_lines);

    let mut added_lines = 0;
    let mut removed_lines = 0;
    let mut change_indices = Vec::new();
    for (idx, (kind, _)) in ops.iter().enumerate() {
        match kind {
            OpKind::Add => {
                added_lines += 1;
                change_indices.push(idx);
            }
            OpKind::Del => {
                removed_lines += 1;
                change_indices.push(idx);
            }
            OpKind::Equal => {}
        }
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + context_lines).min(ops.len().saturating_sub(1));
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut old_line_at = vec![1_usize; ops.len() + 1];
    let mut new_line_at = vec![1_usize; ops.len() + 1];
    let mut ol = 1_usize;
    let mut nl = 1_usize;
    for (i, (kind, _)) in ops.iter().enumerate() {
        old_line_at[i] = ol;
        new_line_at[i] = nl;
        if *kind != OpKind::Add {
            ol += 1;
        }
        if *kind != OpKind::Del {
            nl += 1;
        }
    }
    old_line_at[ops.len()] = ol;
    new_line_at[ops.len()] = nl;

    let mut out_lines = vec![format!("--- {from_label}"), format!("+++ {to_label}")];
    let mut truncated = false;
    let mut char_count = out_lines[0].len() + 1 + out_lines[1].len();

    for &(r_start, r_end) in &ranges {
        let o_start = old_line_at[r_start];
        let n_start = new_line_at[r_start];
        let mut o_len = 0_usize;
        let mut n_len = 0_usize;
        let mut hunk_body = Vec::with_capacity(r_end - r_start + 2);
        for (kind, line) in &ops[r_start..=r_end] {
            match kind {
                OpKind::Equal => {
                    o_len += 1;
                    n_len += 1;
                    hunk_body.push(format!(" {line}"));
                }
                OpKind::Del => {
                    o_len += 1;
                    hunk_body.push(format!("-{line}"));
                }
                OpKind::Add => {
                    n_len += 1;
                    hunk_body.push(format!("+{line}"));
                }
            }
        }
        let header = format!("@@ -{o_start},{o_len} +{n_start},{n_len} @@");
        let block = format!("{header}\n{}", hunk_body.join("\n"));
        if char_count + block.len() + 1 > max_output_chars {
            out_lines.push(format!(
                "... (diff truncated at {max_output_chars} chars; total +{added_lines}/-{removed_lines} lines across {} hunks)",
                ranges.len()
            ));
            truncated = true;
            break;
        }
        char_count += block.len() + 1;
        out_lines.push(block);
    }

    DiffResult {
        identical: false,
        added_lines,
        removed_lines,
        hunk_count: ranges.len(),
        unified_diff: out_lines.join("\n"),
        truncated,
    }
}

pub struct ConfigSnapshotStore {
    pub base_dir: PathBuf,
    pub default_retention: usize,
    seq_counter: AtomicU64,
}

impl ConfigSnapshotStore {
    pub fn new(base_dir: Option<&str>, default_retention: Option<usize>) -> Self {
        let dir = match base_dir.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => PathBuf::from(d),
            None => std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".mikrotik-snapshots"),
        };
        Self {
            base_dir: dir,
            default_retention: default_retention.unwrap_or(DEFAULT_RETENTION).max(1),
            seq_counter: AtomicU64::new(0),
        }
    }

    fn router_dir(&self, router_id: &str) -> AppResult<PathBuf> {
        let safe = assert_safe_segment(router_id, "router ID")?;
        Ok(self.base_dir.join(safe))
    }

    fn snapshot_paths(&self, router_id: &str, snapshot_id: &str) -> AppResult<(PathBuf, PathBuf)> {
        let dir = self.router_dir(router_id)?;
        let safe_id = assert_safe_segment(snapshot_id, "snapshot ID")?;
        Ok((
            dir.join(format!("{safe_id}.rsc")),
            dir.join(format!("{safe_id}.meta.json")),
        ))
    }

    pub fn save_snapshot(&self, input: SaveSnapshotInput) -> AppResult<SnapshotMeta> {
        let safe_router = assert_safe_segment(&input.router_id, "router ID")?.to_string();
        let dir = self.router_dir(&safe_router)?;
        fs::create_dir_all(&dir).map_err(|e| AppError::msg(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }

        let existing = self.list_snapshots(Some(&safe_router))?;
        let now = Utc::now();
        let stamp = now.format("%Y%m%d-%H%M%SZ").to_string();
        let mut rand_bytes = [0u8; 3];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let rand_hex = hex::encode(rand_bytes);
        let clean_label = sanitize_label(input.label.as_deref());
        let id = match &clean_label {
            Some(l) => format!("{stamp}-{rand_hex}-{l}"),
            None => format!("{stamp}-{rand_hex}"),
        };

        let normalized = normalize_rsc_for_diff(&input.rsc);
        let sha256 = sha256_hex(&normalized);
        let max_prev_seq = existing
            .iter()
            .filter_map(|m| m.seq)
            .max()
            .unwrap_or(0);
        let prev_counter = self.seq_counter.load(Ordering::Relaxed);
        let next_seq = (prev_counter + 1).max(max_prev_seq + 1);
        self.seq_counter.store(next_seq, Ordering::Relaxed);

        let changed_from_previous = existing
            .first()
            .map(|prev| prev.sha256 != sha256)
            .unwrap_or(true);

        let meta = SnapshotMeta {
            id: id.clone(),
            router_id: safe_router.clone(),
            created_at: now.to_rfc3339_opts(SecondsFormat::Millis, true),
            seq: Some(next_seq),
            label: clean_label,
            menu_path: input.menu_path.filter(|s| !s.is_empty()),
            show_sensitive: input.show_sensitive,
            router_version: input.router_version.filter(|s| !s.is_empty()),
            board_name: input.board_name.filter(|s| !s.is_empty()),
            bytes: input.rsc.len(),
            lines: input.rsc.split('\n').count(),
            sha256,
            changed_from_previous: Some(changed_from_previous),
            truncated: input.truncated.then_some(true),
            incomplete: input.incomplete.then_some(true),
            menu_errors: (!input.menu_errors.is_empty()).then_some(input.menu_errors),
        };

        let (rsc_path, meta_path) = self.snapshot_paths(&safe_router, &id)?;
        let write_atomic = |target: &Path, content: &str| -> AppResult<()> {
            use rand::RngCore;
            use std::io::Write;
            let mut nonce = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut nonce);
            let tmp = target.with_extension(format!("tmp.{next_seq}.{}", hex::encode(nonce)));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp).map_err(|e| AppError::msg(e.to_string()))?;
            let res = file
                .write_all(content.as_bytes())
                .and_then(|_| file.sync_all())
                .and_then(|_| fs::rename(&tmp, target));
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp);
                return Err(AppError::msg(e.to_string()));
            }
            Ok(())
        };

        const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
        if input.rsc.len() > MAX_SNAPSHOT_BYTES {
            return Err(AppError::validation(format!(
                "Snapshot exceeds {MAX_SNAPSHOT_BYTES} byte safety limit"
            )));
        }
        write_atomic(&rsc_path, &input.rsc)?;
        let meta_json =
            serde_json::to_string_pretty(&meta).map_err(|e| AppError::msg(e.to_string()))?;
        write_atomic(&meta_path, &meta_json)?;

        let retention = input.retention.unwrap_or(self.default_retention).clamp(1, 200);
        let all = self.list_snapshots(Some(&safe_router))?;
        if all.len() > retention {
            for stale in &all[retention..] {
                let _ = self.delete_snapshot(&safe_router, &stale.id);
            }
        }
        Ok(meta)
    }

    pub fn list_snapshots(&self, router_id: Option<&str>) -> AppResult<Vec<SnapshotMeta>> {
        if !self.base_dir.exists() {
            return Ok(Vec::new());
        }
        let routers: Vec<String> = match router_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(rid) => vec![assert_safe_segment(rid, "router ID")?.to_string()],
            None => fs::read_dir(&self.base_dir)
                .map_err(|e| AppError::msg(e.to_string()))?
                .flatten()
                .filter(|d| d.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .filter_map(|d| d.file_name().into_string().ok())
                .filter(|name| SAFE_SEGMENT_RE.is_match(name))
                .collect(),
        };

        let mut out = Vec::new();
        for rid in routers {
            let dir = self.router_dir(&rid)?;
            if !dir.exists() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if !s.ends_with(".meta.json") {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(entry.path()) {
                    if let Ok(parsed) = serde_json::from_str::<SnapshotMeta>(&raw) {
                        if !parsed.id.is_empty() {
                            out.push(parsed);
                        }
                    }
                }
            }
        }

        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.seq.unwrap_or(0).cmp(&a.seq.unwrap_or(0)))
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(out)
    }

    pub fn resolve_snapshot_id(&self, router_id: &str, snapshot_id: &str) -> AppResult<SnapshotMeta> {
        let list = self.list_snapshots(Some(router_id))?;
        if snapshot_id == "latest" {
            return list
                .into_iter()
                .next()
                .ok_or_else(|| AppError::msg(format!("No stored snapshots found for router '{router_id}'.")));
        }
        if snapshot_id == "previous" {
            return list.into_iter().nth(1).ok_or_else(|| {
                AppError::msg(format!(
                    "Need at least 2 stored snapshots for router '{router_id}' to resolve 'previous'."
                ))
            });
        }
        list.into_iter().find(|s| s.id == snapshot_id).ok_or_else(|| {
            AppError::msg(format!(
                "Snapshot '{snapshot_id}' not found for router '{router_id}'."
            ))
        })
    }

    pub fn read_snapshot_full(&self, router_id: &str, snapshot_id: &str) -> AppResult<(SnapshotMeta, String)> {
        let meta = self.resolve_snapshot_id(router_id, snapshot_id)?;
        let (rsc_path, _) = self.snapshot_paths(router_id, &meta.id)?;
        if !rsc_path.exists() {
            return Err(AppError::msg(format!(
                "Snapshot file missing for '{router_id}/{}'.",
                meta.id
            )));
        }
        let rsc = fs::read_to_string(&rsc_path).map_err(|e| AppError::msg(e.to_string()))?;
        Ok((meta, rsc))
    }

    pub fn read_snapshot_chunk(
        &self,
        router_id: &str,
        snapshot_id: &str,
        offset_bytes: usize,
        max_bytes: usize,
    ) -> AppResult<SnapshotChunk> {
        let (meta, rsc) = self.read_snapshot_full(router_id, snapshot_id)?;
        let bytes = rsc.as_bytes();
        let total_bytes = bytes.len();
        if offset_bytes >= total_bytes {
            return Ok(SnapshotChunk {
                meta,
                offset: offset_bytes,
                bytes_read: 0,
                total_bytes,
                has_more: false,
                next_offset: None,
                data: String::new(),
            });
        }
        let mut start = offset_bytes;
        while start > 0 && !rsc.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = start.saturating_add(max_bytes).min(total_bytes);
        while end > start && !rsc.is_char_boundary(end) {
            end -= 1;
        }
        let slice = &rsc[start..end];
        let has_more = end < total_bytes;
        Ok(SnapshotChunk {
            meta,
            offset: start,
            bytes_read: end - start,
            total_bytes,
            has_more,
            next_offset: has_more.then_some(end),
            data: slice.to_string(),
        })
    }

    pub fn delete_snapshot(&self, router_id: &str, snapshot_id: &str) -> AppResult<bool> {
        let meta = self.resolve_snapshot_id(router_id, snapshot_id)?;
        let (rsc_path, meta_path) = self.snapshot_paths(router_id, &meta.id)?;
        let mut removed = false;
        if rsc_path.exists() {
            fs::remove_file(&rsc_path).map_err(|e| AppError::msg(e.to_string()))?;
            removed = true;
        }
        if meta_path.exists() {
            fs::remove_file(&meta_path).map_err(|e| AppError::msg(e.to_string()))?;
            removed = true;
        }
        Ok(removed)
    }
}
