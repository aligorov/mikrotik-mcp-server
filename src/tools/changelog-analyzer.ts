import axios from "axios";

export type RouterOsChannel = "long-term" | "stable" | "testing" | "development";

export interface ParsedRouterOsVersion {
  raw: string;
  major: number;
  minor: number;
  patch: number;
  prereleaseKind: "alpha" | "beta" | "rc" | "final";
  prereleaseNum: number;
}

export interface ChangelogEntry {
  version: string;
  releaseDate?: string;
  subsystem: string;
  summary: string;
  cves: string[];
  isRouterbootNotice: boolean;
}

export interface ChangelogReleaseSection {
  version: string;
  releaseDate?: string;
  entries: ChangelogEntry[];
}

export interface ChangelogComparisonReport {
  installed_version: string;
  compared_target_version: string;
  channel: string;
  upstream_preview_version?: string;
  fixed_cves: string[];
  pending_cves: string[];
  fixed_in_current_firmware: ChangelogReleaseSection[];
  unfixed_on_current_firmware: ChangelogReleaseSection[];
  summary: {
    fixed_releases_checked: number;
    fixed_entries_count: number;
    pending_releases_count: number;
    pending_entries_count: number;
    routerboot_upgrade_needed?: boolean;
    routerboot_current_firmware?: string;
    routerboot_upgrade_firmware?: string;
  };
  warnings: string[];
}

export interface ChangelogFetcherOptions {
  upgradeFeedBaseUrl?: string;
  cdnBaseUrl?: string;
  changelogTextOverride?: string;
  timeoutMs?: number;
}

const DEFAULT_UPGRADE_FEED_BASE = "https://upgrade.mikrotik.com/routeros";
const DEFAULT_CDN_BASE = "https://cdn.mikrotik.com/routeros";

const versionCache = new Map<string, { value: string; expiresAt: number }>();
const changelogCache = new Map<string, { value: string; expiresAt: number }>();
const CACHE_TTL_MS = 15 * 60_000;

const HEADER_RE = /^What's new in ([^\s(]+)(?:\s*\(([^)]+)\))?:/i;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const VERSION_RE = /^(\d+)\.(\d+)(?:\.(\d+))?(?:(alpha|beta|rc)(\d+))?/i;

export function parseRouterOsVersion(raw: string): ParsedRouterOsVersion | null {
  const token = raw.trim().split(/\s+/)[0]?.replace(/^v/i, "") ?? "";
  const m = token.match(VERSION_RE);
  if (!m) return null;
  const kindRaw = (m[4] ?? "").toLowerCase();
  const prereleaseKind: ParsedRouterOsVersion["prereleaseKind"] =
    kindRaw === "alpha" || kindRaw === "beta" || kindRaw === "rc"
      ? kindRaw
      : "final";
  const prereleaseNum = m[5] ? Number.parseInt(m[5], 10) : 0;
  return {
    raw: token,
    major: Number.parseInt(m[1], 10),
    minor: Number.parseInt(m[2], 10),
    patch: m[3] ? Number.parseInt(m[3], 10) : 0,
    prereleaseKind,
    prereleaseNum,
  };
}

const PRERELEASE_RANK: Record<ParsedRouterOsVersion["prereleaseKind"], number> = {
  alpha: 0,
  beta: 1,
  rc: 2,
  final: 3,
};

/**
 * Compare two RouterOS versions (-1 if a < b, 0 if equal, 1 if a > b).
 */
export function compareRouterOsVersions(aRaw: string, bRaw: string): number {
  const a = parseRouterOsVersion(aRaw);
  const b = parseRouterOsVersion(bRaw);
  if (!a || !b) {
    return aRaw.localeCompare(bRaw, undefined, { numeric: true });
  }
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  const ra = PRERELEASE_RANK[a.prereleaseKind];
  const rb = PRERELEASE_RANK[b.prereleaseKind];
  if (ra !== rb) return ra < rb ? -1 : 1;
  if (a.prereleaseNum !== b.prereleaseNum) {
    return a.prereleaseNum < b.prereleaseNum ? -1 : 1;
  }
  return 0;
}

/**
 * Parse official MikroTik plaintext CHANGELOG into per-release structured entries.
 */
export function parseRouterOsChangelog(rawText: string): ChangelogReleaseSection[] {
  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  const sections: ChangelogReleaseSection[] = [];
  let current: ChangelogReleaseSection | null = null;
  let currentBulletLines: string[] = [];

  const flushBullet = () => {
    if (!current || currentBulletLines.length === 0) return;
    const joined = currentBulletLines
      .join(" ")
      .replace(/\s+/g, " ")
      .replace(/^\*\)\s*/, "")
      .replace(/;+\s*$/, "")
      .trim();
    currentBulletLines = [];
    if (!joined) return;

    const dashIdx = joined.indexOf(" - ");
    const subsystem =
      dashIdx > 0 && dashIdx < 40 ? joined.slice(0, dashIdx).trim().toLowerCase() : "general";
    const summary = dashIdx > 0 && dashIdx < 40 ? joined.slice(dashIdx + 3).trim() : joined;
    const cves = Array.from(
      new Set((joined.match(CVE_RE) ?? []).map((c) => c.toUpperCase()))
    );
    const isRouterbootNotice =
      /routerboot/i.test(subsystem) || /routerboard|upgrade-firmware/i.test(summary);

    current.entries.push({
      version: current.version,
      releaseDate: current.releaseDate,
      subsystem,
      summary,
      cves,
      isRouterbootNotice,
    });
  };

  for (const line of lines) {
    const trimmed = line.trim();
    const headerMatch = trimmed.match(HEADER_RE);
    if (headerMatch) {
      flushBullet();
      current = {
        version: headerMatch[1].trim(),
        releaseDate: headerMatch[2]?.trim(),
        entries: [],
      };
      sections.push(current);
      continue;
    }

    if (!current) continue;
    if (trimmed.startsWith("*)")) {
      flushBullet();
      currentBulletLines.push(trimmed);
    } else if (trimmed.length === 0) {
      flushBullet();
    } else if (currentBulletLines.length > 0) {
      currentBulletLines.push(trimmed);
    }
  }
  flushBullet();

  return sections;
}

export async function fetchLatestVersionForChannel(
  channel: RouterOsChannel,
  opts?: ChangelogFetcherOptions
): Promise<string> {
  const base = (
    opts?.upgradeFeedBaseUrl ??
    process.env.MIKROTIK_UPGRADE_FEED_URL ??
    DEFAULT_UPGRADE_FEED_BASE
  ).replace(/\/+$/, "");
  const url = `${base}/NEWESTa7.${channel}`;
  const cached = versionCache.get(url);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value;
  }

  const resp = await axios.get<string>(url, {
    timeout: opts?.timeoutMs ?? 8000,
    responseType: "text",
    validateStatus: (s) => s >= 200 && s < 300,
  });
  const version = String(resp.data ?? "")
    .trim()
    .split(/\s+/)[0];
  if (!version) {
    throw new Error(`Empty response from RouterOS release feed ${url}`);
  }
  versionCache.set(url, { value: version, expiresAt: Date.now() + CACHE_TTL_MS });
  return version;
}

export async function fetchChangelogForVersion(
  version: string,
  opts?: ChangelogFetcherOptions
): Promise<string> {
  if (opts?.changelogTextOverride !== undefined) {
    return opts.changelogTextOverride;
  }
  const cleanVer = version.trim().split(/\s+/)[0];
  const base = (
    opts?.cdnBaseUrl ??
    process.env.MIKROTIK_CHANGELOG_CDN_URL ??
    DEFAULT_CDN_BASE
  ).replace(/\/+$/, "");
  const url = `${base}/${encodeURIComponent(cleanVer)}/CHANGELOG`;
  const cached = changelogCache.get(url);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value;
  }

  const resp = await axios.get<string>(url, {
    timeout: opts?.timeoutMs ?? 12000,
    responseType: "text",
    validateStatus: (s) => s >= 200 && s < 300,
  });
  const body = String(resp.data ?? "");
  if (!body.trim()) {
    throw new Error(`Empty RouterOS changelog at ${url}`);
  }
  changelogCache.set(url, { value: body, expiresAt: Date.now() + CACHE_TTL_MS });
  return body;
}

export function clearChangelogAnalyzerCaches(): void {
  versionCache.clear();
  changelogCache.clear();
}

function matchesFilter(
  entry: ChangelogEntry,
  keywords: string[],
  boardName?: string
): boolean {
  const haystack = `${entry.subsystem} ${entry.summary} ${entry.cves.join(" ")}`.toLowerCase();
  if (keywords.length > 0) {
    return keywords.some((kw) => haystack.includes(kw.toLowerCase()));
  }
  if (boardName && entry.subsystem.includes("rb")) {
    return true;
  }
  return true;
}

/**
 * Analyze RouterOS changelogs relative to a device's installed version, channel,
 * optional target version, and RouterBOARD firmware status.
 */
export async function analyzeFirmwareChangelog(opts: {
  installedVersion: string;
  channel?: string;
  targetVersion?: string;
  boardName?: string;
  currentFirmware?: string;
  upgradeFirmware?: string;
  includeUpstreamPreview?: boolean;
  keywords?: string[];
  lookbackReleases?: number;
  fetcher?: ChangelogFetcherOptions;
}): Promise<ChangelogComparisonReport> {
  const warnings: string[] = [];
  const installed = opts.installedVersion.trim().split(/\s+/)[0] || "unknown";
  const channelNorm = (opts.channel?.trim().toLowerCase() || "stable") as RouterOsChannel;
  const keywords = (opts.keywords ?? []).map((k) => k.trim()).filter(Boolean);
  const lookback = Math.max(1, Math.min(20, opts.lookbackReleases ?? 6));

  let comparedTarget = opts.targetVersion?.trim();
  let upstreamPreviewVersion: string | undefined;

  if (!opts.fetcher?.changelogTextOverride) {
    if (!comparedTarget) {
      try {
        comparedTarget = await fetchLatestVersionForChannel(channelNorm, opts.fetcher);
      } catch (err) {
        warnings.push(
          `Failed to query RouterOS release feed for channel '${channelNorm}': ${err instanceof Error ? err.message : String(err)}`
        );
        comparedTarget = installed;
      }
    }

    if (
      opts.includeUpstreamPreview !== false &&
      compareRouterOsVersions(comparedTarget, installed) <= 0 &&
      channelNorm !== "development"
    ) {
      for (const upstreamChan of ["testing", "development"] as const) {
        if (upstreamChan === channelNorm) continue;
        try {
          const preview = await fetchLatestVersionForChannel(upstreamChan, opts.fetcher);
          if (compareRouterOsVersions(preview, comparedTarget) > 0) {
            upstreamPreviewVersion = preview;
            comparedTarget = preview;
            break;
          }
        } catch {
          // Best-effort upstream lookup
        }
      }
    }
  } else {
    comparedTarget = comparedTarget ?? installed;
  }

  let rawChangelog = "";
  const tryVersions = Array.from(
    new Set([comparedTarget, installed].filter((v) => v && v !== "unknown"))
  );
  for (const ver of tryVersions) {
    try {
      rawChangelog = await fetchChangelogForVersion(ver, opts.fetcher);
      if (ver !== comparedTarget) {
        warnings.push(
          `Changelog for target '${comparedTarget}' was unavailable; fell back to '${ver}'.`
        );
        comparedTarget = ver;
      }
      break;
    } catch (err) {
      warnings.push(
        `Unable to fetch RouterOS ${ver} changelog: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  const sections = rawChangelog ? parseRouterOsChangelog(rawChangelog) : [];
  const fixedSections: ChangelogReleaseSection[] = [];
  const pendingSections: ChangelogReleaseSection[] = [];

  for (const sec of sections) {
    const filteredEntries = sec.entries.filter((e) =>
      matchesFilter(e, keywords, opts.boardName)
    );
    if (keywords.length > 0 && filteredEntries.length === 0) continue;

    const cmp = compareRouterOsVersions(sec.version, installed);
    const outSec: ChangelogReleaseSection = {
      version: sec.version,
      releaseDate: sec.releaseDate,
      entries: filteredEntries,
    };
    if (cmp <= 0) {
      if (fixedSections.length < lookback) {
        fixedSections.push(outSec);
      }
    } else {
      pendingSections.push(outSec);
    }
  }

  const fixedCves = Array.from(
    new Set(fixedSections.flatMap((s) => s.entries.flatMap((e) => e.cves)))
  );
  const pendingCves = Array.from(
    new Set(pendingSections.flatMap((s) => s.entries.flatMap((e) => e.cves)))
  );

  const routerbootUpgradeNeeded =
    Boolean(opts.currentFirmware && opts.upgradeFirmware) &&
    opts.currentFirmware !== opts.upgradeFirmware;

  if (routerbootUpgradeNeeded) {
    warnings.push(
      `RouterBOARD BIOS firmware mismatch: current='${opts.currentFirmware}' vs upgrade='${opts.upgradeFirmware}'. Run '/system/routerboard/upgrade' + reboot to complete BIOS update.`
    );
  }

  return {
    installed_version: installed,
    compared_target_version: comparedTarget,
    channel: channelNorm,
    ...(upstreamPreviewVersion ? { upstream_preview_version: upstreamPreviewVersion } : {}),
    fixed_cves: fixedCves,
    pending_cves: pendingCves,
    fixed_in_current_firmware: fixedSections,
    unfixed_on_current_firmware: pendingSections,
    summary: {
      fixed_releases_checked: fixedSections.length,
      fixed_entries_count: fixedSections.reduce((n, s) => n + s.entries.length, 0),
      pending_releases_count: pendingSections.length,
      pending_entries_count: pendingSections.reduce((n, s) => n + s.entries.length, 0),
      ...(opts.currentFirmware || opts.upgradeFirmware
        ? {
            routerboot_upgrade_needed: routerbootUpgradeNeeded,
            routerboot_current_firmware: opts.currentFirmware,
            routerboot_upgrade_firmware: opts.upgradeFirmware,
          }
        : {}),
    },
    warnings,
  };
}
