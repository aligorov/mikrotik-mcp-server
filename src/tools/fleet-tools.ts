import crypto from "node:crypto";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildSingleResult,
  createProgressReporter,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";
import { analyzeFirmwareChangelog } from "./changelog-analyzer.js";

function escapeRosString(val: string): string {
  return val
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\$/g, "\\$")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

async function querySafe(
  manager: RouterManager,
  routerId: string,
  menuPath: string,
  proplist: string[],
  protocol: "rest" | "api"
): Promise<Record<string, unknown>[] | { unavailable: string }> {
  try {
    const res = await manager.queryMenu({
      routerId,
      menuPath,
      proplist,
      protocol,
    });
    return res.items;
  } catch (err) {
    return { unavailable: err instanceof Error ? err.message : String(err) };
  }
}

function multisetDiff(
  base: Record<string, unknown>[] | { unavailable: string },
  target: Record<string, unknown>[] | { unavailable: string },
  keyFn: (item: Record<string, unknown>) => string,
  compareOrder = false
): Record<string, unknown> {
  if (!Array.isArray(base) || !Array.isArray(target)) {
    return { unavailable: true, baseline: base, target };
  }
  const canonical = (item: Record<string, unknown>) => {
    const keys = Object.keys(item)
      .filter((k) => k !== ".id")
      .sort();
    return JSON.stringify(keys.map((k) => [k, item[k] ?? ""]));
  };
  const group = (items: Record<string, unknown>[]) => {
    const map = new Map<string, string[]>();
    for (const item of items) {
      const k = keyFn(item);
      const arr = map.get(k) ?? [];
      arr.push(canonical(item));
      map.set(k, arr);
    }
    return map;
  };
  const mapA = group(base);
  const mapB = group(target);
  const missingInTarget: string[] = [];
  const extraInTarget: string[] = [];
  const differing: string[] = [];

  for (const key of new Set([...mapA.keys(), ...mapB.keys()])) {
    const fa = mapA.get(key) ?? [];
    const fb = mapB.get(key) ?? [];
    const remB = new Map<string, number>();
    for (const fp of fb) remB.set(fp, (remB.get(fp) ?? 0) + 1);
    let unA = 0;
    let unB = fb.length;
    for (const fp of fa) {
      const c = remB.get(fp) ?? 0;
      if (c > 0) {
        remB.set(fp, c - 1);
        unB--;
      } else {
        unA++;
      }
    }
    const diffCount = Math.min(unA, unB);
    for (let i = 0; i < diffCount && differing.length < 25; i++) differing.push(key);
    for (let i = 0; i < unA - diffCount && missingInTarget.length < 25; i++) missingInTarget.push(key);
    for (let i = 0; i < unB - diffCount && extraInTarget.length < 25; i++) extraInTarget.push(key);
  }

  const orderMatch = compareOrder
    ? base.length === target.length &&
      base.every((item, i) => canonical(item) === canonical(target[i]))
    : undefined;

  const inSync =
    missingInTarget.length === 0 &&
    extraInTarget.length === 0 &&
    differing.length === 0 &&
    (orderMatch === undefined || orderMatch);

  return {
    in_sync: inSync,
    baseline_count: base.length,
    target_count: target.length,
    ...(missingInTarget.length ? { missing_in_target: missingInTarget } : {}),
    ...(extraInTarget.length ? { extra_in_target: extraInTarget } : {}),
    ...(differing.length ? { differing_fields: differing } : {}),
    ...(orderMatch !== undefined ? { order_match: orderMatch } : {}),
  };
}

export function registerFleetTools(
  server: McpServer,
  manager: RouterManager
): void {
  const FleetDiffSchema = z
    .object({
      baseline_router: z
        .string()
        .min(1)
        .max(64)
        .describe("Golden reference router ID to compare the rest of the fleet against"),
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Target router IDs to compare against baseline (omit for all other configured routers)"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Compare all routers carrying this tag against baseline"),
      sections: z
        .array(
          z.enum([
            "system",
            "firmware",
            "firewall_filter",
            "firewall_nat",
            "address_lists",
            "dns_static",
            "ntp",
            "users",
            "scripts",
            "scheduler",
            "wireguard",
          ])
        )
        .default([
          "system",
          "firmware",
          "firewall_filter",
          "firewall_nat",
          "address_lists",
          "dns_static",
          "ntp",
          "scripts",
        ])
        .describe("Configuration sections to compare across the fleet"),
      generate_sync_script: z
        .boolean()
        .default(false)
        .describe("Generate draft idempotent RouterOS .rsc sync scripts for drifted safe sections (address_lists, dns_static, ntp, scripts)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_fleet_diff",
    {
      title: "N-Way Fleet Configuration Drift & Sync Plan",
      description: `Compare 2..N MikroTik routers against a golden 'baseline_router' in parallel to detect configuration drift across the entire fleet.

Optionally set 'generate_sync_script=true' to produce draft idempotent .rsc scripts (for address-lists, static DNS, NTP, and system scripts) that can be validated and applied via mikrotik_fleet_execute(per_router_scripts=..., dry_run=true).`,
      inputSchema: FleetDiffSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        const baseline = manager.registry.resolve(args.baseline_router);

        let targetProfiles = manager.registry
          .list()
          .filter((p) => p.id !== baseline.id);
        if (args.routers && args.routers.length > 0) {
          targetProfiles = Array.from(new Set(args.routers))
            .filter((id) => id !== baseline.id)
            .map((id) => manager.registry.resolve(id));
        } else if (args.tag) {
          targetProfiles = targetProfiles.filter((p) =>
            p.tags.includes(args.tag!)
          );
        }

        if (targetProfiles.length === 0) {
          throw new Error(
            "No target routers selected to compare against baseline_router."
          );
        }

        const sectionDefs: Record<
          string,
          {
            menu: string;
            proplist: string[];
            keyFn: (x: Record<string, unknown>) => string;
            orderSensitive?: boolean;
          }
        > = {
          system: {
            menu: "system/resource",
            proplist: ["version", "architecture-name"],
            keyFn: (x) => `ros:${x.version ?? "?"}`,
          },
          firmware: {
            menu: "system/routerboard",
            proplist: ["current-firmware", "upgrade-firmware"],
            keyFn: (x) => `fw:${x["current-firmware"] ?? "?"}/${x["upgrade-firmware"] ?? "?"}`,
          },
          firewall_filter: {
            menu: "ip/firewall/filter",
            proplist: ["chain", "action", "protocol", "dst-port", "src-address", "dst-address", "in-interface-list", "out-interface-list", "disabled", "comment"],
            keyFn: (x) => `${x.chain}|${x.action}|${x.protocol ?? ""}|${x["dst-port"] ?? ""}|${x.comment ?? ""}`,
            orderSensitive: true,
          },
          firewall_nat: {
            menu: "ip/firewall/nat",
            proplist: ["chain", "action", "out-interface-list", "dst-port", "to-addresses", "to-ports", "disabled", "comment"],
            keyFn: (x) => `${x.chain}|${x.action}|${x["dst-port"] ?? ""}|${x["to-addresses"] ?? ""}|${x.comment ?? ""}`,
            orderSensitive: true,
          },
          address_lists: {
            menu: "ip/firewall/address-list",
            proplist: ["list", "address", "disabled", "comment"],
            keyFn: (x) => `${x.list}:${x.address}`,
          },
          dns_static: {
            menu: "ip/dns/static",
            proplist: ["name", "address", "type", "disabled", "comment"],
            keyFn: (x) => `${x.name}->${x.address ?? ""}`,
          },
          ntp: {
            menu: "system/ntp/client",
            proplist: ["enabled", "mode", "servers"],
            keyFn: (x) => `ntp:${x.enabled}:${x.servers ?? ""}`,
          },
          users: {
            menu: "user",
            proplist: ["name", "group", "disabled"],
            keyFn: (x) => `${x.name}:${x.group}`,
          },
          scripts: {
            menu: "system/script",
            proplist: ["name", "policy", "source"],
            keyFn: (x) =>
              `${x.name} (${crypto
                .createHash("sha256")
                .update(String(x.source ?? ""), "utf8")
                .digest("hex")
                .slice(0, 10)})`,
          },
          scheduler: {
            menu: "system/scheduler",
            proplist: ["name", "interval", "on-event", "disabled"],
            keyFn: (x) => `${x.name}@${x.interval}`,
          },
          wireguard: {
            menu: "interface/wireguard",
            proplist: ["name", "listen-port", "mtu", "disabled"],
            keyFn: (x) => `${x.name}:${x["listen-port"]}`,
          },
        };

        const fetchRouterSections = async (routerId: string) => {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const data: Record<string, Record<string, unknown>[] | { unavailable: string }> = {};
          await Promise.all(
            args.sections.map(async (sec) => {
              const def = sectionDefs[sec];
              data[sec] = await querySafe(manager, routerId, def.menu, def.proplist, proto);
            })
          );
          return data;
        };

        await progress.report(0, targetProfiles.length + 1, `Reading baseline '${baseline.id}'...`);
        const baseData = await fetchRouterSections(baseline.id);
        let done = 1;
        await progress.report(done, targetProfiles.length + 1, `Comparing ${targetProfiles.length} target(s)...`);

        const syncScripts: Record<string, string> = {};

        const comparisons = await Promise.all(
          targetProfiles.map(async (target) => {
            const targetData = await fetchRouterSections(target.id);
            const sectionDiffs: Record<string, unknown> = {};
            let driftedSections = 0;

            for (const sec of args.sections) {
              const def = sectionDefs[sec];
              const diff = multisetDiff(
                baseData[sec],
                targetData[sec],
                def.keyFn,
                def.orderSensitive
              );
              sectionDiffs[sec] = diff;
              if (diff.in_sync === false) driftedSections++;
            }

            if (args.generate_sync_script && driftedSections > 0) {
              const lines: string[] = [
                `# Auto-generated idempotent sync plan: baseline '${baseline.id}' -> '${target.id}'`,
              ];

              // Address lists missing from target
              if (
                args.sections.includes("address_lists") &&
                Array.isArray(baseData.address_lists) &&
                Array.isArray(targetData.address_lists)
              ) {
                const targetKeys = new Set(
                  targetData.address_lists.map((x) => `${x.list}:${x.address}`)
                );
                for (const item of baseData.address_lists) {
                  if (String(item.disabled ?? "false") === "true") continue;
                  const k = `${item.list}:${item.address}`;
                  if (!targetKeys.has(k) && item.list && item.address) {
                    const listEsc = escapeRosString(String(item.list));
                    const addrEsc = escapeRosString(String(item.address));
                    const commentPart = item.comment
                      ? ` comment="${escapeRosString(String(item.comment))}"`
                      : "";
                    lines.push(
                      `:if ([:len [/ip/firewall/address-list/find where list="${listEsc}" and address="${addrEsc}"]] = 0) do={ /ip/firewall/address-list/add list="${listEsc}" address="${addrEsc}"${commentPart} }`
                    );
                  }
                }
              }

              // Static DNS missing from target
              if (
                args.sections.includes("dns_static") &&
                Array.isArray(baseData.dns_static) &&
                Array.isArray(targetData.dns_static)
              ) {
                const targetNames = new Set(
                  targetData.dns_static.map((x) => `${x.name}->${x.address ?? ""}`)
                );
                for (const item of baseData.dns_static) {
                  if (String(item.disabled ?? "false") === "true") continue;
                  if (item.name && item.address && !targetNames.has(`${item.name}->${item.address}`)) {
                    const nEsc = escapeRosString(String(item.name));
                    const aEsc = escapeRosString(String(item.address));
                    lines.push(
                      `:if ([:len [/ip/dns/static/find where name="${nEsc}" and address="${aEsc}"]] = 0) do={ /ip/dns/static/add name="${nEsc}" address="${aEsc}" }`
                    );
                  }
                }
              }

              // NTP client settings
              if (
                args.sections.includes("ntp") &&
                Array.isArray(baseData.ntp) &&
                baseData.ntp[0] &&
                (sectionDiffs.ntp as { in_sync?: boolean })?.in_sync === false
              ) {
                const bNtp = baseData.ntp[0];
                const enabled = String(bNtp.enabled ?? "false") === "true" ? "yes" : "no";
                const servers = bNtp.servers ? ` servers="${escapeRosString(String(bNtp.servers))}"` : "";
                lines.push(`/system/ntp/client/set enabled=${enabled}${servers}`);
              }

              // System scripts missing or modified
              if (
                args.sections.includes("scripts") &&
                Array.isArray(baseData.scripts) &&
                Array.isArray(targetData.scripts)
              ) {
                const targetByName = new Map(
                  targetData.scripts.map((s) => [String(s.name ?? ""), String(s.source ?? "")])
                );
                for (const s of baseData.scripts) {
                  const sName = String(s.name ?? "");
                  const sSource = String(s.source ?? "");
                  if (!sName) continue;
                  if (targetByName.get(sName) !== sSource) {
                    const nEsc = escapeRosString(sName);
                    const srcEsc = escapeRosString(sSource);
                    const polPart = s.policy ? ` policy=${String(s.policy)}` : "";
                    lines.push(
                      `:if ([:len [/system/script/find where name="${nEsc}"]] = 0) do={ /system/script/add name="${nEsc}"${polPart} source="${srcEsc}" } else={ /system/script/set [find where name="${nEsc}"]${polPart} source="${srcEsc}" }`
                    );
                  }
                }
              }

              if (lines.length > 1) {
                syncScripts[target.id] = lines.join("\n");
              }
            }

            done++;
            await progress.report(done, targetProfiles.length + 1, `Compared ${target.id}`);

            return {
              router: target.id,
              in_sync: driftedSections === 0,
              drifted_sections: driftedSections,
              sections: sectionDiffs,
            };
          })
        );

        const inSyncCount = comparisons.filter((c) => c.in_sync).length;
        return buildSingleResult({
          title: `Fleet Drift vs '${baseline.id}' (${inSyncCount}/${comparisons.length} in sync)`,
          router: "fleet",
          protocol: "gateway",
          data: {
            baseline_router: baseline.id,
            sections_checked: args.sections,
            targets_total: comparisons.length,
            targets_in_sync: inSyncCount,
            targets_drifted: comparisons.length - inSyncCount,
            comparisons,
            ...(args.generate_sync_script
              ? {
                  per_router_scripts: syncScripts,
                  next_step:
                    Object.keys(syncScripts).length > 0
                      ? "Pass 'per_router_scripts' to mikrotik_fleet_execute(dry_run=true) to validate before applying."
                      : "No auto-syncable drift detected in address_lists/dns_static/ntp/scripts.",
                }
              : {}),
          },
          responseFormat: args.response_format,
        });
      })
  );

  const FleetUpdatesSchema = z
    .object({
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Specific router IDs to inspect (omit for all configured routers)"),
      tag: z
        .string()
        .min(1)
        .optional()
        .describe("Inspect routers carrying this tag"),
      check_online: z
        .boolean()
        .default(false)
        .describe("Run /system/package/update/check-for-updates once on each router in parallel before reading status"),
      include_changelog: z
        .boolean()
        .default(false)
        .describe("Fetch official RouterOS changelog analysis (fixed vs not yet fixed on current firmware) per unique installed version"),
      include_upstream_preview: z
        .boolean()
        .default(true)
        .describe("When include_changelog=true and a router is on channel latest, also compare against testing/development for pending fixes"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_fleet_updates",
    {
      title: "Fleet RouterOS & RouterBOARD Firmware Update Matrix",
      description: `Inspect RouterOS package versions, update channels, available upgrades, and RouterBOARD BIOS firmware parity ('current-firmware' vs 'upgrade-firmware') across the entire fleet in parallel.

Highlights version skew across nodes (critical for VRRP HA conntrack sync) and pending firmware upgrades.`,
      inputSchema: FleetUpdatesSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        let targets = manager.registry.list();
        if (args.routers && args.routers.length > 0) {
          targets = Array.from(new Set(args.routers)).map((id) =>
            manager.registry.resolve(id)
          );
        } else if (args.tag) {
          targets = targets.filter((p) => p.tags.includes(args.tag!));
        }

        if (targets.length === 0) {
          throw new Error("No routers matched selection for update matrix.");
        }

        await progress.report(0, targets.length, "Collecting fleet version & firmware status...");
        let done = 0;

        const rows = await Promise.all(
          targets.map(async (profile) => {
            try {
              const proto = manager.resolveProtocol(profile, args.protocol);
              if (args.check_online) {
                try {
                  await manager.runCommand({
                    routerId: profile.id,
                    commandPath: "system/package/update/check-for-updates",
                    params: { once: "" },
                    protocol: proto,
                    timeoutMs: 25000,
                  });
                } catch {
                  // Continue even if router has no internet access
                }
              }

              const [res, rb, upd] = await Promise.all([
                querySafe(
                  manager,
                  profile.id,
                  "system/resource",
                  ["version", "board-name", "architecture-name", "uptime"],
                  proto
                ),
                querySafe(
                  manager,
                  profile.id,
                  "system/routerboard",
                  ["model", "current-firmware", "upgrade-firmware"],
                  proto
                ),
                querySafe(
                  manager,
                  profile.id,
                  "system/package/update",
                  ["channel", "installed-version", "latest-version", "status"],
                  proto
                ),
              ]);

              const r0 = Array.isArray(res) ? res[0] : undefined;
              const rb0 = Array.isArray(rb) ? rb[0] : undefined;
              const u0 = Array.isArray(upd) ? upd[0] : undefined;

              const installed = String(
                u0?.["installed-version"] ?? r0?.version ?? "unknown"
              );
              const latest = u0?.["latest-version"]
                ? String(u0["latest-version"])
                : undefined;
              const curFw = rb0?.["current-firmware"]
                ? String(rb0["current-firmware"])
                : undefined;
              const upgFw = rb0?.["upgrade-firmware"]
                ? String(rb0["upgrade-firmware"])
                : undefined;

              done++;
              await progress.report(done, targets.length, `Checked ${profile.id}`);

              return {
                router: profile.id,
                reachable: Boolean(r0),
                board: r0?.["board-name"] ?? rb0?.model,
                architecture: r0?.["architecture-name"],
                channel: u0?.channel,
                installed_version: installed,
                latest_version: latest,
                update_status: u0?.status,
                ros_upgrade_available: Boolean(
                  latest && latest !== installed
                ),
                current_firmware: curFw,
                upgrade_firmware: upgFw,
                firmware_upgrade_needed: Boolean(curFw && upgFw && curFw !== upgFw),
              };
            } catch (err) {
              done++;
              await progress.report(done, targets.length, `Failed ${profile.id}`);
              return {
                router: profile.id,
                reachable: false,
                error: err instanceof Error ? err.message : String(err),
              };
            }
          })
        );

        const versionMatrix: Record<string, string[]> = {};
        for (const r of rows) {
          if (r.reachable && "installed_version" in r && r.installed_version) {
            const v = String(r.installed_version);
            versionMatrix[v] = [...(versionMatrix[v] ?? []), r.router];
          }
        }
        const distinctVersions = Object.keys(versionMatrix);
        const fwPending = rows.filter(
          (r) => "firmware_upgrade_needed" in r && r.firmware_upgrade_needed
        ).length;
        const rosPending = rows.filter(
          (r) => "ros_upgrade_available" in r && r.ros_upgrade_available
        ).length;

        let changelogAnalyses: Record<string, unknown> | undefined;
        if (args.include_changelog) {
          changelogAnalyses = {};
          for (const row of rows) {
            if (!row.reachable || !("installed_version" in row) || !row.installed_version) {
              continue;
            }
            const report = await analyzeFirmwareChangelog({
              installedVersion: String(row.installed_version),
              channel: row.channel ? String(row.channel) : "stable",
              targetVersion: row.latest_version ? String(row.latest_version) : undefined,
              boardName: row.board ? String(row.board) : undefined,
              currentFirmware: row.current_firmware ? String(row.current_firmware) : undefined,
              upgradeFirmware: row.upgrade_firmware ? String(row.upgrade_firmware) : undefined,
              includeUpstreamPreview: args.include_upstream_preview,
              lookbackReleases: 4,
            });
            changelogAnalyses[row.router] = {
              installed_version: report.installed_version,
              compared_target_version: report.compared_target_version,
              fixed_cves: report.fixed_cves,
              pending_cves: report.pending_cves,
              summary: report.summary,
              warnings: report.warnings,
            };
          }
        }

        return buildSingleResult({
          title: `Fleet Updates Matrix (${distinctVersions.length <= 1 ? "Version Parity OK" : `${distinctVersions.length} Versions Skew`}, ${rosPending} ROS / ${fwPending} FW pending)`,
          router: "fleet",
          protocol: "gateway",
          data: {
            version_parity: distinctVersions.length <= 1,
            version_matrix: versionMatrix,
            ros_upgrades_available: rosPending,
            firmware_upgrades_needed: fwPending,
            routers: rows,
            ...(changelogAnalyses ? { changelog_summary_by_router: changelogAnalyses } : {}),
          },
          responseFormat: args.response_format,
        });
      })
  );

  const AnalyzeFirmwareChangelogSchema = z
    .object({
      ...RouterParamShape,
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("Optional router IDs to inspect"),
      all_routers: z
        .boolean()
        .default(false)
        .describe("Analyze changelogs for all configured routers"),
      installed_version: z
        .string()
        .optional()
        .describe("Optional manual installed RouterOS version override (e.g. '7.25.2') for offline/what-if checks"),
      target_version: z
        .string()
        .optional()
        .describe("Optional target version override (e.g. '7.26beta8' or '7.25.2')"),
      channel: z
        .enum(["long-term", "stable", "testing", "development"])
        .optional()
        .describe("Optional update channel override"),
      include_upstream_preview: z
        .boolean()
        .default(true)
        .describe("When router is already on latest in its channel, also inspect testing/development head to show upcoming fixes not yet backported (default: true)"),
      keywords: z
        .array(z.string().min(1).max(64))
        .max(20)
        .optional()
        .describe("Optional keywords/subsystems/CVE filters (e.g. ['rest', 'vrrp', 'bridge', 'rb5009', 'cve'])"),
      lookback_releases: z
        .number()
        .int()
        .min(1)
        .max(20)
        .default(5)
        .describe("How many recent releases at/below current firmware to include under 'fixed_in_current_firmware' (default 5)"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_analyze_firmware_changelog",
    {
      title: "Analyze Official RouterOS Firmware Changelogs (Fixed vs Pending)",
      description: `Compare each router's installed RouterOS version & RouterBOARD firmware against official MikroTik changelogs (upgrade.mikrotik.com / cdn.mikrotik.com).

Clearly separates:
  - 'fixed_in_current_firmware': bugs, stability fixes, and CVEs already fixed in <= installed_version
  - 'unfixed_on_current_firmware': known bugs and CVEs still unresolved on the current version (fixed only in newer channel/upstream releases)
  - 'routerboot_upgrade_needed': RouterBOARD BIOS parity check ('current-firmware' vs 'upgrade-firmware')`,
      inputSchema: AnalyzeFirmwareChangelogSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        if (args.installed_version && !args.all_routers && !args.routers?.length) {
          const report = await analyzeFirmwareChangelog({
            installedVersion: args.installed_version,
            channel: args.channel ?? "stable",
            targetVersion: args.target_version,
            includeUpstreamPreview: args.include_upstream_preview,
            keywords: args.keywords,
            lookbackReleases: args.lookback_releases,
          });
          return buildSingleResult({
            title: `RouterOS Changelog Analysis (${report.installed_version} -> ${report.compared_target_version})`,
            router: "manual",
            protocol: "gateway",
            data: report,
            responseFormat: args.response_format,
          });
        }

        const targetProfiles = args.all_routers
          ? manager.registry.list()
          : args.routers && args.routers.length > 0
            ? Array.from(new Set(args.routers)).map((id) => manager.registry.resolve(id))
            : [manager.registry.resolve(resolveRouterParam(args))];

        if (targetProfiles.length === 0) {
          throw new Error("No routers matched for firmware changelog analysis.");
        }

        const analyses = await Promise.all(
          targetProfiles.map(async (profile) => {
            try {
              const proto = manager.resolveProtocol(profile, args.protocol);
              const [res, rb, upd] = await Promise.all([
                querySafe(manager, profile.id, "system/resource", ["version", "board-name"], proto),
                querySafe(manager, profile.id, "system/routerboard", ["model", "current-firmware", "upgrade-firmware"], proto),
                querySafe(manager, profile.id, "system/package/update", ["channel", "installed-version", "latest-version"], proto),
              ]);
              const r0 = Array.isArray(res) ? res[0] : undefined;
              const rb0 = Array.isArray(rb) ? rb[0] : undefined;
              const u0 = Array.isArray(upd) ? upd[0] : undefined;

              const installed = String(
                args.installed_version ?? u0?.["installed-version"] ?? r0?.version ?? "unknown"
              );
              const channel = String(args.channel ?? u0?.channel ?? "stable");
              const target = args.target_version ?? (u0?.["latest-version"] ? String(u0["latest-version"]) : undefined);

              const report = await analyzeFirmwareChangelog({
                installedVersion: installed,
                channel,
                targetVersion: target,
                boardName: r0?.["board-name"] ? String(r0["board-name"]) : rb0?.model ? String(rb0.model) : undefined,
                currentFirmware: rb0?.["current-firmware"] ? String(rb0["current-firmware"]) : undefined,
                upgradeFirmware: rb0?.["upgrade-firmware"] ? String(rb0["upgrade-firmware"]) : undefined,
                includeUpstreamPreview: args.include_upstream_preview,
                keywords: args.keywords,
                lookbackReleases: args.lookback_releases,
              });
              return {
                router: profile.id,
                reachable: Boolean(r0),
                board: r0?.["board-name"] ?? rb0?.model,
                ...report,
              };
            } catch (err) {
              return {
                router: profile.id,
                reachable: false,
                error: err instanceof Error ? err.message : String(err),
              };
            }
          })
        );

        const isSingle = analyses.length === 1 && !args.all_routers && !args.routers?.length;
        return buildSingleResult({
          title: isSingle
            ? `RouterOS Changelog Analysis: ${analyses[0].router}`
            : `Fleet RouterOS Changelog Analysis (${analyses.length} router(s))`,
          router: isSingle ? String(analyses[0].router) : "fleet",
          protocol: "gateway",
          data: isSingle ? analyses[0] : { total: analyses.length, routers: analyses },
          responseFormat: args.response_format,
        });
      })
  );
}
