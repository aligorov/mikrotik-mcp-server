import { RouterManager } from "../clients/router-manager.js";
import { parseIp } from "../server/ip-filter.js";
import { evaluateIdsGuardrails } from "../tools/ids-remediation-tools.js";
import { parseRouterOsDurationSec } from "./fleet-watcher.js";
import type { NormalizedNsmAlert } from "./alert-ingest.js";

export interface IdsAutoBanDefaults {
  enabled?: boolean;
  routerId?: string;
  timeout?: string;
  crowdSecOnly?: boolean;
  minSeverity?: "critical" | "warning";
}

export interface EffectiveIdsAutoBanConfig {
  enabled: boolean;
  routerId?: string;
  timeout: string;
  crowdSecOnly: boolean;
  minSeverity: "critical" | "warning";
}

export interface AutoBanAttempt {
  incidentId: string;
  routerId: string;
  targetIp: string;
  action: "banned" | "rejected" | "skipped" | "error";
  reason?: string;
  list?: string;
  connectionsKilled?: number;
}

const VALID_TIMEOUT_RE = /^\d+[smhdw]$/i;
const MAX_COOLDOWN_ENTRIES = 5000;

function extractEndpointHostIp(endpoint: unknown): string | undefined {
  if (typeof endpoint !== "string") return undefined;
  const trimmed = endpoint.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 1) {
      const inner = trimmed.slice(1, closeIdx);
      return parseIp(inner) ? inner : undefined;
    }
  }
  const slashIdx = trimmed.indexOf("/");
  const clean = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  if (parseIp(clean)) return clean;
  const lastColon = clean.lastIndexOf(":");
  if (lastColon > 0 && /^\d+$/.test(clean.slice(lastColon + 1))) {
    const host = clean.slice(0, lastColon);
    if (parseIp(host)) return host;
  }
  return undefined;
}

function normalizeListAddressHost(addr: unknown): string | undefined {
  if (typeof addr !== "string") return undefined;
  const trimmed = addr.trim();
  const slashIdx = trimmed.indexOf("/");
  const host = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  return parseIp(host) ? host : undefined;
}

function normalizeTimeout(raw: string | undefined): string {
  const candidate = raw?.trim();
  if (candidate && VALID_TIMEOUT_RE.test(candidate)) {
    const sec = parseRouterOsDurationSec(candidate);
    if (sec !== null && sec > 0) {
      return candidate;
    }
  }
  return "1h";
}

/**
 * Guarded, RAM-only auto-remediator for confirmed NSM/CrowdSec alerts.
 * Every auto-ban passes fail-closed `evaluateIdsGuardrails` before touching the router,
 * installs a TTL'd `Suricata_Drop` entry FIRST, and terminates active/FastTrack flows SECOND.
 */
export class IdsAutoRemediator {
  private readonly manager: RouterManager;
  private readonly defaults: IdsAutoBanDefaults;
  private readonly pending = new Set<Promise<AutoBanAttempt>>();
  private readonly cooldownUntil = new Map<string, number>();

  constructor(manager: RouterManager, defaults?: IdsAutoBanDefaults) {
    this.manager = manager;
    this.defaults = defaults ?? {};
  }

  resolveConfig(): EffectiveIdsAutoBanConfig {
    const dbSettings = this.manager.db?.getPersistedSettings();
    const enabled = Boolean(dbSettings?.idsAutoBanEnabled ?? this.defaults.enabled ?? false);
    const routerId =
      dbSettings?.idsAutoBanRouter?.trim() || this.defaults.routerId?.trim() || undefined;
    const timeout = normalizeTimeout(
      dbSettings?.idsAutoBanTimeout ?? this.defaults.timeout
    );
    const crowdSecOnly =
      dbSettings?.idsAutoBanCrowdSecOnly ?? this.defaults.crowdSecOnly ?? true;
    const minSeverity =
      dbSettings?.idsAutoBanMinSeverity ?? this.defaults.minSeverity ?? "critical";

    return {
      enabled,
      ...(routerId ? { routerId } : {}),
      timeout,
      crowdSecOnly,
      minSeverity,
    };
  }

  private pruneCooldowns(now = Date.now()): void {
    for (const [k, exp] of this.cooldownUntil.entries()) {
      if (exp <= now) {
        this.cooldownUntil.delete(k);
      }
    }
  }

  private computeCooldownMs(timeoutStr: string): number {
    const sec = parseRouterOsDurationSec(timeoutStr) ?? 3600;
    return Math.min(Math.max(sec * 500, 60_000), 15 * 60_000);
  }

  /**
   * Check eligibility synchronously and queue guarded remediation asynchronously
   * so alert ingestion webhooks can reply immediately without blocking on router I/O.
   */
  enqueue(alert: NormalizedNsmAlert, incidentId: string): boolean {
    const cfg = this.resolveConfig();
    if (!cfg.enabled) return false;
    if (this.manager.getEffectiveAccessMode() === "readonly") return false;

    const rawSrc = alert.srcIp?.trim();
    if (!rawSrc || !parseIp(rawSrc)) return false;

    if (cfg.crowdSecOnly) {
      if (alert.source !== "crowdsec" || !alert.suggestedAction) {
        return false;
      }
    }

    if (cfg.minSeverity === "critical" && alert.severity !== "critical") {
      return false;
    }
    if (
      cfg.minSeverity === "warning" &&
      alert.severity !== "critical" &&
      alert.severity !== "warning"
    ) {
      return false;
    }

    const targetRouterId = cfg.routerId ?? alert.router;
    if (!this.manager.registry.has(targetRouterId)) {
      return false;
    }

    const now = Date.now();
    const cooldownKey = `${targetRouterId}:${rawSrc}`;
    const blockedUntil = this.cooldownUntil.get(cooldownKey);
    if (blockedUntil !== undefined && blockedUntil > now) {
      return false;
    }

    if (this.cooldownUntil.size > MAX_COOLDOWN_ENTRIES) {
      this.pruneCooldowns(now);
    }
    this.cooldownUntil.set(cooldownKey, now + this.computeCooldownMs(cfg.timeout));

    const task = this.executeAutoBan(alert, incidentId, targetRouterId, rawSrc, cfg).finally(
      () => {
        this.pending.delete(task);
      }
    );
    this.pending.add(task);
    return true;
  }

  async flushPending(): Promise<AutoBanAttempt[]> {
    if (this.pending.size === 0) return [];
    const batch = Array.from(this.pending);
    return Promise.all(batch);
  }

  private async executeAutoBan(
    alert: NormalizedNsmAlert,
    incidentId: string,
    routerId: string,
    targetIp: string,
    cfg: EffectiveIdsAutoBanConfig
  ): Promise<AutoBanAttempt> {
    const startedAt = Date.now();
    try {
      return await this.manager.withRouterLock(routerId, async () => {
        if (this.manager.getEffectiveAccessMode() === "readonly") {
          return {
            incidentId,
            routerId,
            targetIp,
            action: "skipped",
            reason: "Gateway switched to readOnlyMode.",
          };
        }

        const profile = this.manager.registry.resolve(routerId);
        const proto = this.manager.resolveProtocol(profile, "auto");

        const evalRes = await evaluateIdsGuardrails(this.manager, {
          routerId,
          action: "ban_external",
          targetIp,
          protocol: proto,
          protoHint: alert.proto,
          flowEstablished: Boolean(alert.flowId),
          crowdsecVerified: alert.source === "crowdsec",
          allowStatelessUdp: false,
        });

        if (!evalRes.allowed) {
          const reason = evalRes.reasons.join("; ");
          if (this.manager.fleetWatcher.getIncident(incidentId)) {
            this.manager.fleetWatcher.updateIncidentRemediation(incidentId, {
              remediationState: "rejected",
            });
          }
          this.manager.auditLogger.record({
            ts: new Date().toISOString(),
            router: routerId,
            protocol: proto,
            tool: "ids_auto_remediate",
            action: "auto_ban:guardrail_rejected",
            target: targetIp,
            mutating: false,
            status: "error",
            durationMs: Date.now() - startedAt,
            args: {
              incidentId,
              alertSource: alert.source,
              sid: alert.sid,
              scenario: alert.scenario,
              reasons: evalRes.reasons,
            },
            error: reason,
          });
          return {
            incidentId,
            routerId,
            targetIp,
            action: "rejected",
            reason,
          };
        }

        const family = evalRes.family;
        const listName = "Suricata_Drop";
        const addrMenu = `${family}/firewall/address-list`;
        const connMenu = `${family}/firewall/connection`;
        const tag = alert.scenario ?? (alert.sid !== undefined ? `sid:${alert.sid}` : "alert");
        const comment = `[MCP-IDS] Auto-ban (${alert.source}/${tag}) inc=${incidentId}`;

        // 1. Check for existing address-list entry and upsert RAM-only rule FIRST
        const existingList = await this.manager.queryMenu({
          routerId,
          menuPath: addrMenu,
          proplist: [".id", "list", "address"],
          restQuery: [`list=${listName}`],
          apiQueries: [`?list=${listName}`],
          protocol: proto,
          timeoutMs: 60_000,
        });
        const existing = existingList.items.find(
          (row) => normalizeListAddressHost(row.address) === evalRes.targetIp
        );

        const upsertPayload: Record<string, unknown> = {
          list: listName,
          address: evalRes.targetIp,
          timeout: cfg.timeout,
          comment,
          disabled: "false",
        };

        if (existing?.[".id"]) {
          const idStr = String(existing[".id"]);
          if (proto === "rest") {
            const { client } = this.manager.getRestClient(routerId, { account: "write" });
            await client.patch(`${addrMenu}/${encodeURIComponent(idStr)}`, {
              timeout: cfg.timeout,
              comment,
              disabled: "false",
            });
          } else {
            await this.manager.runCommand({
              routerId,
              commandPath: `${addrMenu}/set`,
              params: {
                ".id": idStr,
                timeout: cfg.timeout,
                comment,
                disabled: "false",
              },
              protocol: "api",
            });
          }
        } else if (proto === "rest") {
          const { client } = this.manager.getRestClient(routerId, { account: "write" });
          await client.put(addrMenu, upsertPayload);
        } else {
          await this.manager.runCommand({
            routerId,
            commandPath: `${addrMenu}/add`,
            params: upsertPayload,
            protocol: "api",
          });
        }

        // 2. Kill active/FastTrack conntrack flows strictly AFTER rule installation
        let connectionsKilled = 0;
        const activeConns = await this.manager.queryMenu({
          routerId,
          menuPath: connMenu,
          proplist: [".id", "src-address", "dst-address"],
          protocol: proto,
        });
        const matchedConnIds: string[] = [];
        for (const conn of activeConns.items) {
          const cid = conn[".id"] ? String(conn[".id"]) : undefined;
          if (!cid) continue;
          const srcHost = extractEndpointHostIp(conn["src-address"]);
          const dstHost = extractEndpointHostIp(conn["dst-address"]);
          if (srcHost === evalRes.targetIp || dstHost === evalRes.targetIp) {
            matchedConnIds.push(cid);
          }
        }
        if (matchedConnIds.length > 0) {
          try {
            await this.manager.runCommand({
              routerId,
              commandPath: `${connMenu}/remove`,
              params: { numbers: matchedConnIds.join(",") },
              protocol: proto,
            });
            connectionsKilled = matchedConnIds.length;
          } catch {
            // Fallback individually in case one flow vanished before batch removal
            for (const cid of matchedConnIds) {
              try {
                await this.manager.runCommand({
                  routerId,
                  commandPath: `${connMenu}/remove`,
                  params: { numbers: cid },
                  protocol: proto,
                });
                connectionsKilled++;
              } catch {
                // Flow already expired cleanly
              }
            }
          }
        }

        const durationSec = parseRouterOsDurationSec(cfg.timeout) ?? 3600;
        const banExpiresAt = new Date(Date.now() + durationSec * 1000).toISOString();
        if (this.manager.fleetWatcher.getIncident(incidentId)) {
          this.manager.fleetWatcher.updateIncidentRemediation(incidentId, {
            remediationState: "quarantined",
            banList: listName,
            banExpiresAt,
          });
        }

        this.manager.auditLogger.record({
          ts: new Date().toISOString(),
          router: routerId,
          protocol: proto,
          tool: "ids_auto_remediate",
          action: `auto_ban:${listName}`,
          target: `${evalRes.targetIp} (${cfg.timeout})`,
          mutating: true,
          status: "ok",
          durationMs: Date.now() - startedAt,
          args: {
            incidentId,
            alertSource: alert.source,
            sid: alert.sid,
            scenario: alert.scenario,
            family,
            connectionsKilled,
          },
        });

        return {
          incidentId,
          routerId,
          targetIp: evalRes.targetIp,
          action: "banned",
          list: listName,
          connectionsKilled,
        };
      });
    } catch (err) {
      const errorText = err instanceof Error ? err.message : String(err);
      this.cooldownUntil.delete(`${routerId}:${targetIp}`);
      this.manager.auditLogger.record({
        ts: new Date().toISOString(),
        router: routerId,
        protocol: "gateway",
        tool: "ids_auto_remediate",
        action: "auto_ban:error",
        target: targetIp,
        mutating: true,
        status: "error",
        durationMs: Date.now() - startedAt,
        args: { incidentId, alertSource: alert.source },
        error: errorText,
      });
      return {
        incidentId,
        routerId,
        targetIp,
        action: "error",
        reason: errorText,
      };
    }
  }
}
