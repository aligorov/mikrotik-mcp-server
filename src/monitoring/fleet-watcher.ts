import crypto from "node:crypto";
import axios from "axios";
import type { RouterManager } from "../clients/router-manager.js";
import type { IncidentsDatabase } from "../storage/incidents-db.js";

export type IncidentSeverity = "critical" | "warning" | "info";
export type IncidentCategory =
  | "connectivity"
  | "vrrp"
  | "wireguard"
  | "bgp"
  | "storage"
  | "resources"
  | "security";
export type IncidentStatus = "open" | "acknowledged" | "resolved";
export type IncidentSource = "watcher" | "suricata" | "crowdsec";
export type RemediationState =
  | "none"
  | "suggested"
  | "quarantined"
  | "expired"
  | "resolved"
  | "rejected";
export type IncidentDirection = "inbound" | "outbound" | "lateral" | "unknown";

export interface IncidentCard {
  id: string;
  dedupKey: string;
  ts: string;
  lastSeen: string;
  resolvedAt?: string;
  router: string;
  severity: IncidentSeverity;
  category: IncidentCategory;
  source?: IncidentSource;
  sensorId?: string;
  sid?: number;
  flowId?: string;
  srcIp?: string;
  dstIp?: string;
  dstPort?: number;
  proto?: string;
  ja4?: string;
  direction?: IncidentDirection;
  remediationState?: RemediationState;
  banList?: string;
  banExpiresAt?: string;
  title: string;
  details: string;
  status: IncidentStatus;
  occurrences: number;
}

export interface FleetWatcherConfig {
  enabled: boolean;
  intervalSec: number;
  webhookUrl?: string;
  webhookSecret?: string;
  allowPrivateWebhooks?: boolean;
  cooldownMs?: number;
  incidentsDb?: IncidentsDatabase;
  maxIncidents?: number;
}

export type VrrpRole = "MASTER" | "BACKUP" | "FAILURE" | "INVALID" | "UNKNOWN";

export function classifyVrrpRole(row: Record<string, unknown>): VrrpRole {
  if (isTruthyRosBool(row.failure)) return "FAILURE";
  if (isTruthyRosBool(row.invalid)) return "INVALID";
  const isMaster = isTruthyRosBool(row.master);
  const isBackup = isTruthyRosBool(row.backup);
  if (isMaster && !isBackup) return "MASTER";
  if (isBackup && !isMaster) return "BACKUP";
  return "UNKNOWN";
}

interface RouterObservedState {
  reachable: boolean;
  vrrpRole: Map<string, VrrpRole>;
  bgpEstablished: Map<string, boolean>;
  wgRecent: Map<string, boolean>;
}

const MAX_INCIDENTS = 200;
const DEFAULT_COOLDOWN_MS = 15 * 60_000;

/**
 * Parse RouterOS duration strings like "2m15s", "1h5m", "3d2h", "45s", "never" into seconds.
 * Returns null if never or unparseable.
 */
export function parseRouterOsDurationSec(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  const text = String(raw).trim().toLowerCase();
  if (!text || text === "never" || text === "none") return null;
  let total = 0;
  let matched = false;
  const re = /(\d+)\s*(w|d|h|m|s|ms)/g;
  for (const m of text.matchAll(re)) {
    matched = true;
    const val = Number.parseInt(m[1], 10);
    switch (m[2]) {
      case "w":
        total += val * 7 * 86400;
        break;
      case "d":
        total += val * 86400;
        break;
      case "h":
        total += val * 3600;
        break;
      case "m":
        total += val * 60;
        break;
      case "s":
        total += val;
        break;
      case "ms":
        total += val / 1000;
        break;
    }
  }
  return matched ? total : null;
}

function isTruthyRosBool(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

function validateWebhookUrl(
  raw?: string,
  allowPrivateOverride?: boolean
): string | undefined {
  if (!raw || !raw.trim()) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid alert webhook URL: ${raw}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Alert webhook URL must use http:// or https://`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    host === "169.254.169.254" ||
    host === "metadata.google.internal" ||
    host === "fd00:ec2::254"
  ) {
    throw new Error(`Alert webhook URL cannot target cloud metadata endpoint '${host}'.`);
  }
  const allowPrivate =
    allowPrivateOverride ??
    (process.env.MCP_ALLOW_PRIVATE_WEBHOOKS?.trim().toLowerCase() === "true");
  if (
    !allowPrivate &&
    (host === "localhost" ||
      host === "0.0.0.0" ||
      host === "::" ||
      host === "::1" ||
      host.startsWith("127."))
  ) {
    throw new Error(
      `Alert webhook URL cannot target loopback/local address '${host}' unless MCP_ALLOW_PRIVATE_WEBHOOKS=true.`
    );
  }
  return parsed.toString();
}

export class FleetWatcher {
  private readonly manager: RouterManager;
  private running = false;
  private intervalSec: number;
  private webhookUrl?: string;
  private webhookSecret?: string;
  private readonly allowPrivateWebhooks?: boolean;
  private readonly cooldownMs: number;
  private readonly incidentsDb?: IncidentsDatabase;
  private readonly maxIncidents: number;
  private timer: NodeJS.Timeout | null = null;
  private sweepInFlight: Promise<SweepSummary> | null = null;

  private readonly incidents: IncidentCard[] = [];
  private readonly prevStates = new Map<string, RouterObservedState>();
  private readonly webhookSentAt = new Map<string, number>();
  private readonly dirtyIncidentIds = new Set<string>();

  private lastSweepAt?: string;
  private totalSweeps = 0;
  private lastWebhookError?: string;

  constructor(manager: RouterManager, config?: Partial<FleetWatcherConfig>) {
    this.manager = manager;
    this.intervalSec = Math.max(15, config?.intervalSec ?? 60);
    this.allowPrivateWebhooks = config?.allowPrivateWebhooks;
    this.incidentsDb = config?.incidentsDb;
    this.maxIncidents = Math.max(
      50,
      config?.maxIncidents ?? (this.incidentsDb ? 5000 : MAX_INCIDENTS)
    );
    const allowPriv =
      this.allowPrivateWebhooks ??
      manager.db?.getPersistedSettings()?.allowPrivateWebhooks;
    this.webhookUrl = config?.webhookUrl
      ? validateWebhookUrl(config.webhookUrl, allowPriv)
      : undefined;
    this.webhookSecret = config?.webhookSecret;
    this.cooldownMs = config?.cooldownMs ?? DEFAULT_COOLDOWN_MS;
    if (this.incidentsDb) {
      const persisted = this.incidentsDb.loadAll();
      this.incidents.push(...persisted.slice(0, this.maxIncidents));
    }
    if (config?.enabled) {
      this.start();
    }
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.timer = setInterval(() => {
      void this.runCheckNow().catch(() => {});
    }, this.intervalSec * 1000);
    this.timer.unref();
  }

  stop(): void {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.flushPersistedIncidents();
  }

  flushPersistedIncidents(): void {
    if (!this.incidentsDb || this.dirtyIncidentIds.size === 0) return;
    for (const id of this.dirtyIncidentIds) {
      const card = this.incidents.find((i) => i.id === id);
      if (card) {
        this.incidentsDb.upsert(card);
      }
    }
    this.dirtyIncidentIds.clear();
  }

  private persistCard(card: IncidentCard, defer = false): void {
    if (!this.incidentsDb) return;
    if (defer) {
      this.dirtyIncidentIds.add(card.id);
      return;
    }
    this.dirtyIncidentIds.delete(card.id);
    this.incidentsDb.upsert(card);
  }

  configure(opts: {
    enabled?: boolean;
    intervalSec?: number;
    webhookUrl?: string | null;
    webhookSecret?: string | null;
  }): void {
    if (opts.intervalSec !== undefined) {
      this.intervalSec = Math.max(15, Math.min(3600, Math.floor(opts.intervalSec)));
    }
    if (opts.webhookUrl !== undefined) {
      const allowPriv =
        this.allowPrivateWebhooks ??
        this.manager.db?.getPersistedSettings()?.allowPrivateWebhooks;
      this.webhookUrl =
        opts.webhookUrl === null || opts.webhookUrl === ""
          ? undefined
          : validateWebhookUrl(opts.webhookUrl, allowPriv);
    }
    if (opts.webhookSecret !== undefined) {
      this.webhookSecret =
        opts.webhookSecret === null || opts.webhookSecret === ""
          ? undefined
          : opts.webhookSecret;
    }
    if (opts.enabled === false) {
      this.stop();
    } else if (opts.enabled === true) {
      this.stop();
      this.start();
    } else if (this.running && opts.intervalSec !== undefined) {
      this.stop();
      this.start();
    }
  }

  getStatus(): Record<string, unknown> {
    const open = this.incidents.filter((i) => i.status === "open").length;
    const acknowledged = this.incidents.filter((i) => i.status === "acknowledged").length;
    const resolved = this.incidents.filter((i) => i.status === "resolved").length;
    return {
      running: this.running,
      interval_sec: this.intervalSec,
      webhook_configured: Boolean(this.webhookUrl),
      last_sweep_at: this.lastSweepAt ?? null,
      total_sweeps: this.totalSweeps,
      ...(this.lastWebhookError ? { last_webhook_error: this.lastWebhookError } : {}),
      incidents: {
        total: this.incidents.length,
        open,
        acknowledged,
        resolved,
      },
    };
  }

  listIncidents(filter?: {
    router?: string;
    severity?: IncidentSeverity;
    category?: IncidentCategory;
    source?: IncidentSource;
    status?: IncidentStatus | "all";
  }): IncidentCard[] {
    let list = [...this.incidents];
    if (filter?.router) {
      list = list.filter((i) => i.router === filter.router);
    }
    if (filter?.severity) {
      list = list.filter((i) => i.severity === filter.severity);
    }
    if (filter?.category) {
      list = list.filter((i) => i.category === filter.category);
    }
    if (filter?.source) {
      list = list.filter((i) => (i.source ?? "watcher") === filter.source);
    }
    if (filter?.status && filter.status !== "all") {
      list = list.filter((i) => i.status === filter.status);
    }
    return list.sort((a, b) => b.lastSeen.localeCompare(a.lastSeen));
  }

  getIncident(id: string): IncidentCard | undefined {
    return this.incidents.find((i) => i.id === id);
  }

  updateIncidentStatus(id: string, status: "acknowledged" | "resolved"): IncidentCard {
    const found = this.incidents.find((i) => i.id === id);
    if (!found) {
      throw new Error(`Incident '${id}' not found.`);
    }
    found.status = status;
    if (status === "resolved") {
      found.resolvedAt = new Date().toISOString();
      if (found.remediationState === "none" || found.remediationState === "suggested") {
        found.remediationState = "resolved";
      }
    }
    this.persistCard(found);
    return found;
  }

  updateIncidentRemediation(
    id: string,
    patch: {
      remediationState: RemediationState;
      banList?: string;
      banExpiresAt?: string;
      status?: IncidentStatus;
    }
  ): IncidentCard {
    const found = this.incidents.find((i) => i.id === id);
    if (!found) {
      throw new Error(`Incident '${id}' not found.`);
    }
    found.remediationState = patch.remediationState;
    if (patch.banList !== undefined) found.banList = patch.banList;
    if (patch.banExpiresAt !== undefined) found.banExpiresAt = patch.banExpiresAt;
    if (patch.status) {
      found.status = patch.status;
      if (patch.status === "resolved") {
        found.resolvedAt = new Date().toISOString();
      }
    }
    this.persistCard(found);
    return found;
  }

  clearIncidents(onlyResolved = false): number {
    const before = this.incidents.length;
    if (onlyResolved) {
      for (let i = this.incidents.length - 1; i >= 0; i--) {
        if (this.incidents[i].status === "resolved") {
          this.dirtyIncidentIds.delete(this.incidents[i].id);
          this.incidents.splice(i, 1);
        }
      }
    } else {
      this.incidents.length = 0;
      this.dirtyIncidentIds.clear();
    }
    this.incidentsDb?.deleteCleared(onlyResolved);
    return before - this.incidents.length;
  }

  recordIncident(input: {
    dedupKey: string;
    router: string;
    severity: IncidentSeverity;
    category: IncidentCategory;
    title: string;
    details: string;
    source?: IncidentSource;
    sensorId?: string;
    sid?: number;
    flowId?: string;
    srcIp?: string;
    dstIp?: string;
    dstPort?: number;
    proto?: string;
    ja4?: string;
    direction?: IncidentDirection;
    remediationState?: RemediationState;
    banList?: string;
    banExpiresAt?: string;
    deferPersist?: boolean;
  }): { card: IncidentCard; isNew: boolean } {
    const now = new Date().toISOString();
    const existing = this.incidents.find(
      (i) => i.dedupKey === input.dedupKey && i.status !== "resolved"
    );
    if (existing) {
      existing.lastSeen = now;
      existing.occurrences++;
      existing.details = input.details;
      existing.severity = input.severity;
      if (input.flowId) existing.flowId = input.flowId;
      if (input.ja4) existing.ja4 = input.ja4;
      if (input.banList) existing.banList = input.banList;
      if (input.banExpiresAt) existing.banExpiresAt = input.banExpiresAt;
      if (input.remediationState) existing.remediationState = input.remediationState;
      this.persistCard(existing, input.deferPersist);
      return { card: existing, isNew: false };
    }

    const card: IncidentCard = {
      id: `inc-${crypto.randomBytes(4).toString("hex")}`,
      dedupKey: input.dedupKey,
      ts: now,
      lastSeen: now,
      router: input.router,
      severity: input.severity,
      category: input.category,
      source: input.source ?? "watcher",
      remediationState: input.remediationState ?? "none",
      ...(input.sensorId ? { sensorId: input.sensorId } : {}),
      ...(input.sid !== undefined ? { sid: input.sid } : {}),
      ...(input.flowId ? { flowId: input.flowId } : {}),
      ...(input.srcIp ? { srcIp: input.srcIp } : {}),
      ...(input.dstIp ? { dstIp: input.dstIp } : {}),
      ...(input.dstPort !== undefined ? { dstPort: input.dstPort } : {}),
      ...(input.proto ? { proto: input.proto } : {}),
      ...(input.ja4 ? { ja4: input.ja4 } : {}),
      ...(input.direction ? { direction: input.direction } : {}),
      ...(input.banList ? { banList: input.banList } : {}),
      ...(input.banExpiresAt ? { banExpiresAt: input.banExpiresAt } : {}),
      title: input.title,
      details: input.details,
      status: "open",
      occurrences: 1,
    };
    this.incidents.unshift(card);
    if (this.incidents.length > this.maxIncidents) {
      this.incidents.length = this.maxIncidents;
    }
    this.persistCard(card, input.deferPersist);
    void this.dispatchWebhook(card);
    return { card, isNew: true };
  }

  autoResolve(dedupKey: string): boolean {
    const existing = this.incidents.find(
      (i) => i.dedupKey === dedupKey && i.status !== "resolved"
    );
    if (!existing) return false;
    existing.status = "resolved";
    existing.resolvedAt = new Date().toISOString();
    this.persistCard(existing);
    return true;
  }

  private async dispatchWebhook(card: IncidentCard): Promise<void> {
    if (!this.webhookUrl) return;
    const now = Date.now();
    const lastSent = this.webhookSentAt.get(card.dedupKey) ?? 0;
    if (now - lastSent < this.cooldownMs) return;
    this.webhookSentAt.set(card.dedupKey, now);

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.webhookSecret) {
      headers.Authorization = `Bearer ${this.webhookSecret}`;
    }

    try {
      await axios.post(
        this.webhookUrl,
        {
          event: "mikrotik_incident",
          incident_id: card.id,
          ts: card.ts,
          router: card.router,
          severity: card.severity,
          category: card.category,
          title: card.title,
          details: card.details,
        },
        { headers, timeout: 8000, maxRedirects: 0 }
      );
      this.lastWebhookError = undefined;
    } catch (err) {
      this.lastWebhookError = err instanceof Error ? err.message : String(err);
    }
  }

  async runCheckNow(targetRouterIds?: string[]): Promise<SweepSummary> {
    if (this.sweepInFlight && !targetRouterIds) {
      return this.sweepInFlight;
    }
    const task = this._executeSweep(targetRouterIds).finally(() => {
      if (!targetRouterIds) this.sweepInFlight = null;
    });
    if (!targetRouterIds) {
      this.sweepInFlight = task;
    }
    return task;
  }

  private async _executeSweep(targetRouterIds?: string[]): Promise<SweepSummary> {
    const profiles = targetRouterIds && targetRouterIds.length > 0
      ? targetRouterIds
          .filter((id) => this.manager.registry.has(id))
          .map((id) => this.manager.registry.resolve(id))
      : this.manager.registry.list();

    const newIncidents: IncidentCard[] = [];
    const resolvedKeys: string[] = [];

    const safeQuery = async (
      routerId: string,
      menuPath: string,
      proplist: string[],
      proto: "rest" | "api"
    ): Promise<Record<string, unknown>[] | null> => {
      try {
        const res = await this.manager.queryMenu({
          routerId,
          menuPath,
          proplist,
          protocol: proto,
        });
        return res.items;
      } catch {
        return null;
      }
    };

    await Promise.all(
      profiles.map(async (profile) => {
        const prev = this.prevStates.get(profile.id);
        let proto: "rest" | "api";
        try {
          proto = this.manager.resolveProtocol(profile, "auto");
        } catch {
          return;
        }

        const resource = await safeQuery(
          profile.id,
          "system/resource",
          [
            "cpu-load",
            "free-memory",
            "total-memory",
            "free-hdd-space",
            "total-hdd-space",
            "bad-blocks",
            "version",
          ],
          proto
        );

        const offlineKey = `${profile.id}:connectivity:offline`;
        if (!resource || resource.length === 0) {
          const { card, isNew } = this.recordIncident({
            dedupKey: offlineKey,
            router: profile.id,
            severity: "critical",
            category: "connectivity",
            title: `Router '${profile.id}' is unreachable`,
            details: `Failed to query /system/resource on ${profile.host} via ${proto}.`,
          });
          if (isNew) newIncidents.push(card);
          this.prevStates.set(profile.id, {
            reachable: false,
            vrrpRole: prev?.vrrpRole ?? new Map(),
            bgpEstablished: prev?.bgpEstablished ?? new Map(),
            wgRecent: prev?.wgRecent ?? new Map(),
          });
          return;
        }

        if (this.autoResolve(offlineKey)) {
          resolvedKeys.push(offlineKey);
        }

        const r0 = resource[0];
        const cpuLoad = Number(r0["cpu-load"] ?? 0);
        const cpuKey = `${profile.id}:resources:cpu_high`;
        if (Number.isFinite(cpuLoad) && cpuLoad >= 90) {
          const { card, isNew } = this.recordIncident({
            dedupKey: cpuKey,
            router: profile.id,
            severity: "warning",
            category: "resources",
            title: `High CPU load on '${profile.id}' (${cpuLoad}%)`,
            details: `CPU utilization is ${cpuLoad}%. Run mikrotik_diagnostics(tool='cpu_profile') to identify the culprit.`,
          });
          if (isNew) newIncidents.push(card);
        } else if (this.autoResolve(cpuKey)) {
          resolvedKeys.push(cpuKey);
        }

        const freeMem = Number(r0["free-memory"] ?? 0);
        const totalMem = Number(r0["total-memory"] ?? 0);
        const ramKey = `${profile.id}:resources:ram_low`;
        if (totalMem > 0 && freeMem / totalMem < 0.1) {
          const pct = ((freeMem / totalMem) * 100).toFixed(1);
          const { card, isNew } = this.recordIncident({
            dedupKey: ramKey,
            router: profile.id,
            severity: "warning",
            category: "resources",
            title: `Low free RAM on '${profile.id}' (${pct}%)`,
            details: `Only ${(freeMem / (1024 * 1024)).toFixed(1)} MiB free of ${(totalMem / (1024 * 1024)).toFixed(1)} MiB.`,
          });
          if (isNew) newIncidents.push(card);
        } else if (this.autoResolve(ramKey)) {
          resolvedKeys.push(ramKey);
        }

        const freeHdd = Number(r0["free-hdd-space"] ?? 0);
        const totalHdd = Number(r0["total-hdd-space"] ?? 0);
        const badBlocks = Number(r0["bad-blocks"] ?? 0);
        const hddKey = `${profile.id}:storage:hdd_low`;
        if (totalHdd > 0 && freeHdd / totalHdd < 0.15) {
          const pct = ((freeHdd / totalHdd) * 100).toFixed(1);
          const { card, isNew } = this.recordIncident({
            dedupKey: hddKey,
            router: profile.id,
            severity: freeHdd / totalHdd < 0.08 ? "critical" : "warning",
            category: "storage",
            title: `Low storage on '${profile.id}' (${pct}% free)`,
            details: `Free HDD ${(freeHdd / (1024 * 1024)).toFixed(1)} MiB / ${(totalHdd / (1024 * 1024)).toFixed(1)} MiB.`,
          });
          if (isNew) newIncidents.push(card);
        } else if (this.autoResolve(hddKey)) {
          resolvedKeys.push(hddKey);
        }

        if (badBlocks > 0) {
          const bbKey = `${profile.id}:storage:bad_blocks`;
          const { card, isNew } = this.recordIncident({
            dedupKey: bbKey,
            router: profile.id,
            severity: "critical",
            category: "storage",
            title: `NAND bad blocks detected on '${profile.id}' (${badBlocks}%)`,
            details: `RouterOS reports ${badBlocks}% bad blocks on flash storage.`,
          });
          if (isNew) newIncidents.push(card);
        }

        const [vrrp, bgp, wgPeers, logs] = await Promise.all([
          safeQuery(
            profile.id,
            "interface/vrrp",
            ["name", "running", "master", "backup", "failure", "invalid", "disabled", "vrid"],
            proto
          ),
          safeQuery(profile.id, "routing/bgp/session", ["name", "remote.address", "established"], proto),
          safeQuery(profile.id, "interface/wireguard/peers", ["name", "interface", "endpoint-address", "last-handshake", "disabled"], proto),
          safeQuery(profile.id, "log", ["time", "topics", "message"], proto),
        ]);

        // Preserve previous confirmed observations whenever a submenu/log poll returns null (poll error)
        const nextVrrp = new Map<string, VrrpRole>(vrrp === null ? prev?.vrrpRole : undefined);
        if (vrrp !== null) {
          for (const v of vrrp) {
            if (isTruthyRosBool(v.disabled)) continue;
            const name = String(v.name ?? v.vrid ?? "vrrp");
            const role = classifyVrrpRole(v);
            nextVrrp.set(name, role);

            const faultKey = `${profile.id}:vrrp:fault:${name}`;
            const unknownKey = `${profile.id}:vrrp:unknown:${name}`;
            const prevRole = prev?.vrrpRole.get(name);

            if (role === "FAILURE" || role === "INVALID") {
              const { card, isNew } = this.recordIncident({
                dedupKey: faultKey,
                router: profile.id,
                severity: role === "FAILURE" ? "critical" : "warning",
                category: "vrrp",
                title: `VRRP '${name}' in ${role} state on '${profile.id}'`,
                details: `VRRP interface '${name}' (VRID ${v.vrid ?? "?"}) reports failure=${String(v.failure ?? false)}, invalid=${String(v.invalid ?? false)}, running=${String(v.running ?? false)}.`,
              });
              if (isNew) newIncidents.push(card);
            } else if (role === "UNKNOWN") {
              const { card, isNew } = this.recordIncident({
                dedupKey: unknownKey,
                router: profile.id,
                severity: "warning",
                category: "vrrp",
                title: `VRRP '${name}' role UNKNOWN on '${profile.id}'`,
                details: `VRRP interface '${name}' (VRID ${v.vrid ?? "?"}) reported neither master nor backup flag (master=${String(v.master ?? "?")}, backup=${String(v.backup ?? "?")}, running=${String(v.running ?? "?")}).`,
              });
              if (isNew) newIncidents.push(card);
            } else {
              if (this.autoResolve(faultKey)) resolvedKeys.push(faultKey);
              if (this.autoResolve(unknownKey)) resolvedKeys.push(unknownKey);
              if (prevRole && prevRole !== role && (prevRole === "MASTER" || prevRole === "BACKUP")) {
                const { card, isNew } = this.recordIncident({
                  dedupKey: `${profile.id}:vrrp:transition:${name}`,
                  router: profile.id,
                  severity: "warning",
                  category: "vrrp",
                  title: `VRRP '${name}' failover on '${profile.id}' -> ${role}`,
                  details: `VRRP interface '${name}' (VRID ${v.vrid ?? "?"}) transitioned from ${prevRole} to ${role} (running=${String(v.running ?? "?")}).`,
                });
                if (isNew) newIncidents.push(card);
              }
            }
          }
        }

        const nextBgp = new Map<string, boolean>(bgp === null ? prev?.bgpEstablished : undefined);
        if (bgp !== null) {
          for (const s of bgp) {
            const name = String(s.name ?? s["remote.address"] ?? "bgp");
            const established = isTruthyRosBool(s.established);
            nextBgp.set(name, established);
            const bgpKey = `${profile.id}:bgp:down:${name}`;
            if (!established && (!prev || prev.bgpEstablished.get(name) !== false)) {
              const { card, isNew } = this.recordIncident({
                dedupKey: bgpKey,
                router: profile.id,
                severity: "critical",
                category: "bgp",
                title: `BGP session '${name}' down on '${profile.id}'`,
                details: `Remote ${s["remote.address"] ?? "unknown"} is not established.`,
              });
              if (isNew) newIncidents.push(card);
            } else if (established && this.autoResolve(bgpKey)) {
              resolvedKeys.push(bgpKey);
            }
          }
        }

        const nextWg = new Map<string, boolean>(wgPeers === null ? prev?.wgRecent : undefined);
        if (wgPeers !== null) {
          for (const peer of wgPeers) {
            if (isTruthyRosBool(peer.disabled)) continue;
            const peerName = String(
              peer.name ?? peer["endpoint-address"] ?? peer.interface ?? "peer"
            );
            const ageSec = parseRouterOsDurationSec(peer["last-handshake"]);
            const healthy = ageSec !== null && ageSec <= 600;
            nextWg.set(peerName, healthy);
            const wgKey = `${profile.id}:wireguard:stale:${peerName}`;
            if (prev && prev.wgRecent.get(peerName) === true && !healthy) {
              const { card, isNew } = this.recordIncident({
                dedupKey: wgKey,
                router: profile.id,
                severity: "warning",
                category: "wireguard",
                title: `WireGuard peer '${peerName}' handshake stale on '${profile.id}'`,
                details: `Interface ${peer.interface ?? "?"}: last-handshake='${peer["last-handshake"] ?? "never"}'.`,
              });
              if (isNew) newIncidents.push(card);
            } else if (healthy && this.autoResolve(wgKey)) {
              resolvedKeys.push(wgKey);
            }
          }
        }

        // Brute-force login failure spike in latest 150 log lines (never auto-resolve if log read failed!)
        if (logs !== null) {
          const recentLogs = logs.slice(-150);
          const loginFailures = recentLogs.filter((l) =>
            /login failure for user/i.test(String(l.message ?? ""))
          );
          const bfKey = `${profile.id}:security:bruteforce`;
          if (loginFailures.length >= 5) {
            const { card, isNew } = this.recordIncident({
              dedupKey: bfKey,
              router: profile.id,
              severity: "warning",
              category: "security",
              title: `Login failure spike on '${profile.id}' (${loginFailures.length} recent)`,
              details: `Latest: ${String(loginFailures[loginFailures.length - 1]?.message ?? "")}`,
            });
            if (isNew) newIncidents.push(card);
          } else if (this.autoResolve(bfKey)) {
            resolvedKeys.push(bfKey);
          }
        }

        this.prevStates.set(profile.id, {
          reachable: true,
          vrrpRole: nextVrrp,
          bgpEstablished: nextBgp,
          wgRecent: nextWg,
        });
      })
    );

    this.lastSweepAt = new Date().toISOString();
    this.totalSweeps++;

    return {
      sweptAt: this.lastSweepAt,
      routersChecked: profiles.length,
      newIncidents,
      autoResolvedCount: resolvedKeys.length,
      openIncidentsCount: this.incidents.filter((i) => i.status === "open").length,
    };
  }
}

export interface SweepSummary {
  sweptAt: string;
  routersChecked: number;
  newIncidents: IncidentCard[];
  autoResolvedCount: number;
  openIncidentsCount: number;
}
