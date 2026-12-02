import type {
  FleetWatcher,
  IncidentCard,
  IncidentDirection,
  IncidentSeverity,
  IncidentSource,
} from "./fleet-watcher.js";
import type { RouterRegistry } from "../config/loader.js";
import type { IdsAutoRemediator } from "./ids-auto-remediator.js";

export interface NormalizedNsmAlert {
  source: Exclude<IncidentSource, "watcher">;
  router: string;
  sensorId: string;
  sid?: number;
  scenario?: string;
  flowId?: string;
  srcIp?: string;
  dstIp?: string;
  dstPort?: number;
  proto?: string;
  ja4?: string;
  direction?: IncidentDirection;
  severity: IncidentSeverity;
  title: string;
  details: string;
  suggestedAction?: boolean;
}

export interface IngestResultSummary {
  accepted: number;
  created: number;
  deduplicated: number;
  coalesced: number;
  autoBanQueued: number;
  incidentIds: string[];
}

export class IngestValidationError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = "IngestValidationError";
    this.statusCode = statusCode;
  }
}

export interface AlertIngestorOptions {
  dedupWindowMs?: number;
  dbFlushIntervalMs?: number;
  maxEventsPerRequest?: number;
  maxRequestsPerMinute?: number;
  autoRemediator?: IdsAutoRemediator;
}

function asRecord(val: unknown): Record<string, unknown> | undefined {
  return val && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : undefined;
}

function toOptionalInt(val: unknown): number | undefined {
  if (typeof val === "number" && Number.isInteger(val)) return val;
  if (typeof val === "string" && /^\d+$/.test(val.trim())) {
    return Number.parseInt(val.trim(), 10);
  }
  return undefined;
}

function toOptionalStr(val: unknown, maxLen = 512): string | undefined {
  if (typeof val !== "string" && typeof val !== "number" && typeof val !== "bigint") {
    return undefined;
  }
  const s = String(val).trim();
  return s ? s.slice(0, maxLen) : undefined;
}

function extractMetaValue(metaList: unknown, keys: string[]): string | undefined {
  if (!Array.isArray(metaList)) return undefined;
  for (const item of metaList) {
    const rec = asRecord(item);
    if (!rec) continue;
    const k = String(rec.key ?? "").trim();
    if (keys.includes(k)) {
      const v = toOptionalStr(rec.value);
      if (v) return v;
    }
  }
  return undefined;
}

function mapNumericSeverity(raw: unknown): IncidentSeverity {
  const num = toOptionalInt(raw);
  if (num !== undefined) {
    if (num <= 1) return "critical";
    if (num === 2) return "warning";
    return "info";
  }
  const s = String(raw ?? "").trim().toLowerCase();
  if (s === "critical" || s === "high" || s === "major") return "critical";
  if (s === "warning" || s === "medium") return "warning";
  return "info";
}

function resolveTargetRouter(
  explicitRouter: string | undefined,
  registry: RouterRegistry,
  sensorFallback: string
): string {
  if (explicitRouter?.trim()) return explicitRouter.trim();
  const def = registry.getDefaultRouterId();
  if (def) return def;
  const list = registry.list();
  if (list.length === 1) return list[0].id;
  return sensorFallback;
}

function isCrowdSecAlert(obj: Record<string, unknown>): boolean {
  return (
    typeof obj.scenario === "string" ||
    Array.isArray(obj.decisions) ||
    (asRecord(obj.source) !== undefined && typeof obj.message === "string")
  );
}

function normalizeCrowdSecItem(
  obj: Record<string, unknown>,
  registry: RouterRegistry,
  headerRouter?: string
): NormalizedNsmAlert {
  const scenario = toOptionalStr(obj.scenario, 160) ?? "crowdsec/alert";
  const srcRec = asRecord(obj.source);
  const events = Array.isArray(obj.events) ? obj.events : [];
  const firstEvt = events.length > 0 ? asRecord(events[0]) : undefined;
  const evtMeta = firstEvt?.meta;
  const rootMeta = obj.meta;

  const srcIp =
    toOptionalStr(srcRec?.ip ?? srcRec?.value, 128) ??
    extractMetaValue(evtMeta, ["source_ip", "src_ip"]) ??
    extractMetaValue(rootMeta, ["source_ip", "src_ip"]);
  const dstIp =
    extractMetaValue(evtMeta, ["dest_ip", "dst_ip"]) ??
    extractMetaValue(rootMeta, ["dest_ip", "dst_ip"]);
  const dstPort =
    toOptionalInt(
      extractMetaValue(evtMeta, ["dest_port", "dst_port"]) ??
        extractMetaValue(rootMeta, ["dest_port", "dst_port"])
    );
  const proto =
    extractMetaValue(evtMeta, ["proto", "protocol"]) ??
    extractMetaValue(rootMeta, ["proto", "protocol"]);
  const flowId =
    extractMetaValue(evtMeta, ["flow_id"]) ??
    extractMetaValue(rootMeta, ["flow_id"]);
  const sid = toOptionalInt(
    extractMetaValue(evtMeta, ["suricata_alert_signature_id", "sid"]) ??
      extractMetaValue(rootMeta, ["suricata_alert_signature_id", "sid"])
  );
  const suriSev =
    extractMetaValue(evtMeta, ["suricata_rule_severity"]) ??
    extractMetaValue(rootMeta, ["suricata_rule_severity"]);
  const ja4 =
    extractMetaValue(evtMeta, ["ja4", "tls_ja4"]) ??
    extractMetaValue(rootMeta, ["ja4", "tls_ja4"]);

  const sensorId =
    toOptionalStr(obj.machine_id ?? obj.sensor_id, 96) ??
    extractMetaValue(rootMeta, ["sensor_id", "machine_id"]) ??
    "crowdsec";

  const decisions = Array.isArray(obj.decisions) ? obj.decisions : [];
  const hasBanDecision = decisions.some((d) => {
    const rec = asRecord(d);
    return String(rec?.type ?? "").toLowerCase() === "ban";
  });

  let severity: IncidentSeverity = suriSev ? mapNumericSeverity(suriSev) : "warning";
  if (
    scenario.includes("major-severity") ||
    (hasBanDecision && scenario.includes("suricata"))
  ) {
    severity = "critical";
  } else if (hasBanDecision && severity === "info") {
    severity = "warning";
  }

  const router = resolveTargetRouter(
    toOptionalStr(obj.router, 64) ?? headerRouter,
    registry,
    sensorId
  );

  const decisionNote = decisions.length > 0
    ? ` | decisions=${decisions
        .map((d) => {
          const r = asRecord(d);
          return r ? `${r.type ?? "action"}:${r.value ?? srcIp ?? "?"}(${r.duration ?? "?"})` : "";
        })
        .filter(Boolean)
        .join(", ")}`
    : "";

  const message = toOptionalStr(obj.message, 500) ?? scenario;
  const cn = toOptionalStr(srcRec?.cn, 16);
  const asn = toOptionalStr(srcRec?.as_name, 96);
  const netCtx = [
    srcIp ? `src=${srcIp}${dstIp ? ` -> dst=${dstIp}` : ""}${dstPort ? `:${dstPort}` : ""}` : "",
    proto ? `proto=${proto}` : "",
    sid !== undefined ? `sid=${sid}` : "",
    flowId ? `flow=${flowId}` : "",
    ja4 ? `ja4=${ja4}` : "",
    cn || asn ? `geo=${[cn, asn].filter(Boolean).join("/")}` : "",
  ]
    .filter(Boolean)
    .join(" ");

  return {
    source: "crowdsec",
    router,
    sensorId,
    scenario,
    ...(sid !== undefined ? { sid } : {}),
    ...(flowId ? { flowId } : {}),
    ...(srcIp ? { srcIp } : {}),
    ...(dstIp ? { dstIp } : {}),
    ...(dstPort !== undefined ? { dstPort } : {}),
    ...(proto ? { proto: proto.toUpperCase() } : {}),
    ...(ja4 ? { ja4 } : {}),
    severity,
    title: `[CrowdSec] ${scenario}${srcIp ? ` (${srcIp})` : ""}`,
    details: `${message}${netCtx ? ` | ${netCtx}` : ""}${decisionNote}`.slice(0, 1200),
    suggestedAction: hasBanDecision || severity === "critical",
  };
}

function normalizeSuricataItem(
  obj: Record<string, unknown>,
  registry: RouterRegistry,
  headerRouter?: string
): NormalizedNsmAlert {
  const alertRec = asRecord(obj.alert);
  const tlsRec = asRecord(obj.tls);
  const httpRec = asRecord(obj.http);
  const dnsRec = asRecord(obj.dns);

  const sid = toOptionalInt(alertRec?.signature_id ?? obj.sid);
  const signature =
    toOptionalStr(alertRec?.signature ?? obj.signature ?? obj.title, 300) ??
    (sid !== undefined ? `Suricata SID ${sid}` : "Suricata Alert");
  const rawSeverity = alertRec?.severity ?? obj.severity;
  const severity = mapNumericSeverity(rawSeverity);

  const sensorId =
    toOptionalStr(obj.sensor_id ?? obj.sensorId ?? obj.host ?? obj.in_iface, 96) ??
    "suricata";
  const router = resolveTargetRouter(
    toOptionalStr(obj.router, 64) ?? headerRouter,
    registry,
    sensorId
  );

  const srcIp = toOptionalStr(obj.src_ip ?? obj.srcIp, 128);
  const dstIp = toOptionalStr(obj.dest_ip ?? obj.dst_ip ?? obj.dstIp, 128);
  const dstPort = toOptionalInt(obj.dest_port ?? obj.dst_port ?? obj.dstPort);
  const proto = toOptionalStr(obj.proto, 32)?.toUpperCase();
  const flowId = toOptionalStr(obj.flow_id ?? obj.flowId, 64);
  const ja4 = toOptionalStr(tlsRec?.ja4 ?? obj.ja4, 128);
  const category = toOptionalStr(alertRec?.category ?? obj.category, 120);
  const rawDir = String(obj.direction ?? "").trim().toLowerCase();
  const direction: IncidentDirection | undefined =
    rawDir === "inbound" || rawDir === "outbound" || rawDir === "lateral" || rawDir === "unknown"
      ? rawDir
      : undefined;

  const extra = [
    srcIp ? `src=${srcIp}${dstIp ? ` -> dst=${dstIp}` : ""}${dstPort ? `:${dstPort}` : ""}` : "",
    proto ? `proto=${proto}` : "",
    sid !== undefined ? `sid=${sid}` : "",
    flowId ? `flow=${flowId}` : "",
    ja4 ? `ja4=${ja4}` : "",
    httpRec?.hostname ? `http_host=${String(httpRec.hostname)}` : "",
    dnsRec?.rrname ? `dns=${String(dnsRec.rrname)}` : "",
  ]
    .filter(Boolean)
    .join(" ");

  return {
    source: "suricata",
    router,
    sensorId,
    ...(sid !== undefined ? { sid } : {}),
    ...(flowId ? { flowId } : {}),
    ...(srcIp ? { srcIp } : {}),
    ...(dstIp ? { dstIp } : {}),
    ...(dstPort !== undefined ? { dstPort } : {}),
    ...(proto ? { proto } : {}),
    ...(ja4 ? { ja4 } : {}),
    ...(direction ? { direction } : {}),
    severity,
    title: `[Suricata] ${signature}${srcIp ? ` (${srcIp})` : ""}`,
    details: `${category ? `[${category}] ` : ""}${extra || signature}`.slice(0, 1200),
    suggestedAction: severity === "critical",
  };
}

export function normalizeAlertPayload(
  payload: unknown,
  registry: RouterRegistry,
  opts?: { routerOverride?: string; maxEvents?: number }
): NormalizedNsmAlert[] {
  const maxEvents = opts?.maxEvents ?? 200;
  let items: unknown[];
  if (Array.isArray(payload)) {
    items = payload;
  } else {
    const rec = asRecord(payload);
    if (!rec) {
      throw new IngestValidationError("Alert payload must be a JSON object or non-empty array.");
    }
    if (Array.isArray(rec.alerts)) {
      items = rec.alerts;
    } else if (Array.isArray(rec.events)) {
      items = rec.events;
    } else {
      items = [rec];
    }
  }

  if (items.length === 0) {
    throw new IngestValidationError("Alert payload contains zero alert items.");
  }
  if (items.length > maxEvents) {
    throw new IngestValidationError(
      `Alert batch exceeds maximum of ${maxEvents} items per request (received ${items.length}).`,
      413
    );
  }

  const out: NormalizedNsmAlert[] = [];
  for (let i = 0; i < items.length; i++) {
    const rec = asRecord(items[i]);
    if (!rec) {
      throw new IngestValidationError(`Invalid alert item at index ${i}: expected JSON object.`);
    }
    out.push(
      isCrowdSecAlert(rec)
        ? normalizeCrowdSecItem(rec, registry, opts?.routerOverride)
        : normalizeSuricataItem(rec, registry, opts?.routerOverride)
    );
  }
  return out;
}

/**
 * Coordinates NSM alert normalization, request rate limiting, and burst deduplication
 * into `FleetWatcher` + `IncidentsDatabase` without blocking `gateway.db`.
 */
export class AlertIngestor {
  private readonly watcher: FleetWatcher;
  private readonly registry: RouterRegistry;
  private readonly dedupWindowMs: number;
  private readonly maxEventsPerRequest: number;
  private readonly maxRequestsPerMinute: number;
  private readonly autoRemediator?: IdsAutoRemediator;
  private readonly requestTimestamps: number[] = [];
  private readonly burstSeenAt = new Map<string, number>();
  private readonly flushTimer: NodeJS.Timeout | null;

  constructor(
    watcher: FleetWatcher,
    registry: RouterRegistry,
    opts?: AlertIngestorOptions
  ) {
    this.watcher = watcher;
    this.registry = registry;
    this.dedupWindowMs = Math.max(1000, opts?.dedupWindowMs ?? 60_000);
    this.maxEventsPerRequest = Math.max(1, opts?.maxEventsPerRequest ?? 200);
    this.maxRequestsPerMinute = Math.max(10, opts?.maxRequestsPerMinute ?? 3000);
    this.autoRemediator = opts?.autoRemediator;

    const flushMs = Math.max(250, opts?.dbFlushIntervalMs ?? 1500);
    this.flushTimer = setInterval(() => {
      this.watcher.flushPersistedIncidents();
      this.pruneBurstCache();
    }, flushMs);
    this.flushTimer.unref();
  }

  close(): void {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
    }
    this.watcher.flushPersistedIncidents();
  }

  private pruneBurstCache(now = Date.now()): void {
    for (const [k, ts] of this.burstSeenAt.entries()) {
      if (now - ts > this.dedupWindowMs) {
        this.burstSeenAt.delete(k);
      }
    }
  }

  private checkRateLimit(now = Date.now()): void {
    const cutoff = now - 60_000;
    while (this.requestTimestamps.length > 0 && this.requestTimestamps[0] < cutoff) {
      this.requestTimestamps.shift();
    }
    if (this.requestTimestamps.length >= this.maxRequestsPerMinute) {
      throw new IngestValidationError(
        `Ingest rate limit exceeded (max ${this.maxRequestsPerMinute} requests/minute).`,
        429
      );
    }
    this.requestTimestamps.push(now);
  }

  ingestPayload(
    payload: unknown,
    opts?: { routerOverride?: string }
  ): IngestResultSummary {
    const now = Date.now();
    this.checkRateLimit(now);

    const alerts = normalizeAlertPayload(payload, this.registry, {
      routerOverride: opts?.routerOverride,
      maxEvents: this.maxEventsPerRequest,
    });

    let created = 0;
    let deduplicated = 0;
    let coalesced = 0;
    let autoBanQueued = 0;
    const incidentIds = new Set<string>();

    for (const a of alerts) {
      const sigPart = a.sid !== undefined ? `sid:${a.sid}` : `sc:${a.scenario ?? "alert"}`;
      const dedupKey = `nsm:${a.router}:${a.sensorId}:${sigPart}:${a.srcIp ?? "none"}:${a.dstIp ?? "none"}`;
      const prevAt = this.burstSeenAt.get(dedupKey);
      const inBurstWindow = prevAt !== undefined && now - prevAt < this.dedupWindowMs;
      this.burstSeenAt.set(dedupKey, now);

      const { card, isNew }: { card: IncidentCard; isNew: boolean } =
        this.watcher.recordIncident({
          dedupKey,
          router: a.router,
          severity: a.severity,
          category: "security",
          title: a.title,
          details: a.details,
          source: a.source,
          sensorId: a.sensorId,
          sid: a.sid,
          flowId: a.flowId,
          srcIp: a.srcIp,
          dstIp: a.dstIp,
          dstPort: a.dstPort,
          proto: a.proto,
          ja4: a.ja4,
          direction: a.direction,
          remediationState: a.suggestedAction ? "suggested" : "none",
          deferPersist: inBurstWindow,
        });

      incidentIds.add(card.id);
      if (this.autoRemediator?.enqueue(a, card.id)) {
        autoBanQueued++;
      }
      if (isNew) {
        created++;
      } else {
        deduplicated++;
        if (inBurstWindow) coalesced++;
      }
    }

    if (this.burstSeenAt.size > 10_000) {
      this.pruneBurstCache(now);
    }

    return {
      accepted: alerts.length,
      created,
      deduplicated,
      coalesced,
      autoBanQueued,
      incidentIds: Array.from(incidentIds),
    };
  }
}
