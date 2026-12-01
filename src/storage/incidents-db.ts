import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  IncidentCard,
  IncidentCategory,
  IncidentSeverity,
  IncidentSource,
  IncidentStatus,
  RemediationState,
} from "../monitoring/fleet-watcher.js";

export interface IncidentsDatabaseOptions {
  maxIncidents?: number;
}

interface IncidentRow {
  id: string;
  dedup_key: string;
  ts: string;
  last_seen: string;
  resolved_at: string | null;
  router: string;
  severity: string;
  category: string;
  source: string;
  sensor_id: string | null;
  sid: number | null;
  flow_id: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  ja4: string | null;
  direction: string | null;
  remediation_state: string;
  ban_list: string | null;
  ban_expires_at: string | null;
  title: string;
  details: string;
  status: string;
  occurrences: number;
}

function rowToIncidentCard(row: IncidentRow): IncidentCard {
  const card: IncidentCard = {
    id: row.id,
    dedupKey: row.dedup_key,
    ts: row.ts,
    lastSeen: row.last_seen,
    router: row.router,
    severity: row.severity as IncidentSeverity,
    category: row.category as IncidentCategory,
    title: row.title,
    details: row.details,
    status: row.status as IncidentStatus,
    occurrences: row.occurrences,
    source: (row.source as IncidentSource) || "watcher",
    remediationState: (row.remediation_state as RemediationState) || "none",
  };
  if (row.resolved_at) card.resolvedAt = row.resolved_at;
  if (row.sensor_id) card.sensorId = row.sensor_id;
  if (row.sid !== null) card.sid = row.sid;
  if (row.flow_id) card.flowId = row.flow_id;
  if (row.src_ip) card.srcIp = row.src_ip;
  if (row.dst_ip) card.dstIp = row.dst_ip;
  if (row.dst_port !== null) card.dstPort = row.dst_port;
  if (row.proto) card.proto = row.proto;
  if (row.ja4) card.ja4 = row.ja4;
  if (
    row.direction === "inbound" ||
    row.direction === "outbound" ||
    row.direction === "lateral" ||
    row.direction === "unknown"
  ) {
    card.direction = row.direction;
  }
  if (row.ban_list) card.banList = row.ban_list;
  if (row.ban_expires_at) card.banExpiresAt = row.ban_expires_at;
  return card;
}

/**
 * Resolve isolated incidents DB path next to `gateway.db`, never sharing files
 * or write transactions with credentials/settings in `gateway.db`.
 */
export function resolveIncidentsDbPath(gatewayDbPath?: string, explicitPath?: string): string {
  if (explicitPath?.trim()) return explicitPath.trim();
  if (!gatewayDbPath || gatewayDbPath === ":memory:") return ":memory:";
  return path.join(path.dirname(path.resolve(gatewayDbPath)), "incidents.db");
}

/**
 * Persistent SQLite store for FleetWatcher and Suricata/CrowdSec NSM incidents.
 * Kept strictly isolated from `gateway.db` so alert bursts never contend with
 * router profiles, settings, or Bearer token lookups.
 */
export class IncidentsDatabase {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly maxIncidents: number;
  private closed = false;

  constructor(dbPath: string, opts?: IncidentsDatabaseOptions) {
    this.dbPath = dbPath;
    this.maxIncidents = Math.max(1, Math.min(100_000, opts?.maxIncidents ?? 5000));
    if (dbPath !== ":memory:") {
      const resolved = path.resolve(dbPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
      this.db = new DatabaseSync(resolved);
      this.hardenDbFiles(resolved);
    } else {
      this.db = new DatabaseSync(":memory:");
    }

    this.db.exec("PRAGMA busy_timeout = 15000;");
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.hardenDbFiles(path.resolve(dbPath));
    }
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.initSchema();
  }

  private hardenDbFiles(resolvedDbPath: string): void {
    for (const candidate of [
      resolvedDbPath,
      `${resolvedDbPath}-wal`,
      `${resolvedDbPath}-shm`,
    ]) {
      try {
        if (fs.existsSync(candidate)) {
          fs.chmodSync(candidate, 0o600);
        }
      } catch {
        // Ignore chmod errors on restricted mounts
      }
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        dedup_key TEXT NOT NULL,
        ts TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        resolved_at TEXT,
        router TEXT NOT NULL,
        severity TEXT NOT NULL,
        category TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'watcher',
        sensor_id TEXT,
        sid INTEGER,
        flow_id TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        dst_port INTEGER,
        proto TEXT,
        ja4 TEXT,
        direction TEXT,
        remediation_state TEXT NOT NULL DEFAULT 'none',
        ban_list TEXT,
        ban_expires_at TEXT,
        title TEXT NOT NULL,
        details TEXT NOT NULL,
        status TEXT NOT NULL,
        occurrences INTEGER NOT NULL DEFAULT 1
      );

      CREATE INDEX IF NOT EXISTS idx_incidents_status_last_seen
        ON incidents (status, last_seen DESC);
      CREATE INDEX IF NOT EXISTS idx_incidents_dedup_status
        ON incidents (dedup_key, status);
      CREATE INDEX IF NOT EXISTS idx_incidents_src_ip
        ON incidents (src_ip);
    `);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.dbPath !== ":memory:") {
      try {
        this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
      } catch {
        // Best-effort WAL checkpoint on shutdown
      }
    }
    this.db.close();
  }

  loadAll(): IncidentCard[] {
    const rows = this.db
      .prepare("SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?")
      .all(this.maxIncidents) as unknown as IncidentRow[];
    return rows.map(rowToIncidentCard);
  }

  upsert(card: IncidentCard): void {
    this.db
      .prepare(
        `INSERT INTO incidents (
          id, dedup_key, ts, last_seen, resolved_at, router, severity, category,
          source, sensor_id, sid, flow_id, src_ip, dst_ip, dst_port, proto, ja4,
          direction, remediation_state, ban_list, ban_expires_at, title, details,
          status, occurrences
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          last_seen = excluded.last_seen,
          resolved_at = excluded.resolved_at,
          severity = excluded.severity,
          remediation_state = excluded.remediation_state,
          ban_list = excluded.ban_list,
          ban_expires_at = excluded.ban_expires_at,
          title = excluded.title,
          details = excluded.details,
          status = excluded.status,
          occurrences = excluded.occurrences`
      )
      .run(
        card.id,
        card.dedupKey,
        card.ts,
        card.lastSeen,
        card.resolvedAt ?? null,
        card.router,
        card.severity,
        card.category,
        card.source ?? "watcher",
        card.sensorId ?? null,
        card.sid ?? null,
        card.flowId ?? null,
        card.srcIp ?? null,
        card.dstIp ?? null,
        card.dstPort ?? null,
        card.proto ?? null,
        card.ja4 ?? null,
        card.direction ?? null,
        card.remediationState ?? "none",
        card.banList ?? null,
        card.banExpiresAt ?? null,
        card.title,
        card.details,
        card.status,
        card.occurrences
      );
    this.enforceRetention();
  }

  private enforceRetention(): void {
    const countRow = this.db.prepare("SELECT COUNT(*) AS cnt FROM incidents").get() as
      | { cnt?: number }
      | undefined;
    const total = Number(countRow?.cnt ?? 0);
    if (total <= this.maxIncidents) return;
    const excess = total - this.maxIncidents;
    this.db
      .prepare(
        `DELETE FROM incidents WHERE id IN (
          SELECT id FROM incidents
          ORDER BY CASE WHEN status = 'resolved' THEN 0 ELSE 1 END ASC, last_seen ASC
          LIMIT ?
        )`
      )
      .run(excess);
  }

  deleteCleared(onlyResolved: boolean): number {
    const res = onlyResolved
      ? this.db.prepare("DELETE FROM incidents WHERE status = 'resolved'").run()
      : this.db.prepare("DELETE FROM incidents").run();
    return Number(res.changes ?? 0);
  }
}
