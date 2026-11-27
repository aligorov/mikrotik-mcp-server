import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  GatewayRuntimeConfig,
  RouterProfile,
  RouterProfileSchema,
} from "../config/schema.js";

export interface PersistedGatewaySettings {
  readOnlyMode: boolean;
  denyPowerActions: boolean;
  allowInsecureNoAuth: boolean;
  allowedHosts: string[];
  allowedOrigins: string[];
  allowedClientIps: string[];
  dashboardAllowedIps: string[];
  trustedProxies: string[];
  watchEnabled: boolean;
  watchIntervalSec: number;
  alertWebhookUrl?: string;
  alertWebhookSecret?: string;
  dashboardEnabled: boolean;
  routerAuditLog: boolean;
  routerLogMarkers: boolean;
}

export interface AccessPolicySummary {
  id: string;
  label: string;
  role: "admin" | "readonly";
  denyPowerActions: boolean;
  enabled: boolean;
  tokenHashPrefix: string;
  createdAt: string;
  updatedAt: string;
}

export interface VerifiedAccessPolicy {
  id: string;
  label: string;
  role: "admin" | "readonly";
  denyPowerActions: boolean;
}

export function sha256Hex(raw: string): string {
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

function runtimeToPersistedSettings(runtime: GatewayRuntimeConfig): PersistedGatewaySettings {
  return {
    readOnlyMode: Boolean(runtime.readOnlyMode),
    denyPowerActions: Boolean(runtime.denyPowerActions),
    allowInsecureNoAuth: Boolean(runtime.allowInsecureNoAuth),
    allowedHosts: [...(runtime.allowedHosts ?? [])],
    allowedOrigins: [...(runtime.allowedOrigins ?? [])],
    allowedClientIps: [...(runtime.allowedClientIps ?? [])],
    dashboardAllowedIps: [...(runtime.dashboardAllowedIps ?? [])],
    trustedProxies: [...(runtime.trustedProxies ?? [])],
    watchEnabled: Boolean(runtime.watchEnabled),
    watchIntervalSec: Math.max(15, runtime.watchIntervalSec ?? 60),
    ...(runtime.alertWebhookUrl ? { alertWebhookUrl: runtime.alertWebhookUrl } : {}),
    ...(runtime.alertWebhookSecret ? { alertWebhookSecret: runtime.alertWebhookSecret } : {}),
    dashboardEnabled: runtime.dashboardEnabled !== false,
    routerAuditLog: Boolean(runtime.routerAuditLog),
    routerLogMarkers: Boolean(runtime.routerLogMarkers),
  };
}

/**
 * Single SQLite source of truth for gateway settings, access policies (SHA-256 Bearer tokens),
 * and router profiles (via Node built-in `node:sqlite`, zero native C++ addons).
 */
export class GatewayDatabase {
  readonly dbPath: string;
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      const resolved = path.resolve(dbPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
      this.db = new DatabaseSync(resolved);
      try {
        fs.chmodSync(resolved, 0o600);
      } catch {
        // Ignore chmod restrictions on platforms/filesystems that reject it
      }
    } else {
      this.db = new DatabaseSync(":memory:");
    }

    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
      try {
        fs.chmodSync(path.resolve(dbPath), 0o600);
      } catch {
        // Best-effort permission hardening
      }
    }
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS gateway_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS router_profiles (
        id TEXT PRIMARY KEY,
        profile_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS access_policies (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        token_hash TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'readonly')),
        deny_power_actions INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    this.setSchemaMetaIfMissing("schema_version", "1");
  }

  close(): void {
    this.db.close();
  }

  getSchemaMeta(key: string): string | undefined {
    const row = this.db
      .prepare("SELECT value FROM schema_meta WHERE key = ?")
      .get(key) as { value?: string } | undefined;
    return row?.value;
  }

  private setSchemaMetaIfMissing(key: string, value: string): void {
    this.db
      .prepare("INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?, ?)")
      .run(key, value);
  }

  private setSchemaMeta(key: string, value: string): void {
    this.db
      .prepare(
        "INSERT INTO schema_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      )
      .run(key, value);
  }

  isBootstrapped(): boolean {
    return Boolean(this.getSchemaMeta("bootstrap_completed"));
  }

  getDefaultRouterId(): string | undefined {
    const row = this.db
      .prepare("SELECT value_json FROM gateway_settings WHERE key = 'default_router'")
      .get() as { value_json?: string } | undefined;
    if (!row?.value_json) return undefined;
    try {
      const parsed = JSON.parse(row.value_json) as string | null;
      return typeof parsed === "string" && parsed.trim() ? parsed : undefined;
    } catch {
      return undefined;
    }
  }

  setDefaultRouterId(routerId?: string): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('default_router', ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at"
      )
      .run(JSON.stringify(routerId ?? null), now);
  }

  getPersistedSettings(): PersistedGatewaySettings | undefined {
    const row = this.db
      .prepare("SELECT value_json FROM gateway_settings WHERE key = 'runtime_settings'")
      .get() as { value_json?: string } | undefined;
    if (!row?.value_json) return undefined;
    try {
      return JSON.parse(row.value_json) as PersistedGatewaySettings;
    } catch {
      return undefined;
    }
  }

  savePersistedSettings(settings: PersistedGatewaySettings): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO gateway_settings (key, value_json, updated_at) VALUES ('runtime_settings', ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at"
      )
      .run(JSON.stringify(settings), now);
  }

  updatePersistedSettings(
    patch: Partial<PersistedGatewaySettings>
  ): PersistedGatewaySettings {
    const current =
      this.getPersistedSettings() ??
      runtimeToPersistedSettings({
        transport: "stdio",
        httpHost: "127.0.0.1",
        httpPort: 3000,
        httpPath: "/mcp",
        bearerTokens: [],
        allowInsecureNoAuth: false,
        allowedHosts: [],
        allowedOrigins: [],
      });
    const merged: PersistedGatewaySettings = {
      ...current,
      ...patch,
      watchIntervalSec: Math.max(15, patch.watchIntervalSec ?? current.watchIntervalSec ?? 60),
    };
    this.savePersistedSettings(merged);
    return merged;
  }

  listRouterProfiles(): RouterProfile[] {
    const rows = this.db
      .prepare("SELECT profile_json FROM router_profiles ORDER BY id ASC")
      .all() as Array<{ profile_json: string }>;
    return rows.map((r) => RouterProfileSchema.parse(JSON.parse(r.profile_json)));
  }

  upsertRouterProfile(profile: RouterProfile): void {
    const validated = RouterProfileSchema.parse(profile);
    const now = new Date().toISOString();
    this.db
      .prepare(
        "INSERT INTO router_profiles (id, profile_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET profile_json = excluded.profile_json, updated_at = excluded.updated_at"
      )
      .run(validated.id, JSON.stringify(validated), now);
  }

  deleteRouterProfile(routerId: string): boolean {
    const res = this.db
      .prepare("DELETE FROM router_profiles WHERE id = ?")
      .run(routerId);
    if (this.getDefaultRouterId() === routerId) {
      const remaining = this.listRouterProfiles();
      this.setDefaultRouterId(remaining.length === 1 ? remaining[0].id : undefined);
    }
    return Number(res.changes ?? 0) > 0;
  }

  listAccessPolicies(): AccessPolicySummary[] {
    const rows = this.db
      .prepare(
        "SELECT id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at FROM access_policies ORDER BY created_at ASC, id ASC"
      )
      .all() as Array<{
      id: string;
      label: string;
      token_hash: string;
      role: "admin" | "readonly";
      deny_power_actions: number;
      enabled: number;
      created_at: string;
      updated_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      label: r.label,
      role: r.role,
      denyPowerActions: r.deny_power_actions === 1,
      enabled: r.enabled === 1,
      tokenHashPrefix: `${r.token_hash.slice(0, 10)}...`,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    }));
  }

  upsertAccessPolicy(opts: {
    id: string;
    label?: string;
    role: "admin" | "readonly";
    token?: string;
    denyPowerActions?: boolean;
    enabled?: boolean;
  }): { policy: AccessPolicySummary; generatedToken?: string } {
    const now = new Date().toISOString();
    const existing = this.db
      .prepare("SELECT id, label, token_hash, created_at FROM access_policies WHERE id = ?")
      .get(opts.id) as
      | { id: string; label: string; token_hash: string; created_at: string }
      | undefined;

    let generatedToken: string | undefined;
    let rawToken = opts.token?.trim();
    if (!existing && !rawToken) {
      rawToken = crypto.randomBytes(24).toString("hex");
      generatedToken = rawToken;
    }

    const tokenHash = rawToken ? sha256Hex(rawToken) : existing!.token_hash;
    const label = opts.label?.trim() || existing?.label || opts.id;
    const denyPower = opts.denyPowerActions ? 1 : 0;
    const enabled = opts.enabled === false ? 0 : 1;
    const createdAt = existing?.created_at ?? now;

    this.db
      .prepare(
        `INSERT INTO access_policies (id, label, token_hash, role, deny_power_actions, enabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           label = excluded.label,
           token_hash = excluded.token_hash,
           role = excluded.role,
           deny_power_actions = excluded.deny_power_actions,
           enabled = excluded.enabled,
           updated_at = excluded.updated_at`
      )
      .run(opts.id, label, tokenHash, opts.role, denyPower, enabled, createdAt, now);

    return {
      policy: {
        id: opts.id,
        label,
        role: opts.role,
        denyPowerActions: denyPower === 1,
        enabled: enabled === 1,
        tokenHashPrefix: `${tokenHash.slice(0, 10)}...`,
        createdAt,
        updatedAt: now,
      },
      ...(generatedToken ? { generatedToken } : {}),
    };
  }

  setAccessPolicyEnabled(id: string, enabled: boolean): boolean {
    const res = this.db
      .prepare("UPDATE access_policies SET enabled = ?, updated_at = ? WHERE id = ?")
      .run(enabled ? 1 : 0, new Date().toISOString(), id);
    return Number(res.changes ?? 0) > 0;
  }

  deleteAccessPolicy(id: string): boolean {
    const res = this.db
      .prepare("DELETE FROM access_policies WHERE id = ?")
      .run(id);
    return Number(res.changes ?? 0) > 0;
  }

  hasAnyAccessPolicy(): boolean {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM access_policies WHERE enabled = 1")
      .get() as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0) > 0;
  }

  verifyBearerToken(candidateToken: string): VerifiedAccessPolicy | null {
    const candidateDigest = crypto
      .createHash("sha256")
      .update(candidateToken, "utf8")
      .digest();

    const rows = this.db
      .prepare(
        "SELECT id, label, token_hash, role, deny_power_actions FROM access_policies WHERE enabled = 1"
      )
      .all() as Array<{
      id: string;
      label: string;
      token_hash: string;
      role: "admin" | "readonly";
      deny_power_actions: number;
    }>;

    let matched: VerifiedAccessPolicy | null = null;
    for (const row of rows) {
      const digest = Buffer.from(row.token_hash, "hex");
      if (
        digest.length === candidateDigest.length &&
        crypto.timingSafeEqual(candidateDigest, digest) &&
        matched === null
      ) {
        matched = {
          id: row.id,
          label: row.label,
          role: row.role,
          denyPowerActions: row.deny_power_actions === 1,
        };
      }
    }
    return matched;
  }

  /**
   * Perform one-time bootstrap migration from ENV/YAML/runtime config if the DB has not
   * yet been initialized; on all subsequent restarts, load router profiles, default router,
   * and gateway security/monitoring settings SOLELY from SQLite.
   */
  bootstrapAndLoad(opts: {
    runtime: GatewayRuntimeConfig;
    loadEnvAndFileRegistry: () => {
      profiles: RouterProfile[];
      defaultRouter?: string;
    };
  }): {
    runtime: GatewayRuntimeConfig;
    profiles: RouterProfile[];
    defaultRouter?: string;
    bootstrappedNow: boolean;
  } {
    if (!this.isBootstrapped()) {
      const seeded = opts.loadEnvAndFileRegistry();
      const now = new Date().toISOString();
      const initialSettings = runtimeToPersistedSettings(opts.runtime);
      const effectiveDefault =
        opts.runtime.defaultRouter ??
        seeded.defaultRouter ??
        (seeded.profiles.length === 1 ? seeded.profiles[0].id : undefined);

      this.db.exec("BEGIN IMMEDIATE;");
      try {
        for (const profile of seeded.profiles) {
          this.upsertRouterProfile(profile);
        }
        this.setDefaultRouterId(effectiveDefault);
        this.savePersistedSettings(initialSettings);

        const seenHashes = new Set<string>();
        const adminTokens = opts.runtime.bearerTokens ?? [];
        for (let i = 0; i < adminTokens.length; i++) {
          const t = adminTokens[i];
          const h = sha256Hex(t);
          if (seenHashes.has(h)) continue;
          seenHashes.add(h);
          this.upsertAccessPolicy({
            id: `admin-${i + 1}`,
            label: `Seeded Admin Token #${i + 1}`,
            role: "admin",
            token: t,
            denyPowerActions: Boolean(opts.runtime.denyPowerActions),
            enabled: true,
          });
        }

        const roTokens = opts.runtime.readOnlyTokens ?? [];
        for (let i = 0; i < roTokens.length; i++) {
          const t = roTokens[i];
          const h = sha256Hex(t);
          if (seenHashes.has(h)) continue;
          seenHashes.add(h);
          this.upsertAccessPolicy({
            id: `readonly-${i + 1}`,
            label: `Seeded Read-Only Token #${i + 1}`,
            role: "readonly",
            token: t,
            denyPowerActions: true,
            enabled: true,
          });
        }

        this.setSchemaMeta("bootstrap_completed", now);
        this.setSchemaMeta(
          "bootstrap_source",
          opts.runtime.configPath ? `file:${opts.runtime.configPath}` : "env"
        );
        this.db.exec("COMMIT;");
      } catch (err) {
        this.db.exec("ROLLBACK;");
        throw err;
      }

      return {
        runtime: { ...opts.runtime, defaultRouter: effectiveDefault, dbPath: this.dbPath },
        profiles: this.listRouterProfiles(),
        defaultRouter: this.getDefaultRouterId(),
        bootstrappedNow: true,
      };
    }

    // DB already bootstrapped -> SQLite is the single source of truth (ENV/YAML ignored)
    const dbSettings = this.getPersistedSettings() ?? runtimeToPersistedSettings(opts.runtime);
    const dbProfiles = this.listRouterProfiles();
    const dbDefault = this.getDefaultRouterId();

    const mergedRuntime: GatewayRuntimeConfig = {
      ...opts.runtime,
      readOnlyMode: dbSettings.readOnlyMode,
      denyPowerActions: dbSettings.denyPowerActions,
      allowInsecureNoAuth: dbSettings.allowInsecureNoAuth,
      allowedHosts: dbSettings.allowedHosts,
      allowedOrigins: dbSettings.allowedOrigins,
      allowedClientIps: dbSettings.allowedClientIps,
      dashboardAllowedIps: dbSettings.dashboardAllowedIps,
      trustedProxies: dbSettings.trustedProxies,
      watchEnabled: dbSettings.watchEnabled,
      watchIntervalSec: dbSettings.watchIntervalSec,
      alertWebhookUrl: dbSettings.alertWebhookUrl,
      alertWebhookSecret: dbSettings.alertWebhookSecret,
      dashboardEnabled: dbSettings.dashboardEnabled,
      routerAuditLog: dbSettings.routerAuditLog,
      routerLogMarkers: dbSettings.routerLogMarkers,
      defaultRouter: dbDefault,
      dbPath: this.dbPath,
    };

    return {
      runtime: mergedRuntime,
      profiles: dbProfiles,
      defaultRouter: dbDefault,
      bootstrappedNow: false,
    };
  }
}
