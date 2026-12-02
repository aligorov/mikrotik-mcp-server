import path from "node:path";
import { RouterProfile } from "../config/schema.js";
import { RouterRegistry } from "../config/loader.js";
import { RouterOsRestClient } from "./rest-client.js";
import { RouterOsBinaryClient, ApiStreamOptions } from "./binary-client.js";
import { MikroTikError } from "./errors.js";
import { McpAuditLogger, McpAuditLoggerConfig } from "../logging/mcp-audit.js";
import { ConfigSnapshotStore } from "../snapshots/snapshot-store.js";
import { FleetWatcher, FleetWatcherConfig } from "../monitoring/fleet-watcher.js";
import { AlertIngestor, AlertIngestorOptions } from "../monitoring/alert-ingest.js";
import { IdsAutoBanDefaults, IdsAutoRemediator } from "../monitoring/ids-auto-remediator.js";
import type { GatewayDatabase } from "../storage/gateway-db.js";
import { IncidentsDatabase, resolveIncidentsDbPath } from "../storage/incidents-db.js";

/**
 * Fallback client-side sorter matching RouterOS 7.24+ `order-by` syntax
 * (up to 3 comma-separated fields, leading '-' for descending).
 */
export function sortItemsByOrderBy<T extends Record<string, unknown>>(
  items: T[],
  orderBy: string
): T[] {
  const specs = orderBy
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 3)
    .map((token) => ({
      desc: token.startsWith("-"),
      field: token.startsWith("-") ? token.slice(1) : token,
    }));
  if (specs.length === 0) return items;

  return [...items].sort((a, b) => {
    for (const { desc, field } of specs) {
      const av = a[field];
      const bv = b[field];
      if (av === bv) continue;
      if (av === undefined || av === null) return desc ? 1 : -1;
      if (bv === undefined || bv === null) return desc ? -1 : 1;

      const an = Number(av);
      const bn = Number(bv);
      const cmp =
        Number.isFinite(an) && Number.isFinite(bn) && String(av).trim() !== "" && String(bv).trim() !== ""
          ? an - bn
          : String(av).localeCompare(String(bv), undefined, { numeric: true });
      if (cmp !== 0) return desc ? -cmp : cmp;
    }
    return 0;
  });
}

export type RequestedProtocol = "auto" | "rest" | "api";

export interface QueryMenuOptions {
  routerId?: string;
  menuPath: string;
  proplist?: string[] | string;
  /** REST API RPN `.query` array, e.g. ["chain=srcnat", "disabled=false", "#&"] */
  restQuery?: string[];
  /** Binary API `?` query tokens, e.g. ["?chain=srcnat", "?disabled=false", "?#&"] */
  apiQueries?: string[];
  /** Exact key=value filter params (used in GET REST or converted to ?key=val in Binary API) */
  filterParams?: Record<string, string | number | boolean | undefined>;
  /** ROS 7.24+ print `order-by`, e.g. "-link-downs" or "address" */
  orderBy?: string;
  /** Extra print args like { stats: "" } or { detail: "" } */
  extraPrintArgs?: Record<string, unknown>;
  protocol?: RequestedProtocol;
  /** Optional per-query timeout override in milliseconds */
  timeoutMs?: number;
  /** Route query via profile.readUsername when configured (default: true). */
  readOnly?: boolean;
}

export interface RouterManagerOptions extends Partial<McpAuditLoggerConfig> {
  snapshotDir?: string;
  watcher?: Partial<FleetWatcherConfig>;
  db?: GatewayDatabase;
  incidentsDbPath?: string;
  incidentsDb?: IncidentsDatabase;
  ingest?: AlertIngestorOptions;
  autoBan?: IdsAutoBanDefaults;
}

export type RouterAccountRole = "read" | "write";

function resolveProfileForAccount(
  profile: RouterProfile,
  account: RouterAccountRole
): { effectiveProfile: RouterProfile; resolvedRole: RouterAccountRole } {
  if (account === "read" && profile.readUsername) {
    return {
      resolvedRole: "read",
      effectiveProfile: {
        ...profile,
        username: profile.readUsername,
        password: profile.readPassword ?? "",
      },
    };
  }
  return { resolvedRole: "write", effectiveProfile: profile };
}

/**
 * Coordinates multi-router REST + Binary API clients, transport routing, and lifecycle cleanup.
 */
export class RouterManager {
  readonly registry: RouterRegistry;
  readonly auditLogger: McpAuditLogger;
  readonly snapshotStore: ConfigSnapshotStore;
  readonly fleetWatcher: FleetWatcher;
  readonly idsAutoRemediator: IdsAutoRemediator;
  readonly alertIngestor: AlertIngestor;
  readonly db?: GatewayDatabase;
  readonly incidentsDb?: IncidentsDatabase;
  private readonly restClients = new Map<string, RouterOsRestClient>();
  private readonly binaryClients = new Map<string, RouterOsBinaryClient>();
  private readonly mutationLocks = new Map<string, Promise<void>>();

  constructor(
    registry: RouterRegistry,
    options?: RouterManagerOptions
  ) {
    this.registry = registry;
    this.db = options?.db;
    if (this.db) {
      this.registry.attachDatabase(this.db);
    }
    this.incidentsDb =
      options?.incidentsDb ??
      options?.watcher?.incidentsDb ??
      (this.db
        ? new IncidentsDatabase(
            resolveIncidentsDbPath(this.db.dbPath, options?.incidentsDbPath)
          )
        : undefined);
    this.auditLogger = new McpAuditLogger({
      auditLogPath: options?.auditLogPath,
      routerAuditLog: options?.routerAuditLog ?? false,
      routerLogMarkers: options?.routerLogMarkers ?? false,
    });
    const defaultSnapshotDir =
      options?.snapshotDir ??
      (options?.auditLogPath
        ? path.join(path.dirname(options.auditLogPath), "snapshots")
        : undefined);
    this.snapshotStore = new ConfigSnapshotStore(defaultSnapshotDir);
    this.fleetWatcher = new FleetWatcher(this, {
      ...options?.watcher,
      ...(this.incidentsDb ? { incidentsDb: this.incidentsDb } : {}),
    });
    this.idsAutoRemediator = new IdsAutoRemediator(this, options?.autoBan);
    this.alertIngestor = new AlertIngestor(this.fleetWatcher, this.registry, {
      ...options?.ingest,
      autoRemediator: this.idsAutoRemediator,
    });
  }

  /**
   * Serialize mutating operations targeting the same router (FIFO) while
   * allowing concurrent operations on different routers to run in parallel.
   */
  async withRouterLock<T>(routerId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.mutationLocks.get(routerId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => next);
    this.mutationLocks.set(routerId, tail);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.mutationLocks.get(routerId) === tail) {
        this.mutationLocks.delete(routerId);
      }
    }
  }

  /**
   * Non-blocking background setup of RouterOS dedicated MCP audit logging (`mcpdisk`).
   */
  warmAuditLogging(): void {
    if (!this.auditLogger.routerAuditLog) return;
    for (const profile of this.registry.list()) {
      void this.auditLogger.ensureRouterAuditLogging(this, profile.id);
    }
  }

  getRestClient(
    routerId?: string,
    opts?: { account?: RouterAccountRole }
  ): {
    profile: RouterProfile;
    client: RouterOsRestClient;
  } {
    const profile = this.registry.resolve(routerId);
    if (!profile.rest.enabled) {
      throw new MikroTikError(
        `REST API is disabled in profile '${profile.id}'.`,
        {
          routerId: profile.id,
          protocol: "rest",
          hint: "Enable rest.enabled=true or use protocol='api'.",
        }
      );
    }
    const { resolvedRole, effectiveProfile } = resolveProfileForAccount(
      profile,
      opts?.account ?? "write"
    );
    const cacheKey = `${profile.id}:${resolvedRole}`;
    let client = this.restClients.get(cacheKey);
    if (!client) {
      client = new RouterOsRestClient(effectiveProfile);
      this.restClients.set(cacheKey, client);
    }
    return { profile, client };
  }

  getBinaryClient(
    routerId?: string,
    opts?: { account?: RouterAccountRole }
  ): {
    profile: RouterProfile;
    client: RouterOsBinaryClient;
  } {
    const profile = this.registry.resolve(routerId);
    if (!profile.api.enabled) {
      throw new MikroTikError(
        `Binary API is disabled in profile '${profile.id}'.`,
        {
          routerId: profile.id,
          protocol: "api",
          hint: "Enable api.enabled=true or use protocol='rest'.",
        }
      );
    }
    const { resolvedRole, effectiveProfile } = resolveProfileForAccount(
      profile,
      opts?.account ?? "write"
    );
    const cacheKey = `${profile.id}:${resolvedRole}`;
    let client = this.binaryClients.get(cacheKey);
    if (!client) {
      client = new RouterOsBinaryClient(effectiveProfile);
      this.binaryClients.set(cacheKey, client);
    }
    return { profile, client };
  }

  /**
   * Drop cached clients for a router (e.g. when its profile is updated or deleted).
   */
  async invalidateRouter(routerId: string): Promise<void> {
    this.auditLogger.invalidateRouter(routerId);
    const prefix = `${routerId}:`;
    for (const [key, rest] of Array.from(this.restClients.entries())) {
      if (key === routerId || key.startsWith(prefix)) {
        this.restClients.delete(key);
        rest.close();
      }
    }
    for (const [key, bin] of Array.from(this.binaryClients.entries())) {
      if (key === routerId || key.startsWith(prefix)) {
        this.binaryClients.delete(key);
        await bin.close();
      }
    }
  }

  resolveProtocol(
    profile: RouterProfile,
    requested: RequestedProtocol = "auto"
  ): "rest" | "api" {
    if (requested === "rest") {
      if (!profile.rest.enabled) {
        throw new MikroTikError(
          `REST API is disabled for router '${profile.id}'.`,
          { routerId: profile.id, protocol: "rest" }
        );
      }
      return "rest";
    }
    if (requested === "api") {
      if (!profile.api.enabled) {
        throw new MikroTikError(
          `Binary API is disabled for router '${profile.id}'.`,
          { routerId: profile.id, protocol: "api" }
        );
      }
      return "api";
    }

    if (profile.transportPreference === "api" && profile.api.enabled) {
      return "api";
    }
    if (profile.rest.enabled) {
      return "rest";
    }
    if (profile.api.enabled) {
      return "api";
    }
    throw new MikroTikError(
      `Neither REST nor Binary API is enabled for router '${profile.id}'.`,
      { routerId: profile.id, protocol: "gateway" }
    );
  }

  /**
   * Query any RouterOS menu using either REST API or Binary API uniformly.
   */
  async queryMenu(
    opts: QueryMenuOptions
  ): Promise<{
    routerId: string;
    protocol: "rest" | "api";
    items: Record<string, unknown>[];
  }> {
    const profile = this.registry.resolve(opts.routerId);
    const proto = this.resolveProtocol(profile, opts.protocol ?? "auto");
    const cleanMenu = opts.menuPath.replace(/^\/+|\/+$/g, "");

    const account: RouterAccountRole = opts.readOnly === false ? "write" : "read";

    if (proto === "rest") {
      const { client } = this.getRestClient(profile.id, { account });
      const usePostPrint =
        (opts.restQuery && opts.restQuery.length > 0) ||
        Boolean(opts.orderBy) ||
        Boolean(opts.extraPrintArgs && Object.keys(opts.extraPrintArgs).length > 0);

      if (usePostPrint) {
        const mergedQuery = [...(opts.restQuery ?? [])];
        if (opts.filterParams) {
          const addedClauses: string[] = [];
          for (const [k, v] of Object.entries(opts.filterParams)) {
            if (v !== undefined) {
              addedClauses.push(`${k}=${String(v)}`);
            }
          }
          if (addedClauses.length > 0) {
            const hadExisting = mergedQuery.length > 0;
            mergedQuery.push(...addedClauses);
            const andOps = addedClauses.length - 1 + (hadExisting ? 1 : 0);
            for (let i = 0; i < andOps; i++) {
              mergedQuery.push("#&");
            }
          }
        }

        const items = await client.print({
          menuPath: cleanMenu,
          proplist: opts.proplist,
          query: mergedQuery.length > 0 ? mergedQuery : undefined,
          orderBy: opts.orderBy,
          extraParams: opts.extraPrintArgs,
          timeoutMs: opts.timeoutMs,
        });
        return { routerId: profile.id, protocol: "rest", items };
      }

      const queryParams: Record<string, string | number | boolean | undefined> = {
        ...(opts.filterParams ?? {}),
      };
      if (opts.proplist !== undefined) {
        queryParams[".proplist"] = Array.isArray(opts.proplist)
          ? opts.proplist.join(",")
          : opts.proplist;
      }

      const raw = await client.get<unknown>(cleanMenu, queryParams, opts.timeoutMs);
      const items = Array.isArray(raw)
        ? (raw as Record<string, unknown>[])
        : raw && typeof raw === "object"
          ? [raw as Record<string, unknown>]
          : [];
      return { routerId: profile.id, protocol: "rest", items };
    }

    // Binary API path
    const { client } = this.getBinaryClient(profile.id, { account });
    const queries = [...(opts.apiQueries ?? [])];
    if (opts.filterParams) {
      for (const [k, v] of Object.entries(opts.filterParams)) {
        if (v !== undefined) {
          queries.push(`?${k}=${String(v)}`);
        }
      }
    }

    const extraParams: Record<string, string | number | boolean | undefined> = {};
    if (opts.extraPrintArgs) {
      for (const [k, v] of Object.entries(opts.extraPrintArgs)) {
        if (v !== undefined) {
          extraParams[k] = typeof v === "string" || typeof v === "number" || typeof v === "boolean"
            ? v
            : JSON.stringify(v);
        }
      }
    }

    let result;
    let items: Record<string, unknown>[];
    try {
      result = await client.execute({
        command: `/${cleanMenu}/print`,
        params: Object.keys(extraParams).length > 0 ? extraParams : undefined,
        queries: queries.length > 0 ? queries : undefined,
        proplist: opts.proplist,
        orderBy: opts.orderBy,
        timeoutMs: opts.timeoutMs,
      });
      items = result.items;
    } catch (err) {
      // Some RouterOS menus or Binary API builds reject `order-by`; gracefully fall back to gateway sorting
      const msg = err instanceof Error ? err.message.toLowerCase() : "";
      if (
        opts.orderBy &&
        err instanceof MikroTikError &&
        (msg.includes("unknown parameter") || msg.includes("expected end of command"))
      ) {
        result = await client.execute({
          command: `/${cleanMenu}/print`,
          params: Object.keys(extraParams).length > 0 ? extraParams : undefined,
          queries: queries.length > 0 ? queries : undefined,
          proplist: opts.proplist,
          timeoutMs: opts.timeoutMs,
        });
        items = sortItemsByOrderBy(result.items, opts.orderBy);
      } else {
        throw err;
      }
    }
    return { routerId: profile.id, protocol: "api", items };
  }

  /**
   * Run a non-print command on any menu (`add`, `set`, `remove`, `enable`, `disable`, `ping`, etc.).
   */
  async runCommand(opts: {
    routerId?: string;
    commandPath: string;
    params?: Record<string, unknown>;
    protocol?: RequestedProtocol;
    timeoutMs?: number;
    readOnly?: boolean;
  }): Promise<{
    routerId: string;
    protocol: "rest" | "api";
    data: unknown;
  }> {
    const profile = this.registry.resolve(opts.routerId);
    const proto = this.resolveProtocol(profile, opts.protocol ?? "auto");
    const cleanCmd = opts.commandPath.replace(/^\/+|\/+$/g, "");
    const account: RouterAccountRole = opts.readOnly ? "read" : "write";

    if (proto === "rest") {
      const { client } = this.getRestClient(profile.id, { account });
      const data = await client.post<unknown>(
        cleanCmd,
        opts.params ?? {},
        opts.timeoutMs
      );
      return { routerId: profile.id, protocol: "rest", data };
    }

    const { client } = this.getBinaryClient(profile.id, { account });
    const flatParams: Record<string, string | number | boolean | undefined> = {};
    if (opts.params) {
      for (const [k, v] of Object.entries(opts.params)) {
        if (v === undefined) continue;
        flatParams[k] = Array.isArray(v)
          ? v.map((x) => String(x)).join(",")
          : typeof v === "object" && v !== null
            ? JSON.stringify(v)
            : (v as string | number | boolean);
      }
    }
    const res = await client.execute({
      command: `/${cleanCmd}`,
      params: flatParams,
      timeoutMs: opts.timeoutMs,
    });
    return {
      routerId: profile.id,
      protocol: "api",
      data:
        res.items.length > 0
          ? res.items
          : Object.keys(res.doneAttributes).length > 0
            ? res.doneAttributes
            : { ok: true, empty: res.empty },
    };
  }

  /**
   * Stream real-time diagnostics over Binary API (`torch`, `monitor-traffic`, etc.)
   * with bounded duration and sample count, cancelling cleanly via `/cancel`.
   */
  async streamBinary(
    routerId: string | undefined,
    opts: ApiStreamOptions
  ): Promise<{
    routerId: string;
    items: Record<string, string>[];
    cancelled: boolean;
  }> {
    const { profile, client } = this.getBinaryClient(routerId);
    const result = await client.stream(opts);
    return { routerId: profile.id, ...result };
  }

  getEffectiveAccessMode(sessionMode: "admin" | "readonly" = "admin"): "admin" | "readonly" {
    if (sessionMode === "readonly") return "readonly";
    if (this.db?.getPersistedSettings()?.readOnlyMode) return "readonly";
    return "admin";
  }

  getEffectiveDenyPowerActions(defaultDeny = false): boolean {
    if (defaultDeny) return true;
    return Boolean(this.db?.getPersistedSettings()?.denyPowerActions);
  }

  async closeAll(): Promise<void> {
    this.alertIngestor.close();
    await this.idsAutoRemediator.flushPending().catch(() => {});
    this.fleetWatcher.stop();
    const closings = Array.from(this.binaryClients.values()).map((c) =>
      c.close()
    );
    await Promise.allSettled(closings);
    this.binaryClients.clear();
    for (const rest of this.restClients.values()) {
      rest.close();
    }
    this.restClients.clear();
    this.incidentsDb?.close();
    this.db?.close();
  }
}
