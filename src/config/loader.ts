import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import yaml from "js-yaml";
import {
  GatewayRuntimeConfig,
  RouterProfile,
  RouterProfileSchema,
  RoutersFileSchema,
  TransportPreferenceSchema,
} from "./schema.js";
import { MikroTikError } from "../clients/errors.js";
import { GatewayDatabase } from "../storage/gateway-db.js";

/**
 * Expand ${VAR} and ${VAR:-default} placeholders in strings using process.env.
 */
export function interpolateEnvPlaceholders(value: string): string {
  return value.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g,
    (_match, varName: string, defaultVal?: string) => {
      const envVal = process.env[varName];
      if (envVal !== undefined && envVal !== "") {
        return envVal;
      }
      return defaultVal ?? "";
    }
  );
}

function deepInterpolate<T>(node: T): T {
  if (typeof node === "string") {
    return interpolateEnvPlaceholders(node) as unknown as T;
  }
  if (Array.isArray(node)) {
    return node.map((item) => deepInterpolate(item)) as unknown as T;
  }
  if (node !== null && typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = deepInterpolate(v);
    }
    return out as T;
  }
  return node;
}

function parseBooleanEnv(val: string | undefined, fallback: boolean): boolean {
  if (val === undefined || val.trim() === "") return fallback;
  const norm = val.trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(norm)) return true;
  if (["false", "0", "no", "off"].includes(norm)) return false;
  return fallback;
}

function parseListEnv(val: string | undefined): string[] {
  if (!val) return [];
  return val
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseOptionalIntEnv(val: string | undefined): number | undefined {
  if (!val || val.trim() === "") return undefined;
  const parsed = Number.parseInt(val.trim(), 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

/**
 * Read a secret string from `process.env[name]`, falling back to Docker/Compose
 * `process.env[name + "_FILE"]` when the direct variable is unset or empty.
 */
export function readSecretEnvOrFile(name: string): string | undefined {
  const direct = process.env[name];
  if (direct !== undefined && direct !== "") {
    return direct;
  }
  const filePath = process.env[`${name}_FILE`]?.trim();
  if (!filePath) return direct;
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new MikroTikError(
      `Secret file declared in ${name}_FILE does not exist: ${resolved}`,
      { protocol: "gateway" }
    );
  }
  return fs
    .readFileSync(resolved, "utf8")
    .replace(/\r/g, "")
    .replace(/\s+$/, "");
}

/**
 * Load runtime gateway configuration from CLI flags + environment variables.
 */
export function loadGatewayRuntimeConfig(
  argv: string[] = process.argv.slice(2)
): GatewayRuntimeConfig {
  const hasStdioFlag = argv.includes("--stdio");
  const hasHttpFlag = argv.includes("--http");

  const envTransport = process.env.MCP_TRANSPORT?.trim().toLowerCase();
  let transport: "http" | "stdio";
  if (hasStdioFlag) {
    transport = "stdio";
  } else if (hasHttpFlag) {
    transport = "http";
  } else if (envTransport === "http" || envTransport === "stdio") {
    transport = envTransport;
  } else {
    // Default to stdio for CLI / npx desktop clients (Docker sets MCP_TRANSPORT=http)
    transport = "stdio";
  }

  const getFlagValue = (flag: string): string | undefined => {
    const idx = argv.indexOf(flag);
    if (idx !== -1 && idx + 1 < argv.length) {
      return argv[idx + 1];
    }
    const prefix = `${flag}=`;
    const eqArg = argv.find((a) => a.startsWith(prefix));
    return eqArg ? eqArg.slice(prefix.length) : undefined;
  };

  const httpHost =
    getFlagValue("--host") ?? process.env.MCP_HOST?.trim() ?? "127.0.0.1";
  const httpPort =
    parseOptionalIntEnv(getFlagValue("--port") ?? process.env.MCP_PORT) ?? 3000;
  let httpPath =
    getFlagValue("--path") ?? process.env.MCP_PATH?.trim() ?? "/mcp";
  if (!httpPath.startsWith("/")) {
    httpPath = `/${httpPath}`;
  }

  const singleToken = readSecretEnvOrFile("MCP_BEARER_TOKEN")?.trim();
  const multiTokens = parseListEnv(readSecretEnvOrFile("MCP_BEARER_TOKENS"));
  const bearerTokens = Array.from(
    new Set([...(singleToken ? [singleToken] : []), ...multiTokens])
  );
  const readOnlyTokens = Array.from(
    new Set(parseListEnv(readSecretEnvOrFile("MCP_READONLY_TOKENS")))
  );
  const singleIngestToken = readSecretEnvOrFile("MCP_INGEST_TOKEN")?.trim();
  const multiIngestTokens = parseListEnv(readSecretEnvOrFile("MCP_INGEST_TOKENS"));
  const ingestTokens = Array.from(
    new Set([...(singleIngestToken ? [singleIngestToken] : []), ...multiIngestTokens])
  );
  const readOnlyMode =
    argv.includes("--read-only") ||
    parseBooleanEnv(process.env.MCP_READONLY_MODE, false);
  const denyPowerActions =
    argv.includes("--deny-power") ||
    parseBooleanEnv(process.env.MCP_DENY_POWER_ACTIONS, false);

  const allowInsecureNoAuth = parseBooleanEnv(
    process.env.MCP_ALLOW_INSECURE_NO_AUTH,
    false
  );

  const allowedHosts = parseListEnv(process.env.MCP_ALLOWED_HOSTS);
  const allowedOrigins = parseListEnv(process.env.MCP_ALLOWED_ORIGINS);

  const configPath =
    getFlagValue("--config") ??
    process.env.MIKROTIK_CONFIG_PATH?.trim() ??
    discoverDefaultConfigFile();
  const persistPath =
    configPath ?? (process.env.MIKROTIK_PERSIST_PATH?.trim() || undefined);
  const dbPath =
    getFlagValue("--db-path") ??
    (process.env.MCP_DB_PATH?.trim() || undefined);
  const incidentsDbPath =
    getFlagValue("--incidents-db") ??
    (process.env.MCP_INCIDENTS_DB_PATH?.trim() || undefined);

  const defaultRouter = process.env.MIKROTIK_DEFAULT_ROUTER?.trim() || undefined;
  const auditLogPath =
    getFlagValue("--audit-log") ??
    (process.env.MCP_AUDIT_LOG_PATH?.trim() || undefined);
  const routerAuditLog = parseBooleanEnv(
    process.env.MIKROTIK_ROUTER_AUDIT_LOG,
    false
  );
  const routerLogMarkers = parseBooleanEnv(
    process.env.MIKROTIK_ROUTER_LOG_MARKERS,
    routerAuditLog
  );
  const snapshotDir =
    getFlagValue("--snapshot-dir") ??
    (process.env.MCP_SNAPSHOT_DIR?.trim() || undefined);
  const watchEnabled =
    argv.includes("--watch") ||
    parseBooleanEnv(process.env.MCP_WATCH_ENABLED, false);
  const watchIntervalSec = Math.max(
    15,
    parseOptionalIntEnv(
      getFlagValue("--watch-interval") ?? process.env.MCP_WATCH_INTERVAL_SEC
    ) ?? 60
  );
  const alertWebhookUrl = process.env.MCP_ALERT_WEBHOOK_URL?.trim() || undefined;
  const alertWebhookSecret =
    readSecretEnvOrFile("MCP_ALERT_WEBHOOK_SECRET")?.trim() || undefined;
  const dashboardEnabled = argv.includes("--no-dashboard")
    ? false
    : parseBooleanEnv(process.env.MCP_DASHBOARD_ENABLED, true);
  const dashboardAllowedIps = parseListEnv(
    getFlagValue("--dashboard-allowed-ips") ??
      process.env.MCP_DASHBOARD_ALLOWED_IPS
  );
  const allowedClientIps = parseListEnv(
    getFlagValue("--allowed-client-ips") ?? process.env.MCP_ALLOWED_CLIENT_IPS
  );
  const ingestAllowedIps = parseListEnv(
    getFlagValue("--ingest-allowed-ips") ?? process.env.MCP_INGEST_ALLOWED_IPS
  );
  const trustedProxies = parseListEnv(
    getFlagValue("--trusted-proxies") ?? process.env.MCP_TRUSTED_PROXIES
  );
  const rawSessionMode = process.env.MCP_SESSION_MODE?.trim().toLowerCase();
  const sessionMode =
    rawSessionMode === "stateless" || rawSessionMode === "stateful"
      ? rawSessionMode
      : undefined;
  const jsonResponse =
    process.env.MCP_JSON_RESPONSE !== undefined && process.env.MCP_JSON_RESPONSE.trim() !== ""
      ? parseBooleanEnv(process.env.MCP_JSON_RESPONSE, false)
      : undefined;
  const allowPrivateWebhooks =
    process.env.MCP_ALLOW_PRIVATE_WEBHOOKS !== undefined &&
    process.env.MCP_ALLOW_PRIVATE_WEBHOOKS.trim() !== ""
      ? parseBooleanEnv(process.env.MCP_ALLOW_PRIVATE_WEBHOOKS, false)
      : undefined;
  const upgradeFeedUrl = process.env.MIKROTIK_UPGRADE_FEED_URL?.trim() || undefined;
  const changelogCdnUrl = process.env.MIKROTIK_CHANGELOG_CDN_URL?.trim() || undefined;
  const timezone = process.env.TZ?.trim() || undefined;
  const idsAutoBanEnabled =
    process.env.MCP_IDS_AUTO_BAN_ENABLED !== undefined &&
    process.env.MCP_IDS_AUTO_BAN_ENABLED.trim() !== ""
      ? parseBooleanEnv(process.env.MCP_IDS_AUTO_BAN_ENABLED, false)
      : undefined;
  const idsAutoBanRouter = process.env.MCP_IDS_AUTO_BAN_ROUTER?.trim() || undefined;
  const idsAutoBanTimeout = process.env.MCP_IDS_AUTO_BAN_TIMEOUT?.trim() || undefined;
  const idsAutoBanCrowdSecOnly =
    process.env.MCP_IDS_AUTO_BAN_CROWDSEC_ONLY !== undefined &&
    process.env.MCP_IDS_AUTO_BAN_CROWDSEC_ONLY.trim() !== ""
      ? parseBooleanEnv(process.env.MCP_IDS_AUTO_BAN_CROWDSEC_ONLY, true)
      : undefined;
  const rawMinSev = process.env.MCP_IDS_AUTO_BAN_MIN_SEVERITY?.trim().toLowerCase();
  const idsAutoBanMinSeverity =
    rawMinSev === "critical" || rawMinSev === "warning" ? rawMinSev : undefined;

  return {
    transport,
    httpHost,
    httpPort,
    httpPath,
    bearerTokens,
    readOnlyTokens,
    ingestTokens,
    readOnlyMode,
    denyPowerActions,
    allowInsecureNoAuth,
    allowedHosts,
    allowedOrigins,
    configPath,
    persistPath,
    dbPath,
    incidentsDbPath,
    defaultRouter,
    auditLogPath,
    routerAuditLog,
    routerLogMarkers,
    snapshotDir,
    watchEnabled,
    watchIntervalSec,
    alertWebhookUrl,
    alertWebhookSecret,
    dashboardEnabled,
    dashboardAllowedIps,
    allowedClientIps,
    ingestAllowedIps,
    trustedProxies,
    sessionMode,
    jsonResponse,
    allowPrivateWebhooks,
    upgradeFeedUrl,
    changelogCdnUrl,
    timezone,
    idsAutoBanEnabled,
    idsAutoBanRouter,
    idsAutoBanTimeout,
    idsAutoBanCrowdSecOnly,
    idsAutoBanMinSeverity,
  };
}

function discoverDefaultConfigFile(): string | undefined {
  const candidates = ["routers.yaml", "routers.yml", "routers.json"];
  for (const name of candidates) {
    const full = path.resolve(process.cwd(), name);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      return full;
    }
  }
  return undefined;
}

function loadProfilesFromFile(filePath: string): {
  defaultRouter?: string;
  profiles: RouterProfile[];
  rawRouters: Record<string, unknown>;
} {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new MikroTikError(`Router config file not found: ${abs}`, {
      protocol: "gateway",
      hint: "Create routers.yaml (see routers.example.yaml) or unset MIKROTIK_CONFIG_PATH.",
    });
  }
  const rawText = fs.readFileSync(abs, "utf8");
  const ext = path.extname(abs).toLowerCase();
  const parsedRaw =
    ext === ".json" ? JSON.parse(rawText) : yaml.load(rawText);
  const rawObj =
    parsedRaw && typeof parsedRaw === "object"
      ? (parsedRaw as Record<string, unknown>)
      : {};
  const rawRouters =
    rawObj.routers && typeof rawObj.routers === "object"
      ? { ...(rawObj.routers as Record<string, unknown>) }
      : {};
  const interpolated = deepInterpolate(parsedRaw);
  const validated = RoutersFileSchema.parse(interpolated);

  const profiles: RouterProfile[] = Object.entries(validated.routers).map(
    ([id, profile]) => RouterProfileSchema.parse({ id, ...profile })
  );
  return {
    defaultRouter: validated.defaultRouter,
    profiles,
    rawRouters,
  };
}

function loadProfilesFromJsonEnv(rawJson: string): {
  defaultRouter?: string;
  profiles: RouterProfile[];
} {
  const parsed = deepInterpolate(JSON.parse(rawJson));
  if (Array.isArray(parsed)) {
    return {
      profiles: parsed.map((item) => RouterProfileSchema.parse(item)),
    };
  }
  if (parsed && typeof parsed === "object" && "routers" in parsed) {
    const validated = RoutersFileSchema.parse(parsed);
    return {
      defaultRouter: validated.defaultRouter,
      profiles: Object.entries(validated.routers).map(([id, profile]) =>
        RouterProfileSchema.parse({ id, ...profile })
      ),
    };
  }
  throw new MikroTikError(
    "MIKROTIK_ROUTERS_JSON must be an array of router profiles or an object with a 'routers' map.",
    { protocol: "gateway" }
  );
}

interface ParsedEnvHostEntry {
  explicitId?: string;
  host: string;
  restProtocol?: "http" | "https";
  restPort?: number;
  tags: string[];
}

function splitEnvHostEntries(raw: string): string[] {
  const out: string[] = [];
  let current = "";
  let bracketDepth = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "[") {
      bracketDepth++;
      current += ch;
    } else if (ch === "]") {
      bracketDepth = Math.max(0, bracketDepth - 1);
      current += ch;
    } else if ((ch === "," || ch === ";" || ch === "\n") && bracketDepth === 0) {
      const trimmed = current.trim();
      if (trimmed) out.push(trimmed);
      current = "";
    } else {
      current += ch;
    }
  }
  const tail = current.trim();
  if (tail) out.push(tail);
  return out;
}

function sanitizeDerivedRouterId(host: string): string {
  const cleaned = host
    .replace(/^\[|\]$/g, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return cleaned || "router";
}

function parseSingleEnvHostToken(token: string): ParsedEnvHostEntry {
  let explicitId: string | undefined;
  let target = token.trim();
  const tags: string[] = [];

  const namedMatch = /^([a-zA-Z0-9._-]+)=(.+)$/.exec(target);
  if (namedMatch) {
    explicitId = namedMatch[1].trim();
    target = namedMatch[2].trim();
  }

  // Optional trailing inline tags: e.g. core=10.0.0.1[ha,core] or [2001:db8::1]:443[ipv6]
  // Requires non-empty target before '[' and no ':' inside brackets (never collides with IPv6 literals).
  const tagsMatch = /^(.+?)\[([a-zA-Z0-9._-]+(?:,[a-zA-Z0-9._-]+)*)\]$/.exec(target);
  if (tagsMatch) {
    target = tagsMatch[1].trim();
    for (const tag of tagsMatch[2].split(",")) {
      const cleanTag = tag.trim().slice(0, 40);
      if (cleanTag && !tags.includes(cleanTag)) {
        tags.push(cleanTag);
      }
    }
  }

  if (!target) {
    throw new MikroTikError(`Empty router host in MIKROTIK_HOST entry '${token}'.`, {
      protocol: "gateway",
    });
  }

  if (/^https?:\/\//i.test(target)) {
    let parsed: URL;
    try {
      parsed = new URL(target);
    } catch {
      throw new MikroTikError(`Invalid URL in MIKROTIK_HOST entry '${token}'.`, {
        protocol: "gateway",
      });
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
    const restProtocol = parsed.protocol === "http:" ? "http" : "https";
    const restPort = parsed.port ? Number.parseInt(parsed.port, 10) : undefined;
    return { explicitId, host: hostname, restProtocol, restPort, tags };
  }

  const bracketIpv6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(target);
  if (bracketIpv6) {
    const restPort = bracketIpv6[2] ? Number.parseInt(bracketIpv6[2], 10) : undefined;
    return { explicitId, host: bracketIpv6[1], restPort, tags };
  }

  if (net.isIP(target) === 6) {
    return { explicitId, host: target, tags };
  }

  const hostPort = /^([^:]+):(\d+)$/.exec(target);
  if (hostPort) {
    return {
      explicitId,
      host: hostPort[1].trim(),
      restPort: Number.parseInt(hostPort[2], 10),
      tags,
    };
  }

  return { explicitId, host: target, tags };
}

function loadProfilesFromEnvHosts(): RouterProfile[] {
  const rawTokens = [
    ...(process.env.MIKROTIK_HOST ? splitEnvHostEntries(process.env.MIKROTIK_HOST) : []),
    ...(process.env.MIKROTIK_HOSTS ? splitEnvHostEntries(process.env.MIKROTIK_HOSTS) : []),
  ];

  if (rawTokens.length === 0) return [];

  const defaultSingleId = process.env.MIKROTIK_ROUTER_ID?.trim() || "default";
  const username = process.env.MIKROTIK_USERNAME?.trim() || "admin";
  const password = readSecretEnvOrFile("MIKROTIK_PASSWORD") ?? "";
  const readUsername = process.env.MIKROTIK_READ_USERNAME?.trim() || undefined;
  const readPassword = readUsername
    ? readSecretEnvOrFile("MIKROTIK_READ_PASSWORD")
    : undefined;
  const caCertPath = process.env.MIKROTIK_CA_CERT_PATH?.trim() || undefined;
  // Auto-enable TLS verification when a custom CA bundle is supplied unless explicitly overridden
  const tlsVerify = parseBooleanEnv(
    process.env.MIKROTIK_TLS_VERIFY,
    Boolean(caCertPath)
  );
  const timeoutMs =
    parseOptionalIntEnv(process.env.MIKROTIK_TIMEOUT_MS) ?? 30000;
  const transportPreference = TransportPreferenceSchema.parse(
    process.env.MIKROTIK_TRANSPORT_PREF?.trim() || "auto"
  );

  const restEnabled = parseBooleanEnv(process.env.MIKROTIK_REST_ENABLED, true);
  const restProtocolRaw =
    process.env.MIKROTIK_REST_PROTOCOL?.trim().toLowerCase();
  const defaultRestProtocol = restProtocolRaw === "http" ? "http" : "https";
  const defaultRestPort = parseOptionalIntEnv(process.env.MIKROTIK_REST_PORT);
  const restBasePath = process.env.MIKROTIK_REST_BASE_PATH?.trim() || "/rest";

  const apiEnabled = parseBooleanEnv(process.env.MIKROTIK_API_ENABLED, true);
  const apiTls = parseBooleanEnv(process.env.MIKROTIK_API_TLS, true);
  const apiPort = parseOptionalIntEnv(process.env.MIKROTIK_API_PORT);

  const usedIds = new Set<string>();
  const profiles: RouterProfile[] = [];

  for (let i = 0; i < rawTokens.length; i++) {
    const parsed = parseSingleEnvHostToken(rawTokens[i]);
    let id =
      parsed.explicitId ??
      (rawTokens.length === 1 ? defaultSingleId : sanitizeDerivedRouterId(parsed.host));

    if (usedIds.has(id)) {
      let suffix = 2;
      while (usedIds.has(`${id}-${suffix}`)) suffix++;
      id = `${id}-${suffix}`;
    }
    usedIds.add(id);

    const restProtocol = parsed.restProtocol ?? defaultRestProtocol;
    // When a per-host URL scheme is explicitly specified without a port, let resolveRestPort pick its default (80/443)
    const restPort =
      parsed.restPort !== undefined
        ? parsed.restPort
        : parsed.restProtocol !== undefined
          ? undefined
          : defaultRestPort;

    profiles.push(
      RouterProfileSchema.parse({
        id,
        host: parsed.host,
        description:
          rawTokens.length === 1
            ? "Configured via MIKROTIK_HOST environment variables"
            : "Configured via MIKROTIK_HOST / MIKROTIK_HOSTS environment list",
        tags: Array.from(new Set(["env", ...parsed.tags])),
        transportPreference,
        username,
        password,
        ...(readUsername ? { readUsername } : {}),
        ...(readPassword !== undefined ? { readPassword } : {}),
        rest: {
          enabled: restEnabled,
          protocol: restProtocol,
          port: restPort,
          basePath: restBasePath,
          tlsVerify,
          caCertPath,
          timeoutMs,
        },
        api: {
          enabled: apiEnabled,
          tls: apiTls,
          port: apiPort,
          tlsVerify,
          caCertPath,
          timeoutMs: Math.min(timeoutMs, 15000),
        },
      })
    );
  }

  return profiles;
}

/**
 * Thread-safe in-memory registry of multi-router profiles.
 */
export class RouterRegistry {
  private readonly profiles = new Map<string, RouterProfile>();
  private defaultRouterId?: string;
  readonly configPath?: string;
  readonly persistPath?: string;
  private readonly rawFileRouters: Map<string, unknown>;
  private readonly runtimeModifiedIds = new Set<string>();
  private db?: GatewayDatabase;

  constructor(
    initialProfiles: RouterProfile[] = [],
    defaultRouterId?: string,
    configPath?: string,
    rawFileRouters: Record<string, unknown> = {},
    persistPath?: string,
    db?: GatewayDatabase
  ) {
    this.configPath = configPath;
    this.persistPath = persistPath ?? configPath;
    this.rawFileRouters = new Map(Object.entries(rawFileRouters));
    for (const p of initialProfiles) {
      this.profiles.set(p.id, p);
    }
    this.setDefaultRouter(defaultRouterId);
    this.db = db;
  }

  attachDatabase(db: GatewayDatabase): void {
    this.db = db;
  }

  static fromEnvironment(runtime: GatewayRuntimeConfig): RouterRegistry {
    let profiles: RouterProfile[] = [];
    let fileDefault: string | undefined;
    let rawFileRouters: Record<string, unknown> = {};

    if (runtime.configPath) {
      const loaded = loadProfilesFromFile(runtime.configPath);
      profiles = loaded.profiles;
      fileDefault = loaded.defaultRouter;
      rawFileRouters = loaded.rawRouters;
    }

    const inlineJson = process.env.MIKROTIK_ROUTERS_JSON?.trim();
    if (inlineJson) {
      const loaded = loadProfilesFromJsonEnv(inlineJson);
      for (const p of loaded.profiles) {
        const idx = profiles.findIndex((existing) => existing.id === p.id);
        if (idx >= 0) profiles[idx] = p;
        else profiles.push(p);
      }
      fileDefault = loaded.defaultRouter ?? fileDefault;
    }

    const envProfiles = loadProfilesFromEnvHosts();
    for (const envProfile of envProfiles) {
      const idx = profiles.findIndex((existing) => existing.id === envProfile.id);
      if (idx >= 0) profiles[idx] = envProfile;
      else profiles.push(envProfile);
    }

    const defaultId =
      runtime.defaultRouter ??
      fileDefault ??
      (profiles.length === 1 ? profiles[0].id : undefined);

    return new RouterRegistry(
      profiles,
      defaultId,
      runtime.configPath,
      rawFileRouters,
      runtime.persistPath
    );
  }

  list(): RouterProfile[] {
    return Array.from(this.profiles.values());
  }

  getDefaultRouterId(): string | undefined {
    if (this.defaultRouterId && this.profiles.has(this.defaultRouterId)) {
      return this.defaultRouterId;
    }
    if (this.profiles.size === 1) {
      return this.profiles.keys().next().value;
    }
    return undefined;
  }

  setDefaultRouter(routerId?: string): void {
    if (!routerId) {
      this.defaultRouterId = undefined;
      this.db?.setDefaultRouterId(undefined);
      return;
    }
    if (!this.profiles.has(routerId)) {
      throw new MikroTikError(
        `Default router '${routerId}' is not present in registry.`,
        { protocol: "gateway" }
      );
    }
    this.defaultRouterId = routerId;
    this.db?.setDefaultRouterId(routerId);
  }

  resolve(routerId?: string): RouterProfile {
    const targetId = routerId?.trim() || this.getDefaultRouterId();
    if (!targetId) {
      const available = this.list().map((p) => p.id);
      if (available.length === 0) {
        throw new MikroTikError(
          "No MikroTik routers are configured in the gateway.",
          {
            protocol: "gateway",
            hint: "Add a router via mikrotik_manage_router_profile, routers.yaml, or MIKROTIK_HOST.",
          }
        );
      }
      throw new MikroTikError(
        `Multiple routers configured (${available.join(", ")}) and no 'router' parameter or defaultRouter was specified.`,
        {
          protocol: "gateway",
          hint: `Pass router="<id>" (available: ${available.join(", ")}) or call mikrotik_list_routers.`,
        }
      );
    }

    const profile = this.profiles.get(targetId);
    if (!profile) {
      const available = this.list().map((p) => p.id);
      throw new MikroTikError(
        `Unknown router '${targetId}'.`,
        {
          protocol: "gateway",
          hint:
            available.length > 0
              ? `Available routers: ${available.join(", ")}`
              : "No routers configured. Use mikrotik_manage_router_profile to add one.",
        }
      );
    }
    return profile;
  }

  upsert(profile: RouterProfile, makeDefault = false): RouterProfile {
    const validated = RouterProfileSchema.parse(profile);
    this.profiles.set(validated.id, validated);
    this.runtimeModifiedIds.add(validated.id);
    this.db?.upsertRouterProfile(validated);
    if (makeDefault || this.profiles.size === 1) {
      this.defaultRouterId = validated.id;
      this.db?.setDefaultRouterId(validated.id);
    }
    return validated;
  }

  remove(routerId: string): boolean {
    const deleted = this.profiles.delete(routerId);
    this.rawFileRouters.delete(routerId);
    this.runtimeModifiedIds.delete(routerId);
    if (deleted) {
      this.db?.deleteRouterProfile(routerId);
    }
    if (deleted && this.defaultRouterId === routerId) {
      this.defaultRouterId =
        this.profiles.size === 1 ? this.profiles.keys().next().value : undefined;
      this.db?.setDefaultRouterId(this.defaultRouterId);
    }
    return deleted;
  }

  /**
   * Return the serialized router entry for persistence, preserving original un-interpolated
   * placeholders (${VAR}) for entries loaded from file that were not modified at runtime.
   */
  getEntryForPersistence(routerId: string): unknown {
    if (!this.runtimeModifiedIds.has(routerId) && this.rawFileRouters.has(routerId)) {
      return this.rawFileRouters.get(routerId);
    }
    const profile = this.profiles.get(routerId);
    if (!profile) return undefined;
    const { id: _ignored, ...rest } = profile;
    return rest;
  }

  has(routerId: string): boolean {
    return this.profiles.has(routerId);
  }
}

/**
 * Initialize SQLite-backed single source of truth for gateway settings, access policies,
 * and router profiles. Migrates from ENV/YAML once when the DB is uninitialized; on subsequent
 * restarts restores exclusively from SQLite without relying on ENV variables.
 */
export function initializeGatewayFromDatabase(
  runtime: GatewayRuntimeConfig,
  dbPath: string,
  opts?: { applyStoredTransportPaths?: boolean }
): {
  db: GatewayDatabase;
  runtime: GatewayRuntimeConfig;
  registry: RouterRegistry;
  bootstrappedNow: boolean;
} {
  const db = new GatewayDatabase(dbPath);
  const loaded = db.bootstrapAndLoad({
    runtime,
    applyStoredTransportPaths: opts?.applyStoredTransportPaths,
    loadEnvAndFileRegistry: () => {
      const envReg = RouterRegistry.fromEnvironment(runtime);
      return {
        profiles: envReg.list(),
        defaultRouter: envReg.getDefaultRouterId(),
      };
    },
  });
  const registry = new RouterRegistry(
    loaded.profiles,
    loaded.defaultRouter,
    loaded.runtime.configPath,
    {},
    loaded.runtime.persistPath,
    db
  );
  return {
    db,
    runtime: loaded.runtime,
    registry,
    bootstrappedNow: loaded.bootstrappedNow,
  };
}
