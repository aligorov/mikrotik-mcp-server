import fs from "node:fs";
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

  const singleToken = process.env.MCP_BEARER_TOKEN?.trim();
  const multiTokens = parseListEnv(process.env.MCP_BEARER_TOKENS);
  const bearerTokens = Array.from(
    new Set([...(singleToken ? [singleToken] : []), ...multiTokens])
  );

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

  return {
    transport,
    httpHost,
    httpPort,
    httpPath,
    bearerTokens,
    allowInsecureNoAuth,
    allowedHosts,
    allowedOrigins,
    configPath,
    defaultRouter,
    auditLogPath,
    routerAuditLog,
    routerLogMarkers,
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

function loadProfileFromSingleEnv(): RouterProfile | undefined {
  const host = process.env.MIKROTIK_HOST?.trim();
  if (!host) return undefined;

  const id = process.env.MIKROTIK_ROUTER_ID?.trim() || "default";
  const username = process.env.MIKROTIK_USERNAME?.trim() || "admin";
  const password = process.env.MIKROTIK_PASSWORD ?? "";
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
  const restProtocol = restProtocolRaw === "http" ? "http" : "https";
  const restPort = parseOptionalIntEnv(process.env.MIKROTIK_REST_PORT);

  const apiEnabled = parseBooleanEnv(process.env.MIKROTIK_API_ENABLED, true);
  const apiTls = parseBooleanEnv(process.env.MIKROTIK_API_TLS, true);
  const apiPort = parseOptionalIntEnv(process.env.MIKROTIK_API_PORT);

  return RouterProfileSchema.parse({
    id,
    host,
    description: "Configured via MIKROTIK_HOST environment variables",
    tags: ["env"],
    transportPreference,
    username,
    password,
    rest: {
      enabled: restEnabled,
      protocol: restProtocol,
      port: restPort,
      basePath: process.env.MIKROTIK_REST_BASE_PATH?.trim() || "/rest",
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
  });
}

/**
 * Thread-safe in-memory registry of multi-router profiles.
 */
export class RouterRegistry {
  private readonly profiles = new Map<string, RouterProfile>();
  private defaultRouterId?: string;
  readonly configPath?: string;
  private readonly rawFileRouters: Map<string, unknown>;
  private readonly runtimeModifiedIds = new Set<string>();

  constructor(
    initialProfiles: RouterProfile[] = [],
    defaultRouterId?: string,
    configPath?: string,
    rawFileRouters: Record<string, unknown> = {}
  ) {
    this.configPath = configPath;
    this.rawFileRouters = new Map(Object.entries(rawFileRouters));
    for (const p of initialProfiles) {
      this.profiles.set(p.id, p);
    }
    this.setDefaultRouter(defaultRouterId);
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

    const envSingle = loadProfileFromSingleEnv();
    if (envSingle) {
      const idx = profiles.findIndex((existing) => existing.id === envSingle.id);
      if (idx >= 0) profiles[idx] = envSingle;
      else profiles.push(envSingle);
    }

    const defaultId =
      runtime.defaultRouter ??
      fileDefault ??
      (profiles.length === 1 ? profiles[0].id : undefined);

    return new RouterRegistry(
      profiles,
      defaultId,
      runtime.configPath,
      rawFileRouters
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
      return;
    }
    if (!this.profiles.has(routerId)) {
      throw new MikroTikError(
        `Default router '${routerId}' is not present in registry.`,
        { protocol: "gateway" }
      );
    }
    this.defaultRouterId = routerId;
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
    if (makeDefault || this.profiles.size === 1) {
      this.defaultRouterId = validated.id;
    }
    return validated;
  }

  remove(routerId: string): boolean {
    const deleted = this.profiles.delete(routerId);
    this.rawFileRouters.delete(routerId);
    this.runtimeModifiedIds.delete(routerId);
    if (deleted && this.defaultRouterId === routerId) {
      this.defaultRouterId =
        this.profiles.size === 1 ? this.profiles.keys().next().value : undefined;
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
