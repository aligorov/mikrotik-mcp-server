import { z } from "zod";

export const TransportPreferenceSchema = z.enum(["auto", "rest", "api"]);
export type TransportPreference = z.infer<typeof TransportPreferenceSchema>;

export const RestConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
    protocol: z.enum(["https", "http"]).default("https"),
    port: z.number().int().min(1).max(65535).optional(),
    basePath: z.string().min(1).default("/rest"),
    tlsVerify: z.boolean().default(true),
    caCertPath: z.string().optional(),
    timeoutMs: z.number().int().min(500).max(120000).default(30000),
  })
  .strict();

export type RestConfig = z.infer<typeof RestConfigSchema>;

export const ApiConfigSchema = z
  .object({
    enabled: z.boolean().default(true),
    tls: z.boolean().default(true),
    port: z.number().int().min(1).max(65535).optional(),
    tlsVerify: z.boolean().default(true),
    caCertPath: z.string().optional(),
    timeoutMs: z.number().int().min(500).max(120000).default(15000),
  })
  .strict();

export type ApiConfig = z.infer<typeof ApiConfigSchema>;

export const RouterProfileSchema = z
  .object({
    id: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-zA-Z0-9._-]+$/, "Router ID must match [a-zA-Z0-9._-]+"),
    host: z.string().min(1, "Router host/IP is required"),
    description: z.string().max(300).optional(),
    tags: z.array(z.string().min(1).max(40)).max(50).default([]),
    transportPreference: TransportPreferenceSchema.default("auto"),
    username: z.string().min(1, "Router username is required"),
    password: z.string().default(""),
    readUsername: z
      .string()
      .min(1)
      .optional()
      .describe("Optional separate read-only RouterOS username (group 'read,api,rest-api') used for read operations"),
    readPassword: z
      .string()
      .optional()
      .describe("Optional password for readUsername"),
    rest: RestConfigSchema.prefault({}),
    api: ApiConfigSchema.prefault({}),
  })
  .strict();

export type RouterProfile = z.infer<typeof RouterProfileSchema>;

export const RoutersFileSchema = z
  .object({
    defaultRouter: z.string().min(1).optional(),
    routers: z.record(
      z.string().min(1),
      RouterProfileSchema.omit({ id: true })
    ),
  })
  .strict();

export type RoutersFile = z.infer<typeof RoutersFileSchema>;

export interface GatewayRuntimeConfig {
  transport: "http" | "stdio";
  httpHost: string;
  httpPort: number;
  httpPath: string;
  bearerTokens: string[];
  readOnlyTokens?: string[];
  ingestTokens?: string[];
  readOnlyMode?: boolean;
  denyPowerActions?: boolean;
  allowInsecureNoAuth: boolean;
  allowedHosts: string[];
  allowedOrigins: string[];
  configPath?: string;
  persistPath?: string;
  dbPath?: string;
  incidentsDbPath?: string;
  defaultRouter?: string;
  auditLogPath?: string;
  routerAuditLog?: boolean;
  routerLogMarkers?: boolean;
  snapshotDir?: string;
  watchEnabled?: boolean;
  watchIntervalSec?: number;
  alertWebhookUrl?: string;
  alertWebhookSecret?: string;
  dashboardEnabled?: boolean;
  dashboardAllowedIps?: string[];
  allowedClientIps?: string[];
  ingestAllowedIps?: string[];
  trustedProxies?: string[];
  sessionMode?: "stateful" | "stateless";
  jsonResponse?: boolean;
  allowPrivateWebhooks?: boolean;
  upgradeFeedUrl?: string;
  changelogCdnUrl?: string;
  timezone?: string;
  idsAutoBanEnabled?: boolean;
  idsAutoBanRouter?: string;
  idsAutoBanTimeout?: string;
  idsAutoBanCrowdSecOnly?: boolean;
  idsAutoBanMinSeverity?: "critical" | "warning";
}

export function resolveRestPort(rest: RestConfig): number {
  if (rest.port !== undefined) return rest.port;
  return rest.protocol === "https" ? 443 : 80;
}

export function resolveApiPort(api: ApiConfig): number {
  if (api.port !== undefined) return api.port;
  return api.tls ? 8729 : 8728;
}
