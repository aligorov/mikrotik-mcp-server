import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import { Server as HttpServer } from "node:http";
import express, { Express, NextFunction, Request, RequestHandler, Response } from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { GatewayRuntimeConfig } from "../config/schema.js";
import { RouterManager } from "../clients/router-manager.js";
import { SERVER_NAME, SERVER_VERSION, createMikrotikMcpServer } from "./mcp-factory.js";
import { mountDashboardRoutes } from "./dashboard.js";
import { createIpWhitelistMiddleware } from "./ip-filter.js";
import { IngestValidationError } from "../monitoring/alert-ingest.js";

interface ActiveSession {
  transport: StreamableHTTPServerTransport;
  openResponses: number;
  responses: Set<Response>;
  createdAt: number;
  lastActive: number;
  clientId: string;
  accessMode: "admin" | "readonly";
}

export interface HttpGatewayHandle {
  app: Express;
  server: HttpServer;
  close: () => Promise<void>;
}

const SESSION_IDLE_MS = 30 * 60_000;
const SESSION_MAX_AGE_MS = 24 * 60 * 60_000;
const MAX_SESSIONS = 1000;
const MAX_STATELESS_REQUESTS = 100;

function sha256Digest(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

function constantTimeTokenMatch(candidate: string, allowedDigests: Buffer[]): number {
  const candDigest = sha256Digest(candidate);
  let matchedIdx = -1;
  // Scan all digests without early return or length branching to avoid timing leaks
  for (let i = 0; i < allowedDigests.length; i++) {
    if (crypto.timingSafeEqual(candDigest, allowedDigests[i]) && matchedIdx === -1) {
      matchedIdx = i;
    }
  }
  return matchedIdx;
}

function createOriginValidationMiddleware(allowedOrigins: string[]): RequestHandler {
  const allowedSet = new Set(allowedOrigins.map((o) => o.replace(/\/$/, "")));
  return (req: Request, res: Response, next: NextFunction) => {
    const origin = req.headers.origin;
    if (!origin) {
      next();
      return;
    }
    const normalized = origin.replace(/\/$/, "");
    if (!allowedSet.has(normalized)) {
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: `Forbidden Origin: ${origin}` },
        id: null,
      });
      return;
    }
    next();
  };
}

const UNEXPANDED_PLACEHOLDER_RE = /^\[[A-Za-z_][A-Za-z0-9_-]*\]$/;

interface HostValidationPolicy {
  allowAny: boolean;
  exactHosts: Set<string>;
  wildcardSuffixes: string[];
}

function normalizeHostEntry(raw: string): string {
  const host = raw.trim();
  const candidate = net.isIP(host) === 6 ? `http://[${host}]` : host.includes("://") ? host : `http://${host}`;
  try {
    return new URL(candidate).hostname.toLowerCase();
  } catch {
    throw new Error(`Invalid MCP_ALLOWED_HOSTS entry: ${host}`);
  }
}

function buildHostValidationPolicy(runtime: GatewayRuntimeConfig): HostValidationPolicy {
  // Always keep loopback hosts allowed so container healthchecks (127.0.0.1/healthz)
  // and local loopback clients cannot break when an external domain is configured.
  const exactHosts = new Set<string>(["localhost", "127.0.0.1", "[::1]"]);
  if (!["0.0.0.0", "::", "[::]"].includes(runtime.httpHost)) {
    exactHosts.add(normalizeHostEntry(runtime.httpHost));
  }

  let allowAny = false;
  const wildcardSuffixes: string[] = [];

  for (const raw of runtime.allowedHosts) {
    const entry = raw.trim();
    if (!entry) continue;
    // RouterOS /app variables like [accessIP] may stay unexpanded if cloud/proxy is off.
    if (UNEXPANDED_PLACEHOLDER_RE.test(entry)) {
      console.warn(`[mikrotik-mcp-gateway] Ignoring unexpanded MCP_ALLOWED_HOSTS placeholder: ${entry}`);
      continue;
    }
    if (entry === "*") {
      if (
        runtime.allowInsecureNoAuth &&
        (runtime.bearerTokens ?? []).length === 0 &&
        (runtime.readOnlyTokens ?? []).length === 0
      ) {
        throw new Error(
          "Refusing wildcard MCP_ALLOWED_HOSTS=* when Bearer auth is disabled (MCP_ALLOW_INSECURE_NO_AUTH=true)."
        );
      }
      allowAny = true;
      continue;
    }

    const normalized = normalizeHostEntry(entry);
    if (normalized.startsWith("*.")) {
      const domain = normalized.slice(2);
      if (!domain || domain.includes("*") || domain.startsWith(".") || domain.endsWith(".")) {
        throw new Error(`Invalid MCP_ALLOWED_HOSTS wildcard entry: ${entry}`);
      }
      try {
        if (new URL(`http://${domain}`).hostname !== domain) {
          throw new Error("hostname mismatch");
        }
      } catch {
        throw new Error(`Invalid MCP_ALLOWED_HOSTS wildcard entry: ${entry}`);
      }
      const suffix = `.${domain}`;
      if (!wildcardSuffixes.includes(suffix)) {
        wildcardSuffixes.push(suffix);
      }
      continue;
    }
    if (normalized.includes("*")) {
      throw new Error(`Invalid MCP_ALLOWED_HOSTS wildcard entry: ${entry}`);
    }

    exactHosts.add(normalized);
  }

  return { allowAny, exactHosts, wildcardSuffixes };
}

function createHostValidationMiddleware(policy: HostValidationPolicy): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    const hostHeader = req.headers.host;
    if (!hostHeader) {
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Missing Host header" },
        id: null,
      });
      return;
    }

    let hostname: string;
    if (/[/?#@\s]/.test(hostHeader)) {
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: `Invalid Host header: ${hostHeader}` },
        id: null,
      });
      return;
    }
    try {
      hostname = new URL(`http://${hostHeader}`).hostname.toLowerCase();
    } catch {
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: `Invalid Host header: ${hostHeader}` },
        id: null,
      });
      return;
    }

    if (
      policy.allowAny ||
      policy.exactHosts.has(hostname) ||
      policy.wildcardSuffixes.some((suffix) => hostname.endsWith(suffix) && hostname.length > suffix.length)
    ) {
      next();
      return;
    }

    res.status(403).json({
      jsonrpc: "2.0",
      error: { code: -32000, message: `Invalid Host: ${hostname}` },
      id: null,
    });
  };
}

/**
 * Start the Streamable HTTP MCP Gateway server with Bearer token authentication,
 * Host/Origin validation, stateful + stateless MCP support, and session cleanup.
 */
export async function startHttpGateway(
  runtime: GatewayRuntimeConfig,
  manager: RouterManager
): Promise<HttpGatewayHandle> {
  const adminTokens = runtime.bearerTokens ?? [];
  const readOnlyTokens = runtime.readOnlyTokens ?? [];
  const ingestTokens = runtime.ingestTokens ?? [];
  const dbBootstrapped = Boolean(manager.db?.isBootstrapped());
  const dbHasPolicies = Boolean(manager.db?.hasAnyAccessPolicy());
  if (
    !runtime.allowInsecureNoAuth &&
    !dbHasPolicies &&
    adminTokens.length === 0 &&
    readOnlyTokens.length === 0 &&
    ingestTokens.length === 0
  ) {
    throw new Error(
      "Refusing to start HTTP gateway without Bearer auth: set MCP_BEARER_TOKEN (or MCP_BEARER_TOKENS / MCP_READONLY_TOKENS / MCP_INGEST_TOKENS), " +
        "or explicitly set MCP_ALLOW_INSECURE_NO_AUTH=true for isolated local testing."
    );
  }

  const hostPolicy = buildHostValidationPolicy(runtime);

  const app = express();
  // Validate Host before parsing JSON bodies, matching SDK DNS-rebinding behavior.
  app.use(createHostValidationMiddleware(hostPolicy));
  app.use(express.json({ limit: "256kb" }));

  if (runtime.allowedOrigins.length > 0) {
    app.use(createOriginValidationMiddleware(runtime.allowedOrigins));
  }

  // Minimal health check (never leaks credentials, IPs, or router internals)
  app.get("/healthz", (_req: Request, res: Response) => {
    res.status(200).json({
      status: "ok",
      service: SERVER_NAME,
      version: SERVER_VERSION,
      routersConfigured: manager.registry.list().length,
    });
  });

  if ((runtime.allowedClientIps ?? []).length > 0) {
    app.use(
      createIpWhitelistMiddleware(runtime.allowedClientIps ?? [], {
        contextName: "MCP Gateway",
        envVarName: "MCP_ALLOWED_CLIENT_IPS",
        trustedProxies: runtime.trustedProxies ?? [],
      })
    );
  }

  const authMiddlewares: RequestHandler[] = [];
  const adminDigests = adminTokens.map(sha256Digest);
  const readOnlyDigests = readOnlyTokens.map(sha256Digest);
  const ingestDigests = ingestTokens.map(sha256Digest);
  const authRequired =
    dbBootstrapped
      ? dbHasPolicies
      : adminDigests.length > 0 || readOnlyDigests.length > 0 || ingestDigests.length > 0;

  if (authRequired) {
    authMiddlewares.push(
      requireBearerAuth({
        verifier: {
          verifyAccessToken: async (token: string) => {
            if (manager.db?.isBootstrapped()) {
              const policy = manager.db.verifyBearerToken(token);
              if (policy) {
                const scope =
                  policy.role === "admin"
                    ? "mikrotik:admin"
                    : policy.role === "ingest"
                      ? "mikrotik:ingest"
                      : "mikrotik:read";
                return {
                  token,
                  clientId: `gateway-${policy.role}-${policy.id}`,
                  scopes: [scope],
                  expiresAt: Math.floor(Date.now() / 1000) + 3600,
                  extra: {
                    policyId: policy.id,
                    denyPowerActions: policy.denyPowerActions,
                  },
                };
              }
              throw new InvalidTokenError("Invalid bearer token");
            }
            const adminIdx = constantTimeTokenMatch(token, adminDigests);
            if (adminIdx >= 0) {
              return {
                token,
                clientId: `gateway-admin-${adminIdx + 1}`,
                scopes: ["mikrotik:admin"],
                expiresAt: Math.floor(Date.now() / 1000) + 3600,
              };
            }
            const roIdx = constantTimeTokenMatch(token, readOnlyDigests);
            if (roIdx >= 0) {
              return {
                token,
                clientId: `gateway-ro-${roIdx + 1}`,
                scopes: ["mikrotik:read"],
                expiresAt: Math.floor(Date.now() / 1000) + 3600,
              };
            }
            const ingestIdx = constantTimeTokenMatch(token, ingestDigests);
            if (ingestIdx >= 0) {
              return {
                token,
                clientId: `gateway-ingest-${ingestIdx + 1}`,
                scopes: ["mikrotik:ingest"],
                expiresAt: Math.floor(Date.now() / 1000) + 3600,
              };
            }
            throw new InvalidTokenError("Invalid bearer token");
          },
        },
      })
    );
  }

  const requireScopes = (allowedScopes: string[], isJsonRpc = false): RequestHandler =>
    (req, res, next) => {
      if (!authRequired) {
        next();
        return;
      }
      const scopes = req.auth?.scopes ?? [];
      if (scopes.some((s) => allowedScopes.includes(s))) {
        next();
        return;
      }
      const msg = `Access denied: Bearer token scope (${scopes.join(",") || "none"}) cannot access this endpoint (requires one of: ${allowedScopes.join(", ")}).`;
      if (isJsonRpc) {
        res.status(403).json({
          jsonrpc: "2.0",
          error: { code: -32003, message: msg },
          id: null,
        });
      } else {
        res.status(403).json({ error: msg });
      }
    };

  const resolveAccessMode = (req: Request): "admin" | "readonly" => {
    const dbReadOnly = manager.db?.getPersistedSettings()?.readOnlyMode;
    if (runtime.readOnlyMode || dbReadOnly) return "readonly";
    const scopes = req.auth?.scopes ?? [];
    if (scopes.includes("mikrotik:admin")) return "admin";
    if (scopes.includes("mikrotik:read")) return "readonly";
    return "admin";
  };

  const resolveDenyPowerForRequest = (req: Request): boolean => {
    const tokenDenyPower = Boolean(req.auth?.extra?.denyPowerActions);
    return manager.getEffectiveDenyPowerActions(Boolean(runtime.denyPowerActions || tokenDenyPower));
  };

  const statelessMode =
    runtime.sessionMode === "stateless" ||
    process.env.MCP_SESSION_MODE?.trim().toLowerCase() === "stateless";
  const enableJsonResponse =
    runtime.jsonResponse === true ||
    process.env.MCP_JSON_RESPONSE?.trim().toLowerCase() === "true";

  const sessions = new Map<string, ActiveSession>();
  const statelessCleanups = new Set<() => Promise<void>>();
  const requestClientId = (req: Request) => req.auth?.clientId ?? "insecure-no-auth";

  const trackResponse = (session: ActiveSession, res: Response) => {
    if (!res.socket || res.destroyed) return;
    session.openResponses++;
    session.responses.add(res);
    session.lastActive = Date.now();
    res.on("close", () => {
      session.responses.delete(res);
      session.openResponses = Math.max(0, session.openResponses - 1);
      session.lastActive = Date.now();
    });
  };

  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    const idleCutoff = now - SESSION_IDLE_MS;
    const maxAgeCutoff = now - SESSION_MAX_AGE_MS;
    for (const session of sessions.values()) {
      const idleExpired =
        session.openResponses === 0 && session.lastActive < idleCutoff;
      const maxAgeExpired = session.createdAt < maxAgeCutoff;
      if (idleExpired || maxAgeExpired) {
        session.transport.close().catch(() => {});
      }
    }
  }, 60_000);
  cleanupInterval.unref();

  const postHandler: RequestHandler = async (req: Request, res: Response) => {
    try {
      if (statelessMode) {
        if (statelessCleanups.size >= MAX_STATELESS_REQUESTS) {
          res.status(503).json({
            jsonrpc: "2.0",
            error: { code: -32000, message: "Too many active stateless requests" },
            id: null,
          });
          return;
        }
        let activeTools = 0;
        let responseClosed = false;
        const releaseIfIdle = () => {
          if (responseClosed && activeTools === 0) statelessCleanups.delete(cleanup);
        };
        const accessMode = resolveAccessMode(req);
        const mcpServer = createMikrotikMcpServer(manager, {
          accessMode,
          denyPowerActions: resolveDenyPowerForRequest(req),
          onToolStart: () => {
            // The SDK may finish validation after the HTTP client has gone away.
            if (responseClosed) throw new Error("Client disconnected before tool execution");
            activeTools++;
            return () => {
              activeTools--;
              releaseIfIdle();
            };
          },
        });
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
          enableJsonResponse,
        });
        let closing: Promise<void> | undefined;
        const cleanup = () => {
          responseClosed = true;
          // Closing the SDK transport alone does not terminate pending JSON responses.
          if (!res.writableEnded && !res.destroyed) res.destroy();
          closing ??= (async () => {
            await transport.close().catch(() => {});
            await mcpServer.close().catch(() => {});
            releaseIfIdle();
          })();
          return closing;
        };
        statelessCleanups.add(cleanup);
        res.once("close", () => { void cleanup(); });
        try {
          await mcpServer.connect(transport);
          if (!res.destroyed) await transport.handleRequest(req, res, req.body);
        } catch (error) {
          await cleanup();
          throw error;
        } finally {
          if (res.writableEnded || res.destroyed) await cleanup();
        }
        return;
      }

      const rawSid = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(rawSid) ? rawSid[0] : rawSid;
      const existing = sessionId ? sessions.get(sessionId) : undefined;

      if (existing && existing.clientId === requestClientId(req)) {
        trackResponse(existing, res);
        await existing.transport.handleRequest(req, res, req.body);
        return;
      }

      if (!sessionId && isInitializeRequest(req.body)) {
        if (sessions.size >= MAX_SESSIONS) {
          res.status(503).json({
            jsonrpc: "2.0",
            error: { code: -32000, message: "Too many open sessions" },
            id: null,
          });
          return;
        }

        const accessMode = resolveAccessMode(req);
        const mcpServer = createMikrotikMcpServer(manager, {
          accessMode,
          denyPowerActions: resolveDenyPowerForRequest(req),
        });
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => crypto.randomUUID(),
          enableJsonResponse,
          onsessioninitialized: (sid: string) => {
            const now = Date.now();
            sessions.set(sid, {
              transport,
              openResponses: 0,
              responses: new Set(),
              createdAt: now,
              lastActive: now,
              clientId: requestClientId(req),
              accessMode,
            });
          },
        });

        transport.onclose = () => {
          const sid = transport.sessionId;
          const session = sid ? sessions.get(sid) : undefined;
          for (const response of session?.responses ?? []) {
            // DELETE still needs to send its normal success response after closing.
            if (response.req.method !== "DELETE" && !response.writableEnded && !response.destroyed) {
              response.destroy();
            }
          }
          if (sid) sessions.delete(sid);
          mcpServer.close().catch(() => {});
        };

        await mcpServer.connect(transport);
        await transport.handleRequest(req, res, req.body);
        return;
      }

      if (sessionId) {
        res.status(404).json({
          jsonrpc: "2.0",
          error: { code: -32001, message: "Session not found" },
          id: null,
        });
        return;
      }

      res.status(400).json({
        jsonrpc: "2.0",
        error: {
          code: -32000,
          message: "Bad Request: No valid session ID provided",
        },
        id: null,
      });
    } catch (error) {
      console.error("[mikrotik-mcp-server] HTTP POST error:", error);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        });
      }
    }
  };

  const getHandler: RequestHandler = async (req: Request, res: Response) => {
    try {
      if (statelessMode) {
        res.status(405).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Method not allowed in stateless mode." },
          id: null,
        });
        return;
      }
      const rawSid = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(rawSid) ? rawSid[0] : rawSid;
      if (!sessionId) {
        res.status(400).send("Missing mcp-session-id header");
        return;
      }
      const session = sessions.get(sessionId);
      if (!session || session.clientId !== requestClientId(req)) {
        res.status(404).json({
          jsonrpc: "2.0",
          error: { code: -32001, message: "Session not found" },
          id: null,
        });
        return;
      }
      trackResponse(session, res);
      await session.transport.handleRequest(req, res);
    } catch (error) {
      console.error("[mikrotik-mcp-server] HTTP GET error:", error);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        });
      }
    }
  };

  const deleteHandler: RequestHandler = async (req: Request, res: Response) => {
    try {
      if (statelessMode) {
        res.status(405).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Method not allowed in stateless mode." },
          id: null,
        });
        return;
      }
      const rawSid = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(rawSid) ? rawSid[0] : rawSid;
      if (!sessionId) {
        res.status(400).send("Missing mcp-session-id header");
        return;
      }
      const session = sessions.get(sessionId);
      if (!session || session.clientId !== requestClientId(req)) {
        res.status(404).json({
          jsonrpc: "2.0",
          error: { code: -32001, message: "Session not found" },
          id: null,
        });
        return;
      }
      trackResponse(session, res);
      await session.transport.handleRequest(req, res);
    } catch (error) {
      console.error("[mikrotik-mcp-server] HTTP DELETE error:", error);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        });
      }
    }
  };

  const mcpScopeGuard = requireScopes(["mikrotik:admin", "mikrotik:read"], true);
  const dashboardAuthMiddlewares = [
    ...authMiddlewares,
    requireScopes(["mikrotik:admin", "mikrotik:read"], false),
  ];

  app.post(runtime.httpPath, ...authMiddlewares, mcpScopeGuard, postHandler);
  app.get(runtime.httpPath, ...authMiddlewares, mcpScopeGuard, getHandler);
  app.delete(runtime.httpPath, ...authMiddlewares, mcpScopeGuard, deleteHandler);

  const ingestMiddlewares: RequestHandler[] = [];
  if ((runtime.ingestAllowedIps ?? []).length > 0) {
    ingestMiddlewares.push(
      createIpWhitelistMiddleware(runtime.ingestAllowedIps ?? [], {
        contextName: "Alert Ingest API",
        envVarName: "MCP_INGEST_ALLOWED_IPS",
        trustedProxies: runtime.trustedProxies ?? [],
      })
    );
  }
  ingestMiddlewares.push(
    ...authMiddlewares,
    requireScopes(["mikrotik:ingest", "mikrotik:admin"], false)
  );

  app.post("/api/ingest/alerts", ...ingestMiddlewares, (req: Request, res: Response) => {
    try {
      const routerHeader = req.headers["x-mikrotik-router"];
      const routerQuery = typeof req.query.router === "string" ? req.query.router : undefined;
      const routerOverride =
        routerQuery ?? (typeof routerHeader === "string" ? routerHeader : undefined);
      const summary = manager.alertIngestor.ingestPayload(req.body, { routerOverride });
      res.status(202).json({
        ok: true,
        ...summary,
      });
    } catch (err) {
      if (err instanceof IngestValidationError) {
        res.status(err.statusCode).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  if (runtime.dashboardEnabled !== false) {
    mountDashboardRoutes(
      app,
      manager,
      dashboardAuthMiddlewares,
      runtime.readOnlyMode ?? false,
      runtime.dashboardAllowedIps ?? [],
      runtime.trustedProxies ?? []
    );
  }

  const server = await new Promise<HttpServer>((resolve, reject) => {
    const httpServer = app.listen(runtime.httpPort, runtime.httpHost, () => {
      resolve(httpServer);
    });
    httpServer.once("error", reject);
  });

  const healthStateFile = process.env.MCP_HEALTH_STATE_FILE?.trim();
  if (healthStateFile) {
    try {
      const boundAddr = server.address();
      const boundPort =
        boundAddr && typeof boundAddr === "object" ? boundAddr.port : runtime.httpPort;
      const healthHost =
        runtime.httpHost === "::1" || runtime.httpHost === "[::1]"
          ? "[::1]"
          : "127.0.0.1";
      fs.writeFileSync(healthStateFile, `http://${healthHost}:${boundPort}/healthz`, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch {
      // Best-effort runtime health state marker
    }
  }

  const close = async () => {
    if (healthStateFile) {
      try {
        fs.rmSync(healthStateFile, { force: true });
      } catch {
        // Ignore cleanup errors
      }
    }
    clearInterval(cleanupInterval);
    for (const session of sessions.values()) {
      await session.transport.close().catch(() => {});
    }
    sessions.clear();
    await Promise.all([...statelessCleanups].map((cleanup) => cleanup()));
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  };

  return { app, server, close };
}
