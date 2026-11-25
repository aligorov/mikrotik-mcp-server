import fs from "node:fs";
import net from "node:net";
import https from "node:https";
import http from "node:http";
import axios, { AxiosInstance, AxiosRequestConfig } from "axios";
import { RouterProfile, resolveRestPort } from "../config/schema.js";
import { MikroTikError, hintForRestStatus } from "./errors.js";

export interface RestRequestOptions {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  queryParams?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  timeoutMs?: number;
}

export interface RestPrintOptions {
  menuPath: string;
  proplist?: string[] | string;
  query?: string[];
  orderBy?: string;
  extraParams?: Record<string, unknown>;
}

/**
 * Normalize a RouterOS menu or item path to `/rest/<normalized>` (without double slashes).
 */
export function buildRestPath(basePath: string, rawPath: string): string {
  const cleanBase = `/${basePath.replace(/^\/+|\/+$/g, "")}`;
  let clean = rawPath.trim().replace(/^\/+/, "");
  if (clean.includes("?") || clean.includes("#") || clean.includes("\0") || clean.includes("\\")) {
    throw new MikroTikError(
      `Invalid REST path '${rawPath}': query strings, fragments, backslashes, or null bytes are not allowed.`,
      { protocol: "rest" }
    );
  }
  if (clean.startsWith("rest/")) {
    clean = clean.slice("rest/".length);
  } else if (clean === "rest") {
    clean = "";
  }
  const rawSegments = clean.split("/").filter((seg) => seg.length > 0);
  const encodedSegments = rawSegments.map((seg) => {
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      // Keep raw segment if not percent-encoded
    }
    if (
      seg === "." ||
      seg === ".." ||
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("\0")
    ) {
      throw new MikroTikError(
        `Invalid REST path segment '${seg}': path traversal is not permitted.`,
        { protocol: "rest" }
      );
    }
    return encodeURIComponent(seg);
  });
  return encodedSegments.length > 0
    ? `${cleanBase}/${encodedSegments.join("/")}`
    : cleanBase;
}

const DISCRIMINATOR_KEYS = ["target", "type", "action", "mode", "chain"] as const;

/**
 * RouterOS REST PUT/PATCH parses keys sequentially, so discriminator attributes
 * (e.g. `target` on `/system/logging/action`) must precede dependent properties.
 */
export function orderRouterOsBodyKeys(body: unknown): unknown {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return body;
  }
  const src = body as Record<string, unknown>;
  const ordered: Record<string, unknown> = {};
  for (const key of DISCRIMINATOR_KEYS) {
    if (Object.prototype.hasOwnProperty.call(src, key) && src[key] !== undefined) {
      ordered[key] = src[key];
    }
  }
  for (const [k, v] of Object.entries(src)) {
    if (!Object.prototype.hasOwnProperty.call(ordered, k)) {
      ordered[k] = v;
    }
  }
  return ordered;
}

/**
 * RouterOS 7.24+ REST API client (HTTP / HTTPS with Basic Auth).
 */
export class RouterOsRestClient {
  private readonly profile: RouterProfile;
  private readonly client: AxiosInstance;
  private readonly baseUrl: string;
  private readonly httpAgent?: http.Agent;
  private readonly httpsAgent?: https.Agent;
  private activeRequests = 0;
  private readonly waitQueue: Array<() => void> = [];
  private readonly maxConcurrent = 3;

  constructor(profile: RouterProfile) {
    this.profile = profile;
    const rest = profile.rest;
    const port = resolveRestPort(rest);
    const defaultPort = rest.protocol === "https" ? 443 : 80;
    const portSuffix = port === defaultPort ? "" : `:${port}`;
    const hostAuthority =
      net.isIP(profile.host) === 6 ? `[${profile.host}]` : profile.host;
    this.baseUrl = `${rest.protocol}://${hostAuthority}${portSuffix}`;

    if (rest.protocol === "https") {
      let ca: Buffer | undefined;
      if (rest.caCertPath !== undefined) {
        try {
          ca = fs.readFileSync(rest.caCertPath);
        } catch {
          throw new MikroTikError("Unable to read configured REST CA certificate.", {
            routerId: profile.id,
            protocol: "rest",
            hint: "Check rest.caCertPath points to a readable CA certificate file.",
          });
        }
      }
      this.httpsAgent = new https.Agent({
        rejectUnauthorized: rest.tlsVerify,
        ca,
        keepAlive: true,
        maxSockets: 3,
      });
    } else {
      this.httpAgent = new http.Agent({ keepAlive: true, maxSockets: 3 });
    }

    this.client = axios.create({
      baseURL: this.baseUrl,
      timeout: rest.timeoutMs,
      maxRedirects: 0,
      maxContentLength: 64 * 1024 * 1024,
      maxBodyLength: 16 * 1024 * 1024,
      auth: {
        username: profile.username,
        password: profile.password,
      },
      headers: {
        Accept: "application/json",
      },
      httpsAgent: this.httpsAgent,
      httpAgent: this.httpAgent,
      // Treat 2xx as success; 4xx/5xx raise AxiosError so we extract ROS error body cleanly
      validateStatus: (status) => status >= 200 && status < 300,
    });
  }

  close(): void {
    this.httpAgent?.destroy();
    this.httpsAgent?.destroy();
  }

  getUrl(): string {
    return `${this.baseUrl}${this.profile.rest.basePath}`;
  }

  private async withSlot<T>(fn: () => Promise<T>): Promise<T> {
    if (this.activeRequests >= this.maxConcurrent) {
      await new Promise<void>((resolve) => {
        this.waitQueue.push(resolve);
      });
    } else {
      this.activeRequests++;
    }
    try {
      return await fn();
    } finally {
      const next = this.waitQueue.shift();
      // Transfer the reserved slot directly; new arrivals must not overtake a waiter.
      if (next) next();
      else this.activeRequests--;
    }
  }

  private isTransientReset(err: unknown): boolean {
    if (!axios.isAxiosError(err) || err.response) return false;
    const code = err.code ?? "";
    const msg = (err.message ?? "").toLowerCase();
    return (
      code === "ECONNRESET" ||
      code === "EPIPE" ||
      msg.includes("socket hang up")
    );
  }

  async request<T = unknown>(opts: RestRequestOptions): Promise<T> {
    const restPath = buildRestPath(this.profile.rest.basePath, opts.path);
    const config: AxiosRequestConfig = {
      method: opts.method,
      url: restPath,
      timeout: opts.timeoutMs ?? this.profile.rest.timeoutMs,
    };

    if (opts.queryParams) {
      const cleanParams: Record<string, string> = {};
      for (const [k, v] of Object.entries(opts.queryParams)) {
        if (v !== undefined) {
          cleanParams[k] = String(v);
        }
      }
      if (Object.keys(cleanParams).length > 0) {
        config.params = cleanParams;
      }
    }

    const effectiveBody =
      opts.body !== undefined
        ? orderRouterOsBodyKeys(opts.body)
        : opts.method === "POST"
          ? {}
          : undefined;

    if (effectiveBody !== undefined) {
      config.data = effectiveBody;
      config.headers = {
        "Content-Type": "application/json",
      };
    }

    const isIdempotentRead =
      opts.method === "GET" ||
      (opts.method === "POST" && restPath.endsWith("/print"));

    return this.withSlot(async () => {
      try {
        const resp = await this.client.request<T>(config);
        return resp.data;
      } catch (err) {
        if (isIdempotentRead && this.isTransientReset(err)) {
          await new Promise((r) => setTimeout(r, 80));
          try {
            const retryResp = await this.client.request<T>(config);
            return retryResp.data;
          } catch (retryErr) {
            throw this.normalizeError(retryErr, opts.method, restPath);
          }
        }
        throw this.normalizeError(err, opts.method, restPath);
      }
    });
  }

  async get<T = unknown>(
    path: string,
    queryParams?: Record<string, string | number | boolean | undefined>
  ): Promise<T> {
    return this.request<T>({ method: "GET", path, queryParams });
  }

  async put<T = unknown>(path: string, body: Record<string, unknown>): Promise<T> {
    return this.request<T>({ method: "PUT", path, body });
  }

  async patch<T = unknown>(
    path: string,
    body: Record<string, unknown>
  ): Promise<T> {
    return this.request<T>({ method: "PATCH", path, body });
  }

  async delete<T = unknown>(path: string): Promise<T> {
    return this.request<T>({ method: "DELETE", path });
  }

  async post<T = unknown>(
    path: string,
    body?: Record<string, unknown>,
    timeoutMs?: number
  ): Promise<T> {
    return this.request<T>({
      method: "POST",
      path,
      body: body ?? {},
      timeoutMs,
    });
  }

  /**
   * Execute `<menu>/print` over REST POST, supporting .proplist, .query (RPN stack),
   * and RouterOS 7.24+ `order-by`.
   */
  async print(opts: RestPrintOptions): Promise<Record<string, unknown>[]> {
    const cleanMenu = opts.menuPath.replace(/^\/+|\/+$/g, "");
    const body: Record<string, unknown> = { ...(opts.extraParams ?? {}) };

    if (opts.proplist !== undefined) {
      const propStr = Array.isArray(opts.proplist)
        ? opts.proplist.map((s) => s.trim()).filter(Boolean).join(",")
        : opts.proplist.trim();
      if (propStr.length > 0) {
        body[".proplist"] = propStr;
      }
    }
    if (opts.query && opts.query.length > 0) {
      body[".query"] = opts.query;
    }
    if (opts.orderBy && opts.orderBy.trim().length > 0) {
      body["order-by"] = opts.orderBy.trim();
    }

    const result = await this.post<unknown>(`${cleanMenu}/print`, body);
    if (Array.isArray(result)) {
      return result as Record<string, unknown>[];
    }
    if (result && typeof result === "object") {
      return [result as Record<string, unknown>];
    }
    return [];
  }

  private normalizeError(
    err: unknown,
    method: string,
    restPath: string
  ): MikroTikError {
    if (axios.isAxiosError(err)) {
      // Never attach raw AxiosError as `cause`, because Axios config embeds Basic Auth credentials
      const safeCause = new Error(err.message);
      if (err.response) {
        const status = err.response.status;
        const data = err.response.data as
          | { error?: number; message?: string; detail?: string }
          | string
          | undefined;
        const messageText =
          typeof data === "object" && data !== null && data.message
            ? data.message
            : typeof data === "string" && data.trim()
              ? data.trim()
              : err.message;
        const detail =
          typeof data === "object" && data !== null ? data.detail : undefined;

        return new MikroTikError(
          `${method} ${restPath} failed (${messageText})`,
          {
            routerId: this.profile.id,
            protocol: "rest",
            statusCode: status,
            detail,
            hint: hintForRestStatus(status, detail, messageText),
            cause: safeCause,
          }
        );
      }

      if (err.code === "ECONNABORTED" || err.code === "ETIMEDOUT") {
        return new MikroTikError(
          `${method} ${restPath} timed out after ${this.profile.rest.timeoutMs}ms`,
          {
            routerId: this.profile.id,
            protocol: "rest",
            hint: "Check router reachability, or remember REST API aborts commands >60s (use async /execute or Binary API).",
            cause: safeCause,
          }
        );
      }

      return new MikroTikError(
        `${method} ${restPath} network/TLS error: ${err.message}`,
        {
          routerId: this.profile.id,
          protocol: "rest",
          detail: err.code,
          hint: "Check host/port, /ip/service (www/www-ssl), firewall rules, or set rest.tlsVerify=false for self-signed certificates.",
          cause: safeCause,
        }
      );
    }

    return new MikroTikError(
      `${method} ${restPath} failed: ${err instanceof Error ? err.message : String(err)}`,
      {
        routerId: this.profile.id,
        protocol: "rest",
        cause: err instanceof Error ? new Error(err.message) : undefined,
      }
    );
  }
}
