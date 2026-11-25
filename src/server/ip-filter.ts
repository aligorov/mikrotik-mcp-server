import net from "node:net";
import { NextFunction, Request, RequestHandler, Response } from "express";

export interface ParsedIp {
  version: 4 | 6;
  value: bigint;
}

function escapeHtml(raw: string): string {
  return raw.replace(
    /[&<>"']/g,
    (ch) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[ch] ?? ch
  );
}

function stripIpv4MappedPrefix(rawIp: string): string {
  const trimmed = rawIp.trim();
  return /^::ffff:/i.test(trimmed) ? trimmed.slice(7) : trimmed;
}

export function isLoopbackIp(rawIp: string): boolean {
  const norm = stripIpv4MappedPrefix(rawIp).toLowerCase();
  return norm === "127.0.0.1" || norm === "::1" || norm === "localhost";
}

export function parseIp(rawIp: string): ParsedIp | null {
  const ip = stripIpv4MappedPrefix(rawIp);
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
      return null;
    }
    const n = BigInt(
      ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
    );
    return { version: 4, value: n };
  }
  if (net.isIPv6(ip)) {
    let full = ip;
    if (ip.includes("::")) {
      const sides = ip.split("::");
      if (sides.length > 2) return null;
      const left = sides[0] ? sides[0].split(":") : [];
      const right = sides[1] ? sides[1].split(":") : [];
      const fillCount = 8 - (left.length + right.length);
      if (fillCount < 0) return null;
      const fill = new Array(fillCount).fill("0");
      full = [...left, ...fill, ...right].join(":");
    }
    const blocks = full.split(":");
    if (blocks.length !== 8) return null;
    const hex = blocks.map((b) => b.padStart(4, "0")).join("");
    if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
    return { version: 6, value: BigInt(`0x${hex}`) };
  }
  return null;
}

export function matchCidr(clientIp: string, rule: string): boolean {
  const trimmedRule = rule.trim();
  if (!trimmedRule) return false;
  if (trimmedRule === "*") return parseIp(clientIp) !== null;
  const slashIdx = trimmedRule.indexOf("/");
  const subnet =
    slashIdx !== -1 ? trimmedRule.slice(0, slashIdx).trim() : trimmedRule;
  const maskStr =
    slashIdx !== -1 ? trimmedRule.slice(slashIdx + 1).trim() : undefined;

  if (maskStr !== undefined && !/^\d{1,3}$/.test(maskStr)) {
    return false;
  }

  const client = parseIp(clientIp);
  const target = parseIp(subnet);
  if (!client || !target || client.version !== target.version) {
    return false;
  }
  const maxBits = client.version === 4 ? 32 : 128;
  const bits = maskStr !== undefined ? Number.parseInt(maskStr, 10) : maxBits;
  if (!Number.isInteger(bits) || bits < 0 || bits > maxBits) {
    return false;
  }
  if (bits === 0) return true;
  const shift = BigInt(maxBits - bits);
  return client.value >> shift === target.value >> shift;
}

function isTrustedProxyIp(ip: string, trustedProxies: string[]): boolean {
  if (trustedProxies.length === 0) return false;
  return trustedProxies.some((rule) => matchCidr(ip, rule));
}

export interface ExtractedClientIp {
  ip: string;
  fromForwardedHeader: boolean;
}

/**
 * Extract effective client IP safely:
 * - By default (`trustedProxies` empty), NEVER trust `X-Forwarded-For` or `X-Real-IP`.
 * - When `req.socket.remoteAddress` matches `trustedProxies`, traverse `X-Forwarded-For`
 *   from right to left and return the rightmost hop not in `trustedProxies`.
 */
export function extractClientIpDetails(
  req: Request,
  trustedProxies: string[] = []
): ExtractedClientIp {
  const sockRaw = req.socket?.remoteAddress;
  const socketIp = sockRaw ? stripIpv4MappedPrefix(sockRaw) : "127.0.0.1";

  if (!isTrustedProxyIp(socketIp, trustedProxies)) {
    return { ip: socketIp, fromForwardedHeader: false };
  }

  const forwarded = req.headers["x-forwarded-for"];
  const rawForwarded = Array.isArray(forwarded)
    ? forwarded.join(",")
    : forwarded;
  if (typeof rawForwarded === "string" && rawForwarded.trim()) {
    const hops = rawForwarded
      .split(",")
      .map((h) => stripIpv4MappedPrefix(h))
      .filter((h) => h.length > 0);
    if (hops.length > 0) {
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!isTrustedProxyIp(hops[i], trustedProxies)) {
          return { ip: hops[i], fromForwardedHeader: true };
        }
      }
      return { ip: hops[0], fromForwardedHeader: true };
    }
  }

  const realIp = req.headers["x-real-ip"];
  if (typeof realIp === "string" && realIp.trim()) {
    return {
      ip: stripIpv4MappedPrefix(realIp),
      fromForwardedHeader: true,
    };
  }

  return { ip: socketIp, fromForwardedHeader: false };
}

export function extractClientIp(
  req: Request,
  trustedProxies: string[] = []
): string {
  return extractClientIpDetails(req, trustedProxies).ip;
}

export function isIpAllowed(
  clientIp: string,
  allowedRules: string[],
  options?: { allowDirectLoopback?: boolean }
): boolean {
  if (allowedRules.length === 0) return true;
  if (options?.allowDirectLoopback !== false && isLoopbackIp(clientIp)) {
    return true;
  }
  return allowedRules.some((rule) => matchCidr(clientIp, rule));
}

export function createIpWhitelistMiddleware(
  allowedRules: string[],
  options?: {
    contextName?: string;
    envVarName?: string;
    trustedProxies?: string[];
  }
): RequestHandler {
  if (allowedRules.length === 0) {
    return (_req: Request, _res: Response, next: NextFunction) => next();
  }

  const context = options?.contextName ?? "Dashboard";
  const envVar = options?.envVarName ?? "MCP_DASHBOARD_ALLOWED_IPS";
  const trustedProxies = options?.trustedProxies ?? [];

  return (req: Request, res: Response, next: NextFunction) => {
    const { ip: clientIp, fromForwardedHeader } = extractClientIpDetails(
      req,
      trustedProxies
    );
    if (
      isIpAllowed(clientIp, allowedRules, {
        // Only direct socket loopback is unconditionally permitted; forwarded IPs must match allowedRules.
        allowDirectLoopback: !fromForwardedHeader,
      })
    ) {
      next();
      return;
    }

    const isApi =
      req.path.startsWith("/api/") ||
      req.headers.accept?.includes("application/json") ||
      req.method === "POST" ||
      req.method === "DELETE";

    if (isApi) {
      res.status(403).json({
        error: `Forbidden: Client IP '${clientIp}' is not in ${envVar} whitelist.`,
        clientIp,
      });
      return;
    }

    const safeClientIp = escapeHtml(clientIp.slice(0, 128));
    const safeContext = escapeHtml(context);
    const safeEnvVar = escapeHtml(envVar);

    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'"
    );
    res.status(403).send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>403 Forbidden — ${safeContext}</title>
<style>
  :root { --bg: #0b1020; --panel: #121a30; --border: #263458; --text: #e6edf7; --muted: #93a4c4; --crit: #ef4444; --mono: ui-monospace, Menlo, monospace; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; box-sizing: border-box; }
  .box { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 32px; max-width: 520px; text-align: center; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
  h1 { margin: 0 0 12px 0; color: var(--crit); font-size: 22px; display: flex; align-items: center; justify-content: center; gap: 8px; }
  p { margin: 10px 0; color: var(--muted); font-size: 14px; line-height: 1.5; }
  code { background: #070b16; border: 1px solid var(--border); padding: 3px 8px; border-radius: 6px; font-family: var(--mono); color: #cbd5e1; font-size: 13px; }
  .badge { display: inline-block; margin-top: 16px; font-size: 11px; padding: 4px 10px; border-radius: 999px; background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }
</style>
</head>
<body>
<div class="box">
  <h1>403 Forbidden</h1>
  <p>Access to the MikroTik MCP ${safeContext} is restricted by an IP whitelist.</p>
  <p>Your client IP address <code>${safeClientIp}</code> is not in the allowed list.</p>
  <p>To grant access, add this IP or subnet (CIDR) to <code>${safeEnvVar}</code> in the container environment.</p>
  <div class="badge">IP Whitelist Enforced</div>
</div>
</body>
</html>`);
  };
}
