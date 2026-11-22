import net from "node:net";
import { NextFunction, Request, RequestHandler, Response } from "express";

export interface ParsedIp {
  version: 4 | 6;
  value: bigint;
}

export function parseIp(rawIp: string): ParsedIp | null {
  let ip = rawIp.trim();
  if (ip.startsWith("::ffff:")) {
    ip = ip.slice(7);
  }
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
      return null;
    }
    const n = BigInt(((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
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
  const slashIdx = trimmedRule.indexOf("/");
  const subnet = slashIdx !== -1 ? trimmedRule.slice(0, slashIdx).trim() : trimmedRule;
  const maskStr = slashIdx !== -1 ? trimmedRule.slice(slashIdx + 1).trim() : undefined;

  const client = parseIp(clientIp);
  const target = parseIp(subnet);
  if (!client || !target || client.version !== target.version) {
    return false;
  }
  const maxBits = client.version === 4 ? 32 : 128;
  const bits = maskStr !== undefined ? parseInt(maskStr, 10) : maxBits;
  if (isNaN(bits) || bits < 0 || bits > maxBits) {
    return false;
  }
  if (bits === 0) return true;
  const shift = BigInt(maxBits - bits);
  return (client.value >> shift) === (target.value >> shift);
}

export function extractClientIp(req: Request): string {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    const first = forwarded.split(",")[0].trim();
    if (first) {
      return first.startsWith("::ffff:") ? first.slice(7) : first;
    }
  }
  const realIp = req.headers["x-real-ip"];
  if (typeof realIp === "string" && realIp.trim()) {
    const ip = realIp.trim();
    return ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  }
  const sock = req.socket?.remoteAddress;
  if (sock) {
    return sock.startsWith("::ffff:") ? sock.slice(7) : sock;
  }
  return "127.0.0.1";
}

export function isIpAllowed(clientIp: string, allowedRules: string[]): boolean {
  if (allowedRules.length === 0) return true;
  // Always permit loopback addresses
  if (
    clientIp === "127.0.0.1" ||
    clientIp === "::1" ||
    clientIp === "localhost" ||
    clientIp === "::ffff:127.0.0.1"
  ) {
    return true;
  }
  return allowedRules.some((rule) => matchCidr(clientIp, rule));
}

export function createIpWhitelistMiddleware(
  allowedRules: string[],
  options?: { contextName?: string; envVarName?: string }
): RequestHandler {
  if (allowedRules.length === 0) {
    return (_req: Request, _res: Response, next: NextFunction) => next();
  }

  const context = options?.contextName ?? "Dashboard";
  const envVar = options?.envVarName ?? "MCP_DASHBOARD_ALLOWED_IPS";

  return (req: Request, res: Response, next: NextFunction) => {
    const clientIp = extractClientIp(req);
    if (isIpAllowed(clientIp, allowedRules)) {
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

    res.status(403).setHeader("Content-Type", "text/html; charset=utf-8").send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>403 Forbidden — ${context}</title>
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
  <p>Access to the MikroTik MCP ${context} is restricted by an IP whitelist.</p>
  <p>Your client IP address <code>${clientIp}</code> is not in the allowed list.</p>
  <p>To grant access, add this IP or subnet (CIDR) to <code>${envVar}</code> in the container environment.</p>
  <div class="badge">IP Whitelist Enforced</div>
</div>
</body>
</html>`);
  };
}
