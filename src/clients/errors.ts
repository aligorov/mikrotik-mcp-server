export type MikroTikProtocol = "rest" | "api" | "gateway";

export interface MikroTikErrorContext {
  routerId?: string;
  protocol: MikroTikProtocol;
  statusCode?: number;
  detail?: string;
  category?: number;
  hint?: string;
  cause?: unknown;
  timedOut?: boolean;
  ambiguousWriteOutcome?: boolean;
}

/**
 * Normalized error for MikroTik REST API, Binary API, and Gateway operations.
 * Carries actionable hints aligned with RouterOS 7.24+ official behavior.
 */
export class MikroTikError extends Error {
  readonly routerId?: string;
  readonly protocol: MikroTikProtocol;
  readonly statusCode?: number;
  readonly detail?: string;
  readonly category?: number;
  readonly hint?: string;
  readonly timedOut?: boolean;
  readonly ambiguousWriteOutcome?: boolean;

  constructor(message: string, ctx: MikroTikErrorContext) {
    super(message);
    this.name = "MikroTikError";
    this.routerId = ctx.routerId;
    this.protocol = ctx.protocol;
    this.statusCode = ctx.statusCode;
    this.detail = ctx.detail;
    this.category = ctx.category;
    this.hint = ctx.hint;
    this.timedOut = ctx.timedOut;
    this.ambiguousWriteOutcome = ctx.ambiguousWriteOutcome;
    if (ctx.cause !== undefined) {
      (this as { cause?: unknown }).cause = ctx.cause;
    }
  }

  toActionableString(): string {
    const parts: string[] = [];
    const target = this.routerId ? `[router=${this.routerId}] ` : "";
    const proto = `[${this.protocol.toUpperCase()}] `;
    parts.push(`Error ${target}${proto}${this.message}`);
    if (this.statusCode !== undefined) {
      parts.push(`HTTP/Status: ${this.statusCode}`);
    }
    if (this.category !== undefined) {
      parts.push(`ROS Category: ${this.category}`);
    }
    if (this.detail) {
      parts.push(`Detail: ${this.detail}`);
    }
    if (this.hint) {
      parts.push(`Hint: ${this.hint}`);
    }
    return parts.join(" | ");
  }
}

export function formatErrorForMcp(error: unknown): string {
  if (error instanceof MikroTikError) {
    return error.toActionableString();
  }
  if (error instanceof Error) {
    return `Error: ${error.message}`;
  }
  return `Error: ${String(error)}`;
}

/**
 * Maps RouterOS REST HTTP status and error payloads to clear troubleshooting hints.
 */
export function hintForRestStatus(
  status: number,
  detail?: string,
  message?: string
): string {
  const combined = `${message ?? ""} ${detail ?? ""}`.toLowerCase();
  if (combined.includes("session closed")) {
    return (
      "RouterOS REST API enforces a strict 60-second request limit. " +
      "Run long operations asynchronously via mikrotik_execute_script (async=true) or use Binary API."
    );
  }
  switch (status) {
    case 400:
      return (
        "Check parameter names, RouterOS menu path, or whether a record .id is required " +
        "(singleton menus like /ip/dns use POST .../set instead of PATCH). " +
        "Use mikrotik_console_inspect to verify ROS 7.24+ syntax."
      );
    case 401:
      return (
        "Verify username/password and ensure the user's RouterOS group has BOTH 'rest-api' and 'api' policies " +
        "(plus 'read'/'write'/'test'/'ftp'/'sensitive' as needed)."
      );
    case 403:
      return (
        "Check /ip/service/webserver (rest-plain / rest-secure) and /ip/service available-from address restrictions."
      );
    case 404:
      return "Menu path or item .id does not exist on this RouterOS device/version. Use mikrotik_console_inspect to check available menus.";
    case 415:
      return "RouterOS requires 'Content-Type: application/json' on requests with a body.";
    case 503:
      return "RouterOS web/API queue busy or request timed out (>60s). Retry or use Binary API.";
    default:
      return "Verify router reachability, /ip/service (www/www-ssl), and TLS certificate settings.";
  }
}

/**
 * RouterOS Binary API !trap category meanings from official documentation.
 */
export function describeTrapCategory(category?: number): string | undefined {
  if (category === undefined) return undefined;
  const categories: Record<number, string> = {
    0: "missing item or command",
    1: "argument value failure",
    2: "execution of command interrupted",
    3: "scripting related failure",
    4: "general failure",
    5: "API related failure",
    6: "TTY related failure",
    7: "value generated with :return command",
  };
  return categories[category];
}
