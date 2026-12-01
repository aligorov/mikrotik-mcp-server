import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import {
  PaginationShape,
  ResponseFormatSchema,
  RouterParamShape,
  buildPaginatedResult,
  buildSingleResult,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

export function registerMonitoringTools(
  server: McpServer,
  manager: RouterManager
): void {
  const FleetIncidentsSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum([
          "list",
          "check_now",
          "status",
          "acknowledge",
          "resolve",
          "clear",
          "configure",
        ])
        .default("list")
        .describe("Monitoring action: 'list' incidents, 'check_now' (immediate fleet sweep), 'status', 'acknowledge', 'resolve', 'clear', or 'configure' watcher"),
      routers: z
        .array(z.string().min(1).max(64))
        .max(50)
        .optional()
        .describe("For action='check_now': optional subset of routers to sweep"),
      incident_id: z
        .string()
        .optional()
        .describe("Incident ID (e.g. 'inc-a1b2c3d4') for 'acknowledge' or 'resolve'"),
      severity: z
        .enum(["critical", "warning", "info"])
        .optional()
        .describe("Filter incidents by severity"),
      category: z
        .enum([
          "connectivity",
          "vrrp",
          "wireguard",
          "bgp",
          "storage",
          "resources",
          "security",
        ])
        .optional()
        .describe("Filter incidents by category"),
      source: z
        .enum(["watcher", "suricata", "crowdsec"])
        .optional()
        .describe("Filter incidents by origin ('watcher', 'suricata', or 'crowdsec')"),
      incident_status: z
        .enum(["open", "acknowledged", "resolved", "all"])
        .default("open")
        .describe("Filter incidents by status (default 'open')"),
      only_resolved: z
        .boolean()
        .default(true)
        .describe("For action='clear': remove only resolved incidents (default true) or all incidents (false)"),
      enabled: z
        .boolean()
        .optional()
        .describe("For action='configure': start (true) or stop (false) background periodic watcher"),
      interval_sec: z
        .number()
        .int()
        .min(15)
        .max(3600)
        .optional()
        .describe("For action='configure': background sweep interval in seconds (15–3600)"),
      webhook_url: z
        .string()
        .nullable()
        .optional()
        .describe("For action='configure': HTTP(S) webhook URL for incident alerts (or empty/null to disable)"),
      webhook_secret: z
        .string()
        .nullable()
        .optional()
        .describe("For action='configure': optional Bearer token sent to webhook endpoint"),
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_fleet_incidents",
    {
      title: "Proactive Fleet Watcher, Incident Cards & Webhook Alerts",
      description: `Inspect, sweep, and manage proactive fleet incident cards detected across MikroTik routers (offline transitions, VRRP Master<->Backup failovers, WireGuard stale handshakes, BGP drops, high CPU/low RAM/low HDD/NAND bad blocks, and login brute-force spikes).

Supports immediate on-demand sweeps ('check_now'), incident lifecycle ('list', 'acknowledge', 'resolve', 'clear'), and runtime background watcher / webhook configuration ('configure').`,
      inputSchema: FleetIncidentsSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        switch (args.action) {
          case "status":
            return buildSingleResult({
              title: "Fleet Watcher Status",
              router: "fleet",
              protocol: "gateway",
              data: manager.fleetWatcher.getStatus(),
              responseFormat: args.response_format,
            });

          case "list": {
            const routerFilter = resolveRouterParam(args);
            const items = manager.fleetWatcher.listIncidents({
              router: routerFilter,
              severity: args.severity,
              category: args.category,
              source: args.source,
              status: args.incident_status,
            });
            return buildPaginatedResult({
              title: `Fleet Incidents (${args.incident_status})`,
              router: routerFilter ?? "fleet",
              protocol: "rest",
              menu: "gateway/incidents",
              allItems: items as unknown as Record<string, unknown>[],
              limit: args.limit,
              offset: args.offset,
              responseFormat: args.response_format,
            });
          }

          case "check_now": {
            const summary = await manager.fleetWatcher.runCheckNow(args.routers);
            return buildSingleResult({
              title: `Fleet Health Sweep (${summary.routersChecked} router(s), ${summary.openIncidentsCount} open incident(s))`,
              router: "fleet",
              protocol: "gateway",
              data: {
                ...summary,
                open_incidents: manager.fleetWatcher.listIncidents({ status: "open" }),
              },
              responseFormat: args.response_format,
            });
          }

          case "acknowledge":
          case "resolve": {
            if (!args.incident_id) {
              throw new Error(`'incident_id' is required for action='${args.action}'.`);
            }
            const updated = manager.fleetWatcher.updateIncidentStatus(
              args.incident_id,
              args.action === "acknowledge" ? "acknowledged" : "resolved"
            );
            return buildSingleResult({
              title: `Incident ${args.incident_id} -> ${updated.status}`,
              router: updated.router,
              protocol: "gateway",
              data: updated,
              responseFormat: args.response_format,
            });
          }

          case "clear": {
            const removed = manager.fleetWatcher.clearIncidents(args.only_resolved);
            return buildSingleResult({
              title: `Cleared ${removed} Incident(s)`,
              router: "fleet",
              protocol: "gateway",
              data: { removed, only_resolved: args.only_resolved },
              responseFormat: args.response_format,
            });
          }

          case "configure": {
            manager.fleetWatcher.configure({
              enabled: args.enabled,
              intervalSec: args.interval_sec,
              webhookUrl: args.webhook_url,
              webhookSecret: args.webhook_secret,
            });
            return buildSingleResult({
              title: "Fleet Watcher Configured",
              router: "fleet",
              protocol: "gateway",
              data: manager.fleetWatcher.getStatus(),
              responseFormat: args.response_format,
            });
          }
        }
      })
  );
}
