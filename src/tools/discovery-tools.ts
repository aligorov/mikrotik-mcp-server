import net from "node:net";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { RouterOsRestClient } from "../clients/rest-client.js";
import { RouterOsBinaryClient } from "../clients/binary-client.js";
import { RouterProfile, RouterProfileSchema } from "../config/schema.js";
import { persistRegistry } from "./gateway-tools.js";
import {
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildSingleResult,
  createProgressReporter,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

interface DiscoveredCandidate {
  ip: string;
  sources: string[];
  discovered_via: string[];
  likely_mikrotik: boolean;
  identity?: string;
  board?: string;
  version?: string;
  platform?: string;
  mac?: string;
  interface?: string;
  already_registered: boolean;
  existing_router_id?: string;
  probe?: {
    reachable: boolean;
    protocol?: "rest" | "api";
    identity?: string;
    version?: string;
    board?: string;
    latencyMs: number;
    error?: string;
  };
  registered_id?: string;
}

function isPrivateOrLocalIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
    if (parts[0] === 10) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT / Tailscale / ZeroTier
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 127) return true;
    return false;
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    return (
      lower === "::1" ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("fe80:")
    );
  }
  return false;
}

function sanitizeIdCandidate(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
  return cleaned || "mikrotik";
}

function extractCleanIp(raw: unknown): string | undefined {
  if (!raw) return undefined;
  let text = String(raw).trim();
  if (!text) return undefined;
  // Strip CIDR suffix or port if present
  if (text.includes("/")) text = text.split("/")[0].trim();
  if (text.startsWith("[") && text.includes("]")) {
    text = text.slice(1, text.indexOf("]"));
  }
  return net.isIP(text) !== 0 ? text : undefined;
}

async function probeCandidate(
  ip: string,
  seed: RouterProfile,
  username: string,
  password: string
): Promise<NonNullable<DiscoveredCandidate["probe"]>> {
  const started = Date.now();
  const tempProfile = RouterProfileSchema.parse({
    id: `probe-${sanitizeIdCandidate(ip)}`,
    host: ip,
    username,
    password,
    transportPreference: seed.transportPreference,
    rest: { ...seed.rest, timeoutMs: Math.min(seed.rest.timeoutMs, 6000) },
    api: { ...seed.api, timeoutMs: Math.min(seed.api.timeoutMs, 6000) },
  });

  if (tempProfile.rest.enabled) {
    const client = new RouterOsRestClient(tempProfile);
    try {
      const [identity, resource] = await Promise.all([
        client.get<Record<string, unknown>>("system/identity"),
        client.get<Record<string, unknown>>("system/resource"),
      ]);
      return {
        reachable: true,
        protocol: "rest",
        identity: identity?.name ? String(identity.name) : undefined,
        version: resource?.version ? String(resource.version) : undefined,
        board: resource?.["board-name"] ? String(resource["board-name"]) : undefined,
        latencyMs: Date.now() - started,
      };
    } catch (restErr) {
      if (!tempProfile.api.enabled) {
        return {
          reachable: false,
          latencyMs: Date.now() - started,
          error: restErr instanceof Error ? restErr.message : String(restErr),
        };
      }
    } finally {
      client.close();
    }
  }

  if (tempProfile.api.enabled) {
    const bin = new RouterOsBinaryClient(tempProfile);
    try {
      const [idRes, resRes] = await Promise.all([
        bin.execute({ command: "/system/identity/print", timeoutMs: 6000 }),
        bin.execute({ command: "/system/resource/print", timeoutMs: 6000 }),
      ]);
      return {
        reachable: true,
        protocol: "api",
        identity: idRes.items[0]?.name,
        version: resRes.items[0]?.version,
        board: resRes.items[0]?.["board-name"],
        latencyMs: Date.now() - started,
      };
    } catch (apiErr) {
      return {
        reachable: false,
        latencyMs: Date.now() - started,
        error: apiErr instanceof Error ? apiErr.message : String(apiErr),
      };
    } finally {
      await bin.close().catch(() => {});
    }
  }

  return {
    reachable: false,
    latencyMs: Date.now() - started,
    error: "Both REST and Binary API disabled in seed profile",
  };
}

export function registerDiscoveryTools(
  server: McpServer,
  manager: RouterManager
): void {
  const DiscoverSchema = z
    .object({
      ...RouterParamShape,
      all_routers: z
        .boolean()
        .default(false)
        .describe("Scan neighbors/peers from all currently configured routers"),
      include_dhcp: z
        .boolean()
        .default(false)
        .describe("Also inspect /ip/dhcp-server/lease for MikroTik hostnames"),
      probe: z
        .boolean()
        .default(false)
        .describe("Test API/REST reachability on discovered private-IP candidates using seed credentials"),
      allow_public_probe: z
        .boolean()
        .default(false)
        .describe("Allow probing discovered public IP addresses (default false for safety)"),
      auto_register: z
        .boolean()
        .default(false)
        .describe("Automatically register reachable discovered MikroTik routers into gateway registry (implies probe=true)"),
      persist: z
        .boolean()
        .default(false)
        .describe("Persist newly registered profiles to MIKROTIK_CONFIG_PATH / MIKROTIK_PERSIST_PATH"),
      username: z
        .string()
        .min(1)
        .optional()
        .describe("Optional override username for probing/registering discovered routers (defaults to seed router username)"),
      password: z
        .string()
        .optional()
        .describe("Optional override password for probing/registering discovered routers (defaults to seed router password)"),
      tags: z
        .array(z.string().min(1).max(40))
        .max(20)
        .optional()
        .describe("Optional extra tags to assign to auto-registered routers"),
      protocol: ProtocolSchema,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_discover_routers",
    {
      title: "Auto-Discover Neighboring MikroTik Routers (MNDP/LLDP/VPN/OSPF/BGP)",
      description: `Discover candidate MikroTik routers in your network by scanning MNDP/LLDP/CDP neighbors (/ip/neighbor), WireGuard peers, OSPF neighbors, BGP sessions, and optionally DHCP leases.

Capabilities:
  - Identifies which discovered IPs are already registered vs new candidates
  - Optional 'probe=true' verifies REST/API authentication and live identity/version
  - Optional 'auto_register=true' (+ 'persist=true') onboards reachable MikroTik devices using their live RouterOS identity as profile ID and inherits credentials/transport settings from the seed router`,
      inputSchema: DiscoverSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args, extra) =>
      runToolSafely(async () => {
        const progress = createProgressReporter(extra);
        const seeds = args.all_routers
          ? manager.registry.list()
          : [manager.registry.resolve(resolveRouterParam(args))];

        if (seeds.length === 0) {
          throw new Error("No seed router configured to run discovery from.");
        }

        const existingByHost = new Map<string, string>();
        for (const p of manager.registry.list()) {
          existingByHost.set(p.host.toLowerCase(), p.id);
        }

        const localIps = new Set<string>();
        const candidates = new Map<string, DiscoveredCandidate>();

        const safeQuery = async (
          routerId: string,
          menuPath: string,
          proplist: string[] | undefined,
          proto: "rest" | "api"
        ): Promise<Record<string, unknown>[]> => {
          try {
            const res = await manager.queryMenu({
              routerId,
              menuPath,
              proplist,
              protocol: proto,
            });
            return res.items;
          } catch {
            return [];
          }
        };

        const addCandidate = (
          ip: string,
          seedId: string,
          source: string,
          meta: Partial<DiscoveredCandidate>
        ) => {
          const existing = candidates.get(ip);
          if (existing) {
            if (!existing.sources.includes(source)) existing.sources.push(source);
            if (!existing.discovered_via.includes(seedId)) existing.discovered_via.push(seedId);
            existing.likely_mikrotik = existing.likely_mikrotik || Boolean(meta.likely_mikrotik);
            existing.identity ??= meta.identity;
            existing.board ??= meta.board;
            existing.version ??= meta.version;
            existing.platform ??= meta.platform;
            existing.mac ??= meta.mac;
            existing.interface ??= meta.interface;
            return;
          }
          const existingRouterId = existingByHost.get(ip.toLowerCase());
          candidates.set(ip, {
            ip,
            sources: [source],
            discovered_via: [seedId],
            likely_mikrotik: Boolean(meta.likely_mikrotik),
            identity: meta.identity,
            board: meta.board,
            version: meta.version,
            platform: meta.platform,
            mac: meta.mac,
            interface: meta.interface,
            already_registered: Boolean(existingRouterId),
            ...(existingRouterId ? { existing_router_id: existingRouterId } : {}),
          });
        };

        await progress.report(0, seeds.length + 1, "Scanning seed router(s)...");

        await Promise.all(
          seeds.map(async (seed) => {
            const proto = manager.resolveProtocol(seed, args.protocol);
            const [ownAddrs, neighbors, wgPeers, ospf, bgp, leases] = await Promise.all([
              safeQuery(seed.id, "ip/address", ["address"], proto),
              safeQuery(
                seed.id,
                "ip/neighbor",
                ["address", "address4", "identity", "platform", "board", "version", "mac-address", "interface"],
                proto
              ),
              safeQuery(
                seed.id,
                "interface/wireguard/peers",
                ["name", "endpoint-address", "allowed-address", "interface"],
                proto
              ),
              safeQuery(seed.id, "routing/ospf/neighbor", ["address", "router-id"], proto),
              safeQuery(seed.id, "routing/bgp/session", ["remote.address", "name"], proto),
              args.include_dhcp
                ? safeQuery(seed.id, "ip/dhcp-server/lease", ["address", "host-name", "mac-address", "comment"], proto)
                : Promise.resolve([]),
            ]);

            for (const a of ownAddrs) {
              const ip = extractCleanIp(a.address);
              if (ip) localIps.add(ip);
            }
            localIps.add(seed.host);

            for (const n of neighbors) {
              const ip = extractCleanIp(n.address4 ?? n.address);
              if (!ip) continue;
              const platform = n.platform ? String(n.platform) : undefined;
              const board = n.board ? String(n.board) : undefined;
              const version = n.version ? String(n.version) : undefined;
              const likelyMt =
                /mikrotik/i.test(platform ?? "") ||
                Boolean(board && /^(RB|CCR|CRS|hAP|hEX|cAP|wAP|L009|CHR|Audience|Chateau)/i.test(board));
              addCandidate(ip, seed.id, "neighbor", {
                likely_mikrotik: likelyMt,
                identity: n.identity ? String(n.identity) : undefined,
                platform,
                board,
                version,
                mac: n["mac-address"] ? String(n["mac-address"]) : undefined,
                interface: n.interface ? String(n.interface) : undefined,
              });
            }

            for (const p of wgPeers) {
              const ep = extractCleanIp(p["endpoint-address"]);
              if (ep) {
                addCandidate(ep, seed.id, "wireguard_endpoint", {
                  likely_mikrotik: true,
                  identity: p.name ? String(p.name) : undefined,
                  interface: p.interface ? String(p.interface) : undefined,
                });
              }
              const allowed = String(p["allowed-address"] ?? "");
              for (const cidr of allowed.split(",")) {
                const trimmed = cidr.trim();
                if (trimmed.endsWith("/32")) {
                  const peerIp = extractCleanIp(trimmed);
                  if (peerIp) {
                    addCandidate(peerIp, seed.id, "wireguard_allowed_host", {
                      likely_mikrotik: true,
                      identity: p.name ? String(p.name) : undefined,
                      interface: p.interface ? String(p.interface) : undefined,
                    });
                  }
                }
              }
            }

            for (const o of ospf) {
              const ip = extractCleanIp(o.address);
              if (ip) {
                addCandidate(ip, seed.id, "ospf", { likely_mikrotik: true });
              }
            }

            for (const b of bgp) {
              const ip = extractCleanIp(b["remote.address"]);
              if (ip) {
                addCandidate(ip, seed.id, "bgp", {
                  likely_mikrotik: true,
                  identity: b.name ? String(b.name) : undefined,
                });
              }
            }

            for (const l of leases) {
              const hn = String(l["host-name"] ?? "");
              const cm = String(l.comment ?? "");
              if (/mikrotik|routeros|rb\d|ccr|crs|hap|hex|cap/i.test(`${hn} ${cm}`)) {
                const ip = extractCleanIp(l.address);
                if (ip) {
                  addCandidate(ip, seed.id, "dhcp_lease", {
                    likely_mikrotik: true,
                    identity: hn || undefined,
                    mac: l["mac-address"] ? String(l["mac-address"]) : undefined,
                  });
                }
              }
            }
          })
        );

        // Exclude seed router's own local IPs
        for (const own of localIps) {
          candidates.delete(own);
        }

        const candidateList = Array.from(candidates.values());
        const shouldProbe = args.probe || args.auto_register;
        const primarySeed = seeds[0];

        if (shouldProbe) {
          const toProbe = candidateList.filter((c) => {
            if (c.already_registered) return false;
            if (!args.allow_public_probe && !isPrivateOrLocalIp(c.ip)) return false;
            return c.likely_mikrotik || c.sources.includes("neighbor");
          });

          await progress.report(1, seeds.length + 1, `Probing ${toProbe.length} candidate(s)...`);

          await Promise.all(
            toProbe.map(async (c) => {
              const seedProfile = manager.registry.has(c.discovered_via[0])
                ? manager.registry.resolve(c.discovered_via[0])
                : primarySeed;
              const candUser = args.username ?? seedProfile.username;
              const candPass = args.password ?? seedProfile.password;
              c.probe = await probeCandidate(c.ip, seedProfile, candUser, candPass);
              if (c.probe.reachable) {
                c.likely_mikrotik = true;
                c.identity = c.probe.identity ?? c.identity;
                c.version = c.probe.version ?? c.version;
                c.board = c.probe.board ?? c.board;
              }
            })
          );
        }

        const newlyRegistered: string[] = [];
        let persistedPath: string | undefined;

        if (args.auto_register) {
          for (const c of candidateList) {
            if (c.already_registered || !c.probe?.reachable) continue;
            const seedProfile = manager.registry.has(c.discovered_via[0])
              ? manager.registry.resolve(c.discovered_via[0])
              : primarySeed;
            const candUser = args.username ?? seedProfile.username;
            const candPass = args.password ?? seedProfile.password;
            const baseId = sanitizeIdCandidate(c.identity ?? `router-${c.ip}`);
            let finalId = baseId;
            let suffix = 2;
            while (manager.registry.has(finalId)) {
              finalId = `${baseId}-${suffix++}`;
            }

            const newProfile = RouterProfileSchema.parse({
              id: finalId,
              host: c.ip,
              description: `Auto-discovered via ${c.sources.join(", ")} (${c.board ?? "MikroTik"} ${c.version ?? ""})`.trim(),
              tags: Array.from(new Set(["discovered", ...(args.tags ?? [])])),
              transportPreference: seedProfile.transportPreference,
              username: candUser,
              password: candPass,
              rest: { ...seedProfile.rest },
              api: { ...seedProfile.api },
            });

            manager.registry.upsert(newProfile, false);
            c.registered_id = finalId;
            newlyRegistered.push(finalId);
          }

          if (newlyRegistered.length > 0) {
            if (args.persist) {
              persistedPath = persistRegistry(manager);
            }
            if (server.isConnected()) {
              void server.server.sendResourceListChanged().catch(() => {});
            }
          }
        }

        await progress.report(seeds.length + 1, seeds.length + 1, "Discovery complete");

        return buildSingleResult({
          title: `Router Discovery (${candidateList.length} candidate(s)${newlyRegistered.length ? `, ${newlyRegistered.length} registered` : ""})`,
          router: args.all_routers ? "fleet" : primarySeed.id,
          protocol: "gateway",
          data: {
            scanned_seeds: seeds.map((s) => s.id),
            total_candidates: candidateList.length,
            new_candidates: candidateList.filter((c) => !c.already_registered).length,
            probed: shouldProbe,
            registered: newlyRegistered,
            ...(persistedPath ? { persisted: true, persist_path: persistedPath } : {}),
            candidates: candidateList,
          },
          responseFormat: args.response_format,
        });
      })
  );
}
