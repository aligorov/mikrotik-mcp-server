import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { RouterManager } from "../clients/router-manager.js";
import { parseRouterOsDurationSec } from "../monitoring/fleet-watcher.js";
import {
  AnyParamsRecordSchema,
  FilterRecordSchema,
  OrderByParamSchema,
  PaginationShape,
  ProplistParamSchema,
  ProtocolSchema,
  ResponseFormatSchema,
  RouterParamShape,
  buildPaginatedResult,
  buildSingleResult,
  executeCrudAction,
  resolveRouterParam,
  runToolSafely,
} from "./helpers.js";

function isRosBoolTrue(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  const s = String(val ?? "").trim().toLowerCase();
  return s === "true" || s === "yes" || s === "1";
}

function parseDaysRemaining(cert: Record<string, unknown>, nowMs = Date.now()): number | null {
  if (isRosBoolTrue(cert.expired)) return -1;
  const expiresAfter = String(cert["expires-after"] ?? "").trim();
  if (expiresAfter) {
    const sec = parseRouterOsDurationSec(expiresAfter);
    if (sec !== null) {
      return Number((sec / 86400).toFixed(1));
    }
  }
  const invalidAfter = String(cert["invalid-after"] ?? "").trim();
  if (invalidAfter) {
    const parsedMs = Date.parse(invalidAfter);
    if (Number.isFinite(parsedMs)) {
      return Number(((parsedMs - nowMs) / 86_400_000).toFixed(1));
    }
  }
  return null;
}

export interface CertificateAuditFinding {
  severity: "critical" | "high" | "medium" | "low";
  code: string;
  certificate?: string;
  used_by: string[];
  detail: string;
  remediation: string;
}

export function analyzeRouterCertificates(opts: {
  certificates: Record<string, unknown>[];
  services?: Record<string, unknown>[];
  dns?: Record<string, unknown>;
  sstp?: Record<string, unknown>;
  ovpn?: Record<string, unknown>;
  ipsecIdentities?: Record<string, unknown>[];
  daysThreshold?: number;
  includeCaStore?: boolean;
  maxCertificates?: number;
  nowMs?: number;
}): {
  total_certificates: number;
  ca_roots_healthy_omitted: number;
  certificates_truncated: boolean;
  expired_count: number;
  expiring_soon_count: number;
  bound_certificates: Record<string, string[]>;
  certificates: Array<Record<string, unknown>>;
  findings: CertificateAuditFinding[];
} {
  const threshold = opts.daysThreshold ?? 30;
  const nowMs = opts.nowMs ?? Date.now();
  const usageMap = new Map<string, Set<string>>();
  const recordUse = (certNameRaw: unknown, consumer: string) => {
    const raw = String(certNameRaw ?? "").trim();
    if (!raw || raw === "none" || raw === "auto") return;
    for (const token of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
      const set = usageMap.get(token) ?? new Set<string>();
      set.add(consumer);
      usageMap.set(token, set);
    }
  };

  const findings: CertificateAuditFinding[] = [];

  for (const svc of opts.services ?? []) {
    const svcName = String(svc.name ?? "");
    if ((svcName === "www-ssl" || svcName === "api-ssl") && !isRosBoolTrue(svc.disabled)) {
      const certName = String(svc.certificate ?? "").trim();
      if (!certName || certName === "none") {
        findings.push({
          severity: "high",
          code: "tls-service-missing-certificate",
          used_by: [`ip/service:${svcName}`],
          detail: `Active TLS management service '${svcName}' has no certificate assigned (certificate=${certName || "none"}).`,
          remediation: `/ip/service/set ${svcName} certificate=<valid-server-cert>`,
        });
      } else {
        recordUse(certName, `ip/service:${svcName}`);
      }
    }
  }

  if (opts.dns && isRosBoolTrue(opts.dns["verify-doh-cert"]) && opts.dns["use-doh-server"]) {
    recordUse("ca-store", "ip/dns:doh");
  }
  if (opts.sstp && isRosBoolTrue(opts.sstp.enabled)) {
    recordUse(opts.sstp.certificate, "sstp-server");
  }
  if (opts.ovpn && isRosBoolTrue(opts.ovpn.enabled)) {
    recordUse(opts.ovpn.certificate, "ovpn-server");
  }
  for (const id of opts.ipsecIdentities ?? []) {
    if (!isRosBoolTrue(id.disabled)) {
      recordUse(id.certificate, `ipsec/identity:${String(id.peer ?? id[".id"] ?? "peer")}`);
      recordUse(id["remote-certificate"], `ipsec/identity-remote:${String(id.peer ?? id[".id"] ?? "peer")}`);
    }
  }

  const certByName = new Set<string>();
  let expiredCount = 0;
  let expiringSoonCount = 0;

  const enriched = opts.certificates.map((c) => {
    const name = String(c.name ?? c[".id"] ?? "unnamed");
    certByName.add(name);
    const usedBy = Array.from(usageMap.get(name) ?? []);
    const daysRemaining = parseDaysRemaining(c, nowMs);
    const expired = isRosBoolTrue(c.expired) || (daysRemaining !== null && daysRemaining <= 0);
    const expiringSoon = !expired && daysRemaining !== null && daysRemaining <= threshold;
    const isCa = isRosBoolTrue(c.ca) || String(c["key-usage"] ?? "").includes("key-cert-sign");
    const san = String(c["subject-alt-name"] ?? "").trim();
    const keySize = Number(c["key-size"] ?? 0);
    const keyType = String(c["key-type"] ?? "rsa").toLowerCase();

    if (expired) {
      expiredCount++;
      findings.push({
        severity: usedBy.length > 0 ? "critical" : "medium",
        code: "certificate-expired",
        certificate: name,
        used_by: usedBy,
        detail: `Certificate '${name}' is expired${usedBy.length > 0 ? ` while bound to ${usedBy.join(", ")}` : ""}.`,
        remediation:
          usedBy.some((u) => u.startsWith("ip/service:"))
            ? `Renew via mikrotik_manage_certificates(action='acme_letsencrypt' or 'create_ca_and_sign') and re-bind ${usedBy.join(", ")}.`
            : `/certificate/remove [find where name="${name}"]`,
      });
    } else if (expiringSoon) {
      expiringSoonCount++;
      findings.push({
        severity: usedBy.length > 0 ? "high" : "low",
        code: "certificate-expiring-soon",
        certificate: name,
        used_by: usedBy,
        detail: `Certificate '${name}' expires in ${daysRemaining} day(s) (threshold: ${threshold}d).`,
        remediation: `Renew '${name}' before expiration using ACME Let's Encrypt or local CA signing.`,
      });
    }

    if (
      !isCa &&
      usedBy.some((u) => u.startsWith("ip/service:")) &&
      !san
    ) {
      findings.push({
        severity: "medium",
        code: "tls-cert-missing-san",
        certificate: name,
        used_by: usedBy,
        detail: `Management TLS certificate '${name}' lacks subject-alt-name (SAN); modern TLS clients reject CN-only certificates.`,
        remediation: `Re-issue '${name}' with subject-alt-name="IP:<router-ip>,DNS:<router-fqdn>".`,
      });
    }

    if (keyType === "rsa" && keySize > 0 && keySize < 2048) {
      findings.push({
        severity: usedBy.length > 0 ? "high" : "low",
        code: "certificate-weak-rsa-key",
        certificate: name,
        used_by: usedBy,
        detail: `Certificate '${name}' uses weak RSA key size (${keySize} bits < 2048).`,
        remediation: `Generate a >=2048-bit RSA or ECDSA P-256/P-384 certificate.`,
      });
    }

    return {
      name,
      common_name: c["common-name"] ?? null,
      subject_alt_name: san || null,
      issuer: c.issuer ?? c["ca"] ?? null,
      ca: isCa,
      trusted: isRosBoolTrue(c.trusted),
      has_private_key: isRosBoolTrue(c["private-key"]),
      key_type: c["key-type"] ?? null,
      key_size: keySize || null,
      invalid_after: c["invalid-after"] ?? null,
      expires_after: c["expires-after"] ?? null,
      days_remaining: daysRemaining,
      expired,
      expiring_soon: expiringSoon,
      used_by: usedBy,
    };
  });

  for (const [certName, consumers] of usageMap.entries()) {
    if (certName === "ca-store") continue;
    if (!certByName.has(certName)) {
      findings.push({
        severity: "critical",
        code: "bound-certificate-not-found",
        certificate: certName,
        used_by: Array.from(consumers),
        detail: `Configured certificate '${certName}' referenced by ${Array.from(consumers).join(", ")} does not exist in /certificate.`,
        remediation: `Import or generate '${certName}' and update dependent service configuration.`,
      });
    }
  }

  const boundCertificates: Record<string, string[]> = {};
  for (const [k, v] of usageMap.entries()) {
    if (k !== "ca-store") boundCertificates[k] = Array.from(v);
  }

  const sevOrder: Record<CertificateAuditFinding["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

  const includeCaStore = opts.includeCaStore === true;
  const maxCerts = Math.max(1, Math.min(200, opts.maxCertificates ?? 50));

  // Filter out default unmodified Mozilla/RouterOS CA store roots by default so 150+ root CAs do not overflow the 32KB MCP response budget.
  const isHealthyDefaultCa = (c: (typeof enriched)[number]): boolean =>
    Boolean(c.ca) &&
    !c.has_private_key &&
    c.used_by.length === 0 &&
    !c.expired &&
    !c.expiring_soon &&
    Boolean(c.trusted);

  let caRootsHealthyOmitted = 0;
  const relevant = enriched.filter((c) => {
    if (!includeCaStore && isHealthyDefaultCa(c)) {
      caRootsHealthyOmitted++;
      return false;
    }
    return true;
  });

  // Prioritize bound / private-key / expired / expiring certificates first
  relevant.sort((a, b) => {
    const rank = (x: (typeof enriched)[number]): number =>
      (x.used_by.length > 0 ? 0 : 10) +
      (x.expired ? 0 : x.expiring_soon ? 1 : 5) +
      (x.has_private_key ? 0 : 2);
    return rank(a) - rank(b);
  });

  let selectedCerts = relevant.slice(0, maxCerts);
  let certificatesTruncated = relevant.length > selectedCerts.length;

  const buildReport = (certsList: Array<Record<string, unknown>>, truncated: boolean) => ({
    total_certificates: opts.certificates.length,
    ca_roots_healthy_omitted: caRootsHealthyOmitted,
    certificates_truncated: truncated,
    expired_count: expiredCount,
    expiring_soon_count: expiringSoonCount,
    bound_certificates: boundCertificates,
    certificates: certsList,
    findings,
  });

  // Ensure JSON representation always fits cleanly inside the 32KB MCP response limit
  let report = buildReport(selectedCerts, certificatesTruncated);
  while (selectedCerts.length > 0 && Buffer.byteLength(JSON.stringify(report), "utf8") > 24000) {
    selectedCerts = selectedCerts.slice(0, Math.max(0, Math.floor(selectedCerts.length / 2)));
    certificatesTruncated = true;
    report = buildReport(selectedCerts, true);
  }
  return report;
}

export function registerPkiAaaTelemetryTools(
  server: McpServer,
  manager: RouterManager
): void {
  // 1. PKI, ACME Let's Encrypt & TLS Lifecycle Orchestrator
  const ManageCertificatesSchema = z
    .object({
      ...RouterParamShape,
      action: z
        .enum([
          "audit_expiry",
          "list",
          "list_crl",
          "add",
          "set",
          "remove",
          "sign",
          "create_ca_and_sign",
          "acme_letsencrypt",
          "import_cert",
          "export_cert",
        ])
        .default("audit_expiry")
        .describe(
          "Certificate lifecycle operation: 'audit_expiry' (read-only TLS binding & expiry check), 'list', 'list_crl', 'add', 'set', 'remove', 'sign', 'create_ca_and_sign', 'acme_letsencrypt' (/certificate/enable-ssl-certificate), 'import_cert', or 'export_cert'"
        ),
      id: z.string().optional().describe("Certificate .id or name"),
      days_threshold: z
        .number()
        .int()
        .min(1)
        .max(365)
        .default(30)
        .describe("Warning threshold in days for action='audit_expiry' (default: 30)"),
      include_ca_store: z
        .boolean()
        .default(false)
        .describe("Include healthy trusted third-party root CAs in 'audit_expiry' certificates list (default: false, summarized via ca_roots_healthy_omitted)"),
      ca_name: z
        .string()
        .optional()
        .describe("CA certificate name for action='sign' or 'create_ca_and_sign' (default: 'mcp-local-ca')"),
      cert_name: z
        .string()
        .optional()
        .describe("Server/client certificate template name for 'create_ca_and_sign'"),
      common_name: z
        .string()
        .optional()
        .describe("Certificate Common Name (CN) for 'create_ca_and_sign'"),
      subject_alt_name: z
        .string()
        .optional()
        .describe("SAN string for 'create_ca_and_sign', e.g. 'IP:192.168.88.1,DNS:router.lan'"),
      days_valid: z
        .number()
        .int()
        .min(1)
        .max(3650)
        .default(825)
        .describe("Validity period in days for 'create_ca_and_sign' (default: 825)"),
      dns_name: z
        .string()
        .optional()
        .describe("Comma-separated FQDN(s) for action='acme_letsencrypt' (requires TCP/80 reachable from ACME validation servers unless DNS/custom ACME used)"),
      directory_url: z
        .string()
        .url()
        .optional()
        .describe("Optional custom ACME v2 directory URL (e.g. ZeroSSL or Step-CA) for action='acme_letsencrypt'"),
      file_name: z
        .string()
        .optional()
        .describe("Router file name for 'import_cert' or 'export_cert'"),
      passphrase: z
        .string()
        .optional()
        .describe("Decryption passphrase for 'import_cert'"),
      export_private_key: z
        .boolean()
        .default(false)
        .describe("Include private key during 'export_cert' (requires export_passphrase >= 8 chars)"),
      export_passphrase: z
        .string()
        .optional()
        .describe("Mandatory encryption passphrase (>= 8 chars) when export_private_key=true"),
      params: AnyParamsRecordSchema.describe("Additional /certificate parameters"),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_certificates",
    {
      title: "Manage RouterOS 7 PKI, ACME Let's Encrypt & TLS Certificates",
      description: `Audit TLS certificate expiration & service bindings ('audit_expiry'), list certificates/CRLs, generate & sign local Root CA + SAN server certificates ('create_ca_and_sign'), issue ACME / Let's Encrypt certificates ('acme_letsencrypt'), sign templates ('sign'), and safely import/export certificates ('import_cert', 'export_cert' with passphrase enforcement on private keys).`,
      inputSchema: ManageCertificatesSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const routerId = resolveRouterParam(args);
        if (args.action === "audit_expiry") {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const safeQuery = async (menuPath: string) => {
            try {
              const r = await manager.queryMenu({
                routerId: profile.id,
                menuPath,
                protocol: proto,
                readOnly: true,
              });
              return r.items;
            } catch {
              return [];
            }
          };

          const [certs, services, dnsRows, sstpRows, ovpnRows, ipsecIds] = await Promise.all([
            manager.queryMenu({
              routerId: profile.id,
              menuPath: "certificate",
              protocol: proto,
              readOnly: true,
            }),
            safeQuery("ip/service"),
            safeQuery("ip/dns"),
            safeQuery("interface/sstp-server/server"),
            safeQuery("interface/ovpn-server/server"),
            safeQuery("ip/ipsec/identity"),
          ]);

          const report = analyzeRouterCertificates({
            certificates: certs.items,
            services,
            dns: dnsRows[0],
            sstp: sstpRows[0],
            ovpn: ovpnRows[0],
            ipsecIdentities: ipsecIds,
            daysThreshold: args.days_threshold,
            includeCaStore: args.include_ca_store,
          });

          return buildSingleResult({
            title: `TLS & Certificate Audit: ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: report,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "list_crl") {
          const res = await manager.queryMenu({
            routerId,
            menuPath: "certificate/crl",
            filterParams: args.filter,
            proplist: args.proplist,
            orderBy: args.order_by,
            protocol: args.protocol,
            readOnly: true,
          });
          return buildPaginatedResult({
            title: "Certificate Revocation Lists (/certificate/crl)",
            router: res.routerId,
            protocol: res.protocol,
            menu: "certificate/crl",
            allItems: res.items,
            limit: args.limit,
            offset: args.offset,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "sign") {
          if (!args.id) throw new Error("'id' (certificate template name or .id) is required for action='sign'.");
          const signParams: Record<string, unknown> = {
            ...(args.params ?? {}),
            number: args.id,
          };
          if (args.ca_name) signParams.ca = args.ca_name;
          const res = await manager.runCommand({
            routerId,
            commandPath: "certificate/sign",
            params: signParams,
            protocol: args.protocol,
            timeoutMs: 45000,
          });
          return buildSingleResult({
            title: `Signed Certificate '${args.id}'`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "create_ca_and_sign") {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const caName = (args.ca_name ?? "mcp-local-ca").trim();
          const certName = (args.cert_name ?? `${profile.id}-tls`).trim();
          const cn = (args.common_name ?? profile.host).trim();
          const san = (
            args.subject_alt_name ??
            (/^\d+\.\d+\.\d+\.\d+$/.test(profile.host) || profile.host.includes(":")
              ? `IP:${profile.host}`
              : `DNS:${profile.host}`)
          ).trim();

          const existing = await manager.queryMenu({
            routerId: profile.id,
            menuPath: "certificate",
            proplist: [".id", "name", "ca", "trusted"],
            protocol: proto,
            readOnly: false,
          });
          const hasCa = existing.items.some((c) => String(c.name ?? "") === caName);
          let createdCa = false;
          if (!hasCa) {
            await manager.runCommand({
              routerId: profile.id,
              commandPath: "certificate/add",
              params: {
                name: caName,
                "common-name": `${caName}-root`,
                "key-usage": "key-cert-sign,crl-sign",
                "days-valid": Math.max(args.days_valid, 3650),
                "key-size": 2048,
                trusted: "yes",
              },
              protocol: proto,
            });
            await manager.runCommand({
              routerId: profile.id,
              commandPath: "certificate/sign",
              params: { number: caName },
              protocol: proto,
              timeoutMs: 45000,
            });
            createdCa = true;
          }

          const existingServer = existing.items.find((c) => String(c.name ?? "") === certName);
          if (existingServer?.[".id"]) {
            await executeCrudAction(manager, {
              routerId: profile.id,
              menuPath: "certificate",
              titlePrefix: "Replace template",
              action: "remove",
              id: String(existingServer[".id"]),
              protocol: proto,
              limit: 1,
              offset: 0,
              responseFormat: "json",
            });
          }

          await manager.runCommand({
            routerId: profile.id,
            commandPath: "certificate/add",
            params: {
              name: certName,
              "common-name": cn,
              "subject-alt-name": san,
              "key-usage": "digital-signature,key-encipherment,tls-server",
              "days-valid": args.days_valid,
              "key-size": 2048,
              ...(args.params ?? {}),
            },
            protocol: proto,
          });
          const signed = await manager.runCommand({
            routerId: profile.id,
            commandPath: "certificate/sign",
            params: { number: certName, ca: caName },
            protocol: proto,
            timeoutMs: 45000,
          });

          return buildSingleResult({
            title: `Provisioned & Signed TLS Certificate '${certName}'`,
            router: profile.id,
            protocol: proto,
            data: {
              ca_name: caName,
              ca_created_now: createdCa,
              certificate: certName,
              common_name: cn,
              subject_alt_name: san,
              days_valid: args.days_valid,
              sign_result: signed.data,
              next_step: `Export '${caName}' public CA (export_cert with export_private_key=false) to /app/config/ca.pem and bind '/ip/service/set www-ssl,api-ssl certificate=${certName}'.`,
            },
            responseFormat: args.response_format,
          });
        }

        if (args.action === "acme_letsencrypt") {
          const params: Record<string, unknown> = { ...(args.params ?? {}) };
          if (args.dns_name) params["dns-name"] = args.dns_name;
          if (args.directory_url) params["directory-url"] = args.directory_url;
          const res = await manager.runCommand({
            routerId,
            commandPath: "certificate/enable-ssl-certificate",
            params,
            protocol: args.protocol,
            timeoutMs: 55000,
          });
          return buildSingleResult({
            title: "ACME / Let's Encrypt SSL Certificate Provisioning",
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "import_cert") {
          if (!args.file_name) throw new Error("'file_name' is required for action='import_cert'.");
          if (args.file_name.includes("..") || args.file_name.includes("\0")) {
            throw new Error(`Invalid file_name '${args.file_name}'.`);
          }
          const res = await manager.runCommand({
            routerId,
            commandPath: "certificate/import",
            params: {
              "file-name": args.file_name,
              ...(args.passphrase !== undefined ? { passphrase: args.passphrase } : {}),
              ...(args.params ?? {}),
            },
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Imported Certificate from '${args.file_name}'`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        if (args.action === "export_cert") {
          if (!args.id) throw new Error("'id' (certificate name or .id) is required for action='export_cert'.");
          if (args.file_name && (args.file_name.includes("..") || args.file_name.includes("\0"))) {
            throw new Error(`Invalid file_name '${args.file_name}'.`);
          }
          const exportParams: Record<string, unknown> = {
            type: "pem",
            ...(args.params ?? {}),
            numbers: args.id,
          };
          if (args.file_name) exportParams["file-name"] = args.file_name;
          if (args.export_private_key) {
            const pass = args.export_passphrase ?? "";
            if (pass.length < 8) {
              throw new Error(
                "Refusing to export certificate private key without 'export_passphrase' (minimum 8 characters)."
              );
            }
            exportParams["export-passphrase"] = pass;
          }
          const res = await manager.runCommand({
            routerId,
            commandPath: "certificate/export-certificate",
            params: exportParams,
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Exported Certificate '${args.id}'`,
            router: res.routerId,
            protocol: res.protocol,
            data: {
              certificate: args.id,
              includes_private_key: args.export_private_key,
              file_name: args.file_name ?? null,
              response: res.data,
            },
            responseFormat: args.response_format,
          });
        }

        return executeCrudAction(manager, {
          routerId,
          menuPath: "certificate",
          titlePrefix: "Certificate",
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  // 2. AAA, RADIUS Client/CoA & 802.1X (Dot1X) Orchestrator
  const ManageAaaRadiusSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "radius_server",
          "radius_incoming",
          "user_aaa",
          "dot1x_server",
          "dot1x_active",
          "dot1x_client",
        ])
        .default("radius_server")
        .describe(
          "AAA/RADIUS subsystem: 'radius_server' (/radius), 'radius_incoming' (/radius/incoming CoA/PoD), 'user_aaa' (/user/aaa login AAA), 'dot1x_server' (/interface/dot1x/server), 'dot1x_active' (/interface/dot1x/server/active), or 'dot1x_client' (/interface/dot1x/client)"
        ),
      action: z
        .enum(["status", "list", "add", "set", "remove", "enable", "disable", "move"])
        .default("status")
        .describe("Use 'status' for live /radius/monitor counters + AAA/CoA/Dot1X health, or CRUD actions"),
      id: z.string().optional().describe("Item .id or name"),
      destination: z.string().optional().describe("Target .id before which to move a RADIUS server rule"),
      params: AnyParamsRecordSchema.describe(
        "Parameters for add/set (e.g. service='login,ppp,wireless,dot1x', address, secret, protocol='udp'|'radsec', timeout, src-address, use-radius, accept)"
      ),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_aaa_radius",
    {
      title: "Manage RouterOS 7 AAA, RADIUS (UDP/RadSec), CoA & 802.1X",
      description: `Inspect live RADIUS server health & counters ('status' via /radius/monitor + /user/aaa + CoA + 802.1X), and configure RADIUS servers (/radius), CoA/Disconnect incoming (/radius/incoming), router login AAA (/user/aaa), and IEEE 802.1X port/Wi-Fi authentication (/interface/dot1x).`,
      inputSchema: ManageAaaRadiusSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const routerId = resolveRouterParam(args);

        if (args.action === "status") {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const safeMenu = async (menuPath: string) => {
            try {
              return (
                await manager.queryMenu({
                  routerId: profile.id,
                  menuPath,
                  protocol: proto,
                  readOnly: true,
                })
              ).items;
            } catch {
              return [];
            }
          };

          const [servers, incoming, userAaa, dot1xSrv, dot1xAct] = await Promise.all([
            safeMenu("radius"),
            safeMenu("radius/incoming"),
            safeMenu("user/aaa"),
            safeMenu("interface/dot1x/server"),
            safeMenu("interface/dot1x/server/active"),
          ]);

          const warnings: string[] = [];
          const serverTelemetry = await Promise.all(
            servers.map(async (srv) => {
              const id = String(srv[".id"] ?? "");
              const sanitizedSrv: Record<string, unknown> = { ...srv };
              const hasSecret = typeof sanitizedSrv.secret === "string" && sanitizedSrv.secret.length > 0;
              delete sanitizedSrv.secret;
              sanitizedSrv.secret_configured = hasSecret;

              let monitor: Record<string, unknown> | undefined;
              if (id && !isRosBoolTrue(srv.disabled)) {
                try {
                  const mon = await manager.runCommand({
                    routerId: profile.id,
                    commandPath: "radius/monitor",
                    params: { numbers: id, once: "" },
                    protocol: proto,
                    timeoutMs: 10000,
                  });
                  monitor = Array.isArray(mon.data)
                    ? (mon.data[0] as Record<string, unknown> | undefined)
                    : (mon.data as Record<string, unknown> | undefined);
                } catch {
                  // Monitor unavailable on read-restricted accounts or older builds
                }
              }

              const timeouts = Number(monitor?.timeouts ?? 0);
              const badReplies = Number(monitor?.["bad-replies"] ?? 0);
              const addr = String(srv.address ?? "unknown");
              if (timeouts > 0) {
                warnings.push(`RADIUS server ${addr} (${id}) recorded ${timeouts} timeout(s).`);
              }
              if (badReplies > 0) {
                warnings.push(`RADIUS server ${addr} (${id}) recorded ${badReplies} bad repl(ies) — verify shared secret.`);
              }
              if (String(srv.protocol ?? "udp").toLowerCase() === "udp" && !hasSecret) {
                warnings.push(`RADIUS server ${addr} (${id}) uses UDP with an empty shared secret.`);
              }

              return {
                ...sanitizedSrv,
                ...(monitor ? { monitor } : {}),
              };
            })
          );

          return buildSingleResult({
            title: `AAA, RADIUS & 802.1X Status: ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: {
              user_aaa: userAaa[0] ?? null,
              radius_incoming_coa: incoming[0] ?? null,
              radius_servers: serverTelemetry,
              dot1x_servers_count: dot1xSrv.length,
              dot1x_active_sessions: dot1xAct.length,
              ...(warnings.length > 0 ? { warnings } : {}),
            },
            responseFormat: args.response_format,
          });
        }

        if (args.target === "dot1x_active" && args.action !== "list") {
          throw new Error("target='dot1x_active' (/interface/dot1x/server/active) is read-only; use action='list' or 'status'.");
        }

        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          radius_server: { menu: "radius" },
          radius_incoming: { menu: "radius/incoming", singleton: true },
          user_aaa: { menu: "user/aaa", singleton: true },
          dot1x_server: { menu: "interface/dot1x/server" },
          dot1x_active: { menu: "interface/dot1x/server/active" },
          dot1x_client: { menu: "interface/dot1x/client" },
        };
        const meta = menuMap[args.target];

        if (args.action === "move") {
          if (args.target !== "radius_server") {
            throw new Error("action='move' is only supported for target='radius_server'.");
          }
          if (!args.id) throw new Error("'id' is required for action='move'.");
          const res = await manager.runCommand({
            routerId,
            commandPath: "radius/move",
            params: {
              numbers: args.id,
              ...(args.destination !== undefined ? { destination: args.destination } : {}),
            },
            protocol: args.protocol,
          });
          return buildSingleResult({
            title: `Moved RADIUS Server (${args.id})`,
            router: res.routerId,
            protocol: res.protocol,
            data: res.data,
            responseFormat: args.response_format,
          });
        }

        return executeCrudAction(manager, {
          routerId,
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `AAA/RADIUS (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );

  // 3. Telemetry Export: SNMPv2c/v3, NetFlow/IPFIX (/ip/traffic-flow) & Graphing
  const ManageTelemetryExportSchema = z
    .object({
      ...RouterParamShape,
      target: z
        .enum([
          "snmp",
          "snmp_community",
          "traffic_flow",
          "traffic_flow_target",
          "traffic_flow_ipfix",
          "graphing_interface",
          "graphing_resource",
          "graphing_queue",
        ])
        .default("traffic_flow")
        .describe("Telemetry subsystem menu"),
      action: z
        .enum(["status", "list", "add", "set", "remove", "enable", "disable"])
        .default("status")
        .describe("Use 'status' for unified SNMP + NetFlow/IPFIX + Graphing health, or CRUD actions"),
      id: z.string().optional().describe("Item .id or name"),
      params: AnyParamsRecordSchema.describe(
        "Parameters for add/set (e.g. enabled, interfaces, cache-entries, dst-address, port, version='9'|'ipfix', addresses, security='private', authentication-protocol='SHA1', encryption-protocol='AES')"
      ),
      filter: FilterRecordSchema,
      proplist: ProplistParamSchema,
      order_by: OrderByParamSchema,
      protocol: ProtocolSchema,
      ...PaginationShape,
      response_format: ResponseFormatSchema,
    })
    .strict();

  server.registerTool(
    "mikrotik_manage_telemetry_export",
    {
      title: "Manage RouterOS 7 SNMPv2c/v3, NetFlow/IPFIX Traffic-Flow & Graphing",
      description: `Inspect and configure external telemetry exporters: SNMP engine & SNMPv2c/v3 communities (/snmp, /snmp/community), NetFlow v5/v9 & IPFIX flow exporters (/ip/traffic-flow, /ip/traffic-flow/target, /ip/traffic-flow/ipfix), and on-router RRD graphing (/tool/graphing).`,
      inputSchema: ManageTelemetryExportSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async (args) =>
      runToolSafely(async () => {
        const routerId = resolveRouterParam(args);

        if (args.action === "status") {
          const profile = manager.registry.resolve(routerId);
          const proto = manager.resolveProtocol(profile, args.protocol);
          const safeMenu = async (menuPath: string) => {
            try {
              return (
                await manager.queryMenu({
                  routerId: profile.id,
                  menuPath,
                  protocol: proto,
                  readOnly: true,
                })
              ).items;
            } catch {
              return [];
            }
          };

          const [snmpRows, communities, tfRows, tfTargets, graphIf, graphRes] = await Promise.all([
            safeMenu("snmp"),
            safeMenu("snmp/community"),
            safeMenu("ip/traffic-flow"),
            safeMenu("ip/traffic-flow/target"),
            safeMenu("tool/graphing/interface"),
            safeMenu("tool/graphing/resource"),
          ]);

          let trafficFlowMonitor: unknown = null;
          if (tfRows[0] && isRosBoolTrue(tfRows[0].enabled)) {
            try {
              const mon = await manager.runCommand({
                routerId: profile.id,
                commandPath: "ip/traffic-flow/monitor",
                params: { once: "" },
                protocol: proto,
                timeoutMs: 10000,
              });
              trafficFlowMonitor = mon.data;
            } catch {
              // Ignore if monitor unsupported over current account
            }
          }

          const snmpSummary = snmpRows[0] ? { ...snmpRows[0] } : null;
          if (snmpSummary && "trap-community" in snmpSummary) {
            snmpSummary.trap_community_configured = Boolean(snmpSummary["trap-community"]);
            delete snmpSummary["trap-community"];
          }

          const sanitizedCommunities = communities.map((c) => ({
            ".id": c[".id"],
            community_configured: Boolean(c.name),
            addresses: c.addresses ?? "",
            security: c.security ?? "none",
            "read-access": c["read-access"],
            "write-access": c["write-access"],
            "authentication-protocol": c["authentication-protocol"],
            "encryption-protocol": c["encryption-protocol"],
            disabled: c.disabled,
          }));

          return buildSingleResult({
            title: `Telemetry Exporters Status (SNMP / NetFlow / Graphing): ${profile.id}`,
            router: profile.id,
            protocol: proto,
            data: {
              snmp: snmpSummary,
              snmp_communities: sanitizedCommunities,
              traffic_flow: tfRows[0] ?? null,
              traffic_flow_targets: tfTargets,
              traffic_flow_monitor: trafficFlowMonitor,
              graphing: {
                interface_rules: graphIf.length,
                resource_rules: graphRes.length,
              },
            },
            responseFormat: args.response_format,
          });
        }

        const menuMap: Record<string, { menu: string; singleton?: boolean }> = {
          snmp: { menu: "snmp", singleton: true },
          snmp_community: { menu: "snmp/community" },
          traffic_flow: { menu: "ip/traffic-flow", singleton: true },
          traffic_flow_target: { menu: "ip/traffic-flow/target" },
          traffic_flow_ipfix: { menu: "ip/traffic-flow/ipfix", singleton: true },
          graphing_interface: { menu: "tool/graphing/interface" },
          graphing_resource: { menu: "tool/graphing/resource" },
          graphing_queue: { menu: "tool/graphing/queue" },
        };
        const meta = menuMap[args.target];

        return executeCrudAction(manager, {
          routerId,
          menuPath: meta.menu,
          singleton: meta.singleton,
          titlePrefix: `Telemetry (${args.target})`,
          action: args.action,
          id: args.id,
          params: args.params,
          filterParams: args.filter,
          proplist: args.proplist,
          orderBy: args.order_by,
          protocol: args.protocol,
          limit: args.limit,
          offset: args.offset,
          responseFormat: args.response_format,
        });
      })
  );
}
