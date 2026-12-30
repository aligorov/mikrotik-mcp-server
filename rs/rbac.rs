use crate::ros_val::{RosMap, RosMapExt};
use serde::{Deserialize, Serialize};

/// Supported Bearer access policy roles stored in `gateway.db` (`access_policies.role`).
pub const ALL_POLICY_ROLES: &[&str] = &[
    "admin",
    "operator",
    "firewall-admin",
    "vpn-operator",
    "readonly",
    "ingest",
];

pub fn is_valid_policy_role(role: &str) -> bool {
    ALL_POLICY_ROLES.contains(&role)
}

pub fn role_to_scope(role: &str) -> &'static str {
    match role {
        "admin" => "mikrotik:admin",
        "operator" => "mikrotik:operator",
        "firewall-admin" => "mikrotik:firewall",
        "vpn-operator" => "mikrotik:vpn",
        "ingest" => "mikrotik:ingest",
        _ => "mikrotik:read",
    }
}

/// Ordered HTTP scopes permitted on the `/mcp` endpoint.
pub const MCP_ENDPOINT_SCOPES: &[&str] = &[
    "mikrotik:admin",
    "mikrotik:operator",
    "mikrotik:firewall",
    "mikrotik:vpn",
    "mikrotik:read",
];

pub fn scopes_to_access_role(scopes: &[String]) -> &'static str {
    if scopes.iter().any(|s| s == "mikrotik:admin") {
        "admin"
    } else if scopes.iter().any(|s| s == "mikrotik:operator") {
        "operator"
    } else if scopes.iter().any(|s| s == "mikrotik:firewall") {
        "firewall-admin"
    } else if scopes.iter().any(|s| s == "mikrotik:vpn") {
        "vpn-operator"
    } else {
        "readonly"
    }
}

/// Whether read/non-mutating outputs for this role must have secrets redacted and
/// `show_sensitive=true` blocked. Only full `admin` may view raw secrets.
pub fn is_non_admin_role(role: &str) -> bool {
    role != "admin"
}

fn is_restricted_admin_menu(raw_path: &str) -> bool {
    let clean = raw_path
        .trim()
        .trim_matches('/')
        .to_ascii_lowercase();
    let clean = clean.strip_prefix("rest/").unwrap_or(&clean);
    [
        "user",
        "ip/service",
        "certificate",
        "radius",
        "system/backup",
        "system/reset-configuration",
        "system/package",
        "system/routerboard",
    ]
    .iter()
    .any(|prefix| {
        clean == *prefix
            || clean
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Enforce fine-grained RBAC for a classified tool call.
///
/// Assumes global `readonly` mode has already been folded into `effective_role` by the caller.
pub fn authorize_tool_for_role(
    effective_role: &str,
    tool_name: &str,
    args: &RosMap,
    mutating: bool,
    classified_action: &str,
) -> Result<(), String> {
    if effective_role == "admin" {
        return Ok(());
    }

    // Non-admin roles may never request `show_sensitive=true` on exports or snapshots,
    // nor generate fleet sync scripts (which embed sensitive export sections).
    if args.bool_field("show_sensitive") {
        return Err(format!(
            "Access denied: 'show_sensitive=true' on '{tool_name}' requires 'admin' role (current role: '{effective_role}')."
        ));
    }
    if tool_name == "mikrotik_fleet_diff" && args.bool_field("generate_sync_script") {
        return Err(format!(
            "Access denied: read-only or non-admin sessions (role '{effective_role}') cannot export fleet sync scripts ('generate_sync_script=true' requires 'admin')."
        ));
    }

    if !mutating {
        if effective_role == "ingest" {
            return Err(
                "Access denied: 'ingest' role is restricted to POST /api/ingest/alerts.".to_string(),
            );
        }
        return Ok(());
    }

    match effective_role {
        "readonly" => Err(format!(
            "Access denied: this MCP session is read-only (MCP_READONLY_MODE or read-only Bearer token). Tool '{tool_name}' (action='{classified_action}') requires write permissions."
        )),
        "ingest" => Err(
            "Access denied: 'ingest' role is restricted to POST /api/ingest/alerts.".to_string(),
        ),
        "firewall-admin" => {
            let allowed = match tool_name {
                "mikrotik_manage_firewall"
                | "mikrotik_ids_remediate"
                | "mikrotik_safe_mode"
                | "mikrotik_packet_capture" => true,
                "mikrotik_config_snapshots" => {
                    matches!(args.opt_str("action").unwrap_or("list"), "capture" | "diff" | "list" | "read")
                }
                "mikrotik_fleet_incidents" => {
                    matches!(
                        args.opt_str("action").unwrap_or("list"),
                        "acknowledge" | "resolve" | "check_now"
                    )
                }
                _ => false,
            };
            if allowed {
                Ok(())
            } else {
                Err(format!(
                    "Access denied: role 'firewall-admin' cannot execute mutating tool '{tool_name}' (action='{classified_action}'). Permitted write tools: mikrotik_manage_firewall, mikrotik_ids_remediate, mikrotik_fleet_incidents (acknowledge/resolve/check_now), mikrotik_config_snapshots (capture/diff), mikrotik_packet_capture, mikrotik_safe_mode."
                ))
            }
        }
        "vpn-operator" => {
            let allowed = match tool_name {
                "mikrotik_manage_wireguard"
                | "mikrotik_manage_ppp_ipsec"
                | "mikrotik_manage_cloud_and_zerotier"
                | "mikrotik_safe_mode"
                | "mikrotik_packet_capture" => true,
                "mikrotik_config_snapshots" => {
                    matches!(args.opt_str("action").unwrap_or("list"), "capture" | "diff" | "list" | "read")
                }
                _ => false,
            };
            if allowed {
                Ok(())
            } else {
                Err(format!(
                    "Access denied: role 'vpn-operator' cannot execute mutating tool '{tool_name}' (action='{classified_action}'). Permitted write tools: mikrotik_manage_wireguard, mikrotik_manage_ppp_ipsec, mikrotik_manage_cloud_and_zerotier, mikrotik_config_snapshots (capture/diff), mikrotik_packet_capture, mikrotik_safe_mode."
                ))
            }
        }
        "operator" => {
            // Operator can run day-to-day network/firewall/VPN/container/diagnostic operations,
            // but cannot alter gateway security policies, router credentials, RouterOS users/services,
            // AAA/RADIUS, PKI certificates, or unencrypted backups.
            match tool_name {
                "mikrotik_manage_gateway_policy"
                | "mikrotik_manage_router_profile"
                | "mikrotik_manage_services_and_users"
                | "mikrotik_manage_aaa_radius"
                | "mikrotik_manage_certificates" => Err(format!(
                    "Access denied: role 'operator' cannot modify gateway policies, router profiles, users/services, AAA/RADIUS, or PKI certificates via '{tool_name}' (requires 'admin')."
                )),
                "mikrotik_rest_request" => {
                    if is_restricted_admin_menu(args.str_field("path")) {
                        Err("Access denied: role 'operator' cannot mutate restricted admin menus (/user, /ip/service, /certificate, /radius, /system/backup, /system/package) via mikrotik_rest_request.".to_string())
                    } else {
                        Ok(())
                    }
                }
                "mikrotik_api_command" => {
                    if is_restricted_admin_menu(args.str_field("command")) {
                        Err("Access denied: role 'operator' cannot mutate restricted admin menus (/user, /ip/service, /certificate, /radius, /system/backup, /system/package) via mikrotik_api_command.".to_string())
                    } else {
                        Ok(())
                    }
                }
                "mikrotik_item_action" => {
                    if is_restricted_admin_menu(args.str_field("menu_path")) {
                        Err("Access denied: role 'operator' cannot mutate restricted admin menus via mikrotik_item_action.".to_string())
                    } else {
                        Ok(())
                    }
                }
                _ => Ok(()),
            }
        }
        other => Err(format!("Access denied: unknown access role '{other}'.")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskyMutationPrompt {
    pub risk_level: &'static str,
    pub summary: String,
    pub target_label: String,
}

impl RiskyMutationPrompt {
    pub fn format_message(&self) -> String {
        format!(
            "[{}] Confirm high-risk MikroTik operation on '{}': {}",
            self.risk_level.to_ascii_uppercase(),
            self.target_label,
            self.summary
        )
    }
}

/// Identifies high-impact or potentially disruptive RouterOS/gateway mutations that should trigger
/// interactive MCP Elicitation (`elicitation/create`) when supported by the connected client.
pub fn classify_risky_mutation(
    tool_name: &str,
    args: &RosMap,
    mutating: bool,
    resolved_router: Option<&str>,
) -> Option<RiskyMutationPrompt> {
    if !mutating {
        return None;
    }
    let router_label = resolved_router.unwrap_or("default-router").to_string();

    match tool_name {
        "mikrotik_fleet_execute" if !args.bool_field("dry_run") => Some(RiskyMutationPrompt {
            risk_level: "critical",
            summary: "Execute RouterOS script rollout across fleet routers".to_string(),
            target_label: "fleet".to_string(),
        }),
        "mikrotik_execute_script" => {
            let mode = args.opt_str("mode").unwrap_or("inline");
            Some(RiskyMutationPrompt {
                risk_level: "high",
                summary: format!("Execute RouterOS {mode} script"),
                target_label: router_label,
            })
        }
        "mikrotik_manage_files_and_backups" => {
            let action = args.str_field("action");
            match action {
                "reboot" | "shutdown" => Some(RiskyMutationPrompt {
                    risk_level: "critical",
                    summary: format!("Power action '{action}' on router"),
                    target_label: router_label,
                }),
                "delete_file" | "remove_script" | "remove_scheduler" => Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!(
                        "{action} ('{}')",
                        args.opt_str("name")
                            .or_else(|| args.opt_str("id"))
                            .unwrap_or("target")
                    ),
                    target_label: router_label,
                }),
                _ => None,
            }
        }
        "mikrotik_manage_firewall" => {
            let action = args.str_field("action");
            let table = args.opt_str("table").unwrap_or("filter");
            if matches!(action, "remove" | "disable") && matches!(table, "filter" | "nat" | "raw" | "mangle") {
                Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!(
                        "{action} firewall {table} rule '{}'",
                        args.opt_str("id").unwrap_or("*")
                    ),
                    target_label: router_label,
                })
            } else {
                None
            }
        }
        "mikrotik_ids_remediate" if !args.bool_field("dry_run") => {
            let action = args.opt_str("action").unwrap_or("ban_external");
            if matches!(action, "quarantine_internal" | "provision_rules") {
                Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!(
                        "IDS remediation '{action}'{}",
                        args.opt_str("target_ip")
                            .map(|ip| format!(" on {ip}"))
                            .unwrap_or_default()
                    ),
                    target_label: router_label,
                })
            } else {
                None
            }
        }
        "mikrotik_manage_interface" | "mikrotik_manage_ip" | "mikrotik_manage_routing" => {
            let action = args.str_field("action");
            if matches!(action, "remove" | "disable") {
                let target = args
                    .opt_str("target")
                    .or_else(|| args.opt_str("submenu"))
                    .unwrap_or("item");
                Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!(
                        "{action} {target} '{}'",
                        args.opt_str("id").unwrap_or("*")
                    ),
                    target_label: router_label,
                })
            } else {
                None
            }
        }
        "mikrotik_manage_services_and_users" => {
            let action = args.str_field("action");
            let target = args.opt_str("target").unwrap_or("service");
            Some(RiskyMutationPrompt {
                risk_level: "high",
                summary: format!("{action} RouterOS {target}"),
                target_label: router_label,
            })
        }
        "mikrotik_manage_router_profile" if args.str_field("action") == "remove" => {
            Some(RiskyMutationPrompt {
                risk_level: "high",
                summary: format!(
                    "Remove router profile '{}'",
                    args.opt_str("id").unwrap_or("unknown")
                ),
                target_label: "gateway".to_string(),
            })
        }
        "mikrotik_manage_gateway_policy"
            if matches!(
                args.str_field("action"),
                "revoke_token_policy" | "disable_token_policy"
            ) =>
        {
            Some(RiskyMutationPrompt {
                risk_level: "high",
                summary: format!(
                    "{} '{}'",
                    args.str_field("action"),
                    args.opt_str("policy_id").unwrap_or("unknown")
                ),
                target_label: "gateway".to_string(),
            })
        }
        "mikrotik_item_action"
            if matches!(args.str_field("action"), "remove" | "disable" | "reset") =>
        {
            Some(RiskyMutationPrompt {
                risk_level: "high",
                summary: format!(
                    "{} /{}/{}",
                    args.str_field("action"),
                    args.str_field("menu_path").trim_matches('/'),
                    args.str_field("id")
                ),
                target_label: router_label,
            })
        }
        "mikrotik_rest_request" => {
            let method = args.opt_str("method").unwrap_or("GET").to_ascii_uppercase();
            let path = args.str_field("path").trim_matches('/');
            if method == "DELETE" || is_restricted_admin_menu(path) || path.contains("reboot") || path.contains("shutdown") || path.contains("reset-configuration") {
                Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!("REST {method} /{path}"),
                    target_label: router_label,
                })
            } else {
                None
            }
        }
        "mikrotik_api_command" => {
            let cmd = args.str_field("command").trim_matches('/');
            if cmd.ends_with("/remove")
                || cmd.ends_with("/disable")
                || cmd.contains("reboot")
                || cmd.contains("shutdown")
                || cmd.contains("reset-configuration")
                || is_restricted_admin_menu(cmd)
            {
                Some(RiskyMutationPrompt {
                    risk_level: "high",
                    summary: format!("Binary API /{cmd}"),
                    target_label: router_label,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}
