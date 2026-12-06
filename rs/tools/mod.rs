pub mod architect_tools;
pub mod changelog_analyzer;
pub mod container_app_tools;
pub mod diagnostic_tools;
pub mod discovery_tools;
pub mod firewall_tools;
pub mod fleet_tools;
pub mod gateway_tools;
pub mod generic_tools;
pub mod helpers;
pub mod ids_remediation_tools;
pub mod l2_ipv6_sniffer_tools;
pub mod monitoring_tools;
pub mod network_tools;
pub mod pki_aaa_telemetry_tools;
pub mod script_validator;
pub mod security_audit_tools;
pub mod snapshot_tools;
pub mod system_tools;
pub mod topology_tools;
pub mod vpn_wifi_tools;

use crate::ros_val::RosMap;
use crate::tools::helpers::{tool_error_result, CallToolResult, ToolExecContext};

/// Dispatch an already schema-validated tool call to its domain handler.
pub async fn dispatch_tool(
    name: &str,
    args: &RosMap,
    ctx: &ToolExecContext,
) -> CallToolResult {
    if let Some(res) = gateway_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = generic_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = architect_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = security_audit_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = discovery_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = snapshot_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = fleet_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = topology_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = monitoring_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = system_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = network_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = firewall_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = vpn_wifi_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = container_app_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = diagnostic_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = pki_aaa_telemetry_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = l2_ipv6_sniffer_tools::call(name, args, ctx).await {
        return res;
    }
    if let Some(res) = ids_remediation_tools::call(name, args, ctx).await {
        return res;
    }
    tool_error_result(format!("Unknown tool '{name}'"))
}
