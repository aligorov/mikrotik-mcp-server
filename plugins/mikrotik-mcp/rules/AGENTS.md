# MikroTik RouterOS 7.24+ MCP Safety & Engineering Rules

When working with MikroTik routers through `mikrotik-mcp-gateway`:

1. **Snapshot & Pre-Flight Validation First**:
   - Inspect live state (`mikrotik_router_snapshot` or `mikrotik_config_snapshots(action='capture')`) before mutating firewall, routing, VLANs, or VPNs.
   - Validate every custom RouterOS script or `.rsc` snippet via `mikrotik_validate_script` before execution; never run scripts returning `status='unknown'` or syntax errors.
2. **Prevent Management Lockout**:
   - Never disable `www-ssl`/`www` or `api-ssl`/`api` transports carrying active MCP management traffic.
   - Verify the operator's and gateway's management IPs are allowlisted (`My_IP`, `BF_Allowlist`) before tightening `input` firewall drop rules.
   - Prefer `safe_mode=true` on `mikrotik_execute_script` and `mikrotik_fleet_execute` (keeping batches below RouterOS's 100-change Safe Mode history ceiling).
3. **RouterOS 7.24+ Native Syntax Only**:
   - Always use RouterOS v7 menus and syntax (`/routing/table`, `/routing/rule`, `/interface/wifi`, `/app`, `:onerror`). Never emit deprecated RouterOS v6 `routing-mark` route syntax.
   - For Binary API / item mutations, pass `.id` / `numbers` accurately and avoid unfiltered `/file/print` on routers with large container storage trees.
4. **Respect Scoped RBAC & Interactive Elicitation**:
   - Check session instructions for scoped RBAC roles (`readonly`, `firewall-admin`, `vpn-operator`, `operator`, `admin`).
   - High-risk operations (power actions, fleet rollouts, deleting/disabling firewall/interface/routing rules, revoking gateway policies) trigger MCP Elicitation (`elicitation/create`) when supported by the client.
