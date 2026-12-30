# MikroTik RouterOS 7 MCP Gateway Plugin (`mikrotik-mcp-gateway`)

Unified plugin bundle for connecting **`mikrotik-mcp-gateway` v3.0.5** (56 RouterOS 7.24+ MCP tools + `mikrotik-routeros` skill + RouterOS v7 safety rules) in **one command** across Claude Code, Codex, Google Antigravity, Cursor, and Gemini CLI.

## One-Command Installation

### Claude Code
```bash
claude plugin marketplace add aligorov/mikrotik-mcp-server
claude plugin install mikrotik-mcp-gateway@mikrotik-mcp-gateway
```

### Google Antigravity (`agy`)
Copy or symlink this plugin directory into `~/.gemini/config/plugins/mikrotik-mcp`:
```bash
mkdir -p ~/.gemini/config/plugins && cp -R ./plugins/mikrotik-mcp ~/.gemini/config/plugins/mikrotik-mcp
```
Then open **Customizations → Plugins → MikroTik RouterOS 7 MCP Gateway** to configure environment variables (or switch `mcp_config.json` to your remote Streamable HTTP `--http` endpoint) and toggle it on.

### OpenAI Codex
Open the repository ( `.agents/plugins/marketplace.json` is discovered automatically) or copy `./plugins/mikrotik-mcp` into `~/.codex/plugins/mikrotik-mcp`.

### Cursor
Install from the repository's `.cursor-plugin/marketplace.json` or add `./plugins/mikrotik-mcp` in **Cursor Settings → Plugins / MCP**.

### Gemini CLI
```bash
gemini extensions install https://github.com/aligorov/mikrotik-mcp-server
```

---

## Configuration Modes

### 1. Local `stdio` Mode (Default in `.mcp.json` & `mcp_config.json`)
Export router connection variables before launching your IDE/CLI (or fill them in the client's MCP settings):
```bash
export MIKROTIK_HOST="192.168.88.1"
export MIKROTIK_USERNAME="mcp-admin"
export MIKROTIK_PASSWORD="your-strong-password"
```
To run the compiled Rust binary directly (with automatic fallback to `npx -y mikrotik-mcp-gateway`), point `"command"` to `./plugins/mikrotik-mcp/scripts/launch.sh`.

### 2. Remote Streamable HTTP Gateway / RouterOS `/app` Container (`--http`)
If `mikrotik-mcp-gateway` runs as a container on RouterOS or Docker (`http://<gateway>:3000/mcp`), point your MCP client to the HTTP endpoint with a scoped Bearer token (`admin`, `operator`, `firewall-admin`, `vpn-operator`, or `readonly`):
```json
{
  "mcpServers": {
    "mikrotik-mcp-gateway": {
      "url": "http://127.0.0.1:3000/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_SCOPED_BEARER_TOKEN>"
      }
    }
  }
}
```
