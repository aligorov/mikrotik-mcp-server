# MikroTik MCP Gateway Connection Guide

Offer the user the connection option that matches their client and router setup.

## 1. Prepare the MikroTik Router (RouterOS 7.24+)

Create a dedicated API/REST user group and user on the router (optionally separating read-only queries onto a `mcp-read` user with `read,api,rest-api` policy):

```rsc
/user/group/add name=mcp policy=read,write,test,ftp,api,rest-api,!local,!telnet,!ssh,!winbox
/user/add name=mcp-admin group=mcp password="STRONG_PASSWORD"
# Optional separated read-only user (MIKROTIK_READ_USERNAME / MIKROTIK_READ_PASSWORD):
/user/group/add name=mcp-read policy=read,api,rest-api,!write,!local,!telnet,!ssh,!winbox
/user/add name=mcp-read group=mcp-read password="READONLY_PASSWORD"
```

Enable management APIs (choose encrypted or local plaintext):
- **Encrypted (recommended):** `www-ssl` (443) and `api-ssl` (8729) with a certificate.
- **Plaintext (trusted LAN / VPN only):** `www` (80) and `api` (8728).

## 2. Option A — Local `stdio` in Claude Desktop / Cursor / Antigravity

### With SSL (`www-ssl` 443 / `api-ssl` 8729, default)
```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "npx",
      "args": ["-y", "mikrotik-mcp-gateway"],
      "env": {
        "MIKROTIK_HOST": "192.168.88.1",
        "MIKROTIK_USERNAME": "mcp-admin",
        "MIKROTIK_PASSWORD": "<password>"
      }
    }
  }
}
```

### Without SSL (`www` 80 / `api` 8728)
```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "npx",
      "args": ["-y", "mikrotik-mcp-gateway"],
      "env": {
        "MIKROTIK_HOST": "192.168.88.1",
        "MIKROTIK_USERNAME": "mcp-admin",
        "MIKROTIK_PASSWORD": "<password>",
        "MIKROTIK_REST_PROTOCOL": "http",
        "MIKROTIK_API_TLS": "false"
      }
    }
  }
}
```

## 3. Option B — Multi-Router Fleet via `routers.yaml`

Use `templates/routers.example.yaml` as a base (set `tlsVerify: false` for self-signed certificates):

```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "npx",
      "args": ["-y", "mikrotik-mcp-gateway", "--config", "/path/to/routers.yaml"]
    }
  }
}
```

## 4. Option C — CLI Agents (Claude Code & Codex CLI)

- **Claude Code:**
  ```bash
  claude mcp add mikrotik \
    -e MIKROTIK_HOST=192.168.88.1 \
    -e MIKROTIK_USERNAME=mcp-admin \
    -e MIKROTIK_PASSWORD="<password>" \
    -- npx -y mikrotik-mcp-gateway
  ```
- **Codex CLI:**
  ```bash
  codex mcp add mikrotik \
    --env MIKROTIK_HOST=192.168.88.1 \
    --env MIKROTIK_USERNAME=mcp-admin \
    --env MIKROTIK_PASSWORD="<password>" \
    -- npx -y mikrotik-mcp-gateway
  ```

## 5. Option D — Connect Right Now in Chat (if gateway already running with 0 routers)

If `mikrotik_list_routers` returns `0` routers, ask the user for `host`, `username`, `password`, and SSL mode, then register the profile immediately via `mikrotik_manage_router_profile`.

## 6. Option E — Remote Streamable HTTP / Docker Gateway

Start the gateway with Bearer auth:
```bash
MCP_BEARER_TOKEN="<long-random-secret>" \
MIKROTIK_HOST=192.168.88.1 \
MIKROTIK_USERNAME=mcp-admin \
MIKROTIK_PASSWORD="<password>" \
npx -y mikrotik-mcp-gateway --http --host 127.0.0.1 --port 3000 --path /mcp
```

Client config:
```json
{
  "mcpServers": {
    "mikrotik": {
      "url": "http://127.0.0.1:3000/mcp",
      "headers": {
        "Authorization": "Bearer <long-random-secret>"
      }
    }
  }
}
```

## 7. Option F — RouterOS `/app` or Docker First-Run Setup (`/dashboard`)

For a fresh RouterOS `/app` or Docker Compose installation (v3.0.1+):

1. Open `/dashboard` in your browser.
2. Read the one-time setup code from `setup-code.txt` in the gateway data volume (in **WinBox → Files** under the app's `mcp-data` folder, or `docker compose cp mikrotik-mcp-gateway:/app/data/setup-code.txt ./setup-code.txt`).
3. Enter the router management IP (`auto` uses the detected default gateway IP) and RouterOS API credentials, click **Test connection**, then **Save setup**, and copy the generated Admin Bearer token.
4. Use **Settings & Routers** in the dashboard to manage router profiles, Bearer token roles (`admin`, `readonly`, `ingest`), IP allowlists, and custom CA certificates.
