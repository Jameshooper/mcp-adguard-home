# MCP AdGuard Home

Runs [mcp-adguard-home](https://github.com/Samik081/mcp-adguard-home) as a Home Assistant add-on, so MCP clients can manage AdGuard Home.

## Options

| Option | Description |
| --- | --- |
| `adguard_url` | AdGuard Home URL. Default is the official add-on: `http://a0d7b954-adguard:3000`. |
| `adguard_username` / `adguard_password` | Set both, or leave both empty if authentication is disabled. |
| `access_tier` | `full` or `read-only`. |
| `categories` | Optional comma-separated tool categories to expose. |
| `allowed_hosts` | Comma-separated hostnames clients use to reach the add-on (e.g. `homeassistant.local,192.168.1.10`). Set this to enable Host/Origin checking. |
| `debug` | Verbose logging. |

## Usage

The MCP endpoint is `http://<home-assistant-host>:3000` and the health check is `/health`.

**Security:** the endpoint has no authentication. Anyone who can reach port 3000 can call every enabled tool. Keep it on your LAN, use `read-only`, or put it behind an authenticating reverse proxy.
