# MCP AdGuard Home

Runs [mcp-adguard-home](https://github.com/Samik081/mcp-adguard-home) as a Home Assistant add-on, so MCP clients can manage AdGuard Home.

## Options

| Option | Description |
| --- | --- |
| `adguard_url` | AdGuard Home URL. Default is the official add-on: `http://a0d7b954-adguard:3000`. |
| `adguard_username` / `adguard_password` | Set both, or leave both empty if authentication is disabled. |
| `access_tier` | `full` or `read-only`. |
| `categories` | Optional comma-separated tool categories to expose. |
| `allowed_hosts` | Comma-separated hostnames clients use to reach the add-on (e.g. `homeassistant.local,192.168.1.10`). Set this to enable Host/Origin checking. If you use the Nabu Casa webhook below, also include this add-on's own hostname (shown in the add-on's Info page, e.g. `<hash>-adguard-home-mcp`). |
| `rotate_credentials` | Generate a new webhook id and access key on start (invalidates the old Claude connector URL). Turn it off again after one start. |
| `debug` | Verbose logging. |

## Usage

The MCP endpoint is `http://<home-assistant-host>:3000` and the health check is `/health`.

**Security:** the endpoint has no authentication. Anyone who can reach port 3000 can call every enabled tool. Keep it on your LAN, use `read-only`, or put it behind an authenticating reverse proxy.

## MCP through Nabu Casa (no extra tunnel)

On start the add-on installs a small custom integration (`custom_components/adguard_mcp`, via the
`homeassistant_config` mapping) and creates its config entry through HA's API. The integration registers
its own HA webhook and forwards it to this add-on's port 3000. Nabu Casa Remote UI exposes
`https://<your-id>.ui.nabu.casa/api/webhook/<id>` without HA login, so the long random webhook id is the secret.

1. Update/start the add-on. First time only: **restart Home Assistant** (a log line says so).
2. A persistent notification "AdGuard MCP" in HA shows the full URL.
3. Claude > Settings > Connectors > Add custom connector > paste that URL (leave OAuth fields blank).

The URL has two secrets: the random webhook id and a `?key=` access key checked by the integration (wrong or missing key gets a 404 and a warning in the HA log). Anyone who has the full URL can still call every enabled tool, so treat it like a password, never paste it in shared places, use `access_tier: read-only` when you can, and set `rotate_credentials` to cut off a leaked URL. Requires Nabu Casa Remote UI enabled. It is independent of other webhook-based MCP add-ons.
