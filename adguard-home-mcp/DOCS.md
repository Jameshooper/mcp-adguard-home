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
| `enable_funnel` | Publish the MCP server on the internet through Tailscale Funnel, protected by OAuth (username/password login). Needs the options below. When Funnel is running the Nabu Casa webhook is switched off automatically. |
| `tailscale_auth_key` | Reusable Tailscale auth key (admin console > Settings > Keys). Only needed the first time; node state is kept. |
| `tailscale_hostname` | Node name, giving `https://<hostname>.<tailnet>.ts.net`. Default `adguard-mcp`. |
| `oauth_username` / `oauth_password` | The login Claude shows when you add the connector. Required for Funnel; use a long unique password. |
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

## Tailscale Funnel with OAuth (recommended)

1. In the Tailscale admin console enable **HTTPS certificates** and allow **Funnel** for the node (access controls: `nodeAttrs` with the `funnel` attribute for `tag:...` or your devices). Create a reusable **auth key**.
2. Set `enable_funnel: true`, `tailscale_auth_key`, `oauth_username` and `oauth_password`, then start the add-on.
3. The log prints `https://<hostname>.<tailnet>.ts.net`. In Claude > Settings > Connectors > Add custom connector, paste that URL (no path) and leave the OAuth client fields blank. Claude registers itself, opens the login page, and you sign in once.
4. Once Funnel is running the add-on removes the Nabu Casa webhook integration and puts an OAuth proxy on port 3000, so the LAN port needs the login too.

Details: the add-on runs an OAuth 2.1 server (PKCE S256, dynamic client registration, 1 h access tokens, rotating 30 day refresh tokens). Five wrong passwords from one address lock it for 15 minutes, and 25 overall lock all logins for 15 minutes; failures are logged. If Funnel can't start (missing key, Funnel not allowed) the add-on logs why and falls back to the plain port 3000 + webhook mode. It refuses to publish Funnel without a username and password.
