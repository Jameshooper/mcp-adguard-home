# MCP AdGuard Home

Runs [mcp-adguard-home](https://github.com/Samik081/mcp-adguard-home) as a Home Assistant add-on, so MCP clients can manage AdGuard Home.

## Options

| Option | Description |
| --- | --- |
| `adguard_url` | AdGuard Home URL. Default is the official add-on: `http://a0d7b954-adguard:3000`. |
| `adguard_username` / `adguard_password` | Set both, or leave both empty if authentication is disabled. |
| `access_tier` | `read-only` (default) or `full`. |
| `categories` | Optional comma-separated tool categories to expose. |
| `allowed_hosts` | Comma-separated hostnames clients use to reach the add-on (e.g. `homeassistant.local,192.168.1.10`). Set this to enable Host/Origin checking. If you use the Nabu Casa webhook below, also include this add-on's own hostname (shown in the add-on's Info page, e.g. `<hash>-adguard-home-mcp`). |
| `enable_funnel` | Publish the MCP server on the internet through Tailscale Funnel, protected by OAuth (username/password login). Needs the options below. When Funnel is running the Nabu Casa webhook is switched off automatically. |
| `tailscale_auth_key` | Reusable Tailscale auth key (admin console > Settings > Keys). Only needed the first time; node state is kept. |
| `tailscale_hostname` | Node name, giving `https://<hostname>.<tailnet>.ts.net`. Default `adguard-mcp`. |
| `oauth_username` / `oauth_password` | The login Claude shows when you add the connector. Required for Funnel; use a long unique password. |
| `rotate_credentials` | Generate a new webhook id and access key on start and revoke all OAuth tokens (invalidates the old Claude connector URL). Turn it off again after one start. |
| `confirm_destructive` | Ask before high-impact changes such as clearing the query log, turning protection off or changing DNS upstreams (default on). With clients that support MCP elicitation you get a yes/no prompt; see the main README. |
| `debug` | Verbose logging. |

## Usage

Port 3000 is **not published on the host** by default: the Nabu Casa webhook and Tailscale Funnel reach the add-on over Home Assistant's internal network. If a LAN client needs direct access, set a host port in the add-on's **Network** tab. Every request must then carry `Authorization: Bearer <access key>`; the key is in `/data/key` and in the add-on log line with the connector URL. The health check is `/health`.

At most 20 MCP sessions can be open at once.

## Security model

- The MCP server, the OAuth proxy and tailscaled run as the unprivileged user `mcp`. Only the start-up script and the integration installer run as root: they need the Supervisor token and write access to `custom_components/adguard_mcp`.
- `/data/options.json` and the access key are readable by root only; the `mcp` user's only writable state is `/data/oauth` (and `/data/tailscale` with Funnel).
- An AppArmor profile (`apparmor.txt`) confines the add-on to its own files, `/data`, the integration's folder in your config and network access. If Home Assistant reports the add-on failing to start after an update, the host log (`ha host logs`, look for `apparmor="DENIED"` with `profile="adguard_home_mcp"`) shows what was blocked; please report it.

## MCP through Nabu Casa (no extra tunnel)

On start the add-on installs a small custom integration (`custom_components/adguard_mcp`, via the
`homeassistant_config` mapping) and creates its config entry through HA's API. The integration registers
its own HA webhook and forwards it to this add-on's port 3000. Nabu Casa Remote UI exposes
`https://<your-id>.ui.nabu.casa/api/webhook/<id>` without HA login, so the long random webhook id is the secret.

1. Update/start the add-on. First time only: **restart Home Assistant** (a log line says so).
2. The add-on log shows the full connector URL including `?key=` (the log is admin-only). The persistent notification "AdGuard MCP" shows the URL without the key, because every HA user can read notifications.
3. Claude > Settings > Connectors > Add custom connector > paste that URL (leave OAuth fields blank).

The URL has two secrets: the random webhook id and a `?key=` access key checked by the integration (wrong or missing key gets a 404 and a warning in the HA log). The integration also forwards the key as a bearer token, which the MCP server checks. Home Assistant webhooks accept only GET, HEAD, POST and PUT, so a client's request to end its MCP session (DELETE) gets a 405, which MCP clients handle; the add-on closes sessions after 10 idle minutes instead. Anyone who has the full URL can still call every enabled tool, so treat it like a password, never paste it in shared places, use `access_tier: read-only` when you can, and set `rotate_credentials` to cut off a leaked URL. Requires Nabu Casa Remote UI enabled. It is independent of other webhook-based MCP add-ons.

## Tailscale Funnel with OAuth (recommended)

1. In the Tailscale admin console enable **HTTPS certificates** and allow **Funnel** for the node (access controls: `nodeAttrs` with the `funnel` attribute for `tag:...` or your devices). Create a reusable **auth key**.
2. Set `enable_funnel: true`, `tailscale_auth_key`, `oauth_username` and `oauth_password`, then start the add-on.
3. The log prints `https://<hostname>.<tailnet>.ts.net`. In Claude > Settings > Connectors > Add custom connector, paste that URL (no path) and leave the OAuth client fields blank. Claude registers itself, opens the login page, and you sign in once.
4. Once Funnel is running the add-on removes the Nabu Casa webhook integration and puts an OAuth proxy on port 3000, so the LAN port needs the login too.

Details: the add-on runs an OAuth 2.1 server (PKCE S256, dynamic client registration, 1 h access tokens, rotating 30 day refresh tokens). Only Claude's OAuth callback (and loopback, for local clients) can be registered as a redirect URI; set `OAUTH_REDIRECT_ALLOWLIST` to change that. The sign-in page names the client and where the code will be sent. Five wrong passwords from one address lock it for 15 minutes, and password checks are throttled to one every 2 seconds overall; failures are logged. Changing `oauth_username` or `oauth_password` revokes all issued tokens. If Funnel can't start (missing key, Funnel not allowed) the add-on logs why and **stops** instead of falling back to another mode. It refuses to publish Funnel without a username and password.
