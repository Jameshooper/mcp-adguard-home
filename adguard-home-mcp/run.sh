#!/usr/bin/with-contenv bashio
# shellcheck shell=bash

export ADGUARD_URL="$(bashio::config 'adguard_url')"
export ADGUARD_USERNAME="$(bashio::config 'adguard_username')"
export ADGUARD_PASSWORD="$(bashio::config 'adguard_password')"
export ADGUARD_ACCESS_TIER="$(bashio::config 'access_tier')"
export ADGUARD_CATEGORIES="$(bashio::config 'categories')"
export MCP_ALLOWED_HOSTS="$(bashio::config 'allowed_hosts')"

# bashio returns the string "null" for cleared optional fields.
for v in ADGUARD_USERNAME ADGUARD_PASSWORD ADGUARD_CATEGORIES MCP_ALLOWED_HOSTS; do
    [ "${!v}" = "null" ] && export "$v="
done

# Bearer token for every request to the MCP server (needs the MCP_AUTH_TOKEN support
# from the server fix). The webhook integration sends it; LAN clients must too.
if bashio::config.true 'rotate_credentials'; then rm -f /data/key /data/webhook_id /data/key_applied; fi
if [ ! -s /data/key ]; then
    (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > /data/key)
fi
export MCP_AUTH_TOKEN="$(cat /data/key)"
export MCP_MAX_SESSIONS=20
# Clients can't end sessions through the Nabu Casa webhook (HA webhooks don't
# accept DELETE), so close idle sessions after 10 minutes rather than 30.
export MCP_SESSION_IDLE_TIMEOUT=600

# The network-facing processes (MCP server, OAuth proxy, tailscaled) run as the
# unprivileged user "mcp"; this script stays root only for setup and ha-setup.
# /data/oauth holds the OAuth proxy's state, the only file they need to write.
mkdir -p /data/oauth
if [ -f /data/oauth.json ] && [ ! -f /data/oauth/oauth.json ]; then mv /data/oauth.json /data/oauth/oauth.json; fi
if bashio::config.true 'rotate_credentials'; then rm -f /data/oauth/oauth.json; fi
chown -R mcp:mcp /data/oauth
chmod 700 /data/oauth
# Options (AdGuard, OAuth and Tailscale secrets) and keys stay root-only; the mcp
# user gets what it needs through environment variables.
chmod 600 /data/options.json /data/key /data/webhook_id 2>/dev/null || true

if bashio::config.false 'confirm_destructive'; then
    export ADGUARD_CONFIRM_DESTRUCTIVE=false
fi

if bashio::config.true 'debug'; then
    export DEBUG=true
fi

export MCP_TRANSPORT=http
export MCP_HOST=0.0.0.0
export MCP_PORT=3000

FUNNEL_UP=false

# --- Tailscale Funnel + OAuth (optional) -------------------------------------------------------
if bashio::config.true 'enable_funnel'; then
    OAUTH_USER="$(bashio::config 'oauth_username')"
    OAUTH_PASS="$(bashio::config 'oauth_password')"
    TS_KEY="$(bashio::config 'tailscale_auth_key')"
    if [ -z "$OAUTH_USER" ] || [ -z "$OAUTH_PASS" ]; then
        bashio::log.error "enable_funnel needs oauth_username and oauth_password; refusing to publish an unauthenticated server. Funnel stays off."
    else
        mkdir -p /data/tailscale /var/run/tailscale
        chown -R mcp:mcp /data/tailscale /var/run/tailscale
        # Userspace networking needs no privileges, so tailscaled runs as mcp too.
        su-exec mcp:mcp env HOME=/data/tailscale tailscaled --tun=userspace-networking \
            --statedir=/data/tailscale --state=/data/tailscale/tailscaled.state \
            --socket=/var/run/tailscale/tailscaled.sock >/tmp/tailscaled.log 2>&1 &
        sleep 3
        TS_ARGS=(--hostname="$(bashio::config 'tailscale_hostname')")
        # Pass the auth key via a file so it does not appear in the process list.
        if [ -n "$TS_KEY" ]; then (umask 077; printf '%s' "$TS_KEY" > /tmp/ts_authkey); TS_ARGS=(--hostname="$(bashio::config 'tailscale_hostname')" --auth-key=file:/tmp/ts_authkey); fi
        if timeout 60 tailscale up "${TS_ARGS[@]}"; then
            PUBLIC_HOST="$(tailscale status --json | jq -r '.Self.DNSName // empty' | sed 's/\.$//')"
            if [ -n "$PUBLIC_HOST" ] && timeout 30 tailscale funnel --bg 3000; then
                FUNNEL_UP=true
                export PUBLIC_URL="https://${PUBLIC_HOST}"
            else
                bashio::log.error "Could not start Funnel. Enable HTTPS and Funnel for this node in the Tailscale admin console (access controls: funnel node attribute)."
            fi
        else
            bashio::log.error "tailscale up failed (check tailscale_auth_key). See /tmp/tailscaled.log"
        fi
    fi
fi

rm -f /tmp/ts_authkey
if bashio::config.true 'enable_funnel' && [ "$FUNNEL_UP" != true ]; then
    # Fail closed: the user asked for the authenticated Funnel setup; do not silently
    # fall back to another exposure mode.
    bashio::exit.nok "enable_funnel is on but Funnel did not start; refusing to fall back. See the log above."
fi

if [ "$FUNNEL_UP" = true ]; then
    # Funnel is running: the MCP server moves to loopback, the OAuth proxy takes port 3000,
    # and the Nabu Casa webhook is switched off.
    export OAUTH_USERNAME="$OAUTH_USER" OAUTH_PASSWORD="$OAUTH_PASS"
    export OAUTH_LISTEN_PORT=3000 OAUTH_UPSTREAM_PORT=3001
    export MCP_HOST=127.0.0.1 MCP_PORT=3001
    export DISABLE_WEBHOOK=true
    bashio::log.info "Funnel is up. Add this URL in Claude as a custom connector (OAuth, leave client fields blank): ${PUBLIC_URL}"
    node /ha-setup.mjs &
    bashio::log.info "Starting MCP AdGuard Home (${ADGUARD_ACCESS_TIER}) -> ${ADGUARD_URL} behind OAuth"
    # Only ha-setup needs the Supervisor token; keep it away from network-facing processes.
    env -u SUPERVISOR_TOKEN su-exec mcp:mcp mcp-adguard-home &
    exec env -u SUPERVISOR_TOKEN DATA_DIR=/data/oauth su-exec mcp:mcp node /oauth-proxy.mjs
fi

# --- Default: plain HTTP on :3000 + Nabu Casa webhook ------------------------------------------
# Expose the MCP endpoint through Nabu Casa (HA webhook); runs in the background.
if bashio::config.true 'rotate_credentials'; then export ROTATE_CREDENTIALS=true; fi
node /ha-setup.mjs &

bashio::log.info "Starting MCP AdGuard Home (${ADGUARD_ACCESS_TIER}) -> ${ADGUARD_URL}"
# Only ha-setup needs the Supervisor token; keep it away from the network-facing server.
exec env -u SUPERVISOR_TOKEN su-exec mcp:mcp mcp-adguard-home
