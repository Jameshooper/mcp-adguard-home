#!/usr/bin/with-contenv bashio
# shellcheck shell=bash

export ADGUARD_URL="$(bashio::config 'adguard_url')"
export ADGUARD_USERNAME="$(bashio::config 'adguard_username')"
export ADGUARD_PASSWORD="$(bashio::config 'adguard_password')"
export ADGUARD_ACCESS_TIER="$(bashio::config 'access_tier')"
export ADGUARD_CATEGORIES="$(bashio::config 'categories')"
export MCP_ALLOWED_HOSTS="$(bashio::config 'allowed_hosts')"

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
        tailscaled --tun=userspace-networking --state=/data/tailscale/tailscaled.state \
            --socket=/var/run/tailscale/tailscaled.sock >/tmp/tailscaled.log 2>&1 &
        sleep 3
        TS_ARGS=(--hostname="$(bashio::config 'tailscale_hostname')")
        [ -n "$TS_KEY" ] && TS_ARGS+=(--authkey="$TS_KEY")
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
    mcp-adguard-home &
    exec node /oauth-proxy.mjs
fi

# --- Default: plain HTTP on :3000 + Nabu Casa webhook ------------------------------------------
# Expose the MCP endpoint through Nabu Casa (HA webhook); runs in the background.
if bashio::config.true 'rotate_credentials'; then export ROTATE_CREDENTIALS=true; fi
node /ha-setup.mjs &

bashio::log.info "Starting MCP AdGuard Home (${ADGUARD_ACCESS_TIER}) -> ${ADGUARD_URL}"
exec mcp-adguard-home
