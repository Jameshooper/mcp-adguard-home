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

# Expose the MCP endpoint through Nabu Casa (HA webhook); runs in the background.
if bashio::config.true 'rotate_credentials'; then export ROTATE_CREDENTIALS=true; fi
node /ha-setup.mjs &

bashio::log.info "Starting MCP AdGuard Home (${ADGUARD_ACCESS_TIER}) -> ${ADGUARD_URL}"
exec mcp-adguard-home
