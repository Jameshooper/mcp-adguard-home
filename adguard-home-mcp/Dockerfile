ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
FROM ${BUILD_FROM}

# Build the MCP server from this fork at a pinned commit, with its lockfile, so the
# add-on runs the reviewed code (bearer auth, session cap) instead of upstream npm.
ARG MCP_REPO=https://github.com/jameshooper/mcp-adguard-home
ARG MCP_COMMIT=fa624f241c81e59fdd36ebefa747355e3d906218

RUN apk add --no-cache nodejs npm git tailscale jq \
    && git clone --filter=blob:none "${MCP_REPO}" /opt/mcp \
    && cd /opt/mcp && git checkout --detach "${MCP_COMMIT}" \
    && npm ci --ignore-scripts && npm run build && npm prune --omit=dev \
    && ln -s /opt/mcp/dist/index.js /usr/local/bin/mcp-adguard-home \
    && chmod +x /opt/mcp/dist/index.js \
    && apk del git && npm cache clean --force

COPY run.sh ha-setup.mjs oauth-proxy.mjs /
COPY ha_integration /ha_integration
RUN chmod +x /run.sh

CMD ["/run.sh"]
