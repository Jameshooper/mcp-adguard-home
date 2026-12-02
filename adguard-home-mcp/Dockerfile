ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
FROM ${BUILD_FROM}

# Build the MCP server from this fork at a pinned commit, with its lockfile, so the
# add-on runs the reviewed code (bearer auth, session cap) instead of upstream npm.
ARG MCP_REPO=https://github.com/jameshooper/mcp-adguard-home
ARG MCP_COMMIT=74133432168292202f7cec16d5ea96d9c65f65dc

RUN apk add --no-cache nodejs npm git tailscale jq su-exec \
    && git clone --filter=blob:none "${MCP_REPO}" /opt/mcp \
    && cd /opt/mcp && git checkout --detach "${MCP_COMMIT}" \
    && npm ci --ignore-scripts && npm run build && npm prune --omit=dev \
    && ln -s /opt/mcp/dist/index.js /usr/local/bin/mcp-adguard-home \
    && chmod +x /opt/mcp/dist/index.js \
    && apk del git && npm cache clean --force \
    && addgroup -S mcp \
    && adduser -S -D -H -h /nonexistent -s /sbin/nologin -G mcp mcp

COPY run.sh ha-setup.mjs oauth-proxy.mjs /
COPY ha_integration /ha_integration
RUN chmod +x /run.sh

CMD ["/run.sh"]
