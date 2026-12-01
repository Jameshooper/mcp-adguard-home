ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
FROM ${BUILD_FROM}

# MCP server version (add-on "version" in config.yaml may be ahead for add-on-only changes)
ARG MCP_VERSION=0.11.0

RUN apk add --no-cache nodejs npm tailscale jq \
    && npm install -g --omit=dev "@samik081/mcp-adguard-home@${MCP_VERSION}" \
    && npm cache clean --force

COPY run.sh ha-setup.mjs oauth-proxy.mjs /
COPY ha_integration /ha_integration
RUN chmod +x /run.sh

CMD ["/run.sh"]
