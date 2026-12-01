ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
FROM ${BUILD_FROM}

# Keep in sync with "version" in config.yaml
ARG MCP_VERSION=0.11.0

RUN apk add --no-cache nodejs npm \
    && npm install -g --omit=dev "@samik081/mcp-adguard-home@${MCP_VERSION}" \
    && npm cache clean --force

COPY run.sh /run.sh
RUN chmod +x /run.sh

CMD ["/run.sh"]
