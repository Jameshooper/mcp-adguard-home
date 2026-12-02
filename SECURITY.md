# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/jameshooper/mcp-adguard-home/security/advisories/new)
rather than in a public issue. Include the version or commit, your configuration
(transport, access tier, Docker or Home Assistant add-on) and steps to reproduce.

You can expect an acknowledgement within a week. Issues in the MCP server itself
that also affect the upstream project are reported to
[Samik081/mcp-adguard-home](https://github.com/Samik081/mcp-adguard-home) as well.

## Supported versions

Only the latest release of the server and of the Home Assistant add-on get fixes.

## Deployment guidance

- **HTTP transport:** set `MCP_AUTH_TOKEN` whenever the port is reachable from
  another machine, and keep `MCP_MAX_SESSIONS` low. Without a token anyone who
  can reach the port can call every enabled tool.
- **Access tier:** use `ADGUARD_ACCESS_TIER=read-only` unless the assistant must
  change settings. The tier is a ceiling that no whitelist can raise.
- **Confirmation:** leave `ADGUARD_CONFIRM_DESTRUCTIVE` on, and prefer an MCP
  client that supports elicitation so high-impact changes are confirmed by you,
  not by the model.
- **Privacy:** query logs are the browsing history of every device on your
  network, and tool results are sent to your LLM provider.
- **Home Assistant add-on:** treat the Nabu Casa connector URL (it contains the
  access key) like a password, and use `rotate_credentials` if it leaks.
