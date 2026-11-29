# `@agent2fa/mcp-cli`

Optional single-file companion MCP CLI (`npx agent2fa mcp`) scheduled for **Milestone 2**.

## Planned Capabilities
- Standard MCP tool: `request_approval({ action, url, amount, reason })` for Claude Code, OpenClaw, Cursor, and Browser Use.
- Shares `@agent2fa/rules` (`default-rules.v1.json`, URL normalization, Luhn card redaction, deterministic `actionHash`).
- Out-of-band human confirmation via BYO Telegram Bot or `http://localhost:<port>` WebAuthn page (never `127.0.0.1`), plus `0600` local sanitized JSONL audit logs.
