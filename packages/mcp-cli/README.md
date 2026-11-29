# `@agent2fa/mcp-cli`

Single-file companion MCP server CLI (`node packages/mcp-cli/dist/index.js mcp`) exposing a cooperative `request_approval` approval gate for **Claude Code**, **OpenClaw**, **Cursor**, and **Browser Use** (automatic hard-blocking of browser payments/deletions is enforced by the Chrome extension's DNR + isolated-world layers).

> Build from source (`npm install && npm run build` at repo root) until `@agent2fa/mcp-cli` is published to npm.

## Commands

```bash
# Start stdio JSON-RPC 2.0 MCP server
node packages/mcp-cli/dist/index.js mcp

# Evaluate a URL / button action against shared @agent2fa/rules
node packages/mcp-cli/dist/index.js check --url https://checkout.stripe.com/c/pay/cs_live_123
node packages/mcp-cli/dist/index.js check --url https://github.com/org/repo/settings --action "Delete this repository"
```

## Out-of-Band Approval Backends

1. **Local WebAuthn (`http://localhost:<port>`, default)**: Binds to `127.0.0.1` on an ephemeral port and serves an isolated `http://localhost:<port>/approve?req=<id>` Touch ID / Windows Hello / Passkey confirmation page (never `127.0.0.1`, which browsers reject for WebAuthn). Enforces strict same-origin `Origin`, `Host`, `Content-Type: application/json`, and `requestId` checks against CSRF, and verifies ECDSA P-256 + `UP`/`UV` + `origin` + `rpIdHash = SHA-256("localhost")` server-side using `node:crypto`.
2. **BYO Telegram Bot**: Set `AGENT2FA_TELEGRAM_BOT_TOKEN` and `AGENT2FA_TELEGRAM_CHAT_ID` (plus `AGENT2FA_TELEGRAM_USER_ID` to allowlist your `from.id` in group chats). If you also enable Telegram in the Chrome extension, use a **separate Bot Token** for the CLI so their `getUpdates` polling loops do not consume each other's callbacks.

All approvals mint a 60-second single-use HMAC-SHA256 grant token (`a2fa1_...`) bound to `host + actionHash` and append a redacted JSONL audit entry to `~/.agent2fa/audit.jsonl` (`0600`).
