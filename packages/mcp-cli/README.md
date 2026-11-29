# `@agent2fa/mcp-cli`

Single-file companion MCP server CLI (`npx agent2fa mcp`) exposing `request_approval` for **Claude Code**, **OpenClaw**, **Cursor**, and **Browser Use**.

## Commands

```bash
# Start stdio JSON-RPC 2.0 MCP server
npx agent2fa mcp

# Evaluate a URL / button action against shared @agent2fa/rules
npx agent2fa check --url https://checkout.stripe.com/c/pay/cs_live_123
npx agent2fa check --url https://github.com/org/repo/settings --action "Delete this repository"
```

## Out-of-Band Approval Backends

1. **Local WebAuthn (`http://localhost:<port>`, default)**: Binds to `127.0.0.1` on an ephemeral port and serves an isolated `http://localhost:<port>/approve?req=<id>` Touch ID / Windows Hello / Passkey confirmation page (never `127.0.0.1`, which browsers reject for WebAuthn). Verifies ECDSA P-256 + `UP`/`UV` + `origin` + `rpIdHash = SHA-256("localhost")` server-side using `node:crypto`.
2. **BYO Telegram Bot**: Set `AGENT2FA_TELEGRAM_BOT_TOKEN` and `AGENT2FA_TELEGRAM_CHAT_ID` (plus optional `AGENT2FA_TELEGRAM_USER_ID` to allowlist your `from.id` in group chats).

All approvals mint a 60-second single-use HMAC-SHA256 grant token (`a2fa1_...`) bound to `host + actionHash` and append a redacted JSONL audit entry to `~/.agent2fa/audit.jsonl` (`0600`).
