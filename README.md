# Agent2FA

**Out-of-band 2FA (Touch ID & Telegram) before your AI browser agent clicks Pay, Delete, or Send.**

Agent-agnostic Chrome MV3 security latch for Claude in Chrome, OpenClaw, Nanobrowser, Browser Use, and `chrome-devtools-mcp`. Zero backend servers, zero account signup, fail-closed by default, MIT licensed.

---

## Architecture (Milestone 1)

| Package | Responsibility |
|---|---|
| [`packages/rules/`](./packages/rules/) | Declarative shared rule pack (`default-rules.v1.json`) and deterministic matching engine (`payment_url`, `payment_form`, `payment_action`, `destructive_action`), WHATWG URL normalization, Luhn card detection & `[REDACTED_CARD]` scrubbing, dangerous scheme blocking (`javascript:`, `vbscript:`, `data:text/html`), and deterministic SHA-256 `actionHash`. |
| [`packages/extension/`](./packages/extension/) | Chrome MV3 extension with minimal permissions (no `debugger`, no `declarativeNetRequestFeedback`, optional 1-click `<all_urls>`), dual-layer interception (DNR network hard-block/redirect + `ISOLATED`-world `document_start` capture guard), native `chrome-extension://` WebAuthn ECDSA P-256 + UV verification, BYO Telegram Bot inline-button approvals + Slack/ntfy webhooks, 60-second single-use `host + actionHash` unlock state machine, and local sanitized audit log. Includes reserved v0.2 W3C WebMCP (`document.modelContext.registerTool`) hook seam. |
| [`packages/mcp-cli/`](./packages/mcp-cli/) | Workspace stub for Milestone 2's optional single-file companion MCP CLI (`npx agent2fa mcp` exposing `request_approval`). |
| [`tests/e2e/`](./tests/e2e/) | Isolated headless Chrome (`--headless=new` + temp `--user-data-dir`) adversarial E2E test suite & 2x Retina UI screenshot renderer. |

---

## Quick Start (Load Unpacked in Chrome)

```bash
npm install
npm run build
```

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `packages/extension/dist`.
3. Click the **Agent2FA** toolbar icon:
   - Toggle **Agent Mode** (`ARMED` by default; auto-arms when `navigator.webdriver` is detected).
   - Optionally click **Enable All-Sites Protection (1-Click)** to grant `<all_urls>` coverage beyond the built-in minimal payment/cloud/registrar domains.
4. Open **Settings & Log** to enroll your device Passkey (Touch ID / Windows Hello / iPhone QR Passkey) and optionally configure your own Telegram Bot Token + Chat ID (stored strictly in `chrome.storage.local`).

---

## Verification

```bash
npm test           # Build + unit tests (rules engine, approval state machine, WebAuthn verifier, manifest lint)
npm run typecheck  # Strict TypeScript build check across all workspaces
npm run test:e2e   # Isolated headless Chrome adversarial E2E suite (6 scenarios)
npm run screenshots # Capture 2x Retina screenshots of approve.html, popup.html, options.html
```

---

## Honest Threat Model

### Strongly Defended (95%+ of Real-World Risk)
- **Indirect Prompt Injection**: hidden page/email/comment instructions tricking an AI browser agent into clicking Pay, Subscribe, Transfer, Delete Repository, or Save DNS.
- **Agent Hallucinations & Misclicks**: accidental clicks on irreversible payment or infrastructure buttons.
- **Silent Checkout Bypasses**: `fetch('/checkout', { method: 'POST' })`, `navigator.sendBeacon('/checkout')`, `HTMLFormElement.prototype.submit()`, open Shadow DOM buttons (`composedPath()`), and payment iframes are intercepted across DNR network and isolated-world DOM layers.
- **In-Page Fake Confirmations**: approvals occur strictly out-of-band on top-level `chrome-extension://<id>/approve.html` (frame-busted against clickjacking, requiring WebAuthn UV + ECDSA P-256 signature) or on your phone via Telegram; single-use grants bind to exact `host + actionHash` (and per-tab/path DNR scoping), expire in 60 seconds, and reject replays.

### Out of Scope (Honest Boundaries)
- **Actively Adversarial Local Malware**: a local process with unrestricted OS keyboard/mouse control or raw CDP access that intentionally disables/uninstalls Chrome extensions, attaches to the extension Service Worker to clear DNR rules, or launches a separate `--disable-extensions` browser cannot be stopped by a consumer browser extension alone.
- **Closed Shadow DOM Custom Elements**: open Shadow DOM buttons are intercepted via `event.composedPath()`; closed shadow roots hide internal nodes from `composedPath()` per the DOM specification (network-layer DNR rules still hard-block guarded checkout/payment endpoints).
- **Defense-in-Depth Recommendation**: run browser agents in a dedicated non-billing Chrome profile with credit card autofill disabled, 1-click checkout disabled, and low-limit virtual cards.

---

## Roadmap
- **Milestone 1 (Complete)**: Shared deterministic rules (`default-rules.v1.json`), MV3 dual-layer guard (DNR + isolated DOM), native WebAuthn + BYO Telegram approvals, 60s single-use state machine, local sanitized audit log, adversarial Chrome E2E suite.
- **Milestone 2**: Companion `npx agent2fa mcp` (`request_approval` MCP tool) + W3C WebMCP (`document.modelContext.registerTool`) hook activation + Chrome Web Store release assets.

---

Built by [Stometa (stometa.dev)](https://stometa.dev) · Licensed under [MIT](./LICENSE).
