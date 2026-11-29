<p align="right">
  <strong>English</strong> | <a href="./README.zh-CN.md">简体中文</a>
</p>

# Agent2FA

**Out-of-band 2FA (Touch ID & Telegram) before your AI browser agent clicks Pay, Delete, or Send.**

[![License: MIT](https://img.shields.io/badge/License-MIT-111827.svg)](./LICENSE)
[![Chrome MV3](https://img.shields.io/badge/Chrome-Manifest%20V3-0D6E5B.svg)](#30-second-install)
[![Zero Backend](https://img.shields.io/badge/Backend-Zero%20%2F%20Local%20Only-111827.svg)](./PRIVACY.md)
[![Bilingual](https://img.shields.io/badge/UI-English%20%7C%20%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-0D6E5B.svg)](#human-minimal-ui-en--中文)

<p align="center">
  <img src="./docs/assets/demo.gif" alt="Agent2FA 15-second demo: prompt-injected AI agent hard-blocked at the network layer and vetoed out-of-band via phone Telegram / Touch ID" width="100%" />
</p>

Major US banks updated customer guidance clarifying that **users bear liability for unauthorized AI agent purchases** (reported Nov 2026 by TechRadar & Bloomberg) — whether triggered by a misclick or an indirect prompt injection in your logged-in browser.

In-page confirmation popups don't work — a browser agent can click "Confirm" itself or bypass DOM listeners with `fetch()` / `form.submit()`. **Agent2FA** hard-blocks high-risk actions at Chrome's MV3 network + isolated-world layers and moves approval **out-of-band** to your hardware biometric (**Touch ID / Windows Hello / Phone Passkey QR**) or your own **Telegram Bot**.

- **Agent-agnostic**: works with Claude in Chrome, OpenClaw, Nanobrowser, Browser Use, and `chrome-devtools-mcp`.
- **Zero backend, zero signup, fail-closed**: no relay servers, no telemetry, MIT licensed ([`PRIVACY.md`](./PRIVACY.md)).
- **Least-privilege MV3 manifest**: no `debugger`, no `declarativeNetRequestFeedback`, and `<all_urls>` is strictly opt-in (`optional_host_permissions`).

---

## 30-Second Install

### Option A: Load Release Zip (No Build Needed)

1. Download and unzip **`agent2fa-v0.1.0-chrome.zip`** from GitHub Releases.
2. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** on the extracted folder.
3. Click the **Agent2FA** toolbar icon → **Settings** to enroll **Touch ID** (or paste your own Telegram Bot Token + Chat ID).

### Option B: Build from Source

```bash
git clone https://github.com/stone16/agent2fa.git
cd agent2fa
npm install
npm run build
```

Then open `chrome://extensions` → **Developer mode** → **Load unpacked** → select `packages/extension/dist`.

> **Chrome 137+ note:** Stable Google Chrome ignores `--load-extension` on the CLI. Load the unpacked folder through `chrome://extensions` for daily use (automated E2E tests use `--enable-unsafe-extension-debugging` + CDP `Extensions.loadUnpacked` in an isolated headless profile).

---

## Human Minimal UI (EN & 中文)

Calm consumer hardware-security sheets ([`docs/DESIGN.md`](./docs/DESIGN.md)) with instant **EN / 中文** switching. Card numbers, URL query parameters, and checkout tokens (`cs_live_...`, `sk_live_...`) are scrubbed before display or local storage.

<table>
  <tr>
    <td align="center" width="56%">
      <img src="./docs/assets/ui-approve-en.png" alt="Agent2FA Approval Sheet (English)" width="420" /><br />
      <sub><strong>Approval Sheet</strong> — Giant tabular amount + Touch ID / Phone 2FA</sub>
    </td>
    <td align="center" width="44%">
      <img src="./docs/assets/ui-popup-en.png" alt="Agent2FA Toolbar Popover (English)" width="300" /><br />
      <sub><strong>Toolbar Popover</strong> — 1-click pause, All websites opt-in, live EN/中</sub>
    </td>
  </tr>
</table>

---

## Honest Threat Model (Chrome 158 Empirical Data)

Security tools earn trust by stating exact boundaries — not claiming "100% unbreakable." Every row below was empirically tested on **Google Chrome `158.0.8127.89`** in an isolated headless instance with raw CDP WebSocket probes:

| Attack / Bypass Vector | DOM-Only Guard | Agent2FA (MV3 DNR + Isolated DOM) | Empirical Result (Chrome 158) |
|---|---|---|---|
| `MAIN`-world tamper (`EventTarget.prototype.addEventListener` / `preventDefault` overwritten via `addScriptToEvaluateOnNewDocument`) | Bypassed | **Blocked** (`ISOLATED` content script at `document_start`) | **0 hits** to `/checkout` |
| Silent `fetch('/checkout', { method: 'POST' })` via `Runtime.evaluate` | **100% bypassed** | **Blocked** (MV3 DNR session rule) | **0 hits** (`ERR_BLOCKED_BY_CLIENT`) |
| Silent `HTMLFormElement.prototype.submit.call(form)` | **100% bypassed** | **Blocked & redirected** to `approve.html` | **0 hits** |
| Silent `navigator.sendBeacon('/checkout')` | **100% bypassed** | **Blocked** (DNR `ping` resource type) | **0 hits** |
| Open Shadow DOM `<pay-btn>` click | Often missed | **Blocked** via `event.composedPath()` | **0 hits** |
| Clickjacking `approve.html` inside a page `<iframe>` | Vulnerable | **Blocked** (frame-busted + controls disabled) | **0 approvals** |
| Replaying a 60s approved click or navigating twice | Allowed during TTL | **Blocked** (single-use `host + actionHash` + immediate DNR relock) | **1 hit max, replay rejected** |
| Editorial / docs false positives (`/blog/stripe-checkout`, `/en-us/docs/billing/pay`, `?q=stripe+checkout`) | Frequent false alarms | **Allowed** (pathname-only matching + editorial exclusions) | **0 false positives** |

### What Agent2FA Strongly Defends (95%+ of Real-World Risk)
- **Indirect Prompt Injection**: hidden instructions in web pages, comments, or emails tricking your AI browser agent into paying, subscribing, entering saved cards, deleting repos, or modifying DNS.
- **Agent Hallucinations & Misclicks**: accidental clicks on irreversible payment or infrastructure buttons.
- **Silent Checkout Submissions**: background `fetch()`, `form.submit()`, `sendBeacon()`, and direct checkout navigations intercepted at Chrome's network layer.
- **In-Page Fake Confirmations**: approvals live exclusively on top-level `chrome-extension://<id>/approve.html` (ECDSA P-256 + `UP`/`UV` WebAuthn verification) or on your phone via Telegram (with optional `from.id` allowlist for group chats).

### What Agent2FA Honestly Does NOT Defend (Out of Scope)
- **Actively Adversarial Local Malware**: a local process with unrestricted OS keyboard/mouse control or raw CDP access that intentionally disables extensions (`chrome://extensions`), attaches to the extension Service Worker to clear DNR rules, uses CDP `WebAuthn.addVirtualAuthenticator`, or spawns a separate `--disable-extensions` browser cannot be stopped by a consumer extension alone. *(Preventing local adversarial CDP requires Chrome enterprise policies such as `ExtensionInstallForcelist` + `RemoteDebuggingAllowed=false`.)*
- **Closed Shadow DOM Custom Elements**: open Shadow DOM buttons are intercepted via `composedPath()`; closed shadow roots hide internal nodes per DOM spec (network-layer DNR still hard-blocks guarded checkout/billing endpoints).
- **Zero-Signal Unlabeled Buttons on Unknown Domains**: unlabeled `<canvas>` buttons posting to arbitrary non-payment paths on unfamiliar domains when "All websites" isn't enabled.
- **Cooperative MCP Tool Scope**: the optional `request_approval` MCP CLI tool is a **cooperative, advisory approval gate** for policy-following agents (a prompt-injected agent can choose not to call it); automatic, non-bypassable hard-blocking is enforced out-of-band by the Chrome extension's MV3 DNR + isolated-world layers.

---

## Companion MCP CLI (`@agent2fa/mcp-cli`)

For **Claude Code**, **OpenClaw**, **Cursor**, and **Browser Use**, `@agent2fa/mcp-cli` bundles a single-file, zero-runtime-dependency Node ESM MCP server (`packages/mcp-cli/dist/index.js`) exposing a **cooperative `request_approval` approval gate** (hard network/DOM blocking is enforced automatically by the Chrome extension):

```json
{
  "mcpServers": {
    "agent2fa": {
      "command": "node",
      "args": ["/path/to/agent2fa/packages/mcp-cli/dist/index.js", "mcp"],
      "env": {
        "AGENT2FA_TELEGRAM_BOT_TOKEN": "",
        "AGENT2FA_TELEGRAM_CHAT_ID": "",
        "AGENT2FA_TELEGRAM_USER_ID": ""
      }
    }
  }
}
```

> **Install note:** `@agent2fa/mcp-cli` is not yet published to npm — build from source (`npm install && npm run build`) and run `node packages/mcp-cli/dist/index.js mcp` directly so you never risk pulling an unrelated/squatted unscoped package.

- **Default (No Env Vars Needed)**: starts an ephemeral local WebAuthn confirmation server strictly on **`http://localhost:<port>`** (never `127.0.0.1`, which browsers reject with `SecurityError`), rejects cross-origin/`text/plain` CSRF requests, verifies ECDSA P-256 + `UP`/`UV` + `rpIdHash = SHA-256("localhost")` server-side using `node:crypto`, and mints a 60-second single-use HMAC-SHA256 grant token (`a2fa1_...`).
- **BYO Telegram Mode**: set `AGENT2FA_TELEGRAM_BOT_TOKEN` and `AGENT2FA_TELEGRAM_CHAT_ID` (plus `AGENT2FA_TELEGRAM_USER_ID` whenever using a group chat to restrict approval taps to your own `from.id`). **If you use Telegram in both the Chrome extension and the MCP CLI, create a separate Bot Token for each** so their `getUpdates` loops do not consume each other's callbacks.
- **Redacted `0600` Audit Log**: appended to `~/.agent2fa/audit.jsonl` (override with `AGENT2FA_STATE_DIR`).
- **CLI Rule Check**:
  ```bash
  node packages/mcp-cli/dist/index.js check --url https://checkout.stripe.com/c/pay/cs_live_123
  node packages/mcp-cli/dist/index.js check --url https://github.com/org/repo/settings --action "Delete this repository"
  ```

---

## Defense-in-Depth: One-Shot Agent Browser Hardening Prompt

Agent2FA works best as Layer 3 alongside a **physically isolated work Chrome profile** (no banking, no saved cards, no password manager) and a **zero-dependency local egress proxy** that hard-blocks payment gateways and SSRF before a socket even opens.

<details>
<summary><strong>Copy &amp; paste this One-Shot Setup Prompt into Claude Code, OpenClaw, Cursor, or Codex</strong></summary>

~~~~text
Set up a defense-in-depth browser sandbox on this machine (macOS or Linux) for my AI coding agents:
1) a physically isolated work Chrome profile,
2) a zero-dependency Python 3 stdlib local egress proxy that hard-blocks payment/billing domains and SSRF, and
3) Agent2FA out-of-band human approval.

### Hard Safety Guardrails (Non-Negotiable)
- Before creating or modifying any local file, print a concise plan (exact paths + purpose) and wait for my explicit confirmation.
- NEVER touch, read, copy, restart, focus, or close my personal Chrome data directory (`~/Library/Application Support/Google/Chrome` on macOS, `~/.config/google-chrome` on Linux) or any running personal Chrome process.
- NEVER read, search, or print my passwords, cookies, browser-saved cards, or OS keychain secrets.
- Keep all generated files strictly inside `~/.config/agent-chrome/` (mode `0700`) so everything can be cleanly removed in one minute.

### Step 1: Detect OS & Create Isolated Work Chrome Launcher
- Detect OS (macOS / Linux), Python 3 version, and Chrome/Chromium binary path without modifying any existing system config.
- After my confirmation, create `~/.config/agent-chrome/agent-chrome.sh` (`chmod 700`) with `start`, `stop`, and `status` commands:
  - Use a dedicated `--user-data-dir="$HOME/.config/agent-chrome/profile"` (`chmod 700`), validated via `realpath` to ensure it never points to, lives inside, or encloses any personal Chrome directory (reject symlinks).
  - Bind remote debugging strictly to loopback on a dedicated port: `--remote-debugging-address=127.0.0.1 --remote-debugging-port=9333` (NEVER use port `9222`).
  - Launch the Chrome binary directly (NEVER use `open -a` on macOS so it does not steal focus) with `--no-first-run --no-default-browser-check --disable-default-apps --disable-sync` (and `--use-mock-keychain` on macOS).
  - Route traffic through the local egress proxy via `--proxy-server=http://127.0.0.1:18888` and `--proxy-bypass-list=<-loopback>` (so webpage requests to loopback/localhost also hit the SSRF guard while Chrome's inbound CDP server on `9333` remains reachable).
  - Make `stop` verify the recorded PID's real process command line contains `~/.config/agent-chrome/profile` (or the proxy script path) before sending `SIGTERM`. NEVER use `pkill`/`killall` by Chrome process name.

### Step 2: Generate Zero-Dependency Python Egress Proxy & Run Smoke Tests
- After my confirmation, create a single-file `~/.config/agent-chrome/egress_proxy.py` (`chmod 700`):
  - Pure Python 3 standard library only (no `mitmproxy`, no custom CA certificates).
  - Bind strictly to `127.0.0.1` (refuse `0.0.0.0` or non-loopback addresses).
  - Enforce deterministic `403 Forbidden` (with header `X-Agent-Egress-Guard: blocked`) BEFORE opening any upstream TCP socket, on both HTTPS `CONNECT` (`host:port`) and plain HTTP (checking both request-target and `Host` header for mismatch/smuggling, plus URL path rules).
  - Default `blocklist` mode blocks dedicated payment gateways, cashiers, cloud billing, and registrar checkout domains:
    - Stripe (`checkout.stripe.com`, `billing.stripe.com`, `pay.stripe.com`, `invoice.stripe.com`, `buy.stripe.com`, `hooks.stripe.com`)
    - PayPal (`paypal.com`, `*.paypal.com`, `paypalobjects.com`)
    - Alipay / WeChat Pay (`alipay.com`, `*.alipay.com`, `pay.weixin.qq.com`, `payapp.weixin.qq.com`, `tenpay.com`)
    - Express checkout (`shop.app`, `checkout.shopifycs.com`, `pay.shopify.com`, `checkout.paddle.com`, `buy.paddle.com`, `checkout.lemonsqueezy.com`, `checkout.dodopayments.com`, `checkout.polar.sh`, `checkout.creem.io`, `pay.google.com`, `payments.google.com`, `pay.amazon.com`, `payments.amazon.com`, `checkout.square.site`)
    - Cloud billing & registrar checkout (`billing.console.aws.amazon.com`, `billing.cloud.google.com`, `billing.vercel.com`, `billing.cloudflare.com`, `billing.github.com`, `billing.console.aliyun.com`, `buy.aliyun.com`, `cashier.aliyun.com`, `buy.cloud.tencent.com`, `pay.cloud.tencent.com`, `cart.godaddy.com`, `checkout.godaddy.com`)
    - Keep multipurpose work domains (`github.com`, `search.google.com`, `bing.com`, `x.com`, `docs.stripe.com`) allowed with zero false positives.
  - Block SSRF to loopback (`127.0.0.0/8`, `::1`, `localhost`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and RFC1918 private ranges (checking both lexical hosts and DNS-resolved IPs).
  - Support switching to strict `--mode allowlist --allowlist <host,.domain.tld>` where the payment blocklist always takes precedence over broad allowlists.
  - Write sanitized JSONL audit logs (`0600`) to `~/.config/agent-chrome/egress-audit.jsonl` (timestamp, decision, host, port, rule — NEVER cookies, Authorization headers, passwords, card numbers, or URL queries).
- Start the proxy and run three `curl -x` smoke tests, showing me the exact output:
  1. `curl -sS -i -x http://127.0.0.1:18888 https://checkout.stripe.com` -> must return `403` (`X-Agent-Egress-Guard: blocked`).
  2. `curl -sS -o /dev/null -w "%{http_code}\n" -x http://127.0.0.1:18888 https://example.com` -> must return `200`.
  3. `curl -sS -i -x http://127.0.0.1:18888 http://127.0.0.1:9222` -> must return `403` (SSRF blocked).

### Step 3: Guide Me to Install Agent2FA in the Isolated Work Chrome
- Walk me through installing the **Agent2FA** extension (`https://github.com/stone16/agent2fa`) inside the isolated work Chrome (`~/.config/agent-chrome/profile`) and pairing **Touch ID** or **Telegram** for out-of-band human confirmation.
- Remind me to sign in ONLY to necessary work accounts inside the isolated Chrome — never banking, shopping, cloud billing accounts, or a primary password manager extension.

### Step 4: Output the 3-Minute Human Checklist & 1-Minute Uninstall/Rollback
Finish by printing:
1. **3-Minute Human Checklist** (steps only I can perform manually):
   - Disable remote debugging in personal Chrome (`chrome://inspect/#remote-debugging`) and verify `127.0.0.1:9222` is closed.
   - Disable payment-method autofill (`chrome://settings/payments`) and address autofill (`chrome://settings/addresses`), and remove saved cards.
   - Turn off 1-click / passwordless checkout (Amazon 1-Click, Shop Pay, Stripe Link, PayPal One Touch, Alipay/WeChat auto-debit).
   - Move daily AI/SaaS subscriptions to low-limit virtual cards, and enable Passkeys/2FA + Registrar Lock on cloud and domain accounts.
2. **1-Minute Uninstall / Rollback Commands**:
   - Stop the isolated work Chrome and local egress proxy (`~/.config/agent-chrome/agent-chrome.sh stop`).
   - Remove `~/.config/agent-chrome/` (`rm -rf ~/.config/agent-chrome`) for a clean rollback with zero system leftovers.
~~~~

</details>

---

## Architecture & Development

| Package | Responsibility |
|---|---|
| [`packages/rules/`](./packages/rules/) | Declarative shared rule pack (`default-rules.v1.json`), deterministic matching engine (`payment_url`, `payment_form`, `payment_action`, `destructive_action`), WHATWG URL normalization, Luhn card redaction, dangerous scheme blocking, and SHA-256 `actionHash`. |
| [`packages/extension/`](./packages/extension/) | Chrome MV3 extension: DNR session rules + `ISOLATED` content guard (with v0.2 WebMCP hook seam), native `chrome-extension://` WebAuthn ECDSA P-256 verifier, BYO Telegram + optional `from.id` allowlist + Slack/ntfy webhooks, 60s single-use grant state machine, bilingual EN/中文 Human Minimal UI. |
| [`packages/mcp-cli/`](./packages/mcp-cli/) | Single-file Node ESM MCP server CLI (`agent2fa mcp` / `agent2fa check`) exposing `request_approval` over stdio JSON-RPC 2.0 with `http://localhost:<port>` WebAuthn or BYO Telegram, HMAC-SHA256 single-use tokens, and `0600` redacted JSONL audit logs. |
| [`tests/e2e/`](./tests/e2e/) | Isolated headless Chrome (`--headless=new` + temp `--user-data-dir`) adversarial E2E test suite (10 scenarios + production manifest pre-check). |

```bash
npm test            # Build + unit tests (rules + extension + mcp-cli)
npm run typecheck   # Strict TypeScript build check across all workspaces
npm run test:e2e    # Isolated headless Chrome 158 adversarial E2E suite (10 scenarios)
npm run demo:gif    # Reproducibly render 1280x720 15s demo GIF + UI showcase PNGs
npm run package:cws # Build & verify deterministic Chrome Web Store zip archive
```

---

## Roadmap

- **v0.1.0 (Current)**: Dual-layer Chrome MV3 guard (DNR + isolated DOM + open Shadow DOM), native WebAuthn + BYO Telegram approvals (`from.id` allowlist), bilingual EN/中文 Human Minimal UI, single-file `@agent2fa/mcp-cli` companion CLI, CWS packaging.
- **v0.2 — W3C WebMCP Interception**: Activate the reserved `document.modelContext.registerTool()` hook seam in [`packages/extension/src/content/webmcp-hook.ts`](./packages/extension/src/content/webmcp-hook.ts) to gate high-risk browser-exposed WebMCP tool calls with the same out-of-band 2FA flow.
- **v0.3 — Optional Native OS Biometric Hardening**: Optional signed Native Messaging helper (`LAContext` on macOS / Windows Hello native prompt) for users who want authentication outside the browser process without Telegram.

---

Built by [Stometa (stometa.dev)](https://stometa.dev) · MIT License
