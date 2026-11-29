# Privacy Policy — Agent2FA

**Effective Date:** November 29, 2026  
**Project:** Agent2FA (`https://github.com/stone16/agent2fa`)  
**License:** MIT

## Summary: Zero Data Collection

Agent2FA is a **100% local, zero-backend** Chrome extension and optional companion CLI. We do not operate any backend servers, user accounts, analytics, telemetry, crash reporters, or cloud relays.

**We collect, store, sell, or share zero user data.**

---

## 1. What Stays Strictly on Your Device

All extension state is stored exclusively on your local machine inside Chrome's `chrome.storage.local` (restricted to `TRUSTED_CONTEXTS` — inaccessible to web pages and content scripts):

- **Protection Settings & Rules**: whether Agent Mode is enabled, your language preference (`en` / `zh-CN`), category toggles, and any custom allowlist/blocklist rules you configure.
- **WebAuthn Passkey Public Key**: your enrolled Touch ID / Windows Hello / Passkey public key (`SPKI`) and credential ID. Private keys never leave your device's OS hardware authenticator.
- **Optional Out-of-Band Credentials**: if you choose to configure your own Telegram Bot Token, Chat ID, Authorized User ID, or Slack/ntfy webhook URL, those values stay strictly in your local `chrome.storage.local` and are never exposed to web pages or third parties.
- **Redacted Local Activity Log**: up to 500 recent approval/block events stored locally. Query strings, URL fragments, session tokens (`cs_live_...`, `sk_live_...`, `Bearer ...`), and Luhn-valid payment card numbers (`[REDACTED_CARD]`) are scrubbed **before** storage or display. You can export or clear this log at any time in Settings.

For the optional companion CLI (`@agent2fa/mcp-cli`), local HMAC secret keys, WebAuthn public keys, and redacted JSONL audit logs are stored locally under `~/.agent2fa/` with `0600` file permissions.

---

## 2. Network Requests (Strict User-Initiated / BYO Only)

- **Default (Touch ID / Passkey Only)**: Agent2FA makes **zero outbound network requests**.
- **Optional BYO Telegram Approval**: only when you explicitly enable Telegram and enter your own Bot Token and Chat ID does the extension contact `https://api.telegram.org` (or your custom API base) to send a redacted approval card and poll for your Approve/Block tap.
- **Optional Secondary Webhook (Slack / ntfy.sh)**: only when you explicitly enable a webhook does the extension POST a redacted summary line to the URL you configured.

No data is ever transmitted to the Agent2FA maintainers or any third-party analytics service.

---

## 3. Browser Permissions Usage

Agent2FA follows strict least-privilege design (no `debugger`, no `declarativeNetRequestFeedback`, no required `<all_urls>`):

- `declarativeNetRequest`: installs local session rules to hard-block or redirect checkout/payment network requests (`fetch`, `form.submit()`, `sendBeacon`, navigations) until you approve once.
- `storage`: persists your local settings, enrolled passkey public key, and redacted activity log.
- `tabs`: opens or focuses the extension's isolated `approve.html` tab and navigates the approved tab once upon your confirmation.
- `alarms`: expires single-use 60-second grants and pending requests automatically (fail-closed).
- `scripting` + `optional_host_permissions: ["<all_urls>"]`: only used if you explicitly click **Enable** for *All websites* protection.

---

## 4. Open Source & Contact

Agent2FA is 100% open source under the MIT License. You can inspect every line of code at:

- Repository: `https://github.com/stone16/agent2fa`
- Security & privacy questions: open a GitHub issue on `stone16/agent2fa` or contact via [stometa.dev](https://stometa.dev).
