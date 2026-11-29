# Chrome Web Store Listing Draft (`v0.1.0`)

> Ready-to-paste copy for manual Chrome Web Store Developer Dashboard submission. Do NOT auto-submit.

---

## Store Listing — English (`en`)

- **Extension Name**: `Agent2FA`
- **Category**: `Privacy & Security` (or `Productivity`)
- **Language**: English (`en`) + Simplified Chinese (`zh_CN`)

### Short Description (<= 132 chars)
`Ask for Touch ID or Telegram before an AI browser agent pays, enters a card, or deletes. Zero backend, fail-closed, MIT open source.`
*(132 characters)*

### Detailed Description
```text
Agent2FA puts out-of-band human 2FA (Touch ID, Windows Hello, Phone Passkey QR, or your own Telegram Bot) in front of high-risk browser actions — before your AI agent clicks Pay, enters card details, deletes a repository, or changes DNS.

Why Agent2FA?
In-page confirmation dialogs can be clicked or bypassed by prompt-injected browser agents. Agent2FA moves approval out of the web page into an isolated extension verification sheet or directly to your phone.

Key Capabilities
• Dual-Layer Hard Blocking: Combines Manifest V3 declarativeNetRequest (network-layer hard blocking of checkout navigations, fetch POSTs, form.submit(), and sendBeacon) with an isolated-world DOM capture guard (including open Shadow DOM buttons).
• Native Biometric Unlock (Zero Setup): Approve once with Touch ID, Windows Hello, system password, or iPhone QR Passkey via local WebAuthn ECDSA P-256 verification.
• Optional BYO Phone Approval: Connect your own Telegram Bot Token + Chat ID (with optional Authorized User ID allowlist for group chats) to tap Approve or Block from your phone. Zero relay servers.
• Single-Use 60-Second Grants: Approvals bind strictly to the exact site + action hash, expire after 60 seconds, and immediately re-lock after one use (replays are blocked and logged).
• Privacy-First & Local Only: Zero backend, zero telemetry, zero account signup. Card numbers, query strings, and payment session tokens are automatically scrubbed before display or local logging.
• Bilingual UI: Full English and Simplified Chinese (中文) interface with instant switching.

Honest Security Boundary
Agent2FA strongly defends against indirect prompt injection, agent misclicks/hallucinations, silent checkout submissions, and fake in-page popups. It does not stop local malware that already has unrestricted OS keyboard/mouse control or raw Chrome DevTools Protocol access to disable extensions. For defense-in-depth, pair Agent2FA with a dedicated agent browser profile and disabled card autofill.

100% Open Source (MIT): https://github.com/stone16/agent2fa
```

---

## Store Listing — 简体中文 (`zh_CN`)

- **扩展名称**：`Agent2FA`
- **简短说明（<= 132 字）**：`AI 浏览器代理付款、填银行卡或删除数据前，强制用 Touch ID 或手机 Telegram 二次确认。零后端、开源免费。`

### 详细说明
```text
Agent2FA 为浏览器里的 AI Agent 加上一道带外二次确认（Touch ID / Windows Hello / 手机扫码 Passkey / 自有 Telegram 机器人）。在 AI 点击付款、填写银行卡、删除代码仓库或修改 DNS 前，必须经过你的亲手批准。

为什么需要 Agent2FA？
网页里的普通确认弹窗可能被提示词注入的 AI 自己点掉。Agent2FA 将确认权移出网页本身，交由隔离的扩展验证页或你自己的手机完成，AI 无法越权替你点击同意。

核心功能
• 网络层 + 隔离世界双层拦截：基于 Manifest V3 declarativeNetRequest 在网络层拦截结账跳转、fetch POST、form.submit() 与 sendBeacon，配合隔离世界 DOM 捕获层拦截高危按钮与银行卡输入。
• 零后端本地生物验证：直接调用本机 Touch ID、Windows Hello、系统密码或手机扫码 Passkey，本地校验 ECDSA P-256 签名。
• 可选手机 Telegram 审批：填写你自己的 Bot Token 和 Chat ID（支持群聊授权用户 ID 白名单），离开电脑也能在手机上一键批准或拦截，全程无任何中继服务器。
• 60 秒单次放行：每次批准严格绑定当前站点与动作哈希，仅放行一次并在 60 秒后自动失效，用完立即重新加锁防重放。
• 本地隐私保护：零后端、零遥测、免注册。卡号、URL 查询参数与支付会话令牌会在展示和写入本地记录前自动脱敏。

诚实防护边界
Agent2FA 强力防范网页提示词注入、AI 误操作与静默扣款；但它不防御已经拿到本机完整 CDP 调试权或系统键鼠控制权并主动卸载扩展的恶意程序。建议配合独立的工作浏览器配置并关闭信用卡自动填充。

MIT 开源地址：https://github.com/stone16/agent2fa
```

---

## Chrome Web Store Privacy & Permission Justifications (Reviewer Tab)

### Single Purpose Statement
`Prevent AI browser agents from executing unauthorized payments, card-number entries, or destructive infrastructure actions (e.g., deleting repositories or DNS records) without explicit out-of-band human confirmation via WebAuthn or user-configured Telegram.`

### Per-Permission Justifications
| Permission | Justification |
|---|---|
| `declarativeNetRequest` | Installs deterministic local session rules while protection is enabled to block silent payment/checkout network requests (`xmlhttprequest`, `ping`, `sub_frame`, `other`) and redirect `main_frame` checkout navigations to the extension's local `approve.html` sheet until the user approves once. |
| `storage` | Stores user preferences (protection toggle, language, category switches, custom rules), the enrolled WebAuthn public key, optional user-provided Telegram/webhook settings, and a redacted local activity log strictly in `chrome.storage.local` (`TRUSTED_CONTEXTS`). |
| `tabs` | Opens or focuses the extension's `approve.html` confirmation tab when a sensitive action is intercepted, navigates the approved tab once upon user verification, and detects navigation completion to immediately re-lock single-use network grants. |
| `alarms` | Schedules deterministic expiration sweeps for 120-second pending requests and 60-second single-use approvals so grants always fail closed even if the MV3 service worker suspends. |
| `scripting` | Dynamically registers the isolated-world content script on `<all_urls>` **only** if the user explicitly opts in via the 1-click "All websites" toggle (`optional_host_permissions`). |
| `host_permissions` (minimal 23 payment/cloud/registrar origins) | Injects the isolated-world `document_start` guard on high-risk payment gateways (Stripe, PayPal, Alipay, WeChat Pay, Shopify/Shop Pay, Amazon, Paddle, Adyen, Lemon Squeezy) and cloud/registrar consoles (GitHub, Cloudflare, AWS, GCP, Azure, Vercel, Aliyun, Tencent Cloud, Namecheap, GoDaddy, Porkbun, Spaceship) out of the box without requesting `<all_urls>` on install. |
| `optional_host_permissions: ["<all_urls>"]` | Optional user-triggered expansion allowing protection on arbitrary third-party checkout or internal admin domains. |
| Remote Code | **No remote code is used.** All JavaScript, CSS, rules, and cryptographic verifiers are bundled statically in the extension package. |
| Data Usage Disclosures | **Zero user data is collected, transmitted to the developer, or sold.** Check "I do not collect any user data" in the CWS Privacy Practices tab (optional BYO Telegram/webhook calls go strictly to endpoints explicitly configured by the user). |
