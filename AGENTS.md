# AGENTS.md — Agent2FA (`stone16/agent2fa`)

## 东西在哪

| 路径 | 放什么 |
|---|---|
| `packages/rules/` | 同源声明式规则包（`default-rules.v1.json`）与确定性匹配引擎（`payment_url`、`payment_form`、`payment_action`、`destructive_action`、WHATWG URL 规范化、Luhn 卡号识别与脱敏、危险协议过滤）及单元测试 |
| `packages/extension/` | Chrome MV3 扩展源码：Manifest V3（最小权限，无 `debugger`、无 `declarativeNetRequestFeedback`）、后台 Service Worker（DNR 会话规则硬阻断/重定向、60s 单次放行状态机、BYO Telegram/Slack/ntfy 审批与端口保活、本地脱敏审计日志）、隔离世界 Content Script（含 WebMCP 预留 hook）、`approve.html`（原生 WebAuthn + 手机带外审批页）、`popup.html`、`options.html` |
| `packages/mcp-cli/` | 可选单文件伴生 MCP CLI（`node packages/mcp-cli/dist/index.js mcp`，已实现 `request_approval` 与 `check`） |
| `tests/e2e/` | 独立无头 Chrome（`--headless=new` + 临时 `--user-data-dir`）对抗 E2E 测试套件与 UI 截图脚本 |
| `LICENSE` | MIT 开源协议 |

## 开发与安全红线

1. **公开仓邮箱铁律**：所有 commit 必须使用 GitHub noreply 邮箱（`user.name=stone16`，`user.email=12712299+stone16@users.noreply.github.com`），严禁将个人邮箱或任何私钥、Bot Token、真实卡号/个人数据提交入库。
2. **合并纪律**：PR 须经跨模型独立复审（0 Blocking）并在本地以 `git merge --ff-only` 合并至 `main` 后推送，严禁使用 GitHub 网页合并按钮。
3. **浏览器测试红线**：所有 E2E 与截图脚本必须使用独立临时 `--user-data-dir` 的无头 Chrome（`--headless=new`），绝不连接、不聚焦、不触碰宿主机日常 Chrome 窗口。
4. **权限与安全底线**：
   - 生产 `manifest.json` 严禁申请 `debugger` 与 `declarativeNetRequestFeedback`；
   - `host_permissions` 最小化（高频支付/云账单/域名商/代码托管），全站保护通过 `optional_host_permissions: ["<all_urls>"]` 按需授权；
   - 所有审批与放行必须 fail-closed，单次放行严格绑定 `host + actionHash`、60 秒过期且单次消费即作废重锁。
5. **诚实 Threat Model**：强防 Prompt Injection、Agent 误操作与静默扣款；诚实声明不防拥有本机完整 CDP/OS 键鼠权且主动对抗卸载扩展的恶意程序。
