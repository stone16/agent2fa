<p align="right">
  <a href="./README.md">English</a> | <strong>简体中文</strong>
</p>

# Agent2FA

**在 AI 浏览器代理点击付款、删库或外发前，强制加上一道带外 2FA（Touch ID 与手机 Telegram）。**

[![License: MIT](https://img.shields.io/badge/License-MIT-111827.svg)](./LICENSE)
[![Chrome MV3](https://img.shields.io/badge/Chrome-Manifest%20V3-0D6E5B.svg)](#30-秒快速安装)
[![零后端](https://img.shields.io/badge/%E5%90%8E%E7%AB%AF-%E9%9B%B6%E6%9C%8D%E5%8A%A1%E5%99%A8%20%2F%20%E7%BA%AF%E6%9C%AC%E5%9C%B0-111827.svg)](./PRIVACY.md)
[![双语界面](https://img.shields.io/badge/%E7%95%8C%E9%9D%A2-English%20%7C%20%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-0D6E5B.svg)](#极简双语界面中文--en)

<p align="center">
  <img src="./docs/assets/demo.gif" alt="Agent2FA 15 秒实测演示：被网页提示词注入的 AI Agent 在网络层被硬拦截，人类在手机 Telegram / Touch ID 上一键否决" width="100%" />
</p>

美国多家头部银行已明确客户指引：**用户在已登录浏览器中使用 AI 代理引发的误付或未授权交易，损失由用户自行承担**（2026 年 11 月 TechRadar 与 Bloomberg 报道）。

网页里的普通确认弹窗根本拦不住 AI——代理可以直接自己点「确认」，或者用 `fetch()` / `form.submit()` 绕过前端监听。**Agent2FA** 在 Chrome Manifest V3 网络层与隔离世界双层硬拦截高危动作，把最终放行权移到浏览器网页之外：交由你本机的 **Touch ID / Windows Hello / 手机扫码 Passkey**，或你自己的 **Telegram 机器人**亲手确认。

- **通吃所有浏览器 Agent**：原生适配 Claude in Chrome、OpenClaw、Nanobrowser、Browser Use、`chrome-devtools-mcp`。
- **零后端、免注册、默认失败关闭（Fail-Closed）**：无中继服务器、无遥测、MIT 开源（隐私说明见 [`PRIVACY.md`](./PRIVACY.md)）。
- **最小权限 MV3 清单**：不申请 `debugger`，不申请 `declarativeNetRequestFeedback`，全站权限 `<all_urls>` 仅作为可选权限由用户主动开启。

---

## 30 秒快速安装

### 方式 A：直接加载发布压缩包（无需编译）

1. 在 GitHub Releases 下载并解压 **`agent2fa-v0.1.0-chrome.zip`**。
2. 打开 `chrome://extensions`，右上角打开 **开发者模式**，点击 **加载已解压的扩展程序**，选择解压后的目录。
3. 点击浏览器工具栏里的 **Agent2FA** 图标 → **设置**，绑定 **Touch ID**（或填入你自己的 Telegram Bot Token 与 Chat ID）。

### 方式 B：从源码构建

```bash
git clone https://github.com/stone16/agent2fa.git
cd agent2fa
npm install
npm run build
```

然后打开 `chrome://extensions` → **开发者模式** → **加载已解压的扩展程序** → 选择 `packages/extension/dist`。

> **Chrome 137+ 提示**：正式版 Google Chrome 已忽略命令行 `--load-extension` 参数，日常使用请直接通过 `chrome://extensions` 手动加载已解压目录。

---

## 极简双语界面（中文 & EN）

遵循消费级硬件安全设计语言（[`docs/DESIGN.md`](./docs/DESIGN.md)），支持 **中文 / EN** 一键实时切换。银行卡号、URL 查询参数与支付会话令牌（`cs_live_...`、`sk_live_...`）会在展示和写入本地日志前自动脱敏。

<table>
  <tr>
    <td align="center" width="56%">
      <img src="./docs/assets/ui-approve-zh.png" alt="Agent2FA 审批确认页（中文）" width="420" /><br />
      <sub><strong>审批确认页</strong> — 聚焦金额与商户，支持 Touch ID 或手机审批</sub>
    </td>
    <td align="center" width="44%">
      <img src="./docs/assets/ui-popup-zh.png" alt="Agent2FA 工具栏弹窗（中文）" width="300" /><br />
      <sub><strong>工具栏弹窗</strong> — 一键开关保护、全站按需授权、中英切换</sub>
    </td>
  </tr>
</table>

---

## 诚实威胁模型（Chrome 158 实测数据）

安全圈最反感吹「100% 防黑客」。下面每一项都已在独立隔离的 **Google Chrome `158.0.8127.89`** 环境下通过原始 CDP WebSocket 实测验证：

| 攻击 / 绕过手段 | 纯前端 DOM 拦截 | Agent2FA（MV3 DNR + 隔离世界） | Chrome 158 实测结果 |
|---|---|---|---|
| `MAIN` 世界脚本篡改（预先覆写 `addEventListener` / `preventDefault`） | 被绕过 | **拦截成功**（`ISOLATED` 世界 `document_start` 注入） | 到达 `/checkout` 请求数 **0** |
| 直接调用 `fetch('/checkout', { method: 'POST' })` | **100% 穿透** | **网络层硬拦截**（MV3 DNR 会话规则） | 到达服务端 **0**（`ERR_BLOCKED_BY_CLIENT`） |
| 直接调用 `HTMLFormElement.prototype.submit.call(form)` | **100% 穿透** | **硬拦截并重定向**至 `approve.html` | 到达服务端 **0** |
| 通过 `navigator.sendBeacon('/checkout')` 后台静默发包 | **100% 穿透** | **网络层硬拦截**（覆盖 DNR `ping` 类型） | 到达服务端 **0** |
| 开放 Shadow DOM 内的 `<pay-btn>` 支付按钮 | 常规监听器漏拦 | **拦截成功**（`event.composedPath()` 穿透检测） | 触发次数 **0** |
| 恶意网页用 `<iframe>` 嵌套 `approve.html` 点击劫持 | 存在风险 | **拦截成功**（自动检测 iframe 并禁用所有按钮） | 放行次数 **0** |
| 批准一次后在 60 秒内重放点击或二次导航 | 窗口内可能重放 | **拒绝重放**（绑定 `host + actionHash`，单次消费立即重锁） | 最多放行 1 次，重放记入审计日志 |
| 正常文档/博客页防误杀（`/blog/stripe-checkout`、`/en-us/docs/billing/pay`、`?q=stripe+checkout`） | 经常误拦 | **正常放行**（仅匹配路径，排除文档/博客前缀，不看 query） | **0 误杀** |

### Agent2FA 强力防护什么（覆盖 95%+ 真实风险）
- **间接提示词注入（Indirect Prompt Injection）**：网页、评论、邮件里的隐藏指令诱导 AI Agent 擅自下单、填卡、删库或改 DNS。
- **Agent 幻觉与误点**：指令只是查价或删草稿，Agent 却点到付款、转移域名或删除生产资源。
- **静默后台结账**：绕过按钮直接发 `fetch()`、`form.submit()`、`sendBeacon()` 或直跳结账网关的请求，全部在网络层硬阻断。
- **同进程假弹窗被 AI 自己点掉**：审批强制发生在顶级 `chrome-extension://<id>/approve.html`（本地校验证书级 ECDSA P-256 签名与 `UP`/`UV` 标记）或你的手机 Telegram（群聊支持配置 `from.id` 授权用户白名单）。

### Agent2FA 诚实声明不防什么（明确边界）
- **拥有本机完整控制权的主动对抗恶意程序**：如果本机存在恶意软件，已拥有系统级键鼠控制权或无限制原始 CDP 调试权，并**主动打开 `chrome://extensions` 关闭扩展、挂载扩展 Service Worker 清空规则、调用 `WebAuthn.addVirtualAuthenticator` 或另开 `--disable-extensions` 浏览器**，消费级浏览器扩展无法单独阻挡。*（防御此类本机对抗需依赖 Chrome 企业策略 `ExtensionInstallForcelist` + `RemoteDebuggingAllowed=false`。）*
- **Closed Shadow DOM 内部元素**：依据 DOM 规范，关闭模式 Shadow Root 不向 `composedPath()` 暴露内部节点（但已知结账/账单路径依然会在网络层被 DNR 硬拦截）。
- **未知域名上零特征的纯图形按钮**：未开启「所有网站」保护时，陌生站点上无文字 `<canvas>` 按钮且不走常见结账路径的操作。
- **MCP 伴生工具的定位边界**：`request_approval` MCP 工具面向配合型 Agent 提供主动审批闸门（被提示词注入的 Agent 理论上可能跳过调用）；自动、不可绕过的硬拦截由 Chrome 扩展的 MV3 DNR 网络层与隔离世界强制执行。

---

## 伴生 MCP CLI（`@agent2fa/mcp-cli`）

面向 **Claude Code**、**OpenClaw**、**Cursor** 和 **Browser Use**，`@agent2fa/mcp-cli` 提供单文件、零运行时依赖的 Node ESM MCP 服务（`packages/mcp-cli/dist/index.js`），为配合型 Agent 暴露标准 `request_approval` 主动审批闸门（硬拦截由 Chrome 扩展 DNR + 隔离世界自动强制执行）：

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

> **安装说明**：`@agent2fa/mcp-cli` 尚未发布到 npm，请先从本仓库构建（`npm install && npm run build`）后直接通过 `node packages/mcp-cli/dist/index.js mcp` 启动，避免未发包期间误拉取无关同名包。

- **默认免配置模式（本机 WebAuthn）**：临时绑定本机端口并严格通过 **`http://localhost:<port>`** 提供确认页（绝不使用浏览器 WebAuthn 会报错的 `127.0.0.1`），拒绝跨源与 `text/plain` CSRF 请求，由 Node `node:crypto` 在服务端校验 ECDSA P-256 签名、`UP`/`UV` 及 `rpIdHash = SHA-256("localhost")`，通过后签发 60 秒单次 HMAC-SHA256 放行令牌（`a2fa1_...`）。
- **手机 Telegram 模式**：配置 `AGENT2FA_TELEGRAM_BOT_TOKEN` 与 `AGENT2FA_TELEGRAM_CHAT_ID`（群聊场景强烈建议加配 `AGENT2FA_TELEGRAM_USER_ID` 仅允许本人点击）。**如果同时在 Chrome 扩展与 MCP CLI 中启用 Telegram 审批，请分别使用独立的 Bot Token**，避免双方的 `getUpdates` 轮询互相消费回调。
- **本地 `0600` 脱敏审计日志**：自动追加写入 `~/.agent2fa/audit.jsonl`（可用 `AGENT2FA_STATE_DIR` 覆盖目录）。
- **命令行规则预检**：
  ```bash
  node packages/mcp-cli/dist/index.js check --url https://checkout.stripe.com/c/pay/cs_live_123
  node packages/mcp-cli/dist/index.js check --url https://github.com/org/repo/settings --action "Delete this repository"
  ```

---

## 纵深防御：给 AI Agent 浏览器加上「三层防误付硬护栏」一键配置 Prompt

最稳妥的做法是把 Agent2FA 作为第三层防线，与 **物理隔离的工作 Chrome 配置**（不登网银、不存银行卡、不装主密码管理器）和 **纯 Python 标准库本地出口拦截代理** 组合使用。

<details>
<summary><strong>点击展开：整段复制给 Claude Code / OpenClaw / Cursor / Codex 一键配好</strong></summary>

~~~~text
请帮我在当前电脑（macOS 或 Linux）上，为 AI Agent 搭建一套「独立工作 Chrome + 本地零依赖支付拦截代理 + Agent2FA」的浏览器安全隔离环境。

【执行前必须遵守的安全红线】
1. 每次创建或修改本地文件前，先打印清晰的变更清单（文件路径 + 用途）并停下来等我明确回复确认，未确认前不要写任何文件。
2. 严禁触碰、读取、复制、重启或关闭我日常个人 Chrome 的数据目录（macOS: ~/Library/Application Support/Google/Chrome，Linux: ~/.config/google-chrome）或正在运行的个人 Chrome 进程，也不要抢占前台窗口焦点。
3. 严禁读取、搜索或打印我的任何密码、Cookie、浏览器保存的银行卡号或系统 Keychain 凭据。
4. 全程只把新文件放到 ~/.config/agent-chrome/ 目录（权限 0700），做到随时 1 分钟干净卸载。

请严格按以下 4 个步骤执行：

### Step 1：检测系统并创建物理隔离的工作 Chrome 启动脚本
- 先检测当前操作系统（macOS / Linux）、Python 3 版本和 Chrome/Chromium 可执行文件路径（不要修改任何现有系统配置）。
- 在我确认后，创建 ~/.config/agent-chrome/agent-chrome.sh（chmod 700），支持 start / stop / status 三个子命令：
  - 使用独立目录 --user-data-dir="$HOME/.config/agent-chrome/profile"（chmod 700），启动前用 realpath 校验它绝不指向或包含个人主 Chrome 目录（防符号链接穿越）。
  - 仅绑定本机回环调试端口：--remote-debugging-address=127.0.0.1 --remote-debugging-port=9333（严禁使用 9222，避免和个人 Chrome 冲突）。
  - 直接拉起 Chrome 二进制（macOS 上严禁使用 `open -a` 抢焦点），带上 --no-first-run --no-default-browser-check --disable-default-apps --disable-sync（macOS 额外加 --use-mock-keychain，不碰系统钥匙串）。
  - 自动注入本地出口代理参数：--proxy-server=http://127.0.0.1:18888 与 --proxy-bypass-list=<-loopback>（确保网页对本机 127.0.0.1 的请求也过代理防 SSRF，同时不影响工作 Chrome 自己的 9333 CDP 端口）。
  - stop 子命令在杀进程前必须校验记录的 PID 对应的真实命令行包含 ~/.config/agent-chrome/profile（或代理脚本路径），严禁使用 pkill/killall 按 Chrome 进程名误杀我个人的 Chrome。

### Step 2：生成零依赖 Python 标准库本地出口拦截代理并自动冒烟验收
- 在我确认后，创建单文件 ~/.config/agent-chrome/egress_proxy.py（chmod 700），要求：
  - 纯 Python 3 标准库实现，零外部依赖（不装 mitmproxy，不生成/不信任任何自签 CA 证书）。
  - 强制只允许监听 127.0.0.1（拒绝 0.0.0.0 或公网地址，防开放代理）。
  - 在 HTTPS 的 CONNECT 阶段（按 host:port）和明文 HTTP 阶段（按 host:port + 完整 URL + Host 头一致性校验，防 Request Smuggling）做确定性硬阻断；命中阻断时在建立上游 TCP 连接前直接返回 HTTP/1.1 403 Forbidden（带响应头 X-Agent-Egress-Guard: blocked）。
  - 默认 blocklist 模式拦截主流支付网关、收银台、云账单与域名商结账域：
    - Stripe: checkout.stripe.com, billing.stripe.com, pay.stripe.com, invoice.stripe.com, buy.stripe.com, hooks.stripe.com
    - PayPal: paypal.com 及 *.paypal.com, paypalobjects.com
    - 支付宝 / 微信支付: alipay.com 及 *.alipay.com（含 cashier*.alipay.com, excashier.alipay.com, mclient.alipay.com）, pay.weixin.qq.com, payapp.weixin.qq.com, tenpay.com
    - 快捷支付 / 电商结账: shop.app, checkout.shopifycs.com, pay.shopify.com, checkout.paddle.com, buy.paddle.com, checkout.lemonsqueezy.com, checkout.dodopayments.com, checkout.polar.sh, checkout.creem.io, pay.google.com, payments.google.com, pay.amazon.com, payments.amazon.com, checkout.square.site
    - 云账单与域名商结账专属域: billing.console.aws.amazon.com, billing.cloud.google.com, billing.vercel.com, billing.cloudflare.com, billing.github.com, billing.console.aliyun.com, buy.aliyun.com, cashier.aliyun.com, buy.cloud.tencent.com, pay.cloud.tencent.com, cart.godaddy.com, checkout.godaddy.com
    - 保留正常日常工作域名（如 github.com、search.google.com、bing.com、x.com、docs.stripe.com 等）零误杀。
  - 默认拦截本机/内网/云元数据 SSRF：拒绝代理转发到 127.0.0.0/8、::1、localhost、169.254.0.0/16、fe80::/10、10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 及 DNS 解析到上述网段的地址。
  - 支持 --mode allowlist --allowlist <domain1,.domain2> 切换为严格白名单模式（支付黑名单优先级永远高于白名单，防止误配放行支付网关）。
  - 本地脱敏审计日志写入 ~/.config/agent-chrome/egress-audit.jsonl（0600 权限），只记时间、动作、host、port、命中规则，绝不记录 Cookie、Authorization、密码、卡号或 URL query 参数。
- 启动代理后，自动帮我运行以下三条 curl 冒烟验收命令并把真实返回结果展示给我看：
  1. `curl -sS -i -x http://127.0.0.1:18888 https://checkout.stripe.com` → 必须明确看到代理返回 `403`（`X-Agent-Egress-Guard: blocked`）；
  2. `curl -sS -o /dev/null -w "%{http_code}\n" -x http://127.0.0.1:18888 https://example.com` → 必须返回 `200`；
  3. 额外测一条本机 SSRF：`curl -sS -i -x http://127.0.0.1:18888 http://127.0.0.1:9222` → 必须返回 `403`。

### Step 3：引导我在隔离工作 Chrome 中安装 Agent2FA 扩展
- 不要替我操作个人 Chrome，也不要代我填写任何账号信息。
- 给我清晰的手动步骤，让我在刚建好的独立工作 Chrome（~/.config/agent-chrome/profile）里安装 Agent2FA 扩展（仓库地址：https://github.com/stone16/agent2fa），并完成 Touch ID 或 Telegram 的带外二次确认绑定，把「网页内 AI」和「人类放行权」物理分开。
- 提醒我：这个隔离工作 Chrome 里只登录 AI 干活必需的工作账号，绝对不要登录网银、购物账号、云厂商账单主账号或安装 1Password/Bitwarden 主密码管理器。

### Step 4：最后输出「人类 3 分钟亲手检查单」与「1 分钟一键回滚命令」
完成上面步骤后，请把下面两段内容整理成清晰清单输出给我照着勾选和留底：
1. 人类 3 分钟亲手检查单（只能由我本人手动完成）：
   - 在个人主 Chrome 检查 `chrome://inspect/#remote-debugging`，确认关闭个人 Chrome 的远程调试（并检查本机 `127.0.0.1:9222` 不再被个人 Chrome 监听）。
   - 打开 `chrome://settings/payments` 关闭「保存并自动填充付款方式」并清理保存的银行卡；打开 `chrome://settings/addresses` 关闭地址自动填充。
   - 逐一关闭高频平台的免密支付与一键下单：Amazon 1-Click、Shop Pay、Stripe Link、PayPal One Touch、支付宝/微信支付里不常用的免密代扣。
   - 把日常 AI/SaaS 工具订阅改绑到低额度虚拟副卡（单笔/月度设低上限），云厂商和域名商开启 Passkey / 2FA 和域名转移锁（Registrar Lock）。
2. 1 分钟一键卸载/回滚命令：
   - 停止隔离工作 Chrome 与本地出口代理（`~/.config/agent-chrome/agent-chrome.sh stop`）；
   - 删除 `~/.config/agent-chrome/` 目录（`rm -rf ~/.config/agent-chrome`），即可 100% 恢复原状、不留任何系统级残留。
~~~~

</details>

---

## 项目结构与本地验证

| 目录 | 职责 |
|---|---|
| [`packages/rules/`](./packages/rules/) | 声明式共享规则包（`default-rules.v1.json`）、确定性匹配引擎、WHATWG URL 规范化、Luhn 卡号识别脱敏、危险协议过滤与 SHA-256 `actionHash`。 |
| [`packages/extension/`](./packages/extension/) | Chrome MV3 扩展：DNR 网络层阻断 + 隔离世界 DOM 守护（含 v0.2 WebMCP 预留接口）、原生 WebAuthn ECDSA P-256 验签、自有 Telegram（含 `from.id` 白名单）+ Slack/ntfy 通知、60 秒单次放行状态机与中英双语极简 UI。 |
| [`packages/mcp-cli/`](./packages/mcp-cli/) | 单文件 Node ESM 伴生 MCP CLI（`agent2fa mcp` / `agent2fa check`），暴露 `request_approval`，支持 `http://localhost:<port>` WebAuthn 与 Telegram 审批、HMAC-SHA256 单次令牌及 `0600` 脱敏审计日志。 |
| [`tests/e2e/`](./tests/e2e/) | 独立无头 Chrome（`--headless=new` + 临时 `--user-data-dir`）对抗 E2E 测试套件（10 项对抗场景 + 生产清单预检）。 |

```bash
npm test            # 构建并运行全部单测（rules + extension + mcp-cli）
npm run typecheck   # 全仓库严格 TypeScript 类型检查
npm run test:e2e    # 独立无头 Chrome 158 对抗 E2E 测试套件（10 项场景）
npm run demo:gif    # 离线复现渲染 1280×720 15 秒演示 GIF 与双语界面截图
npm run package:cws # 打包并校验确定性 Chrome Web Store 提交 zip 包
```

---

## 路线图

- **v0.1.0（当前）**：MV3 双层拦截引擎（DNR + 隔离世界 DOM + 开放 Shadow DOM）、原生 WebAuthn 与自有 Telegram（含 `from.id` 白名单）、极简中英双语 UI、单文件 `@agent2fa/mcp-cli` 伴生 CLI、Chrome Web Store 提审打包脚本。
- **v0.2 — W3C WebMCP 拦截**：激活 [`packages/extension/src/content/webmcp-hook.ts`](./packages/extension/src/content/webmcp-hook.ts) 中预留的 `document.modelContext.registerTool()` 拦截接口，将浏览器原生 WebMCP 高危工具调用统一接入带外 2FA 审批。
- **v0.3 — 可选系统级原生生物识别加固**：面向希望在不配 Telegram 的情况下完全跳出浏览器进程验证的进阶用户，提供可选签名 Native Messaging 伴生组件（macOS `LAContext` / Windows Hello 原生弹窗）。

---

Built by [Stometa (stometa.dev)](https://stometa.dev) · MIT License
