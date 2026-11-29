import type { LanguagePreference, Locale } from './types.js';

export type { LanguagePreference, Locale };

const EN_MESSAGES = {
  // Common
  brandName: 'Agent2FA',
  versionShort: 'v0.1',
  langZhLabel: '中文',
  langEnLabel: 'EN',
  langZhShort: '中',
  langEnShort: 'EN',

  // Approve page
  approvePageTitle: 'Agent2FA — Approve Action',
  approvePromptPay: 'An AI tried to pay',
  approvePromptCard: 'An AI entered card details',
  approvePromptDelete: 'An AI tried to delete something',
  approvePromptApproved: 'Allowed once',
  approvePromptDenied: 'Blocked',
  approvePromptExpired: 'Request expired',
  approvePromptFramed: 'Blocked in embedded frame',
  approvePromptEmpty: 'No pending approval',
  approveCloseTabHint: 'You can close this tab.',
  approveUnknownSite: 'Unknown site',
  approveSensitiveAction: 'Sensitive action',
  approveBtnTouchId: 'Approve with Touch ID',
  approveBtnPhoneQr: 'Approve with phone',
  approveBtnSetupTouchId: 'Set up Touch ID',
  approveBtnSetupPhoneQr: 'Set up phone passkey',
  approveBtnProceed: 'Continue to site',
  approveBtnBlock: 'Block',
  approveTelegramLine: 'Sent to Telegram · 60s once',
  approveQrSwitch: 'Use phone (QR)',
  approveQrActive: 'Using phone (QR)',
  approveDetailsSummary: 'Details',
  approveDetailButton: 'Button',
  approveDetailUrl: 'URL',
  approveDetailCategory: 'Category',
  approveDetailRule: 'Rule',
  approveDetailTime: 'Time',
  approveDetailRequestId: 'Request ID',
  approveTimerAllowed: '60s left',
  approveTimerBlocked: 'Blocked',
  approveTimerExpired: 'Expired',
  approveStatusApprovedVia: 'Approved once via {channel}',
  approveStatusBlockedByOwner: 'Blocked by owner',
  approveStatusExpired: 'Expired — stayed blocked',
  approveStatusFramingBlocked: 'Framing blocked',
  approveStatusNoRequest: 'No active request',
  approveChannelTouchId: 'Touch ID',
  approveChannelTelegram: 'Telegram',
  approveChannelFallback: 'verification',
  approveFeedbackEnrolling: 'Follow your device prompt to set up Touch ID…',
  approveFeedbackEnrolled: 'Touch ID is ready. Click again to allow this once.',
  approveFeedbackVerifying: 'Waiting for Touch ID…',
  approveFeedbackCancelled: 'Cancelled. Action stayed blocked.',
  approveFeedbackSetupCancelled: 'Setup cancelled.',
  approveFeedbackNoSpki: 'Your device did not return a passkey key.',
  approveFeedbackChallengeError: 'Could not start verification.',
  approveFeedbackVerifyError: 'Verification failed. Action stayed blocked.',
  approveFeedbackDenyError: 'Could not block this request.',
  approveFeedbackProceedError: 'Could not continue to the approved page. The one-time unlock may have expired.',
  approveFeedbackApproved: 'Allowed once for {host} (60s). Return to the tab to finish.',
  approveFeedbackDenied: 'Stayed blocked and saved to your activity log.',
  approveFeedbackExpired: 'Request expired. Action stayed blocked.',
  approveFeedbackFramed: 'Agent2FA cannot approve actions inside an embedded frame. Open this in its own tab.',

  // Popup
  popupSwitchOn: 'On',
  popupSwitchOff: 'Off',
  popupStatusOn: 'Protection is on',
  popupStatusPaused: 'Protection is paused',
  popupDescOn: 'Asks you before AI pays or deletes.',
  popupDescPaused: 'Paused. AI actions run without asking.',
  popupAiSession: 'AI session on {host}',
  popupScopeTitle: 'All websites',
  popupScopeSubMinimal: 'Checkout & billing sites',
  popupScopeSubAll: 'Protecting every website',
  popupScopeEnable: 'Enable',
  popupScopeActive: 'Active',
  popupChannelTouchId: 'Touch ID',
  popupChannelTelegram: 'Telegram',
  popupChannelNone: 'Set up Touch ID in Settings',
  popupRecentTitle: 'Recent',
  popupRecentEmpty: 'No recent activity.',
  popupSettingsLink: 'Settings',
  decisionApproved: 'Approved',
  decisionBlocked: 'Blocked',
  decisionReplayBlocked: 'Replay blocked',
  decisionExpired: 'Expired',

  // Options
  optionsPageTitle: 'Agent2FA Settings',
  optionsSubtitle: 'Choose how you confirm AI actions.',
  optionsUnlockTitle: 'Unlock',
  optionsUnlockDesc: 'Use Touch ID, Windows Hello, or your phone to confirm blocked actions.',
  optionsUnlockReady: 'Touch ID is ready',
  optionsUnlockAdded: ' · Added {date}',
  optionsUnlockNotSet: 'Not set up yet',
  optionsBtnSetupTouchId: 'Set up Touch ID',
  optionsBtnTest: 'Test',
  optionsBtnReset: 'Reset',
  optionsSecurityDetails: 'Security details',
  optionsSecBullet1: 'Fresh 32-byte challenge bound to SHA-256(nonce|reqId|host|hash).',
  optionsSecBullet2: 'Verifies UP + UV authenticator flags and ECDSA P-256 signature locally.',
  optionsSecBullet3: 'Single-use unlock expires in 60s and immediately re-locks DNR on consumption.',
  optionsSecBullet4: 'Origin isolated to chrome-extension:// and frame-busted against clickjacking.',
  optionsPasskeyWaiting: 'Follow your device prompt…',
  optionsPasskeyReadyToast: 'Touch ID is ready.',
  optionsPasskeyVerifying: 'Waiting for Touch ID…',
  optionsPasskeyVerifiedToast: 'Touch ID verified.',
  optionsPasskeyCleared: 'Unlock method reset.',
  optionsPasskeyFailed: 'Setup failed.',
  optionsPasskeyTestFailed: 'Test failed.',
  optionsPhoneTitle: 'Phone approval',
  optionsTelegramTitle: 'Telegram',
  optionsTelegramDesc: 'Tap Approve or Block from your phone.',
  optionsTelegramTokenLabel: 'Bot Token',
  optionsTelegramTokenSaved: 'Saved locally — leave blank to keep',
  optionsTelegramTokenEmpty: 'Paste token from @BotFather',
  optionsTelegramChatLabel: 'Chat ID',
  optionsBtnSave: 'Save',
  optionsBtnSendTest: 'Send test',
  optionsAdvancedSummary: 'Advanced',
  optionsTelegramAuthUserLabel: 'Authorized User ID (optional)',
  optionsTelegramAuthUserPlaceholder: 'e.g. 123456789 (restricts group chats)',
  optionsTelegramApiBase: 'Telegram API Base URL',
  optionsWebhookTitle: 'Secondary alert (Slack or ntfy.sh)',
  optionsWebhookDesc: 'Send a one-way notification alongside Telegram.',
  optionsWebhookProvider: 'Provider',
  optionsWebhookSlack: 'Slack Incoming Webhook',
  optionsWebhookNtfy: 'ntfy.sh Topic URL',
  optionsWebhookUrl: 'Webhook URL',
  optionsNtfyHint: 'ntfy.sh topics are public by default — use a long random topic name or a private server.',
  optionsChannelsSaved: 'Saved locally on this device.',
  optionsTestSending: 'Sending test message…',
  optionsTestSent: 'Test message sent to Telegram.',
  optionsTestError: 'Could not reach Telegram: {error}',
  optionsBlockTitle: 'What to block',
  optionsTogglePayments: 'Payments & billing',
  optionsToggleCards: 'Card numbers',
  optionsToggleDelete: 'Deleting data',
  optionsToggleAutoAi: 'Auto-protect AI tabs',
  optionsAllSitesTitle: 'All websites',
  optionsAllSitesSubAll: 'Protecting every website you visit',
  optionsAllSitesSubMinimal: 'Protecting checkout & billing sites',
  optionsBtnEnable: 'Enable',
  optionsBtnRevoke: 'Revoke',
  optionsCustomRulesSummary: 'Custom rules',
  optionsAllowlistLabel: 'Always allow sites (one per line)',
  optionsBlocklistLabel: 'Always block sites (one per line)',
  optionsKeywordsLabel: 'Custom block words (one per line)',
  optionsRulesUpdated: 'Protection settings updated.',
  optionsCustomRulesSaved: 'Custom rules saved.',
  optionsActivityTitle: 'Activity',
  optionsFilterAll: 'All',
  optionsFilterBlocked: 'Blocked',
  optionsFilterApproved: 'Approved',
  optionsFilterReplay: 'Replay blocked',
  optionsFilterExpired: 'Expired',
  optionsBtnExport: 'Export',
  optionsBtnClear: 'Clear',
  optionsColTime: 'Time',
  optionsColSite: 'Site',
  optionsColAction: 'Action',
  optionsColResult: 'Result',
  optionsActivityEmpty: 'No matching activity yet.',
  optionsThreatLine: 'Stops prompt injection and accidental clicks. Does not stop local malware with full browser debug access.',
  optionsThreatSummary: 'What this protects',
  optionsThreatFull:
    'Agent2FA defends against indirect prompt injection, agent misclicks, and silent checkout submissions (fetch / form.submit()) using MV3 network-layer DNR rules, isolated-world interception, and single-use 60s verification. It does not defend against local malware with unrestricted raw CDP or OS keyboard/mouse control that disables extensions. Pair with a dedicated agent browser profile and disabled card autofill.',
  optionsFooterBuiltBy: 'Built by',
  optionsFooterLicense: 'MIT',

  // Content script toast
  toastBlocked: 'Agent2FA paused this — approve in the confirmation tab or on your phone.',
  toastReplayed: 'Agent2FA paused this — previous one-time approval already used.',
  toastUnavailable: 'Agent2FA paused this — confirmation channel unavailable.',
  toastApprovedOnce: 'Agent2FA allowed this once — you can continue.',

  // Telegram messages
  tgPromptHeader: '🛡️ Agent2FA — Confirm AI Action',
  tgFieldSite: 'Site',
  tgFieldAmount: 'Amount',
  tgFieldAction: 'Action',
  tgFieldUrl: 'URL',
  tgPromptFooter: 'Approving allows this exact action once for 60s.',
  tgBtnApprove: '✅ Approve Once (60s)',
  tgBtnBlock: '🛑 Block',
  tgTestMessage: '🛡️ Agent2FA is connected. You will get approval prompts here.',
  tgAckApproved: '✅ Allowed once (60s)',
  tgAckBlocked: '🛑 Blocked',
} as const;

export type MessageKey = keyof typeof EN_MESSAGES;

const ZH_MESSAGES: Record<MessageKey, string> = {
  // Common
  brandName: 'Agent2FA',
  versionShort: 'v0.1',
  langZhLabel: '中文',
  langEnLabel: 'EN',
  langZhShort: '中',
  langEnShort: 'EN',

  // Approve page
  approvePageTitle: 'Agent2FA — 确认操作',
  approvePromptPay: 'AI 试图付款',
  approvePromptCard: 'AI 正在填银行卡',
  approvePromptDelete: 'AI 试图删除内容',
  approvePromptApproved: '已批准本次操作',
  approvePromptDenied: '已拦截',
  approvePromptExpired: '请求已过期',
  approvePromptFramed: '已阻止嵌入页面验证',
  approvePromptEmpty: '当前没有待确认操作',
  approveCloseTabHint: '可以关闭此标签页。',
  approveUnknownSite: '未知网站',
  approveSensitiveAction: '高危操作',
  approveBtnTouchId: '用 Touch ID 批准',
  approveBtnPhoneQr: '用手机扫码批准',
  approveBtnSetupTouchId: '设置 Touch ID',
  approveBtnSetupPhoneQr: '设置手机通行密钥',
  approveBtnProceed: '继续前往页面',
  approveBtnBlock: '拦截',
  approveTelegramLine: '已发到手机 · 批准后仅本次有效',
  approveQrSwitch: '改用手机扫码',
  approveQrActive: '已切换手机扫码',
  approveDetailsSummary: '详情',
  approveDetailButton: '按钮文字',
  approveDetailUrl: '链接',
  approveDetailCategory: '类别',
  approveDetailRule: '规则',
  approveDetailTime: '时间',
  approveDetailRequestId: '请求编号',
  approveTimerAllowed: '60 秒内有效',
  approveTimerBlocked: '已拦截',
  approveTimerExpired: '已过期',
  approveStatusApprovedVia: '已通过 {channel} 批准本次操作',
  approveStatusBlockedByOwner: '已由你拦截',
  approveStatusExpired: '已过期，操作保持拦截',
  approveStatusFramingBlocked: '已拒绝在嵌入框架内操作',
  approveStatusNoRequest: '没有待确认请求',
  approveChannelTouchId: 'Touch ID',
  approveChannelTelegram: '手机 Telegram',
  approveChannelFallback: '身份验证',
  approveFeedbackEnrolling: '请按系统提示完成 Touch ID 设置…',
  approveFeedbackEnrolled: 'Touch ID 已设置好，再点一次即可批准本次操作。',
  approveFeedbackVerifying: '等待 Touch ID 验证…',
  approveFeedbackCancelled: '已取消验证，操作保持拦截。',
  approveFeedbackSetupCancelled: '已取消设置。',
  approveFeedbackNoSpki: '当前设备未返回密钥。',
  approveFeedbackChallengeError: '无法发起验证。',
  approveFeedbackVerifyError: '验证未通过，操作保持拦截。',
  approveFeedbackDenyError: '拦截请求失败。',
  approveFeedbackProceedError: '无法继续前往已放行页面，单次放行可能已过期。',
  approveFeedbackApproved: '已放行 {host} 本次操作（60 秒有效），回到原页面即可继续。',
  approveFeedbackDenied: '已保持拦截，并记录在最近记录中。',
  approveFeedbackExpired: '确认已超时，操作保持拦截。',
  approveFeedbackFramed: '为了安全，不能在嵌入页面中确认操作，请在新标签页打开。',

  // Popup
  popupSwitchOn: '开',
  popupSwitchOff: '关',
  popupStatusOn: '保护已开启',
  popupStatusPaused: '保护已暂停',
  popupDescOn: 'AI 付款、填卡或删东西前，先问你。',
  popupDescPaused: '已暂停，AI 操作将不再询问。',
  popupAiSession: '当前标签页正由 AI 控制',
  popupScopeTitle: '所有网站',
  popupScopeSubMinimal: '当前保护常见付款与账单站',
  popupScopeSubAll: '已保护你访问的所有网站',
  popupScopeEnable: '开启',
  popupScopeActive: '已开启',
  popupChannelTouchId: 'Touch ID',
  popupChannelTelegram: '手机审批已连',
  popupChannelNone: '前往设置开启 Touch ID',
  popupRecentTitle: '最近',
  popupRecentEmpty: '暂无拦截记录。',
  popupSettingsLink: '设置',
  decisionApproved: '已批准',
  decisionBlocked: '已拦截',
  decisionReplayBlocked: '重放已拦',
  decisionExpired: '已过期',

  // Options
  optionsPageTitle: 'Agent2FA',
  optionsSubtitle: '设置你确认 AI 高危操作的方式。',
  optionsUnlockTitle: '解锁方式',
  optionsUnlockDesc: '用 Touch ID、Windows Hello 或手机确认被拦截的操作。',
  optionsUnlockReady: 'Touch ID 已就绪',
  optionsUnlockAdded: ' · {date} 添加',
  optionsUnlockNotSet: '尚未设置',
  optionsBtnSetupTouchId: '设置 Touch ID',
  optionsBtnTest: '测试',
  optionsBtnReset: '重设',
  optionsSecurityDetails: '安全细节',
  optionsSecBullet1: '每次验证生成 32 字节随机挑战，绑定 SHA-256(nonce|reqId|host|hash)。',
  optionsSecBullet2: '本地校验 UP + UV 生物验证标记与 ECDSA P-256 签名。',
  optionsSecBullet3: '批准后仅本次有效（60 秒过期），使用一次立刻重新加锁。',
  optionsSecBullet4: '确认页隔离在 chrome-extension:// 域内，并禁止被网页 iframe 嵌入。',
  optionsPasskeyWaiting: '请按系统提示完成设置…',
  optionsPasskeyReadyToast: 'Touch ID 已就绪。',
  optionsPasskeyVerifying: '等待 Touch ID 验证…',
  optionsPasskeyVerifiedToast: 'Touch ID 验证通过。',
  optionsPasskeyCleared: '已清除当前解锁方式。',
  optionsPasskeyFailed: '设置失败。',
  optionsPasskeyTestFailed: '测试失败。',
  optionsPhoneTitle: '手机审批',
  optionsTelegramTitle: 'Telegram 审批',
  optionsTelegramDesc: '在手机上点一下批准或拦截。',
  optionsTelegramTokenLabel: 'Bot Token',
  optionsTelegramTokenSaved: '已保存在本地，留空则保持不变',
  optionsTelegramTokenEmpty: '粘贴 @BotFather 给你的 Token',
  optionsTelegramChatLabel: 'Chat ID',
  optionsBtnSave: '保存',
  optionsBtnSendTest: '发测试',
  optionsAdvancedSummary: '高级选项',
  optionsTelegramAuthUserLabel: '授权用户 ID（可选）',
  optionsTelegramAuthUserPlaceholder: '如 123456789（群聊中仅允许本人点击）',
  optionsTelegramApiBase: 'Telegram API 地址',
  optionsWebhookTitle: '备用提醒（Slack 或 ntfy.sh）',
  optionsWebhookDesc: '拦截或批准时同步发一条单向提醒。',
  optionsWebhookProvider: '渠道',
  optionsWebhookSlack: 'Slack Webhook',
  optionsWebhookNtfy: 'ntfy.sh 主题链接',
  optionsWebhookUrl: 'Webhook 链接',
  optionsNtfyHint: 'ntfy.sh 主题默认公开，请使用足够长的随机主题名或自建服务器。',
  optionsChannelsSaved: '已保存在本机。',
  optionsTestSending: '正在发送测试消息…',
  optionsTestSent: '已向 Telegram 发送测试消息。',
  optionsTestError: '发送失败：{error}',
  optionsBlockTitle: '拦截什么',
  optionsTogglePayments: '付款与账单',
  optionsToggleCards: '银行卡号',
  optionsToggleDelete: '删除数据或账号',
  optionsToggleAutoAi: '自动保护 AI 标签页',
  optionsAllSitesTitle: '所有网站',
  optionsAllSitesSubAll: '已保护你访问的所有网站',
  optionsAllSitesSubMinimal: '当前保护常见付款与账单站',
  optionsBtnEnable: '开启',
  optionsBtnRevoke: '关闭',
  optionsCustomRulesSummary: '自定义规则',
  optionsAllowlistLabel: '始终放行的网站（每行一个）',
  optionsBlocklistLabel: '始终拦截的网站（每行一个）',
  optionsKeywordsLabel: '自定义拦截词（每行一个）',
  optionsRulesUpdated: '保护规则已更新。',
  optionsCustomRulesSaved: '自定义规则已保存。',
  optionsActivityTitle: '最近记录',
  optionsFilterAll: '全部',
  optionsFilterBlocked: '已拦截',
  optionsFilterApproved: '已批准',
  optionsFilterReplay: '重放已拦',
  optionsFilterExpired: '已过期',
  optionsBtnExport: '导出',
  optionsBtnClear: '清空',
  optionsColTime: '时间',
  optionsColSite: '网站',
  optionsColAction: '动作',
  optionsColResult: '结果',
  optionsActivityEmpty: '暂无符合条件的记录。',
  optionsThreatLine: '防范网页诱导和 AI 误点；无法阻止已拿到本机调试权限的恶意软件。',
  optionsThreatSummary: '防护范围说明',
  optionsThreatFull:
    'Agent2FA 通过浏览器网络层拦截、隔离世界脚本以及单次 60 秒二次确认，强力防范网页提示词注入、AI 误操作以及静默提交结账（fetch / form.submit()）。但它无法防御已经获得本机完整 CDP 调试权限或系统键鼠控制权、并主动卸载或停用扩展的恶意程序。建议配合独立的 AI 专用浏览器配置并关闭银行卡自动填充。',
  optionsFooterBuiltBy: '作者',
  optionsFooterLicense: 'MIT 开源',

  // Content script toast
  toastBlocked: 'Agent2FA 已拦截 — 请在确认页或手机批准',
  toastReplayed: 'Agent2FA 已拦截 — 上次单次批准已用完，需重新确认',
  toastUnavailable: 'Agent2FA 已拦截 — 确认通道暂不可用',
  toastApprovedOnce: 'Agent2FA 已放行本次操作，现在可以继续',

  // Telegram messages
  tgPromptHeader: '🛡️ Agent2FA — 请确认 AI 操作',
  tgFieldSite: '网站',
  tgFieldAmount: '金额',
  tgFieldAction: '动作',
  tgFieldUrl: '链接',
  tgPromptFooter: '点击批准后，仅放行本次操作，60 秒内有效。',
  tgBtnApprove: '✅ 仅本次批准 (60秒)',
  tgBtnBlock: '🛑 拦截',
  tgTestMessage: '🛡️ Agent2FA 已连接。后续 AI 触发高危操作时会发到这里让你确认。',
  tgAckApproved: '✅ 已放行本次操作（60秒有效）',
  tgAckBlocked: '🛑 已拦截',
};

export const DICTIONARIES: Record<Locale, Record<MessageKey, string>> = {
  en: EN_MESSAGES,
  'zh-CN': ZH_MESSAGES,
};

const EN_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function normalizeLocaleTag(tag?: string | null): Locale {
  if (!tag) return 'en';
  return /^zh\b/i.test(tag.trim()) || /^zh[-_]/i.test(tag.trim()) ? 'zh-CN' : 'en';
}

export function detectSystemLocale(overrideTag?: string): Locale {
  if (overrideTag) return normalizeLocaleTag(overrideTag);
  try {
    const chromeLang =
      typeof chrome !== 'undefined' && chrome.i18n && typeof chrome.i18n.getUILanguage === 'function'
        ? chrome.i18n.getUILanguage()
        : undefined;
    if (chromeLang) return normalizeLocaleTag(chromeLang);
  } catch {
    // ignore outside extension context
  }
  try {
    if (typeof navigator !== 'undefined' && navigator.language) {
      return normalizeLocaleTag(navigator.language);
    }
  } catch {
    // ignore
  }
  return 'en';
}

export function resolveLocale(
  pref?: LanguagePreference | null,
  options?: { search?: string; isPreview?: boolean; systemTag?: string }
): Locale {
  if (options?.isPreview && options.search) {
    const langParam = new URLSearchParams(options.search).get('lang');
    if (langParam) {
      return normalizeLocaleTag(langParam);
    }
  }
  if (pref === 'en' || pref === 'zh-CN') {
    return pref;
  }
  return detectSystemLocale(options?.systemTag);
}

export function t(
  locale: Locale,
  key: MessageKey,
  vars?: Record<string, string | number>
): string {
  const template = DICTIONARIES[locale][key] ?? DICTIONARIES.en[key];
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_, k: string) =>
    vars[k] !== undefined ? String(vars[k]) : `{${k}}`
  );
}

export function formatRemainingTime(sec: number, locale: Locale): string {
  const clamped = Math.max(0, sec);
  const formatted =
    clamped >= 60
      ? `${Math.floor(clamped / 60)}:${String(clamped % 60).padStart(2, '0')}`
      : `${clamped}s`;
  return locale === 'zh-CN' ? `剩 ${formatted}` : formatted;
}

export function formatShortDate(ts: number, locale: Locale): string {
  const d = new Date(ts);
  if (locale === 'zh-CN') {
    return `${d.getUTCMonth() + 1}月${d.getUTCDate()}日`;
  }
  return `${EN_MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

export function formatShortDateTime(ts: number, locale: Locale): string {
  const d = new Date(ts);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  if (locale === 'zh-CN') {
    return `${d.getUTCMonth() + 1}月${d.getUTCDate()}日 ${hh}:${mm}`;
  }
  return `${EN_MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${hh}:${mm}`;
}
