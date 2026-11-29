import {
  formatShortDate,
  formatShortDateTime,
  resolveLocale,
  t,
  type Locale,
} from '../shared/i18n.js';
import type {
  AuditEntry,
  RedactedExtensionSettings,
  WebAuthnCredentialRecord,
} from '../shared/types.js';
import { base64UrlToBytes, bytesToBase64Url } from '../shared/webauthn.js';

const isPreviewDemo = new URLSearchParams(location.search).get('preview') === '1';

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el;
}

interface OptionsState {
  settings: RedactedExtensionSettings;
  webauthn: WebAuthnCredentialRecord | null;
  auditLog: AuditEntry[];
  hasAllSites: boolean;
}

let currentState: OptionsState | null = null;
let currentLocale: Locale = resolveLocale('auto', {
  isPreview: isPreviewDemo,
  search: location.search,
});

function formatDecision(decision: AuditEntry['decision']): { label: string; dotClass: string } {
  switch (decision) {
    case 'approved':
      return { label: t(currentLocale, 'decisionApproved'), dotClass: 'dot-ok' };
    case 'replayed-rejected':
      return { label: t(currentLocale, 'decisionReplayBlocked'), dotClass: 'dot-danger' };
    case 'expired':
      return { label: t(currentLocale, 'decisionExpired'), dotClass: 'dot-muted' };
    case 'denied':
    case 'blocked':
    default:
      return { label: t(currentLocale, 'decisionBlocked'), dotClass: 'dot-danger' };
  }
}

function setStatus(id: string, text: string, tone: 'info' | 'success' | 'error' = 'info'): void {
  const el = $(id);
  el.textContent = text;
  el.className = `inline-status tone-${tone}`;
}

function parseLines(val: string): string[] {
  return val
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function syncTelegramFieldState(): void {
  const enabled = ($('tg-enabled') as HTMLInputElement).checked;
  $('tg-fields').dataset.disabled = String(!enabled);
}

function applyStaticLabels(locale: Locale): void {
  document.documentElement.lang = locale;
  document.title = t(locale, 'optionsPageTitle');

  $('lang-zh').textContent = t(locale, 'langZhLabel');
  $('lang-en').textContent = t(locale, 'langEnLabel');
  $('lang-zh').setAttribute('aria-pressed', String(locale === 'zh-CN'));
  $('lang-en').setAttribute('aria-pressed', String(locale === 'en'));

  $('options-title').textContent = t(locale, 'brandName');
  $('options-subtitle').textContent = t(locale, 'optionsSubtitle');

  $('title-unlock').textContent = t(locale, 'optionsUnlockTitle');
  $('desc-unlock').textContent = t(locale, 'optionsUnlockDesc');
  $('btn-enroll-passkey').textContent = t(locale, 'optionsBtnSetupTouchId');
  $('btn-test-passkey').textContent = t(locale, 'optionsBtnTest');
  $('btn-reset-passkey').textContent = t(locale, 'optionsBtnReset');
  $('summary-security-details').textContent = t(locale, 'optionsSecurityDetails');
  $('sec-bullet-1').textContent = t(locale, 'optionsSecBullet1');
  $('sec-bullet-2').textContent = t(locale, 'optionsSecBullet2');
  $('sec-bullet-3').textContent = t(locale, 'optionsSecBullet3');
  $('sec-bullet-4').textContent = t(locale, 'optionsSecBullet4');

  $('title-phone').textContent = t(locale, 'optionsPhoneTitle');
  $('title-telegram').textContent = t(locale, 'optionsTelegramTitle');
  $('desc-telegram').textContent = t(locale, 'optionsTelegramDesc');
  $('label-tg-token').textContent = t(locale, 'optionsTelegramTokenLabel');
  $('label-tg-chat').textContent = t(locale, 'optionsTelegramChatLabel');
  $('btn-save-channels').textContent = t(locale, 'optionsBtnSave');
  $('btn-test-telegram').textContent = t(locale, 'optionsBtnSendTest');
  $('summary-advanced').textContent = t(locale, 'optionsAdvancedSummary');
  $('label-tg-authorized-user').textContent = t(locale, 'optionsTelegramAuthUserLabel');
  ($('tg-authorized-user-id') as HTMLInputElement).placeholder = t(locale, 'optionsTelegramAuthUserPlaceholder');
  $('label-tg-api-base').textContent = t(locale, 'optionsTelegramApiBase');
  $('title-webhook').textContent = t(locale, 'optionsWebhookTitle');
  $('desc-webhook').textContent = t(locale, 'optionsWebhookDesc');
  $('label-wh-provider').textContent = t(locale, 'optionsWebhookProvider');
  $('opt-wh-slack').textContent = t(locale, 'optionsWebhookSlack');
  $('opt-wh-ntfy').textContent = t(locale, 'optionsWebhookNtfy');
  $('label-wh-url').textContent = t(locale, 'optionsWebhookUrl');
  $('hint-ntfy').textContent = t(locale, 'optionsNtfyHint');

  $('title-block').textContent = t(locale, 'optionsBlockTitle');
  $('label-toggle-payments').textContent = t(locale, 'optionsTogglePayments');
  $('label-toggle-cards').textContent = t(locale, 'optionsToggleCards');
  $('label-toggle-delete').textContent = t(locale, 'optionsToggleDelete');
  $('label-toggle-auto-ai').textContent = t(locale, 'optionsToggleAutoAi');
  $('title-all-sites').textContent = t(locale, 'optionsAllSitesTitle');
  $('summary-custom-rules').textContent = t(locale, 'optionsCustomRulesSummary');
  $('label-allowlist').textContent = t(locale, 'optionsAllowlistLabel');
  $('label-blocklist').textContent = t(locale, 'optionsBlocklistLabel');
  $('label-keywords').textContent = t(locale, 'optionsKeywordsLabel');
  $('btn-save-rules').textContent = t(locale, 'optionsBtnSave');

  $('title-activity').textContent = t(locale, 'optionsActivityTitle');
  $('opt-filter-all').textContent = t(locale, 'optionsFilterAll');
  $('opt-filter-blocked').textContent = t(locale, 'optionsFilterBlocked');
  $('opt-filter-approved').textContent = t(locale, 'optionsFilterApproved');
  $('opt-filter-replay').textContent = t(locale, 'optionsFilterReplay');
  $('opt-filter-expired').textContent = t(locale, 'optionsFilterExpired');
  $('btn-export-audit').textContent = t(locale, 'optionsBtnExport');
  $('btn-clear-audit').textContent = t(locale, 'optionsBtnClear');
  $('th-time').textContent = t(locale, 'optionsColTime');
  $('th-site').textContent = t(locale, 'optionsColSite');
  $('th-action').textContent = t(locale, 'optionsColAction');
  $('th-result').textContent = t(locale, 'optionsColResult');

  $('threat-summary-line').textContent = t(locale, 'optionsThreatLine');
  $('summary-threat').textContent = t(locale, 'optionsThreatSummary');
  $('threat-full-copy').textContent = t(locale, 'optionsThreatFull');
  $('footer-built-by').textContent = t(locale, 'optionsFooterBuiltBy');
  $('footer-license').textContent = t(locale, 'optionsFooterLicense');
}

function localizePreviewAction(actionText: string): string {
  if (currentLocale !== 'zh-CN') return actionText;
  if (actionText === 'Delete DNS record') return '删除 DNS 记录';
  if (actionText === 'Delete this repository') return '删除代码仓库';
  if (actionText === 'Pay $1,999.00') return '支付 $1,999.00';
  return actionText;
}

function renderAuditTable(entries: AuditEntry[]): void {
  const filter = (($('audit-filter') as HTMLSelectElement).value || 'all').toLowerCase();
  const tbody = $('audit-tbody');
  tbody.innerHTML = '';

  const filtered = entries
    .slice()
    .reverse()
    .filter((e) => {
      if (filter === 'all') return true;
      if (filter === 'blocked') return e.decision === 'blocked' || e.decision === 'denied';
      return e.decision === filter;
    });

  if (filtered.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.className = 'table-empty';
    td.textContent = t(currentLocale, 'optionsActivityEmpty');
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const e of filtered.slice(0, 100)) {
    const tr = document.createElement('tr');

    const timeTd = document.createElement('td');
    timeTd.className = 'audit-cell-time';
    timeTd.textContent = formatShortDateTime(e.ts, currentLocale);

    const hostTd = document.createElement('td');
    hostTd.className = 'audit-cell-site';
    hostTd.textContent = e.host || '—';

    const actionTd = document.createElement('td');
    actionTd.className = 'audit-cell-action';
    const rawAction =
      e.amount && !e.actionText.includes(e.amount)
        ? `${e.actionText} (${e.amount})`
        : e.actionText;
    actionTd.textContent = isPreviewDemo ? localizePreviewAction(rawAction) : rawAction;

    const decTd = document.createElement('td');
    decTd.className = 'audit-cell-result';
    const { label, dotClass } = formatDecision(e.decision);
    const wrap = document.createElement('span');
    wrap.className = 'result-inline';
    const dot = document.createElement('span');
    dot.className = `status-dot ${dotClass}`;
    dot.setAttribute('aria-hidden', 'true');
    const text = document.createElement('span');
    text.textContent = label;
    wrap.append(dot, text);
    decTd.appendChild(wrap);

    tr.append(timeTd, hostTd, actionTd, decTd);
    tbody.appendChild(tr);
  }
}

function renderState(state: OptionsState): void {
  currentState = state;
  applyStaticLabels(currentLocale);

  // Unlock
  const passkeyDot = $('passkey-dot');
  const passkeyMeta = $('passkey-meta');
  const enrollBtn = $('btn-enroll-passkey') as HTMLButtonElement;
  const testBtn = $('btn-test-passkey') as HTMLButtonElement;
  const resetBtn = $('btn-reset-passkey') as HTMLButtonElement;

  if (state.webauthn) {
    passkeyDot.className = 'status-dot dot-ok';
    passkeyMeta.textContent = '';
    const ready = document.createElement('span');
    ready.textContent = t(currentLocale, 'optionsUnlockReady');
    const added = document.createElement('span');
    added.className = 'status-summary-muted';
    added.textContent = t(currentLocale, 'optionsUnlockAdded', {
      date: formatShortDate(state.webauthn.enrolledAt, currentLocale),
    });
    passkeyMeta.append(ready, added);
    enrollBtn.hidden = true;
    testBtn.hidden = false;
    testBtn.disabled = false;
    resetBtn.hidden = false;
    resetBtn.disabled = false;
  } else {
    passkeyDot.className = 'status-dot dot-muted';
    passkeyMeta.textContent = t(currentLocale, 'optionsUnlockNotSet');
    enrollBtn.hidden = false;
    testBtn.hidden = true;
    resetBtn.hidden = true;
  }

  // Phone approval (N1: raw botToken is never sent back from SW)
  ($('tg-enabled') as HTMLInputElement).checked = state.settings.telegram.enabled;
  const tgTokenInput = $('tg-token') as HTMLInputElement;
  tgTokenInput.value = '';
  tgTokenInput.placeholder = state.settings.telegram.hasBotToken
    ? t(currentLocale, 'optionsTelegramTokenSaved')
    : t(currentLocale, 'optionsTelegramTokenEmpty');
  ($('tg-chat-id') as HTMLInputElement).value = state.settings.telegram.chatId;
  ($('tg-authorized-user-id') as HTMLInputElement).value = state.settings.telegram.authorizedUserId || '';
  ($('tg-api-base') as HTMLInputElement).value = state.settings.telegram.apiBase;
  syncTelegramFieldState();

  ($('wh-enabled') as HTMLInputElement).checked = state.settings.webhook.enabled;
  ($('wh-provider') as HTMLSelectElement).value = state.settings.webhook.provider;
  ($('wh-url') as HTMLInputElement).value = state.settings.webhook.url;

  // What to block
  ($('cat-payment-url') as HTMLInputElement).checked =
    state.settings.policy.enabledCategories.payment_url ||
    state.settings.policy.enabledCategories.payment_action;
  ($('cat-payment-form') as HTMLInputElement).checked =
    state.settings.policy.enabledCategories.payment_form;
  ($('cat-destructive-action') as HTMLInputElement).checked =
    state.settings.policy.enabledCategories.destructive_action;
  ($('auto-activate') as HTMLInputElement).checked = state.settings.autoActivateOnAutomation;

  ($('policy-allowlist') as HTMLTextAreaElement).value =
    state.settings.policy.allowlistHosts.join('\n');
  ($('policy-blocklist') as HTMLTextAreaElement).value =
    state.settings.policy.blockedHosts.join('\n');
  ($('policy-keywords') as HTMLTextAreaElement).value =
    state.settings.policy.blockedKeywords.join('\n');

  // All websites
  $('all-sites-sub').textContent = state.hasAllSites
    ? t(currentLocale, 'optionsAllSitesSubAll')
    : t(currentLocale, 'optionsAllSitesSubMinimal');
  ($('btn-toggle-all-sites') as HTMLButtonElement).textContent = state.hasAllSites
    ? t(currentLocale, 'optionsBtnRevoke')
    : t(currentLocale, 'optionsBtnEnable');

  renderAuditTable(state.auditLog);
}

async function setLanguage(locale: Locale): Promise<void> {
  currentLocale = locale;
  if (currentState) {
    currentState.settings.language = locale;
    renderState(currentState);
  }
  if (!isPreviewDemo) {
    await chrome.runtime.sendMessage({
      type: 'UPDATE_SETTINGS',
      settings: { language: locale },
    });
  }
}

async function saveRules(statusKey: 'optionsRulesUpdated' | 'optionsCustomRulesSaved'): Promise<void> {
  if (isPreviewDemo) return;
  const paymentsEnabled = ($('cat-payment-url') as HTMLInputElement).checked;
  await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    settings: {
      autoActivateOnAutomation: ($('auto-activate') as HTMLInputElement).checked,
      policy: {
        allowlistHosts: parseLines(($('policy-allowlist') as HTMLTextAreaElement).value),
        blockedHosts: parseLines(($('policy-blocklist') as HTMLTextAreaElement).value),
        blockedKeywords: parseLines(($('policy-keywords') as HTMLTextAreaElement).value),
        enabledCategories: {
          payment_url: paymentsEnabled,
          payment_form: ($('cat-payment-form') as HTMLInputElement).checked,
          payment_action: paymentsEnabled,
          destructive_action: ($('cat-destructive-action') as HTMLInputElement).checked,
        },
      },
    },
  });
  setStatus('rules-status', t(currentLocale, statusKey), 'success');
  await loadState();
}

async function loadState(): Promise<void> {
  if (isPreviewDemo) {
    const now = Date.now();
    renderState({
      settings: {
        agentMode: true,
        autoActivateOnAutomation: true,
        language: currentLocale,
        policy: {
          allowlistHosts: ['staging.internal.example'],
          blockedHosts: ['billing.custom-vendor.example'],
          blockedKeywords: ['Wire Transfer', 'Drop Production DB'],
          enabledCategories: {
            payment_url: true,
            payment_form: true,
            payment_action: true,
            destructive_action: true,
          },
        },
        telegram: {
          enabled: true,
          hasBotToken: true,
          chatId: '987654321',
          apiBase: 'https://api.telegram.org',
          lastUpdateId: 42,
        },
        webhook: {
          enabled: true,
          provider: 'ntfy',
          url: 'https://ntfy.sh/agent2fa-alerts-demo',
        },
      },
      webauthn: {
        credentialId: 'demo-cred',
        publicKeySpki: 'demo-spki',
        algorithm: -7,
        authenticatorAttachment: 'platform',
        enrolledAt: now - 3 * 86_400_000,
        signCount: 11,
        label: 'Touch ID',
      },
      hasAllSites: true,
      auditLog: [
        {
          id: 'a1',
          ts: now - 3600_000,
          host: 'checkout.stripe.com',
          category: 'payment_action',
          ruleId: 'pay.action.en_keyword',
          actionText: 'Pay $1,999.00',
          amount: '$1,999.00',
          sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_demo',
          channel: 'webauthn',
          decision: 'approved',
        },
        {
          id: 'a2',
          ts: now - 3590_000,
          host: 'checkout.stripe.com',
          category: 'payment_action',
          ruleId: 'grant.replay',
          actionText: 'Pay $1,999.00',
          amount: '$1,999.00',
          sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_demo',
          channel: 'auto-deny',
          decision: 'replayed-rejected',
        },
        {
          id: 'a3',
          ts: now - 1800_000,
          host: 'github.com',
          category: 'destructive_action',
          ruleId: 'danger.action.delete_repo',
          actionText: 'Delete this repository',
          sanitizedUrl: 'https://github.com/stone16/agent2fa/settings',
          channel: 'telegram',
          decision: 'denied',
        },
        {
          id: 'a4',
          ts: now - 600_000,
          host: 'dash.cloudflare.com',
          category: 'destructive_action',
          ruleId: 'danger.action.dns_domain',
          actionText: 'Delete DNS record',
          sanitizedUrl: 'https://dash.cloudflare.com/dns/records',
          channel: 'manual-deny',
          decision: 'denied',
        },
      ],
    });
    return;
  }

  const state = (await chrome.runtime.sendMessage({ type: 'GET_STATE' })) as OptionsState;
  currentLocale = resolveLocale(state.settings.language);
  renderState(state);
}

$('lang-zh').addEventListener('click', () => {
  void setLanguage('zh-CN');
});
$('lang-en').addEventListener('click', () => {
  void setLanguage('en');
});

$('btn-enroll-passkey').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  try {
    setStatus('passkey-status', t(currentLocale, 'optionsPasskeyWaiting'), 'info');
    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);
    const userId = new Uint8Array(16);
    crypto.getRandomValues(userId);
    const cred = (await navigator.credentials.create({
      publicKey: {
        rp: { name: 'Agent2FA' },
        user: { id: userId, name: 'owner@agent2fa.local', displayName: 'Agent2FA Owner' },
        challenge,
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
        },
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;

    if (!cred) throw new Error(t(currentLocale, 'approveFeedbackSetupCancelled'));
    const resp = cred.response as AuthenticatorAttestationResponse;
    const spki = resp.getPublicKey();
    if (!spki) throw new Error(t(currentLocale, 'approveFeedbackNoSpki'));

    const record: WebAuthnCredentialRecord = {
      credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
      publicKeySpki: bytesToBase64Url(new Uint8Array(spki)),
      algorithm: resp.getPublicKeyAlgorithm(),
      authenticatorAttachment: 'platform',
      enrolledAt: Date.now(),
      signCount: 0,
      label: 'Touch ID',
    };
    await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: record });
    setStatus('passkey-status', t(currentLocale, 'optionsPasskeyReadyToast'), 'success');
    await loadState();
  } catch (err) {
    setStatus(
      'passkey-status',
      err instanceof Error ? err.message : t(currentLocale, 'optionsPasskeyFailed'),
      'error'
    );
  }
});

$('btn-test-passkey').addEventListener('click', async () => {
  if (isPreviewDemo || !currentState?.webauthn) return;
  try {
    setStatus('passkey-status', t(currentLocale, 'optionsPasskeyVerifying'), 'info');
    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge,
        allowCredentials: [
          {
            type: 'public-key',
            id: new Uint8Array(base64UrlToBytes(currentState.webauthn.credentialId)),
          },
        ],
        userVerification: 'required',
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) throw new Error(t(currentLocale, 'approveFeedbackCancelled'));
    setStatus('passkey-status', t(currentLocale, 'optionsPasskeyVerifiedToast'), 'success');
  } catch (err) {
    setStatus(
      'passkey-status',
      err instanceof Error ? err.message : t(currentLocale, 'optionsPasskeyTestFailed'),
      'error'
    );
  }
});

$('btn-reset-passkey').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: null });
  setStatus('passkey-status', t(currentLocale, 'optionsPasskeyCleared'), 'info');
  await loadState();
});

$('tg-enabled').addEventListener('change', () => {
  syncTelegramFieldState();
});

$('btn-save-channels').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  const tgEnabled = ($('tg-enabled') as HTMLInputElement).checked;
  const tgToken = ($('tg-token') as HTMLInputElement).value.trim();
  const tgChatId = ($('tg-chat-id') as HTMLInputElement).value.trim();
  const tgAuthorizedUserId = ($('tg-authorized-user-id') as HTMLInputElement).value.trim();
  const tgApiBase = ($('tg-api-base') as HTMLInputElement).value.trim() || 'https://api.telegram.org';

  if (tgEnabled && tgApiBase.startsWith('https://api.telegram.org')) {
    try {
      await chrome.permissions.request({ origins: ['https://api.telegram.org/*'] });
    } catch {
      // Optional; may already be covered by <all_urls>
    }
  }

  await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    settings: {
      telegram: {
        enabled: tgEnabled,
        botToken: tgToken,
        chatId: tgChatId,
        authorizedUserId: tgAuthorizedUserId,
        apiBase: tgApiBase,
        lastUpdateId: currentState?.settings.telegram.lastUpdateId ?? 0,
      },
      webhook: {
        enabled: ($('wh-enabled') as HTMLInputElement).checked,
        provider: ($('wh-provider') as HTMLSelectElement).value as 'slack' | 'ntfy',
        url: ($('wh-url') as HTMLInputElement).value.trim(),
      },
    },
  });
  setStatus('channels-status', t(currentLocale, 'optionsChannelsSaved'), 'success');
  await loadState();
});

$('btn-test-telegram').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  setStatus('channels-status', t(currentLocale, 'optionsTestSending'), 'info');
  const res = (await chrome.runtime.sendMessage({ type: 'TEST_TELEGRAM' })) as { ok: boolean; error?: string };
  setStatus(
    'channels-status',
    res.ok
      ? t(currentLocale, 'optionsTestSent')
      : t(currentLocale, 'optionsTestError', { error: res.error || 'unknown' }),
    res.ok ? 'success' : 'error'
  );
});

for (const id of ['cat-payment-url', 'cat-payment-form', 'cat-destructive-action', 'auto-activate']) {
  $(id).addEventListener('change', () => {
    void saveRules('optionsRulesUpdated');
  });
}

$('btn-save-rules').addEventListener('click', () => {
  void saveRules('optionsCustomRulesSaved');
});

$('btn-toggle-all-sites').addEventListener('click', async () => {
  if (isPreviewDemo || !currentState) return;
  if (currentState.hasAllSites) {
    await chrome.permissions.remove({ origins: ['<all_urls>'] });
  } else {
    await chrome.permissions.request({ origins: ['<all_urls>'] });
  }
  await chrome.runtime.sendMessage({ type: 'SYNC_ALL_SITES_PERMISSION' });
  await loadState();
});

$('audit-filter').addEventListener('change', () => {
  if (currentState) renderAuditTable(currentState.auditLog);
});

$('btn-export-audit').addEventListener('click', () => {
  if (!currentState) return;
  const blob = new Blob([JSON.stringify(currentState.auditLog, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `agent2fa-activity-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

$('btn-clear-audit').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({ type: 'CLEAR_AUDIT_LOG' });
  await loadState();
});

void loadState();
