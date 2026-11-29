import type {
  AuditEntry,
  RedactedExtensionSettings,
  WebAuthnCredentialRecord,
} from '../shared/types.js';
import { base64UrlToBytes, bytesToBase64Url } from '../shared/webauthn.js';

const isPreviewDemo = new URLSearchParams(location.search).get('preview') === '1';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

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

function formatShortDate(ts: number): string {
  const d = new Date(ts);
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

function formatShortDateTime(ts: number): string {
  const d = new Date(ts);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${hh}:${mm}`;
}

function formatDecision(decision: AuditEntry['decision']): { label: string; dotClass: string } {
  switch (decision) {
    case 'approved':
      return { label: 'Approved', dotClass: 'dot-ok' };
    case 'replayed-rejected':
      return { label: 'Replay blocked', dotClass: 'dot-danger' };
    case 'expired':
      return { label: 'Expired', dotClass: 'dot-muted' };
    case 'denied':
    case 'blocked':
    default:
      return { label: 'Blocked', dotClass: 'dot-danger' };
  }
}

let currentState: OptionsState | null = null;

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
    td.textContent = 'No matching activity yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const e of filtered.slice(0, 100)) {
    const tr = document.createElement('tr');

    const timeTd = document.createElement('td');
    timeTd.className = 'audit-cell-time';
    timeTd.textContent = formatShortDateTime(e.ts);

    const hostTd = document.createElement('td');
    hostTd.className = 'audit-cell-site';
    hostTd.textContent = e.host || '—';

    const actionTd = document.createElement('td');
    actionTd.className = 'audit-cell-action';
    actionTd.textContent =
      e.amount && !e.actionText.includes(e.amount)
        ? `${e.actionText} (${e.amount})`
        : e.actionText;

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

  // Unlock method
  const passkeyDot = $('passkey-dot');
  const passkeyMeta = $('passkey-meta');
  const enrollBtn = $('btn-enroll-passkey') as HTMLButtonElement;
  const testBtn = $('btn-test-passkey') as HTMLButtonElement;
  const resetBtn = $('btn-reset-passkey') as HTMLButtonElement;

  if (state.webauthn) {
    passkeyDot.className = 'status-dot dot-ok';
    passkeyMeta.textContent = '';
    const ready = document.createElement('span');
    ready.textContent = 'Touch ID is ready';
    const added = document.createElement('span');
    added.className = 'status-summary-muted';
    added.textContent = ` · Added ${formatShortDate(state.webauthn.enrolledAt)}`;
    passkeyMeta.append(ready, added);
    enrollBtn.hidden = true;
    testBtn.hidden = false;
    testBtn.disabled = false;
    resetBtn.hidden = false;
    resetBtn.disabled = false;
  } else {
    passkeyDot.className = 'status-dot dot-muted';
    passkeyMeta.textContent = 'Not set up yet';
    enrollBtn.hidden = false;
    testBtn.hidden = true;
    resetBtn.hidden = true;
  }

  // Phone approval (N1: raw botToken is never sent back from SW)
  ($('tg-enabled') as HTMLInputElement).checked = state.settings.telegram.enabled;
  const tgTokenInput = $('tg-token') as HTMLInputElement;
  tgTokenInput.value = '';
  tgTokenInput.placeholder = state.settings.telegram.hasBotToken
    ? 'Saved locally — leave blank to keep'
    : 'Paste token from @BotFather';
  ($('tg-chat-id') as HTMLInputElement).value = state.settings.telegram.chatId;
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

  // All-sites permission
  $('all-sites-sub').textContent = state.hasAllSites
    ? 'Protecting every website you visit'
    : 'Currently protecting popular checkout & billing sites';
  ($('btn-toggle-all-sites') as HTMLButtonElement).textContent = state.hasAllSites
    ? 'Revoke'
    : 'Enable';

  renderAuditTable(state.auditLog);
}

async function saveRules(statusMessage = 'Saved.'): Promise<void> {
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
  setStatus('rules-status', statusMessage, 'success');
  await loadState();
}

async function loadState(): Promise<void> {
  if (isPreviewDemo) {
    const now = Date.now();
    renderState({
      settings: {
        agentMode: true,
        autoActivateOnAutomation: true,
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
  renderState(state);
}

$('btn-enroll-passkey').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  try {
    setStatus('passkey-status', 'Follow your device prompt to finish setup…', 'info');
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

    if (!cred) throw new Error('Setup cancelled.');
    const resp = cred.response as AuthenticatorAttestationResponse;
    const spki = resp.getPublicKey();
    if (!spki) throw new Error('Could not read passkey from this device.');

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
    setStatus('passkey-status', 'Touch ID is ready.', 'success');
    await loadState();
  } catch (err) {
    setStatus('passkey-status', err instanceof Error ? err.message : 'Setup failed.', 'error');
  }
});

$('btn-test-passkey').addEventListener('click', async () => {
  if (isPreviewDemo || !currentState?.webauthn) return;
  try {
    setStatus('passkey-status', 'Waiting for Touch ID…', 'info');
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
    if (!assertion) throw new Error('Verification cancelled.');
    setStatus('passkey-status', 'Touch ID verified.', 'success');
  } catch (err) {
    setStatus('passkey-status', err instanceof Error ? err.message : 'Test failed.', 'error');
  }
});

$('btn-reset-passkey').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: null });
  setStatus('passkey-status', 'Unlock method reset.', 'info');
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
  setStatus('channels-status', 'Saved locally on this device.', 'success');
  await loadState();
});

$('btn-test-telegram').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  setStatus('channels-status', 'Sending test message…', 'info');
  const res = (await chrome.runtime.sendMessage({ type: 'TEST_TELEGRAM' })) as { ok: boolean; error?: string };
  setStatus(
    'channels-status',
    res.ok ? 'Test message sent to Telegram.' : `Could not reach Telegram: ${res.error || 'unknown error'}`,
    res.ok ? 'success' : 'error'
  );
});

for (const id of ['cat-payment-url', 'cat-payment-form', 'cat-destructive-action', 'auto-activate']) {
  $(id).addEventListener('change', () => {
    void saveRules('Protection settings updated.');
  });
}

$('btn-save-rules').addEventListener('click', () => {
  void saveRules('Custom sites & keywords saved.');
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
