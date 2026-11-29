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

function formatIsoDate(ts: number): string {
  return new Date(ts).toISOString().slice(0, 10);
}

function formatIsoDateTime(ts: number): string {
  const iso = new Date(ts).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
}

function formatDecisionLabel(decision: AuditEntry['decision']): string {
  return decision === 'replayed-rejected' ? 'REPLAY DENIED' : decision.toUpperCase();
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

function renderAuditTable(entries: AuditEntry[]): void {
  const filter = (($('audit-filter') as HTMLSelectElement).value || 'all').toLowerCase();
  const tbody = $('audit-tbody');
  tbody.innerHTML = '';

  const filtered = entries
    .slice()
    .reverse()
    .filter((e) => filter === 'all' || e.decision === filter);

  if (filtered.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'table-empty';
    td.textContent = 'No matching audit entries.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const e of filtered.slice(0, 100)) {
    const tr = document.createElement('tr');
    const timeTd = document.createElement('td');
    timeTd.className = 'mono';
    timeTd.textContent = formatIsoDateTime(e.ts);

    const hostTd = document.createElement('td');
    hostTd.className = 'mono';
    hostTd.textContent = e.host || '—';

    const catTd = document.createElement('td');
    catTd.textContent = e.category;

    const actionTd = document.createElement('td');
    actionTd.textContent =
      e.amount && !e.actionText.includes(e.amount)
        ? `${e.actionText} (${e.amount})`
        : e.actionText;

    const chanTd = document.createElement('td');
    chanTd.textContent = e.channel;

    const decTd = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = `decision-pill dec-${e.decision}`;
    pill.textContent = formatDecisionLabel(e.decision);
    decTd.appendChild(pill);

    tr.append(timeTd, hostTd, catTd, actionTd, chanTd, decTd);
    tbody.appendChild(tr);
  }
}

function renderState(state: OptionsState): void {
  currentState = state;

  // WebAuthn passkey card
  if (state.webauthn) {
    $('passkey-state').textContent = 'Enrolled';
    $('passkey-state').className = 'status-chip chip-ok';
    $('passkey-meta').textContent = `${state.webauthn.label} · ES256 (P-256) · Enrolled ${formatIsoDate(
      state.webauthn.enrolledAt
    )} · Sign count: ${state.webauthn.signCount}`;
    ($('btn-test-passkey') as HTMLButtonElement).disabled = false;
    ($('btn-reset-passkey') as HTMLButtonElement).disabled = false;
  } else {
    $('passkey-state').textContent = 'Not enrolled';
    $('passkey-state').className = 'status-chip chip-warn';
    $('passkey-meta').textContent = 'No passkey enrolled yet. Click "Enroll Passkey" to bind Touch ID / Windows Hello.';
    ($('btn-test-passkey') as HTMLButtonElement).disabled = true;
    ($('btn-reset-passkey') as HTMLButtonElement).disabled = true;
  }

  // Telegram & Webhook (N1: raw botToken is never sent back from SW)
  ($('tg-enabled') as HTMLInputElement).checked = state.settings.telegram.enabled;
  const tgTokenInput = $('tg-token') as HTMLInputElement;
  tgTokenInput.value = '';
  tgTokenInput.placeholder = state.settings.telegram.hasBotToken
    ? '•••••••••••• (saved locally — leave blank to keep)'
    : '123456:ABC-DEF...';
  ($('tg-chat-id') as HTMLInputElement).value = state.settings.telegram.chatId;
  ($('tg-api-base') as HTMLInputElement).value = state.settings.telegram.apiBase;

  ($('wh-enabled') as HTMLInputElement).checked = state.settings.webhook.enabled;
  ($('wh-provider') as HTMLSelectElement).value = state.settings.webhook.provider;
  ($('wh-url') as HTMLInputElement).value = state.settings.webhook.url;

  // Categories & Policy
  ($('cat-payment-url') as HTMLInputElement).checked = state.settings.policy.enabledCategories.payment_url;
  ($('cat-payment-form') as HTMLInputElement).checked = state.settings.policy.enabledCategories.payment_form;
  ($('cat-payment-action') as HTMLInputElement).checked = state.settings.policy.enabledCategories.payment_action;
  ($('cat-destructive-action') as HTMLInputElement).checked = state.settings.policy.enabledCategories.destructive_action;
  ($('auto-activate') as HTMLInputElement).checked = state.settings.autoActivateOnAutomation;

  ($('policy-allowlist') as HTMLTextAreaElement).value = state.settings.policy.allowlistHosts.join('\n');
  ($('policy-blocklist') as HTMLTextAreaElement).value = state.settings.policy.blockedHosts.join('\n');
  ($('policy-keywords') as HTMLTextAreaElement).value = state.settings.policy.blockedKeywords.join('\n');

  // All-sites permission
  $('all-sites-badge').textContent = state.hasAllSites ? 'ALL SITES ACTIVE' : 'MINIMAL HOSTS ONLY';
  $('all-sites-badge').className = state.hasAllSites ? 'status-chip chip-ok' : 'status-chip chip-neutral';
  ($('btn-toggle-all-sites') as HTMLButtonElement).textContent = state.hasAllSites
    ? 'Revoke All-Sites Permission'
    : 'Grant All-Sites Protection (<all_urls>)';

  renderAuditTable(state.auditLog);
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
        label: 'Device Biometric Passkey',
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
          actionText: 'Replay attempt rejected',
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
    setStatus('passkey-status', 'Waiting for Touch ID / Passkey enrollment…', 'info');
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

    if (!cred) throw new Error('Enrollment cancelled');
    const resp = cred.response as AuthenticatorAttestationResponse;
    const spki = resp.getPublicKey();
    if (!spki) throw new Error('Public key unavailable');

    const record: WebAuthnCredentialRecord = {
      credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
      publicKeySpki: bytesToBase64Url(new Uint8Array(spki)),
      algorithm: resp.getPublicKeyAlgorithm(),
      authenticatorAttachment: 'platform',
      enrolledAt: Date.now(),
      signCount: 0,
      label: 'Device Biometric Passkey',
    };
    await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: record });
    setStatus('passkey-status', 'Passkey enrolled successfully.', 'success');
    await loadState();
  } catch (err) {
    setStatus('passkey-status', err instanceof Error ? err.message : 'Enrollment failed', 'error');
  }
});

$('btn-test-passkey').addEventListener('click', async () => {
  if (isPreviewDemo || !currentState?.webauthn) return;
  try {
    setStatus('passkey-status', 'Verifying Passkey…', 'info');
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
    if (!assertion) throw new Error('Verification cancelled');
    setStatus('passkey-status', 'Passkey self-test verified (UV=true).', 'success');
  } catch (err) {
    setStatus('passkey-status', err instanceof Error ? err.message : 'Test failed', 'error');
  }
});

$('btn-reset-passkey').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: null });
  setStatus('passkey-status', 'Passkey cleared.', 'info');
  await loadState();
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
  setStatus('channels-status', 'Saved locally in chrome.storage.local (zero cloud sync).', 'success');
  await loadState();
});

$('btn-test-telegram').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  setStatus('channels-status', 'Sending Telegram test ping…', 'info');
  const res = (await chrome.runtime.sendMessage({ type: 'TEST_TELEGRAM' })) as { ok: boolean; error?: string };
  setStatus(
    'channels-status',
    res.ok ? 'Telegram test ping delivered!' : `Telegram error: ${res.error || 'unknown'}`,
    res.ok ? 'success' : 'error'
  );
});

$('btn-save-rules').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    settings: {
      autoActivateOnAutomation: ($('auto-activate') as HTMLInputElement).checked,
      policy: {
        allowlistHosts: parseLines(($('policy-allowlist') as HTMLTextAreaElement).value),
        blockedHosts: parseLines(($('policy-blocklist') as HTMLTextAreaElement).value),
        blockedKeywords: parseLines(($('policy-keywords') as HTMLTextAreaElement).value),
        enabledCategories: {
          payment_url: ($('cat-payment-url') as HTMLInputElement).checked,
          payment_form: ($('cat-payment-form') as HTMLInputElement).checked,
          payment_action: ($('cat-payment-action') as HTMLInputElement).checked,
          destructive_action: ($('cat-destructive-action') as HTMLInputElement).checked,
        },
      },
    },
  });
  setStatus('rules-status', 'Rules updated and DNR session rules synced.', 'success');
  await loadState();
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
  a.download = `agent2fa-audit-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

$('btn-clear-audit').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  await chrome.runtime.sendMessage({ type: 'CLEAR_AUDIT_LOG' });
  await loadState();
});

void loadState();
