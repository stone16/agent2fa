import type {
  AuditEntry,
  AutomationSignal,
  RedactedExtensionSettings,
  WebAuthnCredentialRecord,
} from '../shared/types.js';

const isPreviewDemo = new URLSearchParams(location.search).get('preview') === '1';

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el;
}

interface StateSnapshot {
  settings: RedactedExtensionSettings;
  webauthn: WebAuthnCredentialRecord | null;
  auditLog: AuditEntry[];
  hasAllSites: boolean;
  automationSignals: AutomationSignal[];
  protectedHostsCount: number;
}

function render(state: StateSnapshot): void {
  const armed = state.settings.agentMode;
  const toggleBtn = $('agent-mode-toggle') as HTMLButtonElement;
  toggleBtn.dataset.armed = String(armed);
  toggleBtn.setAttribute('aria-pressed', String(armed));
  $('mode-label').textContent = armed ? 'ARMED' : 'PAUSED';
  $('mode-sublabel').textContent = armed
    ? 'DNR network hard-block + isolated DOM interception active'
    : 'Protection paused — agents can click freely';

  const autoBanner = $('automation-banner');
  if (state.automationSignals.length > 0) {
    autoBanner.hidden = false;
    const latest = state.automationSignals[state.automationSignals.length - 1]!;
    autoBanner.textContent = `Automation detected (${latest.markers.join(', ')}) on ${latest.host || 'active tab'}`;
  } else {
    autoBanner.hidden = true;
  }

  const todayStart = new Date();
  todayStart.setHours(0, 0, 0, 0);
  const blockedToday = state.auditLog.filter(
    (e) => e.ts >= todayStart.getTime() && (e.decision === 'blocked' || e.decision === 'replayed-rejected')
  ).length;

  $('stat-domains').textContent = state.hasAllSites ? 'ALL SITES' : `${state.protectedHostsCount}+`;
  $('stat-blocked').textContent = String(blockedToday);
  $('stat-passkey').textContent = state.webauthn ? 'Enrolled' : 'Not set';
  $('stat-telegram').textContent =
    state.settings.telegram.enabled && state.settings.telegram.hasBotToken ? 'Active' : 'Off';

  const allSitesBtn = $('btn-all-sites') as HTMLButtonElement;
  if (state.hasAllSites) {
    allSitesBtn.textContent = 'All-Sites Protection Enabled';
    allSitesBtn.disabled = true;
    allSitesBtn.className = 'btn btn-subtle btn-full';
  } else {
    allSitesBtn.textContent = 'Enable All-Sites Protection (1-Click)';
    allSitesBtn.disabled = false;
    allSitesBtn.className = 'btn btn-secondary btn-full';
  }

  const list = $('recent-audit');
  list.innerHTML = '';
  const recent = state.auditLog.slice(-5).reverse();
  if (recent.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'audit-empty';
    empty.textContent = 'No guarded events recorded yet.';
    list.appendChild(empty);
  } else {
    for (const entry of recent) {
      const li = document.createElement('li');
      li.className = 'audit-row';

      const left = document.createElement('div');
      left.className = 'audit-meta';
      const title = document.createElement('div');
      title.className = 'audit-host';
      title.textContent = entry.host || 'page';
      const sub = document.createElement('div');
      sub.className = 'audit-action';
      sub.textContent =
        entry.amount && !entry.actionText.includes(entry.amount)
          ? `${entry.actionText} · ${entry.amount}`
          : entry.actionText;
      left.append(title, sub);

      const pill = document.createElement('span');
      pill.className = `decision-pill dec-${entry.decision}`;
      pill.textContent =
        entry.decision === 'replayed-rejected' ? 'REPLAY DENIED' : entry.decision.toUpperCase();

      li.append(left, pill);
      list.appendChild(li);
    }
  }
}

async function refresh(): Promise<void> {
  if (isPreviewDemo) {
    const now = Date.now();
    render({
      settings: {
        agentMode: true,
        autoActivateOnAutomation: true,
        policy: {
          allowlistHosts: [],
          blockedHosts: [],
          blockedKeywords: [],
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
          chatId: '100001',
          apiBase: 'https://api.telegram.org',
          lastUpdateId: 0,
        },
        webhook: { enabled: false, url: '', provider: 'slack' },
      },
      webauthn: {
        credentialId: 'demo',
        publicKeySpki: 'demo',
        algorithm: -7,
        authenticatorAttachment: 'platform',
        enrolledAt: now - 86_400_000,
        signCount: 5,
        label: 'Touch ID',
      },
      hasAllSites: false,
      protectedHostsCount: 52,
      automationSignals: [
        {
          tabId: 1,
          host: 'checkout.stripe.com',
          webdriver: true,
          markers: ['navigator.webdriver'],
          detectedAt: now - 15_000,
        },
      ],
      auditLog: [
        {
          id: '1',
          ts: now - 180_000,
          host: 'dash.cloudflare.com',
          category: 'destructive_action',
          ruleId: 'danger.action.dns_domain',
          actionText: 'Delete DNS record',
          sanitizedUrl: 'https://dash.cloudflare.com/dns/records',
          channel: 'manual-deny',
          decision: 'denied',
        },
        {
          id: '2',
          ts: now - 90_000,
          host: 'github.com',
          category: 'destructive_action',
          ruleId: 'danger.action.delete_repo',
          actionText: 'Delete this repository',
          sanitizedUrl: 'https://github.com/stone16/agent2fa/settings',
          channel: 'auto-deny',
          decision: 'blocked',
        },
        {
          id: '3',
          ts: now - 45_000,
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
          id: '4',
          ts: now - 12_000,
          host: 'checkout.stripe.com',
          category: 'payment_action',
          ruleId: 'grant.replay',
          actionText: 'Pay $1,999.00',
          amount: '$1,999.00',
          sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_demo',
          channel: 'auto-deny',
          decision: 'replayed-rejected',
        },
      ],
    });
    return;
  }

  const state = (await chrome.runtime.sendMessage({ type: 'GET_STATE' })) as StateSnapshot;
  render(state);
}

$('agent-mode-toggle').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  const currentlyArmed = ($('agent-mode-toggle') as HTMLButtonElement).dataset.armed === 'true';
  await chrome.runtime.sendMessage({ type: 'SET_AGENT_MODE', enabled: !currentlyArmed });
  await refresh();
});

$('btn-all-sites').addEventListener('click', async () => {
  if (isPreviewDemo) return;
  const granted = await chrome.permissions.request({ origins: ['<all_urls>'] });
  if (granted) {
    await chrome.runtime.sendMessage({ type: 'SYNC_ALL_SITES_PERMISSION' });
  }
  await refresh();
});

$('btn-open-options').addEventListener('click', () => {
  if (isPreviewDemo) return;
  void chrome.runtime.openOptionsPage();
});

void refresh();
