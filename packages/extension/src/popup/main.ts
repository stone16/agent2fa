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

function summarizeDecision(decision: AuditEntry['decision']): { label: string; dotClass: string } {
  if (decision === 'approved') {
    return { label: 'Approved', dotClass: 'dot-ok' };
  }
  if (decision === 'expired') {
    return { label: 'Expired', dotClass: 'dot-muted' };
  }
  return { label: 'Blocked', dotClass: 'dot-danger' };
}

function summarizeAction(entry: AuditEntry): string {
  if (entry.amount) return entry.amount;
  return entry.actionText || 'Sensitive action';
}

function render(state: StateSnapshot): void {
  const armed = state.settings.agentMode;
  const toggleBtn = $('agent-mode-toggle') as HTMLButtonElement;
  toggleBtn.dataset.armed = String(armed);
  toggleBtn.setAttribute('aria-pressed', String(armed));
  $('switch-state-text').textContent = armed ? 'On' : 'Paused';

  $('mode-label').textContent = armed ? 'Protection is on' : 'Protection is paused';
  $('mode-sublabel').textContent = armed
    ? 'Pauses before AI pays, enters a card, or deletes.'
    : 'Paused. AI actions will run without asking.';

  const autoBanner = $('automation-banner');
  if (state.automationSignals.length > 0) {
    autoBanner.hidden = false;
    const latest = state.automationSignals[state.automationSignals.length - 1]!;
    $('automation-text').textContent = `AI browser session detected on ${latest.host || 'this tab'}`;
  } else {
    autoBanner.hidden = true;
  }

  const scopeSub = $('scope-sublabel');
  const allSitesBtn = $('btn-all-sites') as HTMLButtonElement;
  if (state.hasAllSites) {
    scopeSub.textContent = 'Protecting every website you visit';
    allSitesBtn.textContent = 'Active';
    allSitesBtn.disabled = true;
    allSitesBtn.className = 'popup-scope-active';
  } else {
    scopeSub.textContent = 'Protecting checkout & billing sites';
    allSitesBtn.textContent = 'Enable';
    allSitesBtn.disabled = false;
    allSitesBtn.className = 'btn btn-secondary btn-compact';
  }

  const tgReady = Boolean(state.settings.telegram.enabled && state.settings.telegram.hasBotToken);
  const channelParts: string[] = [];
  if (state.webauthn) channelParts.push('Touch ID ready');
  if (tgReady) channelParts.push('Telegram connected');

  const channelsDot = $('channels-dot');
  const channelsSummary = $('channels-summary');
  if (channelParts.length > 0) {
    channelsDot.className = 'status-dot dot-ok';
    channelsSummary.textContent = channelParts.join(' · ');
  } else {
    channelsDot.className = 'status-dot dot-muted';
    channelsSummary.textContent = 'Set up Touch ID or Telegram in Settings';
  }

  const list = $('recent-audit');
  list.innerHTML = '';
  const recent = state.auditLog.slice(-3).reverse();
  if (recent.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'activity-empty';
    empty.textContent = 'No recent activity yet.';
    list.appendChild(empty);
  } else {
    for (const entry of recent) {
      const li = document.createElement('li');
      li.className = 'activity-row';

      const left = document.createElement('div');
      left.className = 'activity-left';
      const site = document.createElement('div');
      site.className = 'activity-site';
      site.textContent = entry.host || 'Page';
      const detail = document.createElement('div');
      detail.className = 'activity-detail';
      detail.textContent = summarizeAction(entry);
      left.append(site, detail);

      const { label, dotClass } = summarizeDecision(entry.decision);
      const right = document.createElement('div');
      right.className = 'activity-result';
      const dot = document.createElement('span');
      dot.className = `status-dot ${dotClass}`;
      dot.setAttribute('aria-hidden', 'true');
      const text = document.createElement('span');
      text.textContent = label;
      right.append(dot, text);

      li.append(left, right);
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
          actionText: 'Delete repository',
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
