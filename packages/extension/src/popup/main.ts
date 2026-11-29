import { resolveLocale, t, type Locale } from '../shared/i18n.js';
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

let currentState: StateSnapshot | null = null;
let currentLocale: Locale = resolveLocale('auto', {
  isPreview: isPreviewDemo,
  search: location.search,
});

function summarizeDecision(decision: AuditEntry['decision']): { label: string; dotClass: string } {
  if (decision === 'approved') {
    return { label: t(currentLocale, 'decisionApproved'), dotClass: 'dot-ok' };
  }
  if (decision === 'expired') {
    return { label: t(currentLocale, 'decisionExpired'), dotClass: 'dot-muted' };
  }
  return { label: t(currentLocale, 'decisionBlocked'), dotClass: 'dot-danger' };
}

function summarizeAction(entry: AuditEntry): string {
  if (entry.amount) return entry.amount;
  if (currentLocale === 'zh-CN' && entry.actionText === 'Delete repository') {
    return '删除代码仓库';
  }
  return entry.actionText || t(currentLocale, 'approveSensitiveAction');
}

function updateLangSwitcher(locale: Locale): void {
  document.documentElement.lang = locale;
  $('lang-zh').textContent = t(locale, 'langZhShort');
  $('lang-en').textContent = t(locale, 'langEnShort');
  $('lang-zh').setAttribute('aria-pressed', String(locale === 'zh-CN'));
  $('lang-en').setAttribute('aria-pressed', String(locale === 'en'));
}

function render(state: StateSnapshot): void {
  currentState = state;
  updateLangSwitcher(currentLocale);

  const armed = state.settings.agentMode;
  const toggleBtn = $('agent-mode-toggle') as HTMLButtonElement;
  toggleBtn.dataset.armed = String(armed);
  toggleBtn.setAttribute('aria-pressed', String(armed));
  $('switch-state-text').textContent = armed
    ? t(currentLocale, 'popupSwitchOn')
    : t(currentLocale, 'popupSwitchOff');

  $('mode-label').textContent = armed
    ? t(currentLocale, 'popupStatusOn')
    : t(currentLocale, 'popupStatusPaused');
  $('mode-sublabel').textContent = armed
    ? t(currentLocale, 'popupDescOn')
    : t(currentLocale, 'popupDescPaused');

  const autoBanner = $('automation-banner');
  if (state.automationSignals.length > 0) {
    autoBanner.hidden = false;
    const latest = state.automationSignals[state.automationSignals.length - 1]!;
    $('automation-text').textContent = t(currentLocale, 'popupAiSession', {
      host: latest.host || 'tab',
    });
  } else {
    autoBanner.hidden = true;
  }

  $('scope-title').textContent = t(currentLocale, 'popupScopeTitle');
  const scopeSub = $('scope-sublabel');
  const allSitesBtn = $('btn-all-sites') as HTMLButtonElement;
  if (state.hasAllSites) {
    scopeSub.textContent = t(currentLocale, 'popupScopeSubAll');
    allSitesBtn.textContent = t(currentLocale, 'popupScopeActive');
    allSitesBtn.disabled = true;
    allSitesBtn.className = 'popup-scope-active';
  } else {
    scopeSub.textContent = t(currentLocale, 'popupScopeSubMinimal');
    allSitesBtn.textContent = t(currentLocale, 'popupScopeEnable');
    allSitesBtn.disabled = false;
    allSitesBtn.className = 'btn btn-secondary btn-compact';
  }

  const tgReady = Boolean(state.settings.telegram.enabled && state.settings.telegram.hasBotToken);
  const channelParts: string[] = [];
  if (state.webauthn) channelParts.push(t(currentLocale, 'popupChannelTouchId'));
  if (tgReady) channelParts.push(t(currentLocale, 'popupChannelTelegram'));

  const channelsDot = $('channels-dot');
  const channelsSummary = $('channels-summary');
  if (channelParts.length > 0) {
    channelsDot.className = 'status-dot dot-ok';
    channelsSummary.textContent = channelParts.join(' · ');
  } else {
    channelsDot.className = 'status-dot dot-muted';
    channelsSummary.textContent = t(currentLocale, 'popupChannelNone');
  }

  $('recent-heading').textContent = t(currentLocale, 'popupRecentTitle');
  $('btn-open-options').textContent = t(currentLocale, 'popupSettingsLink');

  const list = $('recent-audit');
  list.innerHTML = '';
  const recent = state.auditLog.slice(-3).reverse();
  if (recent.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'activity-empty';
    empty.textContent = t(currentLocale, 'popupRecentEmpty');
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

async function setLanguage(locale: Locale): Promise<void> {
  currentLocale = locale;
  if (currentState) {
    currentState.settings.language = locale;
    render(currentState);
  }
  if (!isPreviewDemo) {
    await chrome.runtime.sendMessage({
      type: 'UPDATE_SETTINGS',
      settings: { language: locale },
    });
  }
}

async function refresh(): Promise<void> {
  if (isPreviewDemo) {
    const now = Date.now();
    render({
      settings: {
        agentMode: true,
        autoActivateOnAutomation: true,
        language: currentLocale,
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
  currentLocale = resolveLocale(state.settings.language);
  render(state);
}

$('lang-zh').addEventListener('click', () => {
  void setLanguage('zh-CN');
});
$('lang-en').addEventListener('click', () => {
  void setLanguage('en');
});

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
