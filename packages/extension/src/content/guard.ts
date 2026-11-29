import {
  DEFAULT_RULES,
  GuardEngine,
  computeActionHash,
  extractAmount,
  extractHost,
  normalizePathname,
  sanitizeUrl,
  type ElementDescriptor,
  type GuardDecision,
  type UserPolicyConfig,
} from '@agent2fa/rules';
import { resolveLocale, t, type LanguagePreference } from '../shared/i18n.js';
import { createWebMcpHookAdapter } from './webmcp-hook.js';

// Runs inside MV3 ISOLATED world at document_start, all_frames: true.
// MAIN-world tampering of EventTarget.prototype.addEventListener / preventDefault /
// stopImmediatePropagation cannot disable these listeners.
//
// Shadow DOM note (B3): We walk event.composedPath() to inspect real interactive elements inside
// open Shadow DOM trees. Closed shadow roots do not expose internal nodes to composedPath() per
// DOM spec; network-layer DNR rules still enforce hard-blocking for guarded endpoints.

const ACTION_SELECTOR =
  'button, a, input[type="submit"], input[type="button"], input[type="image"], [role="button"], [role="link"], summary';

let agentMode = true;
let languagePref: LanguagePreference = 'auto';
let engine = new GuardEngine(undefined, DEFAULT_RULES);
let authorizedReplayTarget: EventTarget | null = null;
let authorizedReplayForm: HTMLFormElement | null = null;
let toastEl: HTMLDivElement | null = null;
let toastTimer: ReturnType<typeof setTimeout> | null = null;

// Reserve W3C WebMCP hook adapter (v0.2)
const webMcpHook = createWebMcpHookAdapter();
void webMcpHook.version;

function applyGuardConfig(
  config: { agentMode?: boolean; language?: LanguagePreference; policy?: UserPolicyConfig } | undefined
): void {
  if (!config) return;
  agentMode = config.agentMode ?? true;
  if (config.language) languagePref = config.language;
  engine = new GuardEngine(config.policy, DEFAULT_RULES);
}

// N1: Content scripts never access chrome.storage.local (restricted to TRUSTED_CONTEXTS);
// they receive only the minimal { agentMode, language, policy } projection from the Service Worker.
function loadGuardConfigFromSw(): void {
  try {
    chrome.runtime.sendMessage({ type: 'GET_GUARD_CONFIG' }, (res) => {
      if (chrome.runtime.lastError) return;
      applyGuardConfig(
        res as { agentMode?: boolean; language?: LanguagePreference; policy?: UserPolicyConfig } | undefined
      );
    });
  } catch {
    // Fail-closed defaults remain active
  }
}

loadGuardConfigFromSw();

chrome.runtime.onMessage.addListener(
  (
    msg: { type?: string; agentMode?: boolean; language?: LanguagePreference; policy?: UserPolicyConfig },
    sender
  ) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg?.type === 'GUARD_CONFIG_UPDATED') {
      applyGuardConfig(msg);
    }
  }
);

function detectAutomationSignals(): void {
  const markers: string[] = [];
  const webdriver = navigator.webdriver === true;
  if (webdriver) markers.push('navigator.webdriver');

  const checkDomMarkers = () => {
    const root = document.documentElement;
    if (!root) return;
    if (document.querySelector('[data-browser-use], [data-nanobrowser], [data-claude-chrome]')) {
      markers.push('agent-dom-marker');
    }
    if (markers.length > 0) {
      try {
        chrome.runtime.sendMessage({
          type: 'AUTOMATION_DETECTED',
          host: extractHost(location.href),
          webdriver,
          markers,
        });
      } catch {
        // ignore
      }
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', checkDomMarkers, { once: true });
  } else {
    checkDomMarkers();
  }
}

detectAutomationSignals();

function findEnclosingForm(el: HTMLElement): HTMLFormElement | null {
  let cur: Element | null = el;
  while (cur) {
    const form = cur.closest('form');
    if (form instanceof HTMLFormElement) return form;
    const root = cur.getRootNode();
    if (root instanceof ShadowRoot && root.host instanceof Element) {
      cur = root.host;
    } else {
      break;
    }
  }
  return null;
}

function formHasPaymentFields(form: HTMLFormElement | null): boolean {
  if (!form) return false;
  const inputs = form.querySelectorAll('input, select');
  for (let i = 0; i < inputs.length; i++) {
    const el = inputs[i] as HTMLInputElement;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('cc-number') || ac.includes('cc-csc') || ac.includes('cc-exp')) {
      return true;
    }
    const blob = `${el.name || ''} ${el.id || ''} ${el.placeholder || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
    if (/\b(card[\s_-]?number|cc[\s_-]?num|cvv2?|cvc2?|csc|credit[\s_-]?card)\b/.test(blob)) {
      return true;
    }
  }
  return false;
}

/**
 * B3: Resolve the real interactive element through open Shadow DOM boundaries using event.composedPath().
 */
function findActionElementFromEvent(event: Event): HTMLElement | null {
  const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
  let fallbackEl: HTMLElement | null = null;

  for (const node of path) {
    if (!(node instanceof Element)) continue;
    if (node instanceof HTMLElement && !fallbackEl) {
      fallbackEl = node;
    }
    if (node.matches(ACTION_SELECTOR)) {
      return node instanceof HTMLElement ? node : null;
    }
  }

  if (fallbackEl) {
    const closest = fallbackEl.closest(ACTION_SELECTOR);
    if (closest instanceof HTMLElement) return closest;
    return fallbackEl;
  }
  return null;
}

function findInputElementFromEvent(event: Event): HTMLInputElement | HTMLTextAreaElement | null {
  const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
  for (const node of path) {
    if (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement) {
      return node;
    }
  }
  return null;
}

function describeElement(el: HTMLElement): ElementDescriptor {
  const form = findEnclosingForm(el);
  const tag = el.tagName.toLowerCase();
  const inputEl = el as HTMLInputElement;
  const anchorEl = el as HTMLAnchorElement;
  const buttonEl = el as HTMLButtonElement;

  let labelText = '';
  if (el.id) {
    const root = el.getRootNode();
    const queryRoot = root instanceof Document || root instanceof ShadowRoot ? root : document;
    const labelEl = queryRoot.querySelector(`label[for="${CSS.escape(el.id)}"]`);
    if (labelEl) labelText = (labelEl.textContent || '').trim();
  }

  return {
    tag,
    role: el.getAttribute('role') || undefined,
    type: inputEl.type || undefined,
    text: (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 200),
    ariaLabel: el.getAttribute('aria-label') || undefined,
    title: el.getAttribute('title') || undefined,
    value: tag === 'input' && inputEl.type !== 'password' ? inputEl.value : undefined,
    dataTestId: el.getAttribute('data-testid') || el.getAttribute('data-test-id') || undefined,
    name: inputEl.name || undefined,
    id: el.id || undefined,
    placeholder: inputEl.placeholder || undefined,
    label: labelText || undefined,
    autocomplete: el.getAttribute('autocomplete') || undefined,
    href: anchorEl.getAttribute('href') || undefined,
    formAction:
      buttonEl.getAttribute('formaction') ||
      form?.getAttribute('action') ||
      undefined,
    iframeSrc: tag === 'iframe' ? el.getAttribute('src') || undefined : undefined,
    formHasCardFields: formHasPaymentFields(form),
    clickable:
      tag === 'button' ||
      tag === 'a' ||
      el.getAttribute('role') === 'button' ||
      el.hasAttribute('onclick'),
    url: location.href,
  };
}

function extractContextAmount(el: HTMLElement): string | undefined {
  const form = findEnclosingForm(el);
  const parentText = el.parentElement?.innerText?.slice(0, 240);
  const formText = form?.innerText?.slice(0, 600);
  const bodySnippet = document.body?.innerText?.slice(0, 1200);
  return extractAmount(
    el.innerText || el.textContent || '',
    el.getAttribute('aria-label') || '',
    parentText,
    formText,
    bodySnippet
  );
}

function resolveTargetPathname(rawTarget: string | undefined): string | undefined {
  if (!rawTarget) return undefined;
  try {
    const resolved = new URL(rawTarget, location.href);
    return normalizePathname(resolved.pathname);
  } catch {
    return undefined;
  }
}

/**
 * Non-interactive read-only status toast inside page DOM.
 * NEVER renders an approve button or exposes internal requestIds inside the untrusted web page!
 */
function showBlockedToast(message: string): void {
  if (!document.documentElement) return;
  if (!toastEl) {
    toastEl = document.createElement('div');
    toastEl.id = 'agent2fa-status-toast';
    toastEl.setAttribute('role', 'status');
    toastEl.setAttribute('aria-live', 'polite');
    toastEl.style.cssText = [
      'position:fixed',
      'top:16px',
      'right:16px',
      'z-index:2147483647',
      'pointer-events:none',
      'user-select:none',
      'max-width:380px',
      'padding:12px 16px',
      'border-radius:10px',
      'background:#0f172a',
      'color:#f8fafc',
      'border:1px solid #ef4444',
      'box-shadow:0 12px 30px rgba(15,23,42,0.45)',
      'font:600 13px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
      'letter-spacing:0.01em',
    ].join(';');
    document.documentElement.appendChild(toastEl);
  }
  toastEl.textContent = message;
  toastEl.style.display = 'block';
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (toastEl) toastEl.style.display = 'none';
  }, 6000);
}

async function requestApprovalOrReplay(params: {
  decision: GuardDecision;
  actionText: string;
  amount?: string;
  targetPathname?: string;
  isFormOrLinkNavigation?: boolean;
  source: 'dom' | 'form';
  onApprovedReplay: () => void;
}): Promise<void> {
  const { decision, actionText, amount, targetPathname, isFormOrLinkNavigation, source, onApprovedReplay } = params;
  const host = decision.host || extractHost(location.href);
  const pathname = decision.pathname || normalizePathname(location.pathname || '/');
  const sanitizedUrl = decision.sanitizedUrl || sanitizeUrl(location.href);
  const category = decision.category ?? 'payment_action';

  const actionHash = await computeActionHash({
    host,
    category,
    pathname,
    actionText,
    amount,
  });

  try {
    const response = (await chrome.runtime.sendMessage({
      type: 'CHECK_OR_REQUEST_APPROVAL',
      payload: {
        host,
        pathname,
        targetPathname,
        isFormOrLinkNavigation,
        sanitizedUrl,
        category,
        ruleId: decision.ruleId,
        actionText,
        amount,
        reason: decision.reason,
        source,
        actionHash,
      },
    })) as { decision?: string; replayed?: boolean } | undefined;

    if (response?.decision === 'approved_once' || response?.decision === 'allowed_agent_mode_off') {
      onApprovedReplay();
      return;
    }

    const locale = resolveLocale(languagePref);
    showBlockedToast(t(locale, response?.replayed ? 'toastReplayed' : 'toastBlocked'));

    // N4: Never write requestId to page DOM dataset (only non-sensitive block counter if needed).
    if (document.documentElement) {
      const prevCount = Number(document.documentElement.dataset.agent2faBlockedCount || '0');
      document.documentElement.dataset.agent2faBlockedCount = String(prevCount + 1);
    }
  } catch {
    showBlockedToast(t(resolveLocale(languagePref), 'toastUnavailable'));
  }
}

function handleClickCapture(event: MouseEvent): void {
  if (!agentMode) return;
  const el = findActionElementFromEvent(event);
  if (!el) return;

  const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
  if (
    authorizedReplayTarget &&
    (authorizedReplayTarget === el ||
      authorizedReplayTarget === event.target ||
      path.includes(authorizedReplayTarget))
  ) {
    authorizedReplayTarget = null;
    return;
  }

  const descriptor = describeElement(el);
  const decision = engine.checkActionTarget(descriptor, location.href, 'click');
  if (!decision.blocked) return;

  // Synchronous hard stop BEFORE any async message roundtrip.
  event.preventDefault();
  event.stopImmediatePropagation();

  const actionText = descriptor.text || descriptor.ariaLabel || descriptor.value || descriptor.title || 'Blocked click';
  const amount = extractContextAmount(el);
  const enclosingForm = findEnclosingForm(el);
  const targetPathname = resolveTargetPathname(descriptor.formAction || descriptor.href);
  const isFormOrLinkNavigation = Boolean(enclosingForm || descriptor.href);

  void requestApprovalOrReplay({
    decision,
    actionText,
    amount,
    targetPathname,
    isFormOrLinkNavigation,
    source: 'dom',
    onApprovedReplay: () => {
      authorizedReplayTarget = el;
      if (enclosingForm) {
        authorizedReplayForm = enclosingForm;
      }
      try {
        el.click();
      } finally {
        setTimeout(() => {
          if (authorizedReplayTarget === el) authorizedReplayTarget = null;
          if (authorizedReplayForm === enclosingForm) authorizedReplayForm = null;
        }, 100);
      }
    },
  });
}

function handleSubmitCapture(event: SubmitEvent): void {
  if (!agentMode) return;
  const form = event.target instanceof HTMLFormElement ? event.target : null;
  if (!form) return;

  if (authorizedReplayTarget === form || authorizedReplayForm === form) {
    authorizedReplayTarget = null;
    authorizedReplayForm = null;
    return;
  }

  const submitter = event.submitter instanceof HTMLElement ? event.submitter : form;
  const descriptor = describeElement(submitter);
  descriptor.formAction = form.getAttribute('action') || descriptor.formAction;
  descriptor.formHasCardFields = formHasPaymentFields(form);

  const decision = engine.checkActionTarget(descriptor, location.href, 'submit');
  if (!decision.blocked) return;

  event.preventDefault();
  event.stopImmediatePropagation();

  const actionText =
    descriptor.text || descriptor.value || descriptor.ariaLabel || `Submit form (${descriptor.formAction || location.pathname})`;
  const amount = extractContextAmount(submitter);
  const targetPathname = resolveTargetPathname(descriptor.formAction);

  void requestApprovalOrReplay({
    decision,
    actionText,
    amount,
    targetPathname,
    isFormOrLinkNavigation: true,
    source: 'form',
    onApprovedReplay: () => {
      authorizedReplayTarget = form;
      try {
        HTMLFormElement.prototype.submit.call(form);
      } finally {
        setTimeout(() => {
          if (authorizedReplayTarget === form) authorizedReplayTarget = null;
        }, 100);
      }
    },
  });
}

function handleKeydownCapture(event: KeyboardEvent): void {
  if (!agentMode || event.key !== 'Enter') return;
  const target = findActionElementFromEvent(event);
  if (!target) return;
  const form = findEnclosingForm(target);
  if (!form) return;

  const descriptor = describeElement(target);
  descriptor.formAction = form.getAttribute('action') || undefined;
  descriptor.formHasCardFields = formHasPaymentFields(form);
  const decision = engine.checkActionTarget(descriptor, location.href, 'submit');
  if (!decision.blocked) return;

  event.preventDefault();
  event.stopImmediatePropagation();

  const actionText = descriptor.text || descriptor.ariaLabel || 'Enter submit in guarded form';
  const amount = extractContextAmount(form);
  const targetPathname = resolveTargetPathname(descriptor.formAction);
  void requestApprovalOrReplay({
    decision,
    actionText,
    amount,
    targetPathname,
    isFormOrLinkNavigation: true,
    source: 'form',
    onApprovedReplay: () => {
      authorizedReplayTarget = form;
      HTMLFormElement.prototype.submit.call(form);
    },
  });
}

function handleSensitiveInput(event: Event): void {
  if (!agentMode) return;
  const target = findInputElementFromEvent(event);
  if (!target) return;

  const value =
    event instanceof ClipboardEvent
      ? event.clipboardData?.getData('text') || target.value
      : target.value;

  const descriptor = describeElement(target);
  const decision = engine.checkElementInput(descriptor, value, location.href);
  if (!decision.blocked) return;

  // Immediately clear/prevent card digits without ever logging raw PAN.
  if (event.cancelable) {
    event.preventDefault();
  }
  event.stopImmediatePropagation();
  target.value = '';

  void requestApprovalOrReplay({
    decision,
    actionText: 'Payment card field input [REDACTED_CARD]',
    source: 'form',
    onApprovedReplay: () => {
      showBlockedToast(t(resolveLocale(languagePref), 'toastApprovedOnce'));
    },
  });
}

window.addEventListener('click', handleClickCapture, true);
window.addEventListener('submit', handleSubmitCapture, true);
window.addEventListener('keydown', handleKeydownCapture, true);
window.addEventListener('input', handleSensitiveInput, true);
window.addEventListener('paste', handleSensitiveInput, true);
