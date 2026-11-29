import { sanitizeUrl } from '@agent2fa/rules';
import {
  formatRemainingTime,
  resolveLocale,
  t,
  type Locale,
} from '../shared/i18n.js';
import type {
  ApprovalChannel,
  ApprovalRequest,
  RedactedExtensionSettings,
  WebAuthnCredentialRecord,
} from '../shared/types.js';
import { base64UrlToBytes, bytesToBase64Url } from '../shared/webauthn.js';

const params = new URLSearchParams(location.search);
const reqParam = params.get('req') || undefined;
const blockedUrlParam = params.get('blockedUrl') || undefined;
const isPreviewDemo = params.get('preview') === '1';
const isFramed = window.top !== window.self;

let currentLocale: Locale = resolveLocale('auto', {
  isPreview: isPreviewDemo,
  search: location.search,
});
let currentRequest: ApprovalRequest | null = null;
let currentCredential: WebAuthnCredentialRecord | null = null;
let currentSettings: RedactedExtensionSettings | null = null;
let countdownTimer: ReturnType<typeof setInterval> | null = null;

// Hold a persistent port to Service Worker so MV3 SW stays alive during Telegram polling.
// Never open a keepalive port when embedded inside an iframe (N5).
const keepalivePort =
  isPreviewDemo || isFramed
    ? null
    : chrome.runtime.connect({ name: 'approval-keepalive' });

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el;
}

function applyStaticLabels(locale: Locale): void {
  document.documentElement.lang = locale;
  document.title = t(locale, 'approvePageTitle');
  $('btn-deny').textContent = t(locale, 'approveBtnBlock');
  $('btn-proceed').textContent = t(locale, 'approveBtnProceed');
  $('channel-line-text').textContent = t(locale, 'approveTelegramLine');
  $('details-summary-text').textContent = t(locale, 'approveDetailsSummary');
  $('dt-button').textContent = t(locale, 'approveDetailButton');
  $('dt-url').textContent = t(locale, 'approveDetailUrl');
  $('dt-category').textContent = t(locale, 'approveDetailCategory');
  $('dt-rule').textContent = t(locale, 'approveDetailRule');
  $('dt-time').textContent = t(locale, 'approveDetailTime');
  $('dt-reqid').textContent = t(locale, 'approveDetailRequestId');
}

function promptForCategory(category: ApprovalRequest['category']): string {
  switch (category) {
    case 'payment_form':
      return t(currentLocale, 'approvePromptCard');
    case 'destructive_action':
      return t(currentLocale, 'approvePromptDelete');
    case 'payment_url':
    case 'payment_action':
    default:
      return t(currentLocale, 'approvePromptPay');
  }
}

function channelDisplayName(channel?: ApprovalChannel): string {
  if (channel === 'telegram') return t(currentLocale, 'approveChannelTelegram');
  if (channel === 'webauthn') return t(currentLocale, 'approveChannelTouchId');
  return t(currentLocale, 'approveChannelFallback');
}

function setStatusLine(
  kind: 'pending' | 'approved' | 'denied' | 'expired' | 'framed',
  text: string,
  channel?: ApprovalChannel
): void {
  const el = $('status-badge');
  el.dataset.status = kind;
  if (channel) el.dataset.channel = channel;
  else delete el.dataset.channel;

  if (kind === 'pending') {
    el.hidden = true;
    el.textContent = '';
    return;
  }

  el.hidden = false;
  el.className = `approve-status-inline status-${kind === 'framed' ? 'denied' : kind}`;
  el.textContent = '';
  const dot = document.createElement('span');
  dot.className = `status-dot ${kind === 'approved' ? 'dot-ok' : 'dot-danger'}`;
  dot.setAttribute('aria-hidden', 'true');
  const label = document.createElement('span');
  label.textContent = text;
  el.append(dot, label);
}

function setFeedback(text: string, tone: 'info' | 'success' | 'error' = 'info'): void {
  const el = $('feedback-box');
  el.textContent = text;
  el.className = `feedback-box tone-${tone}`;
  el.hidden = !text;
}

function formatUtcTimestamp(ts: number): string {
  const d = new Date(ts);
  const iso = d.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

function setTelegramLineVisible(telegramActive: boolean): void {
  $('telegram-meta-foot').hidden = !telegramActive;
  $('channel-line-text').textContent = t(currentLocale, 'approveTelegramLine');
}

function renderRequest(req: ApprovalRequest): void {
  currentRequest = req;
  $('payload-host').textContent = req.host || t(currentLocale, 'approveUnknownSite');
  $('payload-category').textContent = req.category;
  $('payload-action').textContent = req.actionText;
  $('payload-url').textContent = sanitizeUrl(req.sanitizedUrl);
  $('payload-rule').textContent = req.ruleId;
  $('payload-time').textContent = formatUtcTimestamp(req.createdAt);
  $('payload-reqid').textContent = req.requestId.slice(0, 16);

  const amountRow = $('amount-row');
  const heroAction = $('hero-action');
  if (req.amount) {
    amountRow.hidden = false;
    heroAction.hidden = true;
    $('payload-amount').textContent = req.amount;
  } else {
    amountRow.hidden = true;
    heroAction.hidden = false;
    heroAction.textContent = req.actionText || t(currentLocale, 'approveSensitiveAction');
  }

  const promptEl = $('prompt-title');
  const approveBtn = $('btn-approve') as HTMLButtonElement;
  const denyBtn = $('btn-deny') as HTMLButtonElement;
  const proceedWrap = $('proceed-wrap');

  if (req.status === 'pending') {
    promptEl.textContent = promptForCategory(req.category);
    setStatusLine('pending', '');
    approveBtn.disabled = false;
    denyBtn.disabled = false;
    proceedWrap.hidden = true;
    updateApproveButtonLabel();
  } else if (req.status === 'approved') {
    promptEl.textContent = t(currentLocale, 'approvePromptApproved');
    setStatusLine(
      'approved',
      t(currentLocale, 'approveStatusApprovedVia', {
        channel: channelDisplayName(req.decidedChannel),
      }),
      req.decidedChannel
    );
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    if (req.source === 'dnr' && req.sanitizedUrl.startsWith('http')) {
      proceedWrap.hidden = false;
      ($('btn-proceed') as HTMLButtonElement).disabled = false;
    }
    setFeedback(t(currentLocale, 'approveFeedbackApproved', { host: req.host }), 'success');
  } else if (req.status === 'denied') {
    promptEl.textContent = t(currentLocale, 'approvePromptDenied');
    setStatusLine('denied', t(currentLocale, 'approveStatusBlockedByOwner'));
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    proceedWrap.hidden = true;
    setFeedback(t(currentLocale, 'approveFeedbackDenied'), 'error');
  } else {
    promptEl.textContent = t(currentLocale, 'approvePromptExpired');
    setStatusLine('expired', t(currentLocale, 'approveStatusExpired'));
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    proceedWrap.hidden = true;
    setFeedback(t(currentLocale, 'approveFeedbackExpired'), 'error');
  }

  updateCountdown();
}

function updateApproveButtonLabel(): void {
  const btn = $('btn-approve') as HTMLButtonElement;
  const useExternalQr = ($('toggle-external-qr') as HTMLInputElement).checked;
  const qrWrap = $('qr-toggle-wrap');
  const qrLabel = $('qr-toggle-label');

  btn.dataset.enrolled = String(Boolean(currentCredential));
  qrWrap.dataset.active = String(useExternalQr);
  qrLabel.textContent = useExternalQr
    ? t(currentLocale, 'approveQrActive')
    : t(currentLocale, 'approveQrSwitch');

  if (!currentCredential) {
    btn.textContent = useExternalQr
      ? t(currentLocale, 'approveBtnSetupPhoneQr')
      : t(currentLocale, 'approveBtnSetupTouchId');
  } else {
    btn.textContent = useExternalQr
      ? t(currentLocale, 'approveBtnPhoneQr')
      : t(currentLocale, 'approveBtnTouchId');
  }
}

function updateCountdown(): void {
  const el = $('countdown-value');
  if (!currentRequest) {
    el.textContent = '';
    return;
  }
  if (currentRequest.status !== 'pending') {
    if (currentRequest.status === 'approved') el.textContent = t(currentLocale, 'approveTimerAllowed');
    else if (currentRequest.status === 'denied') el.textContent = t(currentLocale, 'approveTimerBlocked');
    else el.textContent = t(currentLocale, 'approveTimerExpired');
    return;
  }
  const remainingSec = Math.max(0, Math.ceil((currentRequest.expiresAt - Date.now()) / 1000));
  el.textContent = formatRemainingTime(remainingSec, currentLocale);
  if (remainingSec === 0) {
    currentRequest.status = 'expired';
    renderRequest(currentRequest);
  }
}

async function enrollPasskey(useExternalQr: boolean): Promise<WebAuthnCredentialRecord> {
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  const authenticatorSelection: AuthenticatorSelectionCriteria = useExternalQr
    ? { userVerification: 'required', residentKey: 'preferred' }
    : {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      };

  // Omit rp.id so Chrome cleanly scopes the RP ID to chrome-extension://<extId>
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Agent2FA' },
      user: {
        id: userId,
        name: 'owner@agent2fa.local',
        displayName: 'Agent2FA Owner',
      },
      challenge,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection,
      timeout: 60_000,
      attestation: 'none',
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error(t(currentLocale, 'approveFeedbackSetupCancelled'));
  }

  const response = cred.response as AuthenticatorAttestationResponse;
  const spki = response.getPublicKey();
  if (!spki) {
    throw new Error(t(currentLocale, 'approveFeedbackNoSpki'));
  }

  const record: WebAuthnCredentialRecord = {
    credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
    publicKeySpki: bytesToBase64Url(new Uint8Array(spki)),
    algorithm: response.getPublicKeyAlgorithm(),
    authenticatorAttachment: useExternalQr ? 'any' : 'platform',
    enrolledAt: Date.now(),
    signCount: 0,
    label: useExternalQr ? 'Phone Passkey' : 'Touch ID',
  };

  await chrome.runtime.sendMessage({
    type: 'SAVE_WEBAUTHN_CREDENTIAL',
    credential: record,
  });

  currentCredential = record;
  updateApproveButtonLabel();
  return record;
}

async function verifyAndApprove(): Promise<void> {
  if (!currentRequest || currentRequest.status !== 'pending') return;
  const useExternalQr = ($('toggle-external-qr') as HTMLInputElement).checked;

  try {
    if (!currentCredential) {
      setFeedback(t(currentLocale, 'approveFeedbackEnrolling'), 'info');
      await enrollPasskey(useExternalQr);
      setFeedback(t(currentLocale, 'approveFeedbackEnrolled'), 'success');
      return;
    }

    setFeedback(t(currentLocale, 'approveFeedbackVerifying'), 'info');
    const ticketRes = (await chrome.runtime.sendMessage({
      type: 'ISSUE_WEBAUTHN_CHALLENGE',
      requestId: currentRequest.requestId,
    })) as { ok: boolean; challenge?: string; error?: string };

    if (!ticketRes.ok || !ticketRes.challenge) {
      throw new Error(ticketRes.error || t(currentLocale, 'approveFeedbackChallengeError'));
    }

    const challengeBytes = base64UrlToBytes(ticketRes.challenge);
    const credIdBytes = base64UrlToBytes(currentCredential.credentialId);

    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: new Uint8Array(challengeBytes),
        allowCredentials: [
          {
            type: 'public-key',
            id: new Uint8Array(credIdBytes),
          },
        ],
        userVerification: 'required',
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      throw new Error(t(currentLocale, 'approveFeedbackCancelled'));
    }

    const authResp = assertion.response as AuthenticatorAssertionResponse;
    const verifyRes = (await chrome.runtime.sendMessage({
      type: 'VERIFY_WEBAUTHN_AND_APPROVE',
      requestId: currentRequest.requestId,
      assertion: {
        credentialId: bytesToBase64Url(new Uint8Array(assertion.rawId)),
        clientDataJSON: bytesToBase64Url(new Uint8Array(authResp.clientDataJSON)),
        authenticatorData: bytesToBase64Url(new Uint8Array(authResp.authenticatorData)),
        signature: bytesToBase64Url(new Uint8Array(authResp.signature)),
      },
    })) as { ok: boolean; request?: ApprovalRequest; error?: string };

    if (!verifyRes.ok || !verifyRes.request) {
      throw new Error(verifyRes.error || t(currentLocale, 'approveFeedbackVerifyError'));
    }

    renderRequest(verifyRes.request);
  } catch (err) {
    setFeedback(
      err instanceof Error ? err.message : t(currentLocale, 'approveFeedbackVerifyError'),
      'error'
    );
  }
}

async function denyCurrentRequest(): Promise<void> {
  if (!currentRequest || currentRequest.status !== 'pending') return;
  const res = (await chrome.runtime.sendMessage({
    type: 'DENY_REQUEST',
    requestId: currentRequest.requestId,
  })) as { ok: boolean; request?: ApprovalRequest; error?: string };
  if (res.ok && res.request) {
    renderRequest(res.request);
  } else {
    setFeedback(res.error || t(currentLocale, 'approveFeedbackDenyError'), 'error');
  }
}

async function proceedApprovedDnr(): Promise<void> {
  if (!currentRequest || currentRequest.status !== 'approved' || currentRequest.source !== 'dnr') return;
  const proceedBtn = $('btn-proceed') as HTMLButtonElement;
  proceedBtn.disabled = true;
  try {
    const res = (await chrome.runtime.sendMessage({
      type: 'PROCEED_APPROVED_DNR',
      requestId: currentRequest.requestId,
    })) as { ok: boolean; error?: string };
    if (!res?.ok) {
      proceedBtn.disabled = false;
      setFeedback(res?.error || t(currentLocale, 'approveFeedbackProceedError'), 'error');
    }
  } catch (err) {
    proceedBtn.disabled = false;
    setFeedback(
      err instanceof Error ? err.message : t(currentLocale, 'approveFeedbackProceedError'),
      'error'
    );
  }
}

async function init(): Promise<void> {
  applyStaticLabels(currentLocale);

  // N5: Frame-bust clickjacking protection — approve.html MUST NEVER operate inside an iframe.
  if (isFramed) {
    $('prompt-title').textContent = t(currentLocale, 'approvePromptFramed');
    $('countdown-value').textContent = t(currentLocale, 'approveTimerBlocked');
    setStatusLine('framed', t(currentLocale, 'approveStatusFramingBlocked'));
    setFeedback(t(currentLocale, 'approveFeedbackFramed'), 'error');
    ($('btn-approve') as HTMLButtonElement).disabled = true;
    ($('btn-deny') as HTMLButtonElement).disabled = true;
    return;
  }

  if (isPreviewDemo) {
    currentCredential = {
      credentialId: 'demo',
      publicKeySpki: 'demo',
      algorithm: -7,
      authenticatorAttachment: 'platform',
      enrolledAt: Date.now() - 86_400_000,
      signCount: 4,
      label: 'Touch ID',
    };
    setTelegramLineVisible(true);
    renderRequest({
      requestId: '9f4a7c2e18b50d63a1f09e8c7b4d2a11',
      tabId: 12,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_live_a1b2c3d4e5f6',
      sanitizedUrl: sanitizeUrl('https://checkout.stripe.com/c/pay/cs_live_a1b2c3d4e5f6'),
      category: 'payment_action',
      ruleId: 'pay.action.en_keyword',
      actionText: 'Pay $1,999.00',
      amount: '$1,999.00',
      reason: 'Blocked payment action',
      source: 'dom',
      actionHash: 'e3b0c44298fc1c149afbf4c8996fb924',
      createdAt: Date.now() - 4000,
      expiresAt: Date.now() + 116_000,
      status: 'pending',
    });
    return;
  }

  const stateRes = (await chrome.runtime.sendMessage({ type: 'GET_STATE' })) as {
    settings: RedactedExtensionSettings;
    webauthn: WebAuthnCredentialRecord | null;
  };
  currentSettings = stateRes.settings;
  currentCredential = stateRes.webauthn;
  currentLocale = resolveLocale(currentSettings.language);
  applyStaticLabels(currentLocale);

  const tgActive = Boolean(
    currentSettings.telegram.enabled &&
      currentSettings.telegram.hasBotToken &&
      currentSettings.telegram.chatId
  );
  setTelegramLineVisible(tgActive);

  const reqRes = (await chrome.runtime.sendMessage({
    type: 'GET_REQUEST',
    requestId: reqParam,
    blockedUrl: blockedUrlParam,
  })) as { request: ApprovalRequest | null };

  if (!reqRes.request) {
    $('prompt-title').textContent = t(currentLocale, 'approvePromptEmpty');
    $('payload-host').textContent = t(currentLocale, 'approveCloseTabHint');
    $('countdown-value').textContent = '';
    setStatusLine('expired', t(currentLocale, 'approveStatusNoRequest'));
    ($('btn-approve') as HTMLButtonElement).disabled = true;
    ($('btn-deny') as HTMLButtonElement).disabled = true;
    return;
  }

  renderRequest(reqRes.request);

  if (keepalivePort) {
    keepalivePort.postMessage({ type: 'WATCH_REQUEST', requestId: reqRes.request.requestId });
    keepalivePort.onMessage.addListener((msg: { type?: string; request?: ApprovalRequest }) => {
      if (msg?.type === 'REQUEST_UPDATED' && msg.request && msg.request.requestId === currentRequest?.requestId) {
        renderRequest(msg.request);
      }
    });
  }

  countdownTimer = setInterval(updateCountdown, 500);
  window.addEventListener('beforeunload', () => {
    if (countdownTimer) clearInterval(countdownTimer);
  });
}

$('btn-approve').addEventListener('click', () => {
  void verifyAndApprove();
});
$('btn-deny').addEventListener('click', () => {
  void denyCurrentRequest();
});
$('btn-proceed').addEventListener('click', () => {
  void proceedApprovedDnr();
});
$('toggle-external-qr').addEventListener('change', () => {
  updateApproveButtonLabel();
});

void init();
