import {
  DEFAULT_RULES,
  GuardEngine,
  computeActionHash,
  extractHost,
  normalizeHttpUrl,
  normalizePathname,
  sanitizeUrl,
} from '@agent2fa/rules';
import {
  ChromeLocalStorageAdapter,
  mergeSettings,
} from '../shared/storage.js';
import { resolveLocale, t } from '../shared/i18n.js';
import type {
  ApprovalRequest,
  AutomationSignal,
  ExtensionSettings,
  RedactedExtensionSettings,
  RuntimeMessage,
  WebAuthnChallengeTicket,
} from '../shared/types.js';
import {
  base64UrlToBytes,
  buildBoundChallenge,
  bytesToBase64Url,
  resolveExpectedRpId,
  verifyWebAuthnAssertion,
} from '../shared/webauthn.js';
import { ApprovalManager, PENDING_REQUEST_TTL_MS } from './approval.js';
import { syncDnrSessionRules, type ScopedDnrAllow } from './dnr.js';
import {
  answerTelegramCallback,
  dispatchWebhookAlert,
  pollTelegramCallbacks,
  sendTelegramApprovalPrompt,
  sendTelegramTestPing,
} from './telegram.js';

const SWEEP_ALARM = 'agent2fa-sweep';
const RELOCK_ALARM_PREFIX = 'agent2fa-relock::';
const ALL_SITES_SCRIPT_ID = 'agent2fa-all-sites';

const storageAdapter = new ChromeLocalStorageAdapter();
const approvalManager = new ApprovalManager(storageAdapter);

interface BriefDnrUnlock {
  id: string;
  host: string;
  pathname?: string;
  tabId: number;
  mainFrameOnly: boolean;
  expiresAt: number;
}

// Ephemeral in-memory state (always fails closed if SW restarts)
const challengeTickets = new Map<string, WebAuthnChallengeTicket>();
const keepalivePorts = new Map<chrome.runtime.Port, string | null>();
const automationSignals = new Map<number, AutomationSignal>();
const briefDnrUnlocks = new Map<string, BriefDnrUnlock>();
const approvalTabByRequestId = new Map<string, number>();
const inFlightApprovalTabOpens = new Map<string, Promise<void>>();

let telegramPollRunning = false;
let telegramPollAbort: AbortController | null = null;

/**
 * Restricts chrome.storage.local to TRUSTED_CONTEXTS (extension pages & Service Worker only)
 * so content scripts cannot read Bot Tokens or internal approval state (N1).
 */
async function enforceTrustedStorageAccess(): Promise<void> {
  try {
    const storageLocal = chrome.storage.local as unknown as {
      setAccessLevel?: (opts: { accessLevel: string }) => Promise<void>;
    };
    if (typeof storageLocal.setAccessLevel === 'function') {
      await storageLocal.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    }
  } catch {
    // Ignore on browsers that do not support setAccessLevel on storage.local
  }
}

/**
 * Strictly verifies that a runtime message originated from one of this extension's own trusted
 * extension pages (popup.html, options.html, approve.html), NEVER from a content script (N1).
 */
export function isTrustedExtensionSender(
  sender: chrome.runtime.MessageSender,
  extensionId: string = chrome.runtime.id
): boolean {
  if (sender.id !== extensionId) return false;
  const expectedPrefix = `chrome-extension://${extensionId}/`;
  const expectedOrigin = `chrome-extension://${extensionId}`;
  if (typeof sender.url !== 'string' || !sender.url.startsWith(expectedPrefix)) {
    return false;
  }
  if (sender.origin && sender.origin !== expectedOrigin) {
    return false;
  }
  return true;
}

function redactSettingsForUi(settings: ExtensionSettings): RedactedExtensionSettings {
  return {
    agentMode: settings.agentMode,
    autoActivateOnAutomation: settings.autoActivateOnAutomation,
    language: settings.language,
    policy: settings.policy,
    webhook: settings.webhook,
    telegram: {
      enabled: settings.telegram.enabled,
      hasBotToken: Boolean(settings.telegram.botToken),
      chatId: settings.telegram.chatId,
      authorizedUserId: settings.telegram.authorizedUserId || '',
      apiBase: settings.telegram.apiBase,
      lastUpdateId: settings.telegram.lastUpdateId,
    },
  };
}

async function broadcastGuardConfigToTabs(settings: ExtensionSettings): Promise<void> {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (typeof tab.id !== 'number' || !tab.url || tab.url.startsWith('chrome-extension://')) {
        continue;
      }
      chrome.tabs
        .sendMessage(tab.id, {
          type: 'GUARD_CONFIG_UPDATED',
          agentMode: settings.agentMode,
          language: settings.language,
          policy: settings.policy,
        })
        .catch(() => {
          // Tab may not have content script injected
        });
    }
  } catch {
    // Ignore tab query errors
  }
}

async function syncAllProtectionLayers(): Promise<void> {
  const state = await approvalManager.getState();
  // B1: ONLY DNR-source grants (main_frame redirects) receive a scoped DNR allow rule prior to consumption.
  // Unconsumed DOM/form grants NEVER open the DNR network layer!
  const activeDnrGrants = await approvalManager.listActiveDnrGrants();
  const now = Date.now();
  const scopedAllows: ScopedDnrAllow[] = [];

  for (const grant of activeDnrGrants) {
    scopedAllows.push({
      host: grant.host,
      pathname: grant.pathname,
      tabId: grant.tabId,
      mainFrameOnly: true,
    });
  }

  for (const [key, unlock] of briefDnrUnlocks.entries()) {
    if (unlock.expiresAt > now) {
      scopedAllows.push({
        host: unlock.host,
        pathname: unlock.pathname,
        tabId: unlock.tabId,
        mainFrameOnly: unlock.mainFrameOnly,
      });
    } else {
      briefDnrUnlocks.delete(key);
    }
  }

  await syncDnrSessionRules({
    agentMode: state.settings.agentMode,
    extensionId: chrome.runtime.id,
    policy: state.settings.policy,
    scopedAllows,
    rulePack: DEFAULT_RULES,
  });

  await updateActionBadge(
    state.settings.agentMode,
    Object.values(state.pendingRequests).some((r) => r.status === 'pending')
  );
}

async function updateActionBadge(agentMode: boolean, hasPending: boolean): Promise<void> {
  try {
    if (hasPending) {
      await chrome.action.setBadgeText({ text: '2FA' });
      await chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
    } else if (agentMode) {
      await chrome.action.setBadgeText({ text: 'ON' });
      await chrome.action.setBadgeBackgroundColor({ color: '#0f766e' });
    } else {
      await chrome.action.setBadgeText({ text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
    }
  } catch {
    // Ignore badge errors in headless/startup contexts
  }
}

async function syncAllSitesContentScript(): Promise<boolean> {
  try {
    const hasAllUrls = await chrome.permissions.contains({ origins: ['<all_urls>'] });
    const registered = await chrome.scripting.getRegisteredContentScripts({
      ids: [ALL_SITES_SCRIPT_ID],
    });
    if (hasAllUrls && registered.length === 0) {
      await chrome.scripting.registerContentScripts([
        {
          id: ALL_SITES_SCRIPT_ID,
          matches: ['<all_urls>'],
          js: ['content.js'],
          runAt: 'document_start',
          allFrames: true,
          world: 'ISOLATED',
        },
      ]);
    } else if (!hasAllUrls && registered.length > 0) {
      await chrome.scripting.unregisterContentScripts({ ids: [ALL_SITES_SCRIPT_ID] });
    }
    return hasAllUrls;
  } catch {
    return false;
  }
}

function broadcastRequestUpdate(request: ApprovalRequest): void {
  for (const [port, watchedId] of keepalivePorts.entries()) {
    if (!watchedId || watchedId === request.requestId) {
      try {
        port.postMessage({ type: 'REQUEST_UPDATED', request });
      } catch {
        keepalivePorts.delete(port);
      }
    }
  }
}

async function focusOrCreateApprovalTab(request: ApprovalRequest): Promise<void> {
  const url = chrome.runtime.getURL(`approve.html?req=${encodeURIComponent(request.requestId)}`);
  try {
    // 1. Check tracked tab ID first
    const trackedTabId = approvalTabByRequestId.get(request.requestId);
    if (typeof trackedTabId === 'number') {
      try {
        const tab = await chrome.tabs.get(trackedTabId);
        if (tab.id !== undefined) {
          await chrome.tabs.update(tab.id, { active: true });
          if (typeof tab.windowId === 'number') {
            await chrome.windows.update(tab.windowId, { focused: true }).catch(() => undefined);
          }
          return;
        }
      } catch {
        approvalTabByRequestId.delete(request.requestId);
      }
    }

    // 2. Fallback scan across tabs (survives MV3 Service Worker restarts)
    const approvePrefix = chrome.runtime.getURL('approve.html');
    const tabs = await chrome.tabs.query({});
    const existing = tabs.find((t) => {
      if (typeof t.id !== 'number' || typeof t.url !== 'string' || !t.url.startsWith(approvePrefix)) {
        return false;
      }
      try {
        return new URL(t.url).searchParams.get('req') === request.requestId;
      } catch {
        return false;
      }
    });
    if (existing && typeof existing.id === 'number') {
      approvalTabByRequestId.set(request.requestId, existing.id);
      await chrome.tabs.update(existing.id, { active: true });
      if (typeof existing.windowId === 'number') {
        await chrome.windows.update(existing.windowId, { focused: true }).catch(() => undefined);
      }
      return;
    }

    // 3. Create a single approval tab and track its ID
    const created = await chrome.tabs.create({ url, active: true });
    if (typeof created.id === 'number') {
      approvalTabByRequestId.set(request.requestId, created.id);
    }
  } catch {
    // Ignore tab open errors in restricted contexts
  }
}

async function openApprovalPage(request: ApprovalRequest): Promise<void> {
  const inFlight = inFlightApprovalTabOpens.get(request.requestId);
  if (inFlight) {
    await inFlight;
    return;
  }
  const op = focusOrCreateApprovalTab(request).finally(() => {
    inFlightApprovalTabOpens.delete(request.requestId);
  });
  inFlightApprovalTabOpens.set(request.requestId, op);
  await op;
}

async function ensureTelegramPolling(): Promise<void> {
  if (telegramPollRunning) return;
  const state = await approvalManager.getState();
  if (!state.settings.telegram.enabled || !state.settings.telegram.botToken || !state.settings.telegram.chatId) {
    return;
  }
  const hasPending = await approvalManager.hasPendingRequests();
  if (!hasPending) return;

  telegramPollRunning = true;
  telegramPollAbort = new AbortController();

  try {
    while (telegramPollRunning) {
      const stillPending = await approvalManager.hasPendingRequests();
      if (!stillPending) break;

      const curState = await approvalManager.getState();
      const tg = curState.settings.telegram;
      if (!tg.enabled || !tg.botToken || !tg.chatId) break;

      const res = await pollTelegramCallbacks(tg, tg.lastUpdateId, 2, telegramPollAbort.signal);
      if (res.nextOffset > tg.lastUpdateId) {
        await approvalManager.updateState((s) => {
          s.settings.telegram.lastUpdateId = Math.max(s.settings.telegram.lastUpdateId, res.nextOffset);
        });
      }

      const locale = resolveLocale(curState.settings.language);
      for (const evt of res.events) {
        if (evt.action === 'approve') {
          const approved = await approvalManager.approveRequest(evt.requestId, 'telegram');
          if (approved.ok) {
            await answerTelegramCallback(tg, evt.callbackQueryId, t(locale, 'tgAckApproved'));
            await syncAllProtectionLayers();
            await scheduleRelockAlarm(approved.grant.grantId, approved.grant.expiresAt);
            broadcastRequestUpdate(approved.request);
            if (curState.settings.webhook.enabled) {
              void dispatchWebhookAlert(curState.settings.webhook, approved.request, 'approved');
            }
          } else {
            await answerTelegramCallback(tg, evt.callbackQueryId, `⚠️ ${approved.error}`);
          }
        } else {
          const denied = await approvalManager.denyRequest(evt.requestId, 'telegram');
          if (denied.ok) {
            await answerTelegramCallback(tg, evt.callbackQueryId, t(locale, 'tgAckBlocked'));
            await syncAllProtectionLayers();
            broadcastRequestUpdate(denied.request);
            if (curState.settings.webhook.enabled) {
              void dispatchWebhookAlert(curState.settings.webhook, denied.request, 'denied');
            }
          } else {
            await answerTelegramCallback(tg, evt.callbackQueryId, `⚠️ ${denied.error}`);
          }
        }
      }

      if (!res.ok) {
        await new Promise((r) => setTimeout(r, 1000));
      } else if (res.events.length === 0) {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
  } finally {
    telegramPollRunning = false;
    telegramPollAbort = null;
  }
}

async function scheduleRelockAlarm(grantId: string, whenMs: number): Promise<void> {
  try {
    await chrome.alarms.create(`${RELOCK_ALARM_PREFIX}${grantId}`, {
      when: Math.max(Date.now() + 1000, whenMs + 250),
    });
  } catch {
    // Ignore alarm errors
  }
}

async function notifyOutOfBandChannels(request: ApprovalRequest): Promise<void> {
  const state = await approvalManager.getState();
  const locale = resolveLocale(state.settings.language);
  if (state.settings.telegram.enabled && state.settings.telegram.botToken && state.settings.telegram.chatId) {
    void sendTelegramApprovalPrompt(state.settings.telegram, request, locale).then(() => {
      void ensureTelegramPolling();
    });
  }
  if (state.settings.webhook.enabled && state.settings.webhook.url) {
    void dispatchWebhookAlert(state.settings.webhook, request, 'blocked');
  }
}

async function createOrReuseDnrRequest(blockedUrl: string, tabId: number | null): Promise<ApprovalRequest> {
  const state = await approvalManager.getState();
  const engine = new GuardEngine(state.settings.policy, DEFAULT_RULES);
  const decision = engine.checkUrl(blockedUrl);
  const sanitized = decision.sanitizedUrl || sanitizeUrl(blockedUrl);
  const host = decision.host || extractHost(blockedUrl);
  let pathname = decision.pathname || normalizePathname('/');
  let targetOrigin: string | undefined;

  try {
    const parsed = normalizeHttpUrl(blockedUrl);
    pathname = parsed.pathname;
    targetOrigin = `${parsed.scheme}://${parsed.host}${parsed.port ? `:${parsed.port}` : ''}`;
  } catch {
    targetOrigin = host ? `https://${host}` : undefined;
  }

  const actionText = `Navigate to ${host}${pathname}`;
  const actionHash = await computeActionHash({
    host,
    category: decision.category ?? 'payment_url',
    pathname,
    actionText,
  });

  const { request: req, reused } = await approvalManager.createOrReusePendingRequest({
    tabId,
    host,
    pathname,
    targetOrigin,
    sanitizedUrl: sanitized,
    category: decision.category ?? 'payment_url',
    ruleId: decision.ruleId || 'pay.url.dnr_redirect',
    actionText,
    reason: decision.reason || 'Blocked payment/checkout navigation by DNR network rule',
    source: 'dnr',
    actionHash,
  });
  if (!reused) {
    await syncAllProtectionLayers();
    await notifyOutOfBandChannels(req);
  }
  return req;
}

function buildApprovedDnrTargetUrl(
  grant: { host: string; pathname: string; targetOrigin?: string },
  fallbackSanitizedUrl?: string
): string | null {
  const expectedHost = extractHost(grant.host);
  if (!expectedHost) return null;

  let origin = grant.targetOrigin;
  if (!origin && fallbackSanitizedUrl) {
    try {
      const u = new URL(fallbackSanitizedUrl);
      if ((u.protocol === 'https:' || u.protocol === 'http:') && u.hostname.toLowerCase() === expectedHost) {
        origin = u.origin;
      }
    } catch {
      // ignore
    }
  }
  if (!origin) {
    origin = `https://${expectedHost}`;
  }

  try {
    const normalizedPath = normalizePathname(grant.pathname || '/');
    const candidate = new URL(`${origin}${normalizedPath}`);
    if (candidate.protocol !== 'https:' && candidate.protocol !== 'http:') {
      return null;
    }
    if (candidate.hostname.toLowerCase().replace(/\.+$/, '') !== expectedHost) {
      return null;
    }
    return candidate.toString();
  } catch {
    return null;
  }
}

const CONTENT_SCRIPT_ALLOWED_MESSAGES = new Set<RuntimeMessage['type']>([
  'GET_GUARD_CONFIG',
  'AUTOMATION_DETECTED',
  'CHECK_OR_REQUEST_APPROVAL',
]);

async function handleMessage(
  msg: RuntimeMessage,
  sender: chrome.runtime.MessageSender
): Promise<unknown> {
  // N1: Enforce strict sender isolation. Content scripts may ONLY invoke non-privileged guard messages.
  if (!CONTENT_SCRIPT_ALLOWED_MESSAGES.has(msg.type) && !isTrustedExtensionSender(sender)) {
    return { ok: false, error: 'Unauthorized sender: privileged message rejected (fail-closed)' };
  }

  switch (msg.type) {
    case 'GET_GUARD_CONFIG': {
      const state = await approvalManager.getState();
      return {
        agentMode: state.settings.agentMode,
        language: state.settings.language,
        policy: state.settings.policy,
      };
    }

    case 'GET_STATE': {
      const state = await approvalManager.getState();
      const hasAllSites = await chrome.permissions.contains({ origins: ['<all_urls>'] });
      const activeSignals = Array.from(automationSignals.values()).filter(
        (s) => Date.now() - s.detectedAt < 10 * 60_000
      );
      return {
        settings: redactSettingsForUi(state.settings),
        webauthn: state.webauthn,
        pendingRequests: Object.values(state.pendingRequests).filter((r) => r.status === 'pending'),
        auditLog: state.auditLog,
        hasAllSites,
        automationSignals: activeSignals,
        protectedHostsCount:
          DEFAULT_RULES.paymentUrl.exactGatewayHosts.length + DEFAULT_RULES.paymentUrl.hostRouteRules.length,
      };
    }

    case 'SET_AGENT_MODE': {
      const updated = await approvalManager.updateState((s) => {
        s.settings.agentMode = Boolean(msg.enabled);
      });
      await syncAllProtectionLayers();
      await broadcastGuardConfigToTabs(updated.settings);
      return { ok: true, agentMode: updated.settings.agentMode };
    }

    case 'UPDATE_SETTINGS': {
      const updated = await approvalManager.updateState((s) => {
        const patch = { ...msg.settings };
        if (patch.telegram) {
          // Preserve existing botToken when UI submits blank input unless explicitly cleared
          const incomingToken = patch.telegram.botToken;
          patch.telegram = {
            ...patch.telegram,
            botToken: msg.clearBotToken
              ? ''
              : incomingToken && incomingToken.trim()
                ? incomingToken.trim()
                : s.settings.telegram.botToken,
          };
        }
        s.settings = mergeSettings(s.settings, patch);
      });
      await syncAllProtectionLayers();
      await broadcastGuardConfigToTabs(updated.settings);
      return { ok: true, settings: redactSettingsForUi(updated.settings) };
    }

    case 'SAVE_WEBAUTHN_CREDENTIAL': {
      await approvalManager.updateState((s) => {
        s.webauthn = msg.credential;
      });
      return { ok: true };
    }

    case 'CLEAR_AUDIT_LOG': {
      await approvalManager.updateState((s) => {
        s.auditLog = [];
      });
      return { ok: true };
    }

    case 'AUTOMATION_DETECTED': {
      const tabId = sender.tab?.id ?? -1;
      automationSignals.set(tabId, {
        tabId,
        host: msg.host,
        webdriver: msg.webdriver,
        markers: msg.markers,
        detectedAt: Date.now(),
      });
      const state = await approvalManager.getState();
      if (state.settings.autoActivateOnAutomation && !state.settings.agentMode) {
        const updated = await approvalManager.updateState((s) => {
          s.settings.agentMode = true;
        });
        await syncAllProtectionLayers();
        await broadcastGuardConfigToTabs(updated.settings);
      }
      return { ok: true, agentMode: true };
    }

    case 'CHECK_OR_REQUEST_APPROVAL': {
      const state = await approvalManager.getState();
      if (!state.settings.agentMode) {
        return { decision: 'allowed_agent_mode_off' };
      }

      const { payload } = msg;
      const tabId = sender.tab?.id ?? null;

      // 1. Check if there is an active unconsumed single-use grant for exact (host, actionHash)
      const consumed = await approvalManager.consumeGrant({
        host: payload.host,
        actionHash: payload.actionHash,
        category: payload.category,
        ruleId: payload.ruleId,
        actionText: payload.actionText,
        sanitizedUrl: payload.sanitizedUrl,
      });

      if (consumed.allowed && consumed.grant) {
        // B1: Open network layer ONLY at consumption time, strictly bound to tabId + target pathname + main_frame
        // (for form/link navigations) and revoked immediately on tab navigation commit or 1500ms timeout.
        if (typeof tabId === 'number' && tabId >= 0) {
          const unlockId = consumed.grant.grantId;
          briefDnrUnlocks.set(unlockId, {
            id: unlockId,
            host: consumed.grant.host,
            pathname: payload.targetPathname ? normalizePathname(payload.targetPathname) : undefined,
            tabId,
            mainFrameOnly: Boolean(payload.isFormOrLinkNavigation),
            expiresAt: Date.now() + 1500,
          });
          await syncAllProtectionLayers();
          setTimeout(() => {
            if (briefDnrUnlocks.delete(unlockId)) {
              void syncAllProtectionLayers();
            }
          }, 1600);
        }
        return {
          decision: 'approved_once',
          grantId: consumed.grant.grantId,
        };
      }

      // 2. Otherwise fail-closed: create or reuse pending approval request (N2 dedup) & focus single approve tab
      const { request: req, reused } = await approvalManager.createOrReusePendingRequest({
        tabId,
        host: payload.host,
        pathname: payload.pathname,
        sanitizedUrl: payload.sanitizedUrl,
        category: payload.category,
        ruleId: payload.ruleId,
        actionText: payload.actionText,
        amount: payload.amount,
        reason: payload.reason,
        source: payload.source,
        actionHash: payload.actionHash,
      });

      if (!reused) {
        await syncAllProtectionLayers();
        await notifyOutOfBandChannels(req);
      }
      await openApprovalPage(req);

      return {
        decision: 'blocked',
        replayed: consumed.reason === 'replayed',
        reused,
      };
    }

    case 'CONSUME_GRANT': {
      const res = await approvalManager.consumeGrant({
        host: msg.host,
        actionHash: msg.actionHash,
      });
      await syncAllProtectionLayers();
      return res;
    }

    case 'GET_REQUEST': {
      if (msg.requestId) {
        const req = await approvalManager.getRequest(msg.requestId);
        return { request: req };
      }
      if (msg.blockedUrl) {
        const req = await createOrReuseDnrRequest(msg.blockedUrl, sender.tab?.id ?? null);
        return { request: req };
      }
      const latest = await approvalManager.getLatestPendingRequest();
      return { request: latest };
    }

    case 'ISSUE_WEBAUTHN_CHALLENGE': {
      const req = await approvalManager.getRequest(msg.requestId);
      if (!req || req.status !== 'pending') {
        return { ok: false, error: 'Request is no longer pending' };
      }
      const nonce = new Uint8Array(32);
      globalThis.crypto.getRandomValues(nonce);
      const issuedAt = Date.now();
      const challengeBytes = await buildBoundChallenge({
        nonce,
        requestId: req.requestId,
        host: req.host,
        actionHash: req.actionHash,
        timestamp: issuedAt,
      });
      // N3: ALWAYS derive expectedOrigin server-side from chrome.runtime.id (never trust client-supplied origin).
      const expectedOrigin = `chrome-extension://${chrome.runtime.id}`;
      const ticket: WebAuthnChallengeTicket = {
        requestId: req.requestId,
        challenge: bytesToBase64Url(challengeBytes),
        expectedOrigin,
        expectedRpId: resolveExpectedRpId(expectedOrigin),
        issuedAt,
      };
      challengeTickets.set(req.requestId, ticket);
      return { ok: true, challenge: ticket.challenge };
    }

    case 'VERIFY_WEBAUTHN_AND_APPROVE': {
      const ticket = challengeTickets.get(msg.requestId);
      challengeTickets.delete(msg.requestId);
      if (!ticket || Date.now() - ticket.issuedAt > PENDING_REQUEST_TTL_MS) {
        return { ok: false, error: 'Missing or expired WebAuthn challenge (fail-closed)' };
      }

      const state = await approvalManager.getState();
      const cred = state.webauthn;
      if (!cred) {
        return { ok: false, error: 'No enrolled WebAuthn passkey found' };
      }
      if (msg.assertion.credentialId !== cred.credentialId) {
        return { ok: false, error: 'Credential ID does not match enrolled passkey' };
      }

      const verifyRes = await verifyWebAuthnAssertion({
        clientDataJSON: base64UrlToBytes(msg.assertion.clientDataJSON),
        authenticatorData: base64UrlToBytes(msg.assertion.authenticatorData),
        signature: base64UrlToBytes(msg.assertion.signature),
        expectedChallenge: base64UrlToBytes(ticket.challenge),
        expectedOrigin: ticket.expectedOrigin,
        expectedRpId: ticket.expectedRpId,
        publicKeySpki: base64UrlToBytes(cred.publicKeySpki),
        previousSignCount: cred.signCount,
      });

      if (!verifyRes.ok) {
        return { ok: false, error: `WebAuthn verification failed: ${verifyRes.error}` };
      }

      await approvalManager.updateState((s) => {
        if (s.webauthn) {
          s.webauthn.signCount = verifyRes.signCount;
        }
      });

      const approved = await approvalManager.approveRequest(msg.requestId, 'webauthn');
      if (!approved.ok) {
        return approved;
      }

      await syncAllProtectionLayers();
      await scheduleRelockAlarm(approved.grant.grantId, approved.grant.expiresAt);
      broadcastRequestUpdate(approved.request);

      if (state.settings.webhook.enabled) {
        void dispatchWebhookAlert(state.settings.webhook, approved.request, 'approved');
      }

      return { ok: true, request: approved.request, grant: approved.grant };
    }

    case 'DENY_REQUEST': {
      challengeTickets.delete(msg.requestId);
      const denied = await approvalManager.denyRequest(msg.requestId, 'manual-deny');
      if (!denied.ok) return denied;
      await syncAllProtectionLayers();
      broadcastRequestUpdate(denied.request);

      const state = await approvalManager.getState();
      if (state.settings.webhook.enabled) {
        void dispatchWebhookAlert(state.settings.webhook, denied.request, 'denied');
      }
      return { ok: true, request: denied.request };
    }

    case 'PROCEED_APPROVED_DNR': {
      // R2-N1: Trusted extension-only navigation using SW-stored unredacted host + pathname
      // (never trusts a client-supplied URL; keeps UI display strictly redacted).
      const dnrGrants = await approvalManager.listActiveDnrGrants();
      const grant = dnrGrants.find((g) => g.requestId === msg.requestId);
      if (!grant) {
        return { ok: false, error: 'No active approved navigation grant (expired or already used)' };
      }

      const req = await approvalManager.getRequest(msg.requestId);
      const targetUrl = buildApprovedDnrTargetUrl(grant, req?.sanitizedUrl);
      if (!targetUrl) {
        return { ok: false, error: 'Invalid stored navigation target (fail-closed)' };
      }

      let targetTabId: number | null = null;
      if (typeof grant.tabId === 'number' && grant.tabId >= 0) {
        try {
          await chrome.tabs.get(grant.tabId);
          targetTabId = grant.tabId;
        } catch {
          targetTabId = null;
        }
      }

      if (targetTabId === null && typeof sender.tab?.id === 'number' && sender.tab.id >= 0) {
        targetTabId = sender.tab.id;
        await approvalManager.updateGrantTabId(grant.grantId, targetTabId);
        await syncAllProtectionLayers();
      }

      if (targetTabId !== null) {
        await chrome.tabs.update(targetTabId, { url: targetUrl, active: true });
        return { ok: true, tabId: targetTabId };
      }

      // Last resort if both original tab and sender tab are unavailable: open blank tab, bind DNR rule, then navigate.
      const created = await chrome.tabs.create({ url: 'about:blank', active: true });
      if (typeof created.id !== 'number') {
        return { ok: false, error: 'Could not open tab for approved navigation' };
      }
      await approvalManager.updateGrantTabId(grant.grantId, created.id);
      await syncAllProtectionLayers();
      await chrome.tabs.update(created.id, { url: targetUrl, active: true });
      return { ok: true, tabId: created.id };
    }

    case 'TEST_TELEGRAM': {
      const state = await approvalManager.getState();
      const locale = resolveLocale(state.settings.language);
      return sendTelegramTestPing(state.settings.telegram, locale);
    }

    case 'TEST_WEBHOOK': {
      const state = await approvalManager.getState();
      const dummy: ApprovalRequest = {
        requestId: 'test000000000000',
        tabId: null,
        host: 'checkout.stripe.com',
        pathname: '/c/pay/[REDACTED_TOKEN]',
        sanitizedUrl: 'https://checkout.stripe.com/c/pay/[REDACTED_TOKEN]',
        category: 'payment_url',
        ruleId: 'test.webhook',
        actionText: 'Test Webhook Alert',
        amount: '$1.00',
        reason: 'Manual test from Agent2FA Options',
        source: 'dom',
        actionHash: 'test',
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
        status: 'pending',
      };
      return dispatchWebhookAlert(state.settings.webhook, dummy, 'blocked');
    }

    case 'SYNC_ALL_SITES_PERMISSION': {
      const hasAllSites = await syncAllSitesContentScript();
      return { ok: true, hasAllSites };
    }

    default:
      return { ok: false, error: 'Unknown message type' };
  }
}

// Keepalive port from approve.html prevents MV3 30s SW idle suspension during Telegram polling.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'approval-keepalive') return;
  if (!port.sender || !isTrustedExtensionSender(port.sender)) {
    port.disconnect();
    return;
  }
  keepalivePorts.set(port, null);

  port.onMessage.addListener((msg: { type?: string; requestId?: string }) => {
    if (msg?.type === 'WATCH_REQUEST' && typeof msg.requestId === 'string') {
      keepalivePorts.set(port, msg.requestId);
      void ensureTelegramPolling();
    }
  });

  port.onDisconnect.addListener(() => {
    keepalivePorts.delete(port);
  });
});

chrome.runtime.onMessage.addListener((msg: RuntimeMessage, sender, sendResponse) => {
  void handleMessage(msg, sender)
    .then((res) => sendResponse(res))
    .catch((err) => {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : 'Service worker error',
      });
    });
  return true;
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SWEEP_ALARM || alarm.name.startsWith(RELOCK_ALARM_PREFIX)) {
    void approvalManager.sweepExpired().then(() => syncAllProtectionLayers());
  }
});

// B1: Consume the exact matching DNR-source grant (by grantId + tabId + host + pathname)
// and immediately revoke brief per-tab unlocks once navigation completes on that exact tab.
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url || tab.url.startsWith('chrome-extension://')) {
    return;
  }
  const host = extractHost(tab.url);
  if (!host) return;
  let pathname = '/';
  try {
    pathname = normalizePathname(new URL(tab.url).pathname);
  } catch {
    pathname = '/';
  }

  let briefChanged = false;
  for (const [id, unlock] of briefDnrUnlocks.entries()) {
    if (unlock.tabId === tabId && unlock.host === host) {
      briefDnrUnlocks.delete(id);
      briefChanged = true;
    }
  }

  void approvalManager.listActiveDnrGrants().then(async (dnrGrants) => {
    const matching = dnrGrants.find(
      (g) =>
        g.tabId === tabId &&
        g.host === host &&
        normalizePathname(g.pathname) === pathname
    );
    if (matching) {
      await approvalManager.consumeGrantById(matching.grantId);
      await syncAllProtectionLayers();
    } else if (briefChanged) {
      await syncAllProtectionLayers();
    }
  });
});

chrome.tabs.onRemoved.addListener((removedTabId) => {
  for (const [reqId, tabId] of approvalTabByRequestId.entries()) {
    if (tabId === removedTabId) {
      approvalTabByRequestId.delete(reqId);
    }
  }
  automationSignals.delete(removedTabId);
});

chrome.permissions.onAdded.addListener(() => {
  void syncAllSitesContentScript();
});
chrome.permissions.onRemoved.addListener(() => {
  void syncAllSitesContentScript();
});

async function bootstrap(): Promise<void> {
  await enforceTrustedStorageAccess();
  try {
    await chrome.alarms.create(SWEEP_ALARM, { periodInMinutes: 1 });
  } catch {
    // ignore
  }
  await syncAllSitesContentScript();
  await syncAllProtectionLayers();
}

chrome.runtime.onInstalled.addListener(() => {
  void bootstrap();
});

chrome.runtime.onStartup.addListener(() => {
  void bootstrap();
});

void bootstrap();
