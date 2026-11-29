import {
  DEFAULT_RULES,
  GuardEngine,
  computeActionHash,
  extractHost,
  normalizePathname,
  sanitizeUrl,
} from '@agent2fa/rules';
import {
  ChromeLocalStorageAdapter,
  mergeSettings,
} from '../shared/storage.js';
import type {
  ApprovalRequest,
  AutomationSignal,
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
import { syncDnrSessionRules } from './dnr.js';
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

// Ephemeral in-memory state (always fails closed if SW restarts)
const challengeTickets = new Map<string, WebAuthnChallengeTicket>();
const keepalivePorts = new Map<chrome.runtime.Port, string | null>();
const automationSignals = new Map<number, AutomationSignal>();
const briefDnrUnlockHosts = new Map<string, number>();

let telegramPollRunning = false;
let telegramPollAbort: AbortController | null = null;

async function syncAllProtectionLayers(): Promise<void> {
  const state = await approvalManager.getState();
  const activeGrantHosts = await approvalManager.listActiveGrantHosts();
  const now = Date.now();
  const briefHosts: string[] = [];
  for (const [h, expiresAt] of briefDnrUnlockHosts.entries()) {
    if (expiresAt > now) {
      briefHosts.push(h);
    } else {
      briefDnrUnlockHosts.delete(h);
    }
  }

  await syncDnrSessionRules({
    agentMode: state.settings.agentMode,
    extensionId: chrome.runtime.id,
    policy: state.settings.policy,
    activeGrantHosts,
    temporaryAllowedHosts: briefHosts,
    rulePack: DEFAULT_RULES,
  });

  await updateActionBadge(state.settings.agentMode, Object.values(state.pendingRequests).some((r) => r.status === 'pending'));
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

async function openApprovalPage(request: ApprovalRequest): Promise<void> {
  const url = chrome.runtime.getURL(`approve.html?req=${encodeURIComponent(request.requestId)}`);
  try {
    await chrome.tabs.create({ url, active: true });
  } catch {
    // Ignore tab open errors in restricted contexts
  }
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

      // Use short poll window (2s) so updates/abort stay crisp and responsive.
      const res = await pollTelegramCallbacks(tg, tg.lastUpdateId, 2, telegramPollAbort.signal);
      if (res.nextOffset > tg.lastUpdateId) {
        await approvalManager.updateState((s) => {
          s.settings.telegram.lastUpdateId = Math.max(s.settings.telegram.lastUpdateId, res.nextOffset);
        });
      }

      for (const evt of res.events) {
        if (evt.action === 'approve') {
          const approved = await approvalManager.approveRequest(evt.requestId, 'telegram');
          if (approved.ok) {
            await answerTelegramCallback(tg, evt.callbackQueryId, '✅ Approved once (60s single-use)');
            await syncAllProtectionLayers();
            await scheduleRelockAlarm(approved.grant.host, approved.grant.expiresAt);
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
            await answerTelegramCallback(tg, evt.callbackQueryId, '🛑 Denied & locked');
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

async function scheduleRelockAlarm(host: string, whenMs: number): Promise<void> {
  try {
    await chrome.alarms.create(`${RELOCK_ALARM_PREFIX}${host}`, {
      when: Math.max(Date.now() + 1000, whenMs + 250),
    });
  } catch {
    // Ignore alarm errors
  }
}

async function notifyOutOfBandChannels(request: ApprovalRequest): Promise<void> {
  const state = await approvalManager.getState();
  if (state.settings.telegram.enabled && state.settings.telegram.botToken && state.settings.telegram.chatId) {
    void sendTelegramApprovalPrompt(state.settings.telegram, request).then(() => {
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
  const pathname = decision.pathname || normalizePathname('/');

  const actionText = `Navigate to ${host}${pathname}`;
  const actionHash = await computeActionHash({
    host,
    category: decision.category ?? 'payment_url',
    pathname,
    actionText,
  });

  // Reuse recent pending DNR request for same host+pathname within 10s to avoid duplicate prompts on reload.
  const now = Date.now();
  const existing = Object.values(state.pendingRequests).find(
    (r) =>
      r.status === 'pending' &&
      r.source === 'dnr' &&
      r.host === host &&
      r.pathname === pathname &&
      now - r.createdAt < 10_000
  );
  if (existing) {
    return existing;
  }

  const req = await approvalManager.createRequest({
    tabId,
    host,
    pathname,
    sanitizedUrl: sanitized,
    category: decision.category ?? 'payment_url',
    ruleId: decision.ruleId || 'pay.url.dnr_redirect',
    actionText,
    reason: decision.reason || 'Blocked payment/checkout navigation by DNR network rule',
    source: 'dnr',
    actionHash,
  });
  await syncAllProtectionLayers();
  await notifyOutOfBandChannels(req);
  return req;
}

async function handleMessage(
  msg: RuntimeMessage,
  sender: chrome.runtime.MessageSender
): Promise<unknown> {
  switch (msg.type) {
    case 'GET_STATE': {
      const state = await approvalManager.getState();
      const hasAllSites = await chrome.permissions.contains({ origins: ['<all_urls>'] });
      const activeSignals = Array.from(automationSignals.values()).filter(
        (s) => Date.now() - s.detectedAt < 10 * 60_000
      );
      return {
        settings: state.settings,
        webauthn: state.webauthn,
        pendingRequests: Object.values(state.pendingRequests).filter((r) => r.status === 'pending'),
        auditLog: state.auditLog,
        hasAllSites,
        automationSignals: activeSignals,
        protectedHostsCount: DEFAULT_RULES.paymentUrl.exactGatewayHosts.length + DEFAULT_RULES.paymentUrl.hostRouteRules.length,
      };
    }

    case 'SET_AGENT_MODE': {
      const updated = await approvalManager.updateState((s) => {
        s.settings.agentMode = Boolean(msg.enabled);
      });
      await syncAllProtectionLayers();
      return { ok: true, agentMode: updated.settings.agentMode };
    }

    case 'UPDATE_SETTINGS': {
      const updated = await approvalManager.updateState((s) => {
        s.settings = mergeSettings(s.settings, msg.settings);
      });
      await syncAllProtectionLayers();
      return { ok: true, settings: updated.settings };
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
        await approvalManager.updateState((s) => {
          s.settings.agentMode = true;
        });
        await syncAllProtectionLayers();
      }
      return { ok: true, agentMode: true };
    }

    case 'CHECK_OR_REQUEST_APPROVAL': {
      const state = await approvalManager.getState();
      if (!state.settings.agentMode) {
        return { decision: 'allowed_agent_mode_off' };
      }

      const { payload } = msg;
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
        // Grant is already atomically consumed & deleted so any second attempt fails closed.
        // Keep a brief 2s DNR pass window so the single legitimate form POST/fetch triggered right now completes, then re-lock.
        const host = consumed.grant.host;
        briefDnrUnlockHosts.set(host, Date.now() + 2000);
        await syncAllProtectionLayers();
        setTimeout(() => {
          briefDnrUnlockHosts.delete(host);
          void syncAllProtectionLayers();
        }, 2100);
        return {
          decision: 'approved_once',
          grantId: consumed.grant.grantId,
        };
      }

      // 2. Otherwise fail-closed: create pending approval request & open out-of-band approval page
      const req = await approvalManager.createRequest({
        tabId: sender.tab?.id ?? null,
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

      await syncAllProtectionLayers();
      await notifyOutOfBandChannels(req);
      await openApprovalPage(req);

      return {
        decision: 'blocked',
        replayed: consumed.reason === 'replayed',
        requestId: req.requestId,
      };
    }

    case 'CONSUME_GRANT': {
      const res = await approvalManager.consumeGrant({
        host: msg.host,
        actionHash: msg.actionHash,
      });
      if (res.allowed && res.grant) {
        const briefMs = Math.min(Math.max(msg.keepDnrBriefMs ?? 1500, 0), 5000);
        if (briefMs > 0) {
          briefDnrUnlockHosts.set(res.grant.host, Date.now() + briefMs);
          setTimeout(() => {
            briefDnrUnlockHosts.delete(res.grant!.host);
            void syncAllProtectionLayers();
          }, briefMs + 100);
        }
        await syncAllProtectionLayers();
      }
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
      const expectedOrigin = msg.origin.replace(/\/+$/, '');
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
      await scheduleRelockAlarm(approved.grant.host, approved.grant.expiresAt);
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

    case 'TEST_TELEGRAM': {
      const state = await approvalManager.getState();
      return sendTelegramTestPing(state.settings.telegram);
    }

    case 'TEST_WEBHOOK': {
      const state = await approvalManager.getState();
      const dummy: ApprovalRequest = {
        requestId: 'test000000000000',
        tabId: null,
        host: 'checkout.stripe.com',
        pathname: '/c/pay/test',
        sanitizedUrl: 'https://checkout.stripe.com/c/pay/test',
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

// Consume host grant and immediately re-lock DNR once a DNR-approved navigation finishes loading.
chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url && !tab.url.startsWith('chrome-extension://')) {
    const host = extractHost(tab.url);
    if (!host) return;
    void approvalManager.getState().then(async (state) => {
      const matchingDnrGrant = Object.values(state.grants).find((g) => {
        if (g.host !== host || g.consumed) return false;
        const req = state.pendingRequests[g.requestId];
        return req?.source === 'dnr';
      });
      if (matchingDnrGrant) {
        await approvalManager.consumeHostGrant(host);
        await syncAllProtectionLayers();
      }
    });
  }
});

chrome.permissions.onAdded.addListener(() => {
  void syncAllSitesContentScript();
});
chrome.permissions.onRemoved.addListener(() => {
  void syncAllSitesContentScript();
});

async function bootstrap(): Promise<void> {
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
