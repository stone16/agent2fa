import { redactSensitive, sanitizeUrl, validateOutboundEndpointUrl } from '@agent2fa/rules';
import { t, type Locale } from '../shared/i18n.js';
import type { ApprovalRequest, AuditDecision, TelegramConfig, WebhookConfig } from '../shared/types.js';

export interface TelegramCallbackEvent {
  callbackQueryId: string;
  action: 'approve' | 'deny';
  requestId: string;
  chatId: string;
  fromUserId?: string;
  updateId: number;
}

function buildTelegramApiUrl(config: TelegramConfig, method: string): string {
  const base = (config.apiBase || 'https://api.telegram.org').replace(/\/+$/, '');
  return validateOutboundEndpointUrl(`${base}/bot${encodeURIComponent(config.botToken)}/${method}`).href;
}

export function formatTelegramApprovalMessage(req: ApprovalRequest, locale: Locale = 'en'): string {
  const lines = [
    t(locale, 'tgPromptHeader'),
    '',
    `${t(locale, 'tgFieldSite')}: ${redactSensitive(req.host, 100)}`,
    ...(req.amount ? [`${t(locale, 'tgFieldAmount')}: ${redactSensitive(req.amount, 40)}`] : []),
    `${t(locale, 'tgFieldAction')}: ${redactSensitive(req.actionText, 120)}`,
    `${t(locale, 'tgFieldUrl')}: ${sanitizeUrl(req.sanitizedUrl)}`,
    '',
    t(locale, 'tgPromptFooter'),
  ];
  return lines.join('\n');
}

export async function sendTelegramApprovalPrompt(
  config: TelegramConfig,
  req: ApprovalRequest,
  locale: Locale = 'en'
): Promise<{ ok: boolean; error?: string }> {
  if (!config.enabled || !config.botToken || !config.chatId) {
    return { ok: false, error: 'Telegram not configured' };
  }
  const controller = new AbortController();
  const controllerTimer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetch(buildTelegramApiUrl(config, 'sendMessage'), {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: formatTelegramApprovalMessage(req, locale),
        disable_web_page_preview: true,
        reply_markup: {
          inline_keyboard: [
            [
              {
                text: t(locale, 'tgBtnApprove'),
                callback_data: `approve:${req.requestId}`,
              },
              {
                text: t(locale, 'tgBtnBlock'),
                callback_data: `deny:${req.requestId}`,
              },
            ],
          ],
        },
      }),
    });
    const data = (await res.json()) as { ok?: boolean; description?: string };
    if (!res.ok || !data.ok) {
      return { ok: false, error: data.description || `HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Telegram request failed' };
  } finally {
    clearTimeout(controllerTimer);
  }
}

export async function sendTelegramTestPing(
  config: TelegramConfig,
  locale: Locale = 'en'
): Promise<{ ok: boolean; error?: string }> {
  if (!config.botToken || !config.chatId) {
    return { ok: false, error: 'Bot Token and Chat ID are required' };
  }
  const controller = new AbortController();
  const controllerTimer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetch(buildTelegramApiUrl(config, 'sendMessage'), {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: t(locale, 'tgTestMessage'),
      }),
    });
    const data = (await res.json()) as { ok?: boolean; description?: string };
    if (!res.ok || !data.ok) {
      return { ok: false, error: data.description || `HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Telegram test ping failed' };
  } finally {
    clearTimeout(controllerTimer);
  }
}

export async function answerTelegramCallback(
  config: TelegramConfig,
  callbackQueryId: string,
  text: string
): Promise<void> {
  const controller = new AbortController();
  const controllerTimer = setTimeout(() => controller.abort(), 5_000);
  try {
    await fetch(buildTelegramApiUrl(config, 'answerCallbackQuery'), {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        callback_query_id: callbackQueryId,
        text,
        show_alert: false,
      }),
    });
  } catch {
    // Best-effort acknowledgement
  } finally {
    clearTimeout(controllerTimer);
  }
}

interface TelegramUpdateItem {
  update_id: number;
  callback_query?: {
    id: string;
    from?: {
      id: number | string;
    };
    data?: string;
    message?: {
      chat?: {
        id: number | string;
      };
    };
  };
}

export async function pollTelegramCallbacks(
  config: TelegramConfig,
  offset: number,
  timeoutSec = 10,
  signal?: AbortSignal
): Promise<{ ok: boolean; nextOffset: number; events: TelegramCallbackEvent[]; error?: string }> {
  if (!config.enabled || !config.botToken || !config.chatId) {
    return { ok: false, nextOffset: offset, events: [], error: 'Telegram disabled' };
  }
  try {
    const url = new URL(buildTelegramApiUrl(config, 'getUpdates'));
    url.searchParams.set('timeout', String(timeoutSec));
    if (offset > 0) {
      url.searchParams.set('offset', String(offset));
    }
    url.searchParams.set('allowed_updates', JSON.stringify(['callback_query']));

    const res = await fetch(url.toString(), { method: 'GET', redirect: 'error', signal });
    const payload = (await res.json()) as {
      ok?: boolean;
      result?: TelegramUpdateItem[];
      description?: string;
    };
    if (!res.ok || !payload.ok || !Array.isArray(payload.result)) {
      return {
        ok: false,
        nextOffset: offset,
        events: [],
        error: payload.description || `HTTP ${res.status}`,
      };
    }

    let nextOffset = offset;
    const events: TelegramCallbackEvent[] = [];
    const expectedChatId = String(config.chatId).trim();
    const expectedUserId = String(config.authorizedUserId ?? '').trim();

    for (const item of payload.result) {
      if (typeof item.update_id === 'number' && item.update_id >= nextOffset) {
        nextOffset = item.update_id + 1;
      }
      const cb = item.callback_query;
      if (!cb || !cb.data) continue;
      const incomingChatId = String(cb.message?.chat?.id ?? '').trim();
      // Strict fail-closed chat verification: ignore callbacks from unauthorized chats.
      if (!incomingChatId || incomingChatId !== expectedChatId) {
        continue;
      }
      // R2-N3: Optional strict user allowlist verification (essential for group chats).
      const incomingUserId = String(cb.from?.id ?? '').trim();
      if (expectedUserId && (!incomingUserId || incomingUserId !== expectedUserId)) {
        continue;
      }
      const match = /^(approve|deny):([a-f0-9]{16,64})$/i.exec(cb.data.trim());
      if (!match) continue;
      events.push({
        callbackQueryId: cb.id,
        action: match[1]!.toLowerCase() as 'approve' | 'deny',
        requestId: match[2]!,
        chatId: incomingChatId,
        fromUserId: incomingUserId || undefined,
        updateId: item.update_id,
      });
    }

    return { ok: true, nextOffset, events };
  } catch (err) {
    return {
      ok: false,
      nextOffset: offset,
      events: [],
      error: err instanceof Error ? err.message : 'Telegram poll failed',
    };
  }
}

export async function dispatchWebhookAlert(
  webhook: WebhookConfig,
  req: ApprovalRequest,
  decision: AuditDecision
): Promise<{ ok: boolean; error?: string }> {
  if (!webhook.enabled || !webhook.url) {
    return { ok: false, error: 'Webhook disabled' };
  }
  const summary = `[Agent2FA] ${decision.toUpperCase()} · ${req.category} on ${req.host}${
    req.amount ? ` (${req.amount})` : ''
  } · ${redactSensitive(req.actionText, 100)} · ${sanitizeUrl(req.sanitizedUrl)}`;

  const controller = new AbortController();
  const controllerTimer = setTimeout(() => controller.abort(), 15_000);
  try {
    const endpoint = validateOutboundEndpointUrl(webhook.url).href;
    if (webhook.provider === 'ntfy') {
      const res = await fetch(endpoint, {
        method: 'POST', redirect: 'error', signal: controller.signal,
        headers: {
          Title: `Agent2FA: ${decision.toUpperCase()} (${req.host})`,
          Priority: decision === 'blocked' ? 'high' : 'default',
          Tags: decision === 'approved' ? 'white_check_mark' : 'shield',
        },
        body: summary,
      });
      return res.ok ? { ok: true } : { ok: false, error: `HTTP ${res.status}` };
    }

    // Slack-compatible JSON webhook
    const res = await fetch(endpoint, {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: summary }),
    });
    return res.ok ? { ok: true } : { ok: false, error: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Webhook error' };
  } finally {
    clearTimeout(controllerTimer);
  }
}
