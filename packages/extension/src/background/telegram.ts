import { redactSensitive, sanitizeUrl } from '@agent2fa/rules';
import type { ApprovalRequest, AuditDecision, TelegramConfig, WebhookConfig } from '../shared/types.js';

export interface TelegramCallbackEvent {
  callbackQueryId: string;
  action: 'approve' | 'deny';
  requestId: string;
  chatId: string;
  updateId: number;
}

function buildTelegramApiUrl(config: TelegramConfig, method: string): string {
  const base = (config.apiBase || 'https://api.telegram.org').replace(/\/+$/, '');
  return `${base}/bot${encodeURIComponent(config.botToken)}/${method}`;
}

export function formatTelegramApprovalMessage(req: ApprovalRequest): string {
  const lines = [
    '🛡️ Agent2FA — Out-of-Band Approval Required',
    '',
    `Host: ${redactSensitive(req.host, 100)}`,
    `Category: ${req.category.toUpperCase()}`,
    ...(req.amount ? [`Amount: ${redactSensitive(req.amount, 40)}`] : []),
    `Action: ${redactSensitive(req.actionText, 120)}`,
    `URL: ${sanitizeUrl(req.sanitizedUrl)}`,
    `Rule: ${req.ruleId}`,
    `Request: ${req.requestId.slice(0, 12)}`,
    '',
    'Approve once unlocks this exact host & action for 60s (single-use).',
  ];
  return lines.join('\n');
}

export async function sendTelegramApprovalPrompt(
  config: TelegramConfig,
  req: ApprovalRequest
): Promise<{ ok: boolean; error?: string }> {
  if (!config.enabled || !config.botToken || !config.chatId) {
    return { ok: false, error: 'Telegram not configured' };
  }
  try {
    const res = await fetch(buildTelegramApiUrl(config, 'sendMessage'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: formatTelegramApprovalMessage(req),
        disable_web_page_preview: true,
        reply_markup: {
          inline_keyboard: [
            [
              {
                text: '✅ Approve Once (60s)',
                callback_data: `approve:${req.requestId}`,
              },
              {
                text: '🛑 Deny & Lock',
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
  }
}

export async function sendTelegramTestPing(
  config: TelegramConfig
): Promise<{ ok: boolean; error?: string }> {
  if (!config.botToken || !config.chatId) {
    return { ok: false, error: 'Bot Token and Chat ID are required' };
  }
  try {
    const res = await fetch(buildTelegramApiUrl(config, 'sendMessage'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: '🛡️ Agent2FA test ping succeeded. Your browser will send out-of-band approval cards to this chat.',
      }),
    });
    const data = (await res.json()) as { ok?: boolean; description?: string };
    if (!res.ok || !data.ok) {
      return { ok: false, error: data.description || `HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Telegram test ping failed' };
  }
}

export async function answerTelegramCallback(
  config: TelegramConfig,
  callbackQueryId: string,
  text: string
): Promise<void> {
  try {
    await fetch(buildTelegramApiUrl(config, 'answerCallbackQuery'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        callback_query_id: callbackQueryId,
        text,
        show_alert: false,
      }),
    });
  } catch {
    // Best-effort acknowledgement
  }
}

interface TelegramUpdateItem {
  update_id: number;
  callback_query?: {
    id: string;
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

    const res = await fetch(url.toString(), { method: 'GET', signal });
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
      const match = /^(approve|deny):([a-f0-9]{16,64})$/i.exec(cb.data.trim());
      if (!match) continue;
      events.push({
        callbackQueryId: cb.id,
        action: match[1]!.toLowerCase() as 'approve' | 'deny',
        requestId: match[2]!,
        chatId: incomingChatId,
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

  try {
    if (webhook.provider === 'ntfy') {
      const res = await fetch(webhook.url, {
        method: 'POST',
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
    const res = await fetch(webhook.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: summary }),
    });
    return res.ok ? { ok: true } : { ok: false, error: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Webhook error' };
  }
}
