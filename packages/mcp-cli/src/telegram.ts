import { redactSensitive, sanitizeUrl, validateOutboundEndpointUrl } from '@agent2fa/rules';

export interface TelegramCliConfig {
  botToken: string;
  chatId: string;
  authorizedUserId?: string;
  apiBase?: string;
}

export interface TelegramPromptPayload {
  requestId: string;
  host: string;
  action: string;
  amount?: string;
  reason?: string;
  sanitizedUrl: string;
}

interface TelegramUpdate {
  update_id: number;
  callback_query?: {
    id: string;
    from?: { id: number | string };
    data?: string;
    message?: { chat?: { id: number | string } };
  };
}

function buildApiUrl(config: TelegramCliConfig, method: string): string {
  const base = (config.apiBase || 'https://api.telegram.org').replace(/\/+$/, '');
  return validateOutboundEndpointUrl(`${base}/bot${encodeURIComponent(config.botToken)}/${method}`).href;
}

export function resolveTelegramConfigFromEnv(env: NodeJS.ProcessEnv = process.env): TelegramCliConfig | null {
  const botToken = (env.AGENT2FA_TELEGRAM_BOT_TOKEN || '').trim();
  const chatId = (env.AGENT2FA_TELEGRAM_CHAT_ID || '').trim();
  if (!botToken || !chatId) return null;
  const authorizedUserId = (env.AGENT2FA_TELEGRAM_USER_ID || '').trim() || undefined;
  const apiBase = (env.AGENT2FA_TELEGRAM_API_BASE || '').trim() || undefined;
  return { botToken, chatId, authorizedUserId, apiBase };
}

export async function requestTelegramApproval(params: {
  config: TelegramCliConfig;
  payload: TelegramPromptPayload;
  timeoutMs: number;
  pollIntervalMs?: number;
}): Promise<{ approved: boolean; decision: 'approved' | 'denied' | 'expired'; error?: string }> {
  const { config, payload, timeoutMs } = params;
  const pollIntervalMs = params.pollIntervalMs ?? 250;
  const expectedChatId = String(config.chatId).trim();
  const expectedUserId = String(config.authorizedUserId ?? '').trim();

  const lines = [
    '🛡️ Agent2FA (MCP) — Confirm AI Action',
    '',
    `Site: ${redactSensitive(payload.host, 100)}`,
    ...(payload.amount ? [`Amount: ${redactSensitive(payload.amount, 40)}`] : []),
    `Action: ${redactSensitive(payload.action, 120)}`,
    ...(payload.reason ? [`Reason: ${redactSensitive(payload.reason, 140)}`] : []),
    `URL: ${sanitizeUrl(payload.sanitizedUrl)}`,
    '',
    'Approving mints a single-use grant valid for 60s.',
  ];

  // 1. Send inline-button approval prompt
  const sendController = new AbortController();
  const sendControllerTimer = setTimeout(() => sendController.abort(), Math.min(Math.max(1000, timeoutMs), 15_000));
  try {
    const sendRes = await fetch(buildApiUrl(config, 'sendMessage'), {
      method: 'POST', redirect: 'error', signal: sendController.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: expectedChatId,
        text: lines.join('\n'),
        disable_web_page_preview: true,
        reply_markup: {
          inline_keyboard: [
            [
              { text: '✅ Approve Once (60s)', callback_data: `approve:${payload.requestId}` },
              { text: '🛑 Block', callback_data: `deny:${payload.requestId}` },
            ],
          ],
        },
      }),
    });
    const sendBody = (await sendRes.json()) as { ok?: boolean; description?: string };
    if (!sendRes.ok || !sendBody.ok) {
      return {
        approved: false,
        decision: 'denied',
        error: sendBody.description || `Telegram sendMessage HTTP ${sendRes.status}`,
      };
    }
  } catch (err) {
    return {
      approved: false,
      decision: 'denied',
      error: err instanceof Error ? err.message : 'Telegram sendMessage failed',
    };
  } finally {
    clearTimeout(sendControllerTimer);
  }

  // 2. Poll getUpdates until matching requestId callback arrives or timeout expires (fail-closed)
  const deadline = Date.now() + Math.max(200, timeoutMs);
  let offset = 0;

  while (Date.now() < deadline) {
    const remainingMs = deadline - Date.now();
    const pollTimeoutSec = Math.max(0, Math.min(2, Math.floor(remainingMs / 1000)));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(remainingMs + 100, 4000));

    try {
      const url = new URL(buildApiUrl(config, 'getUpdates'));
      url.searchParams.set('timeout', String(pollTimeoutSec));
      url.searchParams.set('allowed_updates', JSON.stringify(['callback_query']));
      if (offset > 0) url.searchParams.set('offset', String(offset));

      const res = await fetch(url.toString(), { method: 'GET', redirect: 'error', signal: controller.signal });
      const data = (await res.json()) as { ok?: boolean; result?: TelegramUpdate[] };

      if (res.ok && data.ok && Array.isArray(data.result)) {
        for (const item of data.result) {
          if (typeof item.update_id === 'number' && item.update_id >= offset) {
            offset = item.update_id + 1;
          }
          const cb = item.callback_query;
          if (!cb || !cb.data) continue;

          // Fail-closed chat_id check
          const incomingChatId = String(cb.message?.chat?.id ?? '').trim();
          if (!incomingChatId || incomingChatId !== expectedChatId) continue;

          // Fail-closed optional authorized from.id allowlist check
          const incomingUserId = String(cb.from?.id ?? '').trim();
          if (expectedUserId && (!incomingUserId || incomingUserId !== expectedUserId)) continue;

          const match = /^(approve|deny):([a-f0-9]{16,64})$/i.exec(cb.data.trim());
          if (!match) continue;
          const action = match[1]!.toLowerCase() as 'approve' | 'deny';
          const reqId = match[2]!;
          if (reqId !== payload.requestId) continue;

          // Acknowledge callback best-effort
          const ack = new AbortController();
          const ackTimer = setTimeout(() => ack.abort(), 5_000);
          void fetch(buildApiUrl(config, 'answerCallbackQuery'), {
            method: 'POST', redirect: 'error', signal: ack.signal,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              callback_query_id: cb.id,
              text: action === 'approve' ? '✅ Allowed once (60s)' : '🛑 Blocked',
              show_alert: false,
            }),
          }).catch(() => undefined).finally(() => clearTimeout(ackTimer));

          return action === 'approve'
            ? { approved: true, decision: 'approved' }
            : { approved: false, decision: 'denied' };
        }
      }
    } catch {
      // Network error or abort: keep waiting until deadline, fail-closed on expiry
    } finally {
      clearTimeout(timer);
    }

    if (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, Math.max(0, deadline - Date.now()))));
    }
  }

  return { approved: false, decision: 'expired', error: 'Timed out waiting for Telegram approval' };
}
