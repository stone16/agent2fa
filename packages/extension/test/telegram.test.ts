import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { dispatchWebhookAlert, pollTelegramCallbacks, sendTelegramTestPing } from '../src/background/telegram.js';
import type { ApprovalRequest, TelegramConfig } from '../src/shared/types.js';

function startMockTelegramApi(updates: unknown[]) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname.endsWith('/getUpdates')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, result: updates }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, description: 'Not found' }));
  });

  return new Promise<{ baseUrl: string; close: () => Promise<void> }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe('Telegram callback verification — R2-N3 authorizedUserId allowlist', () => {
  it('enforces from.id allowlist when authorizedUserId is set and rejects other users or missing from.id', async () => {
    const reqIdOk = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const reqIdBadUser = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const reqIdNoFrom = 'cccccccccccccccccccccccccccccccc';
    const reqIdBadChat = 'dddddddddddddddddddddddddddddddd';

    const mock = await startMockTelegramApi([
      {
        update_id: 10,
        callback_query: {
          id: 'cb-bad-user',
          from: { id: 999999 },
          data: `approve:${reqIdBadUser}`,
          message: { chat: { id: -100777777 } },
        },
      },
      {
        update_id: 11,
        callback_query: {
          id: 'cb-missing-from',
          data: `approve:${reqIdNoFrom}`,
          message: { chat: { id: -100777777 } },
        },
      },
      {
        update_id: 12,
        callback_query: {
          id: 'cb-wrong-chat',
          from: { id: 123456 },
          data: `approve:${reqIdBadChat}`,
          message: { chat: { id: -100888888 } },
        },
      },
      {
        update_id: 13,
        callback_query: {
          id: 'cb-authorized',
          from: { id: 123456 },
          data: `approve:${reqIdOk}`,
          message: { chat: { id: -100777777 } },
        },
      },
    ]);

    try {
      const configWithAllowlist: TelegramConfig = {
        enabled: true,
        botToken: '123456:MOCK_TOKEN_FOR_UNIT_TEST',
        chatId: '-100777777',
        authorizedUserId: '123456',
        apiBase: mock.baseUrl,
        lastUpdateId: 0,
      };

      const res = await pollTelegramCallbacks(configWithAllowlist, 0, 1);
      assert.equal(res.ok, true);
      assert.equal(res.nextOffset, 14);
      assert.equal(res.events.length, 1);
      assert.equal(res.events[0]?.requestId, reqIdOk);
      assert.equal(res.events[0]?.fromUserId, '123456');
      assert.equal(res.events[0]?.action, 'approve');

      // When authorizedUserId is blank, falls back to chat.id-only verification
      const configChatOnly: TelegramConfig = {
        ...configWithAllowlist,
        authorizedUserId: '',
      };
      const chatOnlyRes = await pollTelegramCallbacks(configChatOnly, 0, 1);
      assert.equal(chatOnlyRes.ok, true);
      assert.equal(chatOnlyRes.events.length, 3);
      assert.deepEqual(
        chatOnlyRes.events.map((e) => e.requestId),
        [reqIdBadUser, reqIdNoFrom, reqIdOk]
      );
    } finally {
      await mock.close();
    }
  });
});

it('checks notification endpoints before sending', async (t) => {
  const calls = t.mock.method(globalThis, 'fetch', async () => { throw new Error('unexpected request'); });
  const req = { host: 'example.org', actionText: 'Pay', sanitizedUrl: 'https://example.org/' } as ApprovalRequest;
  for (const url of [
    'file:///tmp', 'http://169.254.5.6', 'https://metadata.google.internal.', 'http://metadata.goog',
    'http://[fd00:ec2::254]', 'http://[fe80::1]', 'http://[::]', 'http://0.0.0.0',
  ]) {
    const config = { enabled: true, botToken: 'mock', chatId: '1', lastUpdateId: 0, apiBase: url };
    assert.equal((await sendTelegramTestPing(config)).ok, false);
    for (const provider of ['slack', 'ntfy'] as const) {
      assert.equal((await dispatchWebhookAlert({ enabled: true, provider, url }, req, 'blocked')).ok, false);
    }
  }
  assert.equal(calls.mock.callCount(), 0);
  calls.mock.mockImplementation(async () => Response.json({ ok: true }));
  const config = { enabled: true, botToken: 'mock', chatId: '1', lastUpdateId: 0, apiBase: 'https://api.telegram.org' };
  assert.equal((await sendTelegramTestPing(config)).ok, true);
  for (const provider of ['slack', 'ntfy'] as const) {
    const url = provider === 'slack' ? 'https://hooks.slack.com/test' : 'https://ntfy.sh/test';
    assert.equal((await dispatchWebhookAlert({ enabled: true, provider, url }, req, 'blocked')).ok, true);
  }
  assert.equal(calls.mock.callCount(), 3);
});

it('aborts stalled Telegram sends at 15 seconds', async (t) => {
  let aborted = false;
  t.mock.method(globalThis, 'fetch', (_: unknown, init: RequestInit) => new Promise((_, reject) => {
    init.signal?.addEventListener('abort', () => {
      aborted = true;
      reject(new Error('timeout'));
    });
  }));
  const schedule = setTimeout;
  let delay = 0;
  const timer = t.mock.method(globalThis, 'setTimeout', (fn: () => void, ms: number) => {
    delay = ms;
    return schedule(fn, 1);
  });
  const result = sendTelegramTestPing({
    enabled: true, botToken: 'mock', chatId: '1', lastUpdateId: 0, apiBase: 'http://127.0.0.1:8080',
  });
  timer.mock.restore();
  assert.equal((await result).ok, false);
  assert.equal(delay, 15_000);
  assert.equal(aborted, true);
});
