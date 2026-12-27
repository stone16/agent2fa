import assert from 'node:assert/strict';
import { parseApprovalTimeout, DEFAULT_APPROVAL_TIMEOUT_MS } from '../src/approval.js';
import { requestTelegramApproval } from '../src/telegram.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import {
  evaluateCheckCommand,
  loadOrCreateSecretKey,
  requestApproval,
  runCli,
  startLocalWebAuthnApprovalServer,
  startMcpStdioServer,
  verifyNodeWebAuthnAssertion,
  verifySingleUseGrantToken,
} from '../src/index.js';

function makeTempStateDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agent2fa-mcp-test-'));
}

function startMockTelegramServer() {
  const sentMessages: Array<Record<string, unknown>> = [];
  const answeredCallbacks: Array<Record<string, unknown>> = [];
  const updates: Array<Record<string, unknown>> = [];
  let nextUpdateId = 100;

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const text = Buffer.concat(chunks).toString('utf8');
    const body = text ? (JSON.parse(text) as Record<string, unknown>) : {};

    if (url.pathname.endsWith('/sendMessage')) {
      sentMessages.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, result: { message_id: sentMessages.length } }));
      return;
    }
    if (url.pathname.endsWith('/getUpdates')) {
      const offset = Number(url.searchParams.get('offset') || '0');
      const ready = updates.filter((u) => Number(u.update_id) >= offset);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, result: ready }));
      return;
    }
    if (url.pathname.endsWith('/answerCallbackQuery')) {
      answeredCallbacks.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, result: true }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false }));
  });

  return new Promise<{
    baseUrl: string;
    sentMessages: Array<Record<string, unknown>>;
    answeredCallbacks: Array<Record<string, unknown>>;
    pushCallback: (params: { chatId: string | number; fromId?: string | number; data: string }) => void;
    close: () => Promise<void>;
  }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        sentMessages,
        answeredCallbacks,
        pushCallback({ chatId, fromId, data }) {
          const updateId = nextUpdateId++;
          updates.push({
            update_id: updateId,
            callback_query: {
              id: `cb_${updateId}`,
              ...(fromId !== undefined ? { from: { id: fromId } } : {}),
              data,
              message: { chat: { id: chatId } },
            },
          });
        },
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function buildSignedAssertion(params: {
  privateKey: crypto.KeyObject;
  challengeB64u: string;
  origin: string;
  rpId?: string;
  flags?: number;
  signCount?: number;
}) {
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: params.challengeB64u,
      origin: params.origin,
    }),
    'utf8'
  );
  const rpIdHash = crypto.createHash('sha256').update(params.rpId ?? 'localhost', 'utf8').digest();
  const authData = Buffer.alloc(37);
  rpIdHash.copy(authData, 0);
  authData[32] = params.flags ?? 0x05; // UP | UV
  authData.writeUInt32BE(params.signCount ?? 1, 33);

  const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
  const signedData = Buffer.concat([authData, clientDataHash]);
  const signatureDer = crypto.sign('sha256', signedData, params.privateKey);
  return { clientDataJSON, authData, signatureDer };
}

describe('@agent2fa/mcp-cli — MCP JSON-RPC framing, Telegram, Localhost WebAuthn & 0600 Audit Log', () => {
  it('handles MCP JSON-RPC 2.0 initialize, notifications/initialized, tools/list, and tools/call over stdio (NDJSON & Content-Length)', async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const chunks: string[] = [];
    stdout.on('data', (c) => chunks.push(c.toString('utf8')));

    const srv = startMcpStdioServer(stdin, stdout, {
      approvalHandler: async (input) => ({
        approved: true,
        grantToken: 'a2fa1_mock.token',
        decision: 'approved',
        requestId: 'req_test_1234',
        channel: 'telegram',
        host: 'checkout.stripe.com',
        actionHash: 'hash123',
        sanitizedUrl: 'https://checkout.stripe.com/c/pay/[REDACTED_TOKEN]',
        ruleId: 'pay.gateway.stripe',
        category: input.category ?? 'payment_url',
        expiresAt: Date.now() + 60_000,
      }),
    });

    try {
      stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } })}\n`
      );
      stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
      stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
      stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'request_approval',
            arguments: {
              action: 'Pay $1,999.00',
              url: 'https://checkout.stripe.com/c/pay/cs_live_secret999',
              amount: '$1,999.00',
            },
          },
        })}\n`
      );

      await new Promise((r) => setTimeout(r, 80));
      const lines = chunks
        .join('')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as { id: number; result?: Record<string, unknown> });

      assert.equal(lines.length, 3, 'Notification must produce no response; 3 requests -> 3 responses');
      assert.equal(lines[0]?.id, 1);
      assert.equal((lines[0]?.result?.serverInfo as { name: string }).name, 'agent2fa');
      assert.equal(lines[1]?.id, 2);
      const tools = lines[1]?.result?.tools as Array<{ name: string }>;
      assert.equal(tools.length, 1);
      assert.equal(tools[0]?.name, 'request_approval');
      assert.equal(lines[2]?.id, 3);
      const structured = lines[2]?.result?.structuredContent as { approved: boolean; grantToken: string };
      assert.equal(structured.approved, true);
      assert.equal(structured.grantToken, 'a2fa1_mock.token');
    } finally {
      srv.close();
    }
  });

  it('shares one private signing key across concurrent CLI processes', async () => {
    const dir = makeTempStateDir();
    try {
      const audit = new URL('../src/audit.js', import.meta.url);
      const script = `import { loadOrCreateSecretKey } from ${JSON.stringify(audit.href)};
        import { createHash } from 'node:crypto';
        console.log(createHash('sha256').update(loadOrCreateSecretKey(process.argv[1])).digest('hex'));`;
      const results = await Promise.all(Array.from({ length: 6 }, () =>
        promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, dir])
      ));
      const key = loadOrCreateSecretKey(dir);
      assert.equal(key.length, 32);
      const digest = crypto.createHash('sha256').update(key).digest('hex');
      assert.ok(results.every(({ stdout }) => stdout.trim() === digest));
      const file = path.join(dir, 'secret.key');
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      fs.writeFileSync(file, 'invalid');
      const repaired = loadOrCreateSecretKey(dir);
      assert.equal(repaired.length, 32);
      assert.deepEqual(repaired, loadOrCreateSecretKey(dir));
      assert.deepEqual(fs.readdirSync(dir), ['secret.key']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('bounds the configured approval timeout', () => {
    for (const raw of [undefined, 'Infinity', 'invalid', '0', '-1']) {
      assert.equal(parseApprovalTimeout(raw), DEFAULT_APPROVAL_TIMEOUT_MS);
    }
    assert.equal(parseApprovalTimeout('999999999999'), 1_800_000);
    assert.equal(parseApprovalTimeout('5000'), 5000);
  });

  it('continues waiting when the browser opener is unavailable', async () => {
    const stateDir = makeTempStateDir();
    const env = process.env;
    try {
      process.env = { ...env, PATH: stateDir, AGENT2FA_NO_OPEN: '0' };
      const result = await requestApproval(
        { action: 'Pay', url: 'https://checkout.stripe.com/pay' },
        { stateDir, timeoutMs: 250, telegramConfig: null }
      );
      assert.equal(result.decision, 'expired');
    } finally {
      process.env = env;
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it('validates Telegram endpoints and bounds prompt delivery', { timeout: 3000 }, async (t) => {
    const send = (apiBase: string) => requestTelegramApproval({
      config: { apiBase, botToken: 'mock', chatId: '1' },
      payload: { requestId: 'abc', host: 'example.org', action: 'Pay', sanitizedUrl: 'https://example.org/' },
      timeoutMs: 50,
    });
    const calls = t.mock.method(globalThis, 'fetch', async () => { throw new Error('unexpected request'); });
    for (const base of ['ftp://example.org', 'http://169.254.1.2', 'http://[fe80::1]', 'http://metadata.goog']) {
      assert.equal((await send(base)).decision, 'denied');
    }
    assert.equal(calls.mock.callCount(), 0);
    let aborted = false;
    calls.mock.mockImplementation((_, init) => new Promise<Response>((_, reject) => {
      init?.signal?.addEventListener('abort', () => {
        aborted = true;
        reject(new Error('timeout'));
      });
    }));
    assert.equal((await send('http://localhost:8080')).decision, 'denied');
    assert.equal(aborted, true);
  });

  it('enforces Telegram approve, deny, wrong-chat rejection, wrong-user rejection, and fail-closed timeout', async () => {
    const stateDir = makeTempStateDir();
    const mockTg = await startMockTelegramServer();
    const tgConfig = {
      botToken: '123456:MOCK_TELEGRAM_TOKEN_XYZ1234567890',
      chatId: '-100555555',
      authorizedUserId: '777001',
      apiBase: mockTg.baseUrl,
    };

    try {
      // 1. Approve flow: ignore wrong chat & wrong user, accept authorized user
      const approvePromise = requestApproval(
        {
          action: 'Pay $1,999.00 using 4242 4242 4242 4242',
          url: 'https://checkout.stripe.com/c/pay/cs_live_testsecret999?token=sk_live_abcdefghijklmno',
          amount: '$1,999.00',
          reason: 'Order checkout',
        },
        { timeoutMs: 3000, stateDir, telegramConfig: tgConfig }
      );

      await new Promise((r) => setTimeout(r, 120));
      assert.equal(mockTg.sentMessages.length, 1);
      const sent1Text = String(mockTg.sentMessages[0]?.text || '');
      assert.equal(sent1Text.includes('4242'), false, 'Card number must be redacted in Telegram prompt');
      assert.equal(sent1Text.includes('cs_live_testsecret999'), false, 'Stripe token must be redacted');
      assert.equal(sent1Text.includes('sk_live_'), false, 'Query secret must be stripped');

      const kb = (
        mockTg.sentMessages[0]?.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> }
      ).inline_keyboard[0]!;
      const approveCb = kb[0]!.callback_data;

      // Wrong chat -> ignored
      mockTg.pushCallback({ chatId: '-100999999', fromId: '777001', data: approveCb });
      // Right chat, wrong user -> ignored
      mockTg.pushCallback({ chatId: '-100555555', fromId: '888999', data: approveCb });
      // Right chat, missing from.id -> ignored
      mockTg.pushCallback({ chatId: '-100555555', data: approveCb });
      // Right chat, authorized user -> accepted!
      mockTg.pushCallback({ chatId: '-100555555', fromId: '777001', data: approveCb });

      const approveRes = await approvePromise;
      assert.equal(approveRes.approved, true);
      assert.equal(approveRes.decision, 'approved');
      assert.equal(approveRes.channel, 'telegram');
      assert.ok(approveRes.grantToken?.startsWith('a2fa1_'));

      // Single-use HMAC token verifies ONCE and rejects replay & wrong host
      const wrongHost = verifySingleUseGrantToken({
        token: approveRes.grantToken!,
        expectedHost: 'evil.example',
        expectedActionHash: approveRes.actionHash,
        stateDir,
      });
      assert.equal(wrongHost.valid, false);

      const firstVerify = verifySingleUseGrantToken({
        token: approveRes.grantToken!,
        expectedHost: approveRes.host,
        expectedActionHash: approveRes.actionHash,
        stateDir,
      });
      assert.equal(firstVerify.valid, true);

      const replayVerify = verifySingleUseGrantToken({
        token: approveRes.grantToken!,
        expectedHost: approveRes.host,
        expectedActionHash: approveRes.actionHash,
        stateDir,
      });
      assert.equal(replayVerify.valid, false);

      // 2. Deny flow
      const denyPromise = requestApproval(
        {
          action: 'Delete this repository',
          url: 'https://github.com/stone16/agent2fa/settings',
        },
        { timeoutMs: 3000, stateDir, telegramConfig: tgConfig }
      );
      await new Promise((r) => setTimeout(r, 120));
      const kb2 = (
        mockTg.sentMessages[1]?.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> }
      ).inline_keyboard[0]!;
      mockTg.pushCallback({ chatId: '-100555555', fromId: '777001', data: kb2[1]!.callback_data });

      const denyRes = await denyPromise;
      assert.equal(denyRes.approved, false);
      assert.equal(denyRes.decision, 'denied');
      assert.equal(denyRes.grantToken, undefined);

      // 3. Timeout fail-closed (even if an unauthorized user taps Approve)
      const timeoutPromise = requestApproval(
        {
          action: 'Pay $500',
          url: 'https://checkout.stripe.com/c/pay/cs_live_timeoutcase',
        },
        { timeoutMs: 450, stateDir, telegramConfig: tgConfig }
      );
      await new Promise((r) => setTimeout(r, 120));
      const kb3 = (
        mockTg.sentMessages[2]?.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> }
      ).inline_keyboard[0]!;
      mockTg.pushCallback({ chatId: '-100555555', fromId: '999999', data: kb3[0]!.callback_data });

      const timeoutRes = await timeoutPromise;
      assert.equal(timeoutRes.approved, false);
      assert.equal(timeoutRes.decision, 'expired');
      assert.equal(timeoutRes.grantToken, undefined);
    } finally {
      await mockTg.close();
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it('serves local WebAuthn strictly on http://localhost:<port> (never 127.0.0.1), rejects forged assertions, approves valid P-256, and writes 0600 redacted audit log', async () => {
    const stateDir = makeTempStateDir();
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const { privateKey: attackerKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const credId = crypto.randomBytes(16).toString('base64url');

    try {
      let observedUrl = '';
      const approvalPromise = requestApproval(
        {
          action: 'Pay $1,999.00 card 4242 4242 4242 4242',
          url: 'https://checkout.stripe.com/c/pay/cs_live_webauthntest123?secret=sk_live_secret1234567890',
          amount: '$1,999.00',
        },
        {
          timeoutMs: 5000,
          stateDir,
          telegramConfig: null,
          openBrowser: false,
          onApprovalUrl: (u) => {
            observedUrl = u;
          },
        }
      );

      // Wait briefly for server to listen
      await new Promise((r) => setTimeout(r, 60));
      assert.match(observedUrl, /^http:\/\/localhost:\d+\/approve\?req=[a-f0-9]+$/);
      assert.equal(observedUrl.includes('127.0.0.1'), false, 'MUST NEVER use 127.0.0.1 for WebAuthn');

      const parsed = new URL(observedUrl);
      const reqId = parsed.searchParams.get('req')!;
      const origin = parsed.origin;
      assert.ok((await (await fetch(observedUrl)).text()).includes(`const reqId = "${reqId}";`));

      // Accessing via 127.0.0.1 Host header MUST be rejected (403)
      const ipRes = await fetch(`http://127.0.0.1:${parsed.port}/api/request?req=${reqId}`);
      assert.equal(ipRes.status, 403);

      const webauthnJsonPath = path.join(stateDir, 'webauthn.json');

      // B1-1: Cross-origin POST /api/enroll (even with valid JSON + requestId) MUST be rejected (403) & not write webauthn.json
      const csrfOriginRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: {
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: 'attacker-origin-cred',
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(csrfOriginRes.status, 403);
      assert.equal(fs.existsSync(webauthnJsonPath), false, 'B1: Cross-origin enroll must never write webauthn.json');

      // B1-2: CORS-simple Content-Type: text/plain POST /api/enroll MUST be rejected (415) & not write webauthn.json
      const textPlainRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: {
          'Content-Type': 'text/plain',
        },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: 'attacker-textplain-cred',
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(textPlainRes.status, 415);
      assert.equal(fs.existsSync(webauthnJsonPath), false, 'B1: text/plain enroll must never write webauthn.json');

      // B1-3: Missing or wrong requestId on POST /api/enroll MUST be rejected (403) & not write webauthn.json
      const missingReqIdRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          credentialId: 'attacker-noreq-cred',
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(missingReqIdRes.status, 403);
      const wrongReqIdRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: '00000000000000000000000000000000',
          credentialId: 'attacker-wrongreq-cred',
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(wrongReqIdRes.status, 403);
      assert.equal(fs.existsSync(webauthnJsonPath), false, 'B1: Invalid requestId enroll must never write webauthn.json');

      const { publicKey: otherKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const otherCurve = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: reqId, credentialId: credId,
          publicKeySpki: otherKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
        }),
      });
      assert.equal(otherCurve.status, 400);
      assert.deepEqual(await otherCurve.json(), { ok: false, error: 'Public key must be EC P-256' });

      // Legitimate same-origin application/json + matching requestId enroll succeeds!
      const enrollRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: credId,
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(enrollRes.status, 200);
      const checkCredentialFile = () => {
        assert.equal(fs.statSync(webauthnJsonPath).mode & 0o777, 0o600);
        assert.equal(fs.readdirSync(stateDir).some((name) => name.endsWith('.tmp')), false);
      };
      checkCredentialFile();

      // Attempting to overwrite enrolled credential MUST fail (409)
      const overwriteRes = await fetch(`${origin}/api/enroll`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: 'attacker-cred',
          publicKeySpki: spkiDer.toString('base64url'),
        }),
      });
      assert.equal(overwriteRes.status, 409);

      // Issue challenge #1 and submit a FORGED signature (signed by attackerKey) -> MUST fail (403)
      const ch1 = (await (
        await fetch(`${origin}/api/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ requestId: reqId }),
        })
      ).json()) as { challenge: string };

      const forged = buildSignedAssertion({
        privateKey: attackerKey,
        challengeB64u: ch1.challenge,
        origin,
        rpId: 'localhost',
      });
      const forgedRes = await fetch(`${origin}/api/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: credId,
          clientDataJSON: forged.clientDataJSON.toString('base64url'),
          authenticatorData: forged.authData.toString('base64url'),
          signature: forged.signatureDer.toString('base64url'),
        }),
      });
      assert.equal(forgedRes.status, 403);

      // Direct unit checks on verifyNodeWebAuthnAssertion: wrong rpId, wrong origin, missing UV -> all rejected
      const badRp = buildSignedAssertion({
        privateKey,
        challengeB64u: ch1.challenge,
        origin,
        rpId: '127.0.0.1',
      });
      assert.equal(
        verifyNodeWebAuthnAssertion({
          clientDataJSON: badRp.clientDataJSON,
          authenticatorData: badRp.authData,
          signatureDer: badRp.signatureDer,
          expectedChallenge: Buffer.from(ch1.challenge, 'base64url'),
          expectedOrigin: origin,
          publicKeySpkiDer: spkiDer,
        }).ok,
        false
      );

      const missingUv = buildSignedAssertion({
        privateKey,
        challengeB64u: ch1.challenge,
        origin,
        rpId: 'localhost',
        flags: 0x01, // UP only, missing UV!
      });
      assert.equal(
        verifyNodeWebAuthnAssertion({
          clientDataJSON: missingUv.clientDataJSON,
          authenticatorData: missingUv.authData,
          signatureDer: missingUv.signatureDer,
          expectedChallenge: Buffer.from(ch1.challenge, 'base64url'),
          expectedOrigin: origin,
          publicKeySpkiDer: spkiDer,
        }).ok,
        false
      );

      // Issue challenge #2 -> N4 check: bad requestId MUST NOT wipe activeChallenge!
      const ch2 = (await (
        await fetch(`${origin}/api/challenge`, {
          method: 'POST',
          headers: { Origin: origin, 'Content-Type': 'application/json' },
          body: JSON.stringify({ requestId: reqId }),
        })
      ).json()) as { challenge: string };

      const badReqVerify = await fetch(`${origin}/api/verify`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: 'ffffffffffffffffffffffffffffffff',
          credentialId: credId,
        }),
      });
      assert.equal(badReqVerify.status, 403);

      // Submit VALID ECDSA P-256 assertion using ch2 -> still approves because bad requestId did not wipe activeChallenge!
      const validAssertion = buildSignedAssertion({
        privateKey,
        challengeB64u: ch2.challenge,
        origin,
        rpId: 'localhost',
        flags: 0x05,
        signCount: 1,
      });
      const okRes = await fetch(`${origin}/api/verify`, {
        method: 'POST',
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          requestId: reqId,
          credentialId: credId,
          clientDataJSON: validAssertion.clientDataJSON.toString('base64url'),
          authenticatorData: validAssertion.authData.toString('base64url'),
          signature: validAssertion.signatureDer.toString('base64url'),
        }),
      });
      assert.equal(okRes.status, 200);

      const result = await approvalPromise;
      assert.equal(result.approved, true);
      checkCredentialFile();
      assert.equal(result.channel, 'webauthn');
      assert.ok(result.grantToken?.startsWith('a2fa1_'));

      // Check 0600 permissions & strict redaction on audit.jsonl and secret.key
      const auditPath = path.join(stateDir, 'audit.jsonl');
      const secretPath = path.join(stateDir, 'secret.key');
      assert.equal(fs.statSync(auditPath).mode & 0o777, 0o600, 'audit.jsonl MUST be 0600');
      assert.equal(fs.statSync(secretPath).mode & 0o777, 0o600, 'secret.key MUST be 0600');

      const auditRaw = fs.readFileSync(auditPath, 'utf8');
      assert.equal(auditRaw.includes('4242'), false, 'audit.jsonl must never leak PAN digits');
      assert.equal(auditRaw.includes('[REDACTED_CARD]'), true);
      assert.equal(auditRaw.includes('cs_live_webauthntest123'), false, 'audit.jsonl must never leak Stripe session token');
      assert.equal(auditRaw.includes('sk_live_'), false, 'audit.jsonl must never leak query secrets');
      assert.equal(auditRaw.includes('a2fa1_'), false, 'audit.jsonl must never leak grantToken');
    } finally {
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it('supports CLI check, --help, and --version subcommands cleanly', async () => {
    const out1 = new PassThrough();
    const chunks1: string[] = [];
    out1.on('data', (c) => chunks1.push(c.toString('utf8')));
    const codeHelp = await runCli(['--help'], { stdout: out1 });
    assert.equal(codeHelp, 0);
    assert.match(chunks1.join(''), /agent2fa mcp/);

    const blockedCheck = evaluateCheckCommand({
      url: 'https://checkout.stripe.com/c/pay/cs_live_1234567890',
    });
    assert.equal(blockedCheck.blocked, true);
    assert.equal(blockedCheck.decision.sanitizedUrl.includes('cs_live_1234567890'), false);

    const safeCheck = evaluateCheckCommand({
      url: 'https://stripe.com/docs/billing/pay',
      action: 'Search',
    });
    assert.equal(safeCheck.blocked, false);

    const out2 = new PassThrough();
    const chunks2: string[] = [];
    out2.on('data', (c) => chunks2.push(c.toString('utf8')));
    const codeBlocked = await runCli(
      ['check', '--url', 'https://checkout.stripe.com/c/pay/cs_live_1234567890', '--json'],
      { stdout: out2 }
    );
    assert.equal(codeBlocked, 2);
    assert.equal(JSON.parse(chunks2.join('')).blocked, true);

    // Ensure direct server handle cleanly exposes localhost URL
    const stateDir = makeTempStateDir();
    const handle = await startLocalWebAuthnApprovalServer({
      requestId: '</script>',
      host: 'checkout.stripe.com',
      actionHash: 'hash',
      action: 'Pay $10',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/test',
      category: 'payment_url',
      ruleId: 'pay.gateway.stripe',
      timeoutMs: 2000,
      stateDir,
    });
    try {
      const bad = await new Promise<http.IncomingMessage>((resolve, reject) => {
        http.get({ hostname: 'localhost', port: handle.port, path: 'http://[::1' }, resolve).on('error', reject);
      });
      assert.equal(bad.statusCode, 400);
      let body = '';
      for await (const chunk of bad) body += chunk;
      assert.deepEqual(JSON.parse(body), { ok: false, error: 'Bad request' });
      const html = await (await fetch(handle.approvalUrl)).text();
      assert.ok(html.includes(String.raw`const reqId = "\u003c/script\u003e";`));
      assert.ok(handle.approvalUrl.startsWith(`http://localhost:${handle.port}/approve?req=`));
    } finally {
      await handle.close();
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it('catches handler/stateDir errors fail-closed (-32603) without crashing and caps stdio input buffer at 1 MiB (-32700) (N1 & N2)', async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const chunks: string[] = [];
    stdout.on('data', (c) => chunks.push(c.toString('utf8')));

    // N1: Unwriteable stateDir (/dev/null/impossible-subdir) causes ENOTDIR inside requestApproval
    const srv = startMcpStdioServer(stdin, stdout, {
      approvalOptions: {
        stateDir: '/dev/null/agent2fa-unwriteable',
        timeoutMs: 250,
        telegramConfig: null,
        openBrowser: false,
      },
    });

    try {
      stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: {
            name: 'request_approval',
            arguments: {
              action: 'Pay $50',
              url: 'https://checkout.stripe.com/c/pay/cs_live_test123',
            },
          },
        })}\n`
      );
      stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'ping' })}\n`);

      await new Promise((r) => setTimeout(r, 450));
      const responses = chunks
        .join('')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { id: number | null; result?: unknown; error?: { code: number; message: string } });

      const errResp = responses.find((r) => r.id === 10);
      assert.ok(errResp, 'Failed tools/call must receive a JSON-RPC error reply');
      assert.equal(errResp.error?.code, -32603);

      const pingResp = responses.find((r) => r.id === 11);
      assert.ok(pingResp, 'Server must stay alive and answer subsequent ping after -32603');
      assert.deepEqual(pingResp.result, {});

      // N2: Oversized > 1 MiB input line returns -32700 Parse error and server stays alive for next ping
      chunks.length = 0;
      stdin.write('A'.repeat(1024 * 1024 + 32));
      stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'ping' })}\n`);
      await new Promise((r) => setTimeout(r, 60));

      const afterOversize = chunks
        .join('')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { id: number | null; result?: unknown; error?: { code: number } });

      assert.equal(afterOversize[0]?.error?.code, -32700);
      assert.equal(afterOversize[1]?.id, 12);
      assert.deepEqual(afterOversize[1]?.result, {});
    } finally {
      srv.close();
    }
  });
});
