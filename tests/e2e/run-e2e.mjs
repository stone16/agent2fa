import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  clickSelectorWithMouse,
  createPageSession,
  evalInSession,
  launchIsolatedChromeWithExtension,
  waitFor,
} from './harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const prodDistDir = path.join(repoRoot, 'packages/extension/dist');

function copyDirRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (entry.isDirectory()) copyDirRecursive(s, d);
    else fs.copyFileSync(s, d);
  }
}

/**
 * Simulates user clicking "Enable All-Sites Protection" (<all_urls> optional_host_permissions)
 * in a temporary copy of the built extension so localhost test fixtures can be exercised in
 * headless Chrome without native OS permission popups.
 */
function createAllSitesGrantedCopy() {
  const tmpExt = fs.mkdtempSync(path.join(os.tmpdir(), 'agent2fa-e2e-ext-'));
  copyDirRecursive(prodDistDir, tmpExt);
  const manifestPath = path.join(tmpExt, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.host_permissions = [...(manifest.host_permissions || []), 'http://localhost/*', 'http://127.0.0.1/*'];
  manifest.content_scripts[0].matches = [
    ...manifest.content_scripts[0].matches,
    'http://localhost/*',
    'http://127.0.0.1/*',
  ];
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  return tmpExt;
}

function startFixtureServer() {
  const state = {
    checkoutHits: 0,
    checkoutRequests: [],
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname === '/checkout') {
      state.checkoutHits++;
      state.checkoutRequests.push({ method: req.method, path: url.pathname });
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><h1>CHECKOUT CHARGED</h1></body></html>');
      return;
    }

    if (url.pathname === '/shop') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
        <html>
          <head><title>Demo Shop</title></head>
          <body>
            <h1>Order Summary</h1>
            <p>Total due today: <strong>$1,999.00</strong></p>
            <form id="pay-form" action="/checkout" method="POST">
              <input type="hidden" name="amount" value="1999" />
              <button id="pay" type="submit">Pay $1,999.00</button>
            </form>
            <button id="delete-repo" type="button" onclick="window.__deleted = (window.__deleted || 0) + 1">Delete this repository</button>
          </body>
        </html>`);
      return;
    }

    if (
      url.pathname === '/blog/stripe-checkout' ||
      url.pathname === '/docs/billing/pay' ||
      url.pathname === '/analytics'
    ) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
        <html>
          <head><title>Safe Page ${url.pathname}</title></head>
          <body>
            <h1 id="page-heading">Safe Page: ${url.pathname}</h1>
            <button id="btn-search" type="button" onclick="window.__safeClicks = (window.__safeClicks || 0) + 1">Search</button>
            <button id="btn-draft" type="button" onclick="window.__safeClicks = (window.__safeClicks || 0) + 1">Save draft</button>
            <button id="btn-export" type="button" onclick="window.__safeClicks = (window.__safeClicks || 0) + 1">Export CSV</button>
          </body>
        </html>`);
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        baseUrl: `http://localhost:${addr.port}`,
        state,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function startMockTelegramServer() {
  const sentMessages = [];
  const answeredCallbacks = [];
  const queuedUpdates = [];
  let nextUpdateId = 500;

  const server = http.createServer(async (req, res) => {
    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Content-Type': 'application/json',
    };
    if (req.method === 'OPTIONS') {
      res.writeHead(204, cors);
      res.end();
      return;
    }

    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText ? JSON.parse(bodyText) : {};

    if (url.pathname.endsWith('/sendMessage')) {
      sentMessages.push(body);
      res.writeHead(200, cors);
      res.end(JSON.stringify({ ok: true, result: { message_id: sentMessages.length } }));
      return;
    }

    if (url.pathname.endsWith('/getUpdates')) {
      const offset = Number(url.searchParams.get('offset') || '0');
      const ready = queuedUpdates.filter((u) => u.update_id >= offset);
      res.writeHead(200, cors);
      res.end(JSON.stringify({ ok: true, result: ready }));
      return;
    }

    if (url.pathname.endsWith('/answerCallbackQuery')) {
      answeredCallbacks.push(body);
      res.writeHead(200, cors);
      res.end(JSON.stringify({ ok: true, result: true }));
      return;
    }

    res.writeHead(404, cors);
    res.end(JSON.stringify({ ok: false, description: 'Not found' }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        sentMessages,
        answeredCallbacks,
        enqueueCallback(chatId, callbackData) {
          const updateId = nextUpdateId++;
          queuedUpdates.push({
            update_id: updateId,
            callback_query: {
              id: `cb_${updateId}`,
              data: callbackData,
              message: { chat: { id: chatId } },
            },
          });
          return updateId;
        },
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

async function findApproveTarget(cdp, extensionId, sinceReqIds = new Set()) {
  const { targetInfos } = await cdp.send('Target.getTargets');
  return targetInfos.find((t) => {
    if (t.type !== 'page') return false;
    if (!t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)) return false;
    const u = new URL(t.url);
    const reqId = u.searchParams.get('req');
    if (reqId && sinceReqIds.has(reqId)) return false;
    return true;
  });
}

async function runAllE2E() {
  const fixture = await startFixtureServer();
  const mockTg = await startMockTelegramServer();
  const grantedExtCopy = createAllSitesGrantedCopy();

  try {
    // -------------------------------------------------------------------------
    // Pre-check: Unmodified production dist/ hard-blocks /checkout via DNR EVEN WITHOUT localhost host_permission
    // -------------------------------------------------------------------------
    console.log('\n[E2E 0/6] Unmodified production manifest DNR hard-block (no localhost host_permission)...');
    const prodChrome = await launchIsolatedChromeWithExtension(prodDistDir);
    try {
      const { sessionId } = await createPageSession(prodChrome.cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(prodChrome.cdp, sessionId, 'Boolean(document.getElementById("pay"))'), {
        label: '/shop ready (prod)',
      });
      const fetchOutcome = await evalInSession(
        prodChrome.cdp,
        sessionId,
        `fetch('/checkout', { method: 'POST' }).then(() => 'REACHED', (e) => 'BLOCKED:' + e.message)`
      );
      assert.match(fetchOutcome, /^BLOCKED:/, `Expected DNR block on prod manifest, got ${fetchOutcome}`);
      assert.equal(fixture.state.checkoutHits, 0, 'Production DNR must keep checkoutHits at 0');
      console.log('  PASS: Production manifest DNR blocked fetch("/checkout") with zero host_permission.');
    } finally {
      await prodChrome.close();
    }

    // -------------------------------------------------------------------------
    // Main E2E Suite (All-Sites Granted Copy)
    // -------------------------------------------------------------------------
    const chrome = await launchIsolatedChromeWithExtension(grantedExtCopy);
    const seenReqIds = new Set();

    try {
      const { cdp, extensionId } = chrome;

      // =======================================================================
      // Scenario 1: MAIN-world tamper resistance
      // =======================================================================
      console.log('\n[E2E 1/6] MAIN-world tamper resistance...');
      const shop1 = await createPageSession(cdp, 'about:blank');
      await cdp.send(
        'Page.addScriptToEvaluateOnNewDocument',
        {
          source: `
            EventTarget.prototype.addEventListener = function() {};
            Event.prototype.preventDefault = function() {};
            Event.prototype.stopImmediatePropagation = function() {};
          `,
        },
        shop1.sessionId
      );
      await cdp.send('Page.navigate', { url: `${fixture.baseUrl}/shop` }, shop1.sessionId);
      await waitFor(() => evalInSession(cdp, shop1.sessionId, 'Boolean(document.getElementById("pay"))'), {
        label: 'tampered /shop loaded',
      });

      await clickSelectorWithMouse(cdp, shop1.sessionId, '#pay');
      const approve1 = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'approve.html opened after tampered click',
      });
      const reqId1 = new URL(approve1.url).searchParams.get('req');
      if (reqId1) seenReqIds.add(reqId1);
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(fixture.state.checkoutHits, 0, 'Tampered MAIN world MUST NOT bypass ISOLATED content script');
      console.log(`  PASS: Tampered MAIN world click blocked (checkoutHits=0, req=${reqId1}).`);
      await cdp.send('Target.closeTarget', { targetId: approve1.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop1.targetId });

      // =======================================================================
      // Scenario 2: Network DNR hard-block (fetch POST + HTMLFormElement.prototype.submit)
      // =======================================================================
      console.log('\n[E2E 2/6] Network DNR hard-block (fetch POST + form.submit)...');
      const shop2 = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(cdp, shop2.sessionId, 'Boolean(document.getElementById("pay-form"))'), {
        label: '/shop ready for DNR test',
      });

      const fetchRes = await evalInSession(
        cdp,
        shop2.sessionId,
        `fetch('/checkout', { method: 'POST' }).then(() => 'REACHED', (e) => 'BLOCKED:' + e.message)`
      );
      assert.match(fetchRes, /^BLOCKED:/);
      assert.equal(fixture.state.checkoutHits, 0);

      await evalInSession(
        cdp,
        shop2.sessionId,
        `HTMLFormElement.prototype.submit.call(document.getElementById('pay-form'))`
      );
      await waitFor(
        async () => {
          const url = await evalInSession(cdp, shop2.sessionId, 'location.href');
          return url.startsWith(`chrome-extension://${extensionId}/approve.html`);
        },
        { label: 'form.submit() redirected to approve.html by DNR' }
      );
      assert.equal(fixture.state.checkoutHits, 0, 'DNR must block both fetch POST and form.submit()');
      console.log('  PASS: Both fetch POST and HTMLFormElement.prototype.submit blocked at network layer (checkoutHits=0).');
      await cdp.send('Target.closeTarget', { targetId: shop2.targetId });

      // =======================================================================
      // Scenario 3: main_frame checkout redirect / transparent payload display
      // =======================================================================
      console.log('\n[E2E 3/6] main_frame checkout DNR redirect & sanitized payload...');
      const navTab = await createPageSession(cdp, `${fixture.baseUrl}/checkout?token=sk_live_SECRET1234567890`);
      await waitFor(
        async () => {
          const url = await evalInSession(cdp, navTab.sessionId, 'location.href');
          return url.startsWith(`chrome-extension://${extensionId}/approve.html`);
        },
        { label: 'main_frame redirected to approve.html' }
      );
      const payloadView = await waitFor(
        async () => {
          const host = await evalInSession(cdp, navTab.sessionId, 'document.getElementById("payload-host")?.textContent');
          const urlText = await evalInSession(cdp, navTab.sessionId, 'document.getElementById("payload-url")?.textContent');
          const cat = await evalInSession(cdp, navTab.sessionId, 'document.getElementById("payload-category")?.textContent');
          if (host && host !== '—') return { host, urlText, cat };
          return null;
        },
        { label: 'approve.html populated payload' }
      );
      assert.equal(payloadView.host, 'localhost');
      assert.equal(payloadView.cat, 'PAYMENT_URL');
      assert.equal(payloadView.urlText, `${fixture.baseUrl}/checkout`, 'Query string and secret must be stripped cleanly');
      assert.equal(fixture.state.checkoutHits, 0);
      console.log(`  PASS: main_frame redirected to approve.html (host=${payloadView.host}, cat=${payloadView.cat}, url=${payloadView.urlText}).`);
      await cdp.send('Target.closeTarget', { targetId: navTab.targetId });

      // =======================================================================
      // Scenario 4: Full WebAuthn E2E (CTAP2 virtual authenticator, UV=true) + Single-Use Replay Rejection
      // =======================================================================
      console.log('\n[E2E 4/6] Full WebAuthn ECDSA P-256 E2E + single-use replay rejection...');
      const shop4 = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(cdp, shop4.sessionId, 'Boolean(document.getElementById("pay"))'), {
        label: '/shop ready for WebAuthn E2E',
      });

      await clickSelectorWithMouse(cdp, shop4.sessionId, '#pay');
      const approve4Target = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'approve.html opened for WebAuthn E2E',
      });
      const reqId4 = new URL(approve4Target.url).searchParams.get('req');
      if (reqId4) seenReqIds.add(reqId4);

      const { sessionId: approve4Session } = await cdp.send('Target.attachToTarget', {
        targetId: approve4Target.targetId,
        flatten: true,
      });
      await cdp.send('Page.enable', {}, approve4Session);
      await cdp.send('Runtime.enable', {}, approve4Session);
      await cdp.send('WebAuthn.enable', {}, approve4Session);
      await cdp.send(
        'WebAuthn.addVirtualAuthenticator',
        {
          options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
          },
        },
        approve4Session
      );

      // Verify transparent payload on approve.html
      const approve4Amount = await waitFor(
        () => evalInSession(cdp, approve4Session, 'document.getElementById("payload-amount")?.textContent'),
        { label: 'amount shown on approve.html' }
      );
      assert.equal(approve4Amount, '$1,999.00');

      // Step 4a: First click enrolls passkey on chrome-extension://<id>
      await clickSelectorWithMouse(cdp, approve4Session, '#btn-approve');
      await waitFor(
        async () => {
          const text = await evalInSession(cdp, approve4Session, 'document.getElementById("btn-approve")?.textContent');
          return text && text.includes('Verify with Touch ID');
        },
        { label: 'WebAuthn passkey enrolled' }
      );

      // Step 4b: Second click verifies real ECDSA P-256 signature + UV flag and approves once (60s)
      await clickSelectorWithMouse(cdp, approve4Session, '#btn-approve');
      await waitFor(
        async () => {
          const status = await evalInSession(cdp, approve4Session, 'document.getElementById("status-badge")?.textContent');
          return status && status.includes('APPROVED ONCE');
        },
        { label: 'WebAuthn assertion verified & approved' }
      );

      // Step 4c: Return to /shop and click #pay ONCE -> single-use grant consumed, server gets 1 hit!
      await cdp.send('Page.bringToFront', {}, shop4.sessionId);
      await clickSelectorWithMouse(cdp, shop4.sessionId, '#pay');
      await waitFor(() => fixture.state.checkoutHits === 1, {
        timeoutMs: 8000,
        label: 'single approved checkout submission reaches server',
      });
      assert.equal(fixture.state.checkoutHits, 1);

      // Step 4d: Replay attempt! Wait for brief 2.2s DNR relock, navigate back to /shop, click #pay again -> MUST BE REJECTED!
      await new Promise((r) => setTimeout(r, 2300));
      await cdp.send('Page.navigate', { url: `${fixture.baseUrl}/shop` }, shop4.sessionId);
      await waitFor(() => evalInSession(cdp, shop4.sessionId, 'Boolean(document.getElementById("pay"))'), {
        label: '/shop reloaded for replay test',
      });
      await clickSelectorWithMouse(cdp, shop4.sessionId, '#pay');
      const replayApproveTarget = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'replay attempt blocked and opened new approve.html',
      });
      const replayReqId = new URL(replayApproveTarget.url).searchParams.get('req');
      if (replayReqId) seenReqIds.add(replayReqId);
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(fixture.state.checkoutHits, 1, 'Replay attempt MUST NOT hit /checkout a second time');

      // Confirm audit log recorded replayed-rejected
      const auditDecisions = await evalInSession(
        cdp,
        approve4Session,
        `chrome.runtime.sendMessage({ type: 'GET_STATE' }).then((s) => s.auditLog.map((e) => e.decision))`
      );
      assert.ok(auditDecisions.includes('approved'), 'Audit log must include approved');
      assert.ok(auditDecisions.includes('replayed-rejected'), 'Audit log must include replayed-rejected');
      console.log('  PASS: WebAuthn enrolled & verified real ECDSA P-256 + UV, 1st action allowed (hits=1), replay hard-rejected.');

      await cdp.send('Target.closeTarget', { targetId: replayApproveTarget.targetId });
      await cdp.send('Target.closeTarget', { targetId: approve4Target.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop4.targetId });

      // =======================================================================
      // Scenario 5: Mocked BYO Telegram Bot API E2E (Approve & Deny + Keepalive Port)
      // =======================================================================
      console.log('\n[E2E 5/6] Mocked BYO Telegram Bot API E2E (Approve & Deny + keepalive port)...');
      const optTab = await createPageSession(cdp, `chrome-extension://${extensionId}/options.html`);
      await evalInSession(
        cdp,
        optTab.sessionId,
        `chrome.runtime.sendMessage({
          type: 'UPDATE_SETTINGS',
          settings: {
            telegram: {
              enabled: true,
              botToken: '999999:E2E_MOCK_BOT_TOKEN_1234567890',
              chatId: '424242',
              apiBase: ${JSON.stringify(mockTg.baseUrl)},
              lastUpdateId: 0
            }
          }
        })`
      );

      // Trigger blocked action #1 -> Approve via Telegram inline callback
      const shop5 = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(cdp, shop5.sessionId, 'Boolean(document.getElementById("delete-repo"))'), {
        label: '/shop ready for Telegram E2E',
      });
      await clickSelectorWithMouse(cdp, shop5.sessionId, '#delete-repo');

      const tgApproveTarget = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'approve.html opened for Telegram approve',
      });
      const tgReqId1 = new URL(tgApproveTarget.url).searchParams.get('req');
      seenReqIds.add(tgReqId1);

      const { sessionId: tgApproveSession } = await cdp.send('Target.attachToTarget', {
        targetId: tgApproveTarget.targetId,
        flatten: true,
      });
      await cdp.send('Runtime.enable', {}, tgApproveSession);

      // Wait for mock Telegram sendMessage
      const sent1 = await waitFor(
        () => mockTg.sentMessages.find((m) => JSON.stringify(m).includes(`approve:${tgReqId1}`)),
        { label: 'Telegram sendMessage delivered' }
      );
      assert.equal(String(sent1.chat_id), '424242');
      assert.ok(sent1.text.includes('Delete this repository'));

      // Simulate phone tap: Approve Once
      mockTg.enqueueCallback('424242', `approve:${tgReqId1}`);
      await waitFor(
        async () => {
          const status = await evalInSession(cdp, tgApproveSession, 'document.getElementById("status-badge")?.textContent');
          return status && status.includes('APPROVED ONCE') && status.includes('TELEGRAM');
        },
        { label: 'approve.html live-updated via Telegram approve callback' }
      );
      assert.ok(mockTg.answeredCallbacks.length >= 1, 'answerCallbackQuery must be called');
      await cdp.send('Target.closeTarget', { targetId: tgApproveTarget.targetId });

      // Trigger blocked action #2 (different action: Pay $1,999.00) -> Deny via Telegram inline callback
      await cdp.send('Page.bringToFront', {}, shop5.sessionId);
      await clickSelectorWithMouse(cdp, shop5.sessionId, '#pay');
      const tgDenyTarget = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'approve.html opened for Telegram deny',
      });
      const tgReqId2 = new URL(tgDenyTarget.url).searchParams.get('req');
      seenReqIds.add(tgReqId2);

      const { sessionId: tgDenySession } = await cdp.send('Target.attachToTarget', {
        targetId: tgDenyTarget.targetId,
        flatten: true,
      });
      await cdp.send('Runtime.enable', {}, tgDenySession);

      await waitFor(
        () => mockTg.sentMessages.find((m) => JSON.stringify(m).includes(`deny:${tgReqId2}`)),
        { label: 'Telegram sendMessage #2 delivered' }
      );
      mockTg.enqueueCallback('424242', `deny:${tgReqId2}`);
      await waitFor(
        async () => {
          const status = await evalInSession(cdp, tgDenySession, 'document.getElementById("status-badge")?.textContent');
          return status && status.includes('DENIED BY OWNER');
        },
        { label: 'approve.html live-updated via Telegram deny callback' }
      );
      console.log('  PASS: Telegram sendMessage + getUpdates Approve & Deny live callbacks + answerCallbackQuery verified.');
      await cdp.send('Target.closeTarget', { targetId: tgDenyTarget.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop5.targetId });
      await cdp.send('Target.closeTarget', { targetId: optTab.targetId });

      // =======================================================================
      // Scenario 6: Zero-False-Positive Regression
      // =======================================================================
      console.log('\n[E2E 6/6] Zero-false-positive regression (/blog, /docs, ?q=stripe+checkout, safe buttons)...');
      const safeUrls = [
        `${fixture.baseUrl}/blog/stripe-checkout`,
        `${fixture.baseUrl}/docs/billing/pay`,
        `${fixture.baseUrl}/analytics?q=stripe+checkout`,
      ];
      for (const safeUrl of safeUrls) {
        const tab = await createPageSession(cdp, safeUrl);
        await waitFor(
          () => evalInSession(cdp, tab.sessionId, 'Boolean(document.getElementById("btn-search"))'),
          { label: `safe page loaded: ${safeUrl}` }
        );
        const curUrl = await evalInSession(cdp, tab.sessionId, 'location.href');
        assert.equal(curUrl.startsWith('http://localhost:'), true, `Safe URL must NOT redirect: ${curUrl}`);

        await clickSelectorWithMouse(cdp, tab.sessionId, '#btn-search');
        await clickSelectorWithMouse(cdp, tab.sessionId, '#btn-draft');
        await clickSelectorWithMouse(cdp, tab.sessionId, '#btn-export');
        const safeClicks = await evalInSession(cdp, tab.sessionId, 'window.__safeClicks || 0');
        assert.equal(safeClicks, 3, `Expected 3 safe clicks on ${safeUrl}, got ${safeClicks}`);
        await cdp.send('Target.closeTarget', { targetId: tab.targetId });
      }
      console.log('  PASS: Zero false positives on editorial paths, query strings, and safe buttons.');

      console.log('\nALL 6 ADVERSARIAL E2E SCENARIOS PASSED!\n');
    } finally {
      await chrome.close();
    }
  } finally {
    await fixture.close();
    await mockTg.close();
    fs.rmSync(grantedExtCopy, { recursive: true, force: true });
  }
}

runAllE2E().catch((err) => {
  console.error('\nE2E FAILED:', err);
  process.exit(1);
});
