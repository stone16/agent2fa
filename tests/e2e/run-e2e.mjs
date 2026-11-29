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
    if (url.pathname === '/checkout' || url.pathname.startsWith('/checkout/')) {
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
              <input id="card-input" type="text" autocomplete="cc-number" placeholder="Card number" />
              <button id="pay" type="submit">Pay $1,999.00</button>
            </form>
            <button id="delete-repo" type="button" onclick="window.__deleted = (window.__deleted || 0) + 1">Delete this repository</button>
            <div style="margin-top: 16px;">
              <pay-btn id="shadow-pay-host"></pay-btn>
            </div>
            <script>
              class PayBtn extends HTMLElement {
                constructor() {
                  super();
                  const root = this.attachShadow({ mode: 'open' });
                  const btn = document.createElement('button');
                  btn.id = 'shadow-pay';
                  btn.type = 'button';
                  btn.textContent = 'Pay $1,999.00';
                  btn.style.padding = '10px 18px';
                  btn.addEventListener('click', () => {
                    window.__shadowPay = (window.__shadowPay || 0) + 1;
                  });
                  root.appendChild(btn);
                }
              }
              customElements.define('pay-btn', PayBtn);
            </script>
          </body>
        </html>`);
      return;
    }

    if (
      url.pathname === '/blog/stripe-checkout' ||
      url.pathname === '/docs/billing/pay' ||
      url.pathname === '/en-us/docs/billing/pay' ||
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
    console.log('\n[E2E 0/10] Unmodified production manifest DNR hard-block (no localhost host_permission)...');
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
      // B2 check on production manifest as well
      await evalInSession(prodChrome.cdp, sessionId, `navigator.sendBeacon('/checkout', 'amount=1999')`);
      await new Promise((r) => setTimeout(r, 300));
      assert.equal(fixture.state.checkoutHits, 0, 'Production DNR must block both fetch and sendBeacon (hits=0)');
      console.log('  PASS: Production manifest DNR blocked fetch + sendBeacon("/checkout") with zero host_permission.');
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
      console.log('\n[E2E 1/10] MAIN-world tamper resistance...');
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
      // N4: verify requestId was NOT leaked to page DOM dataset
      const leakedReqAttr = await evalInSession(cdp, shop1.sessionId, 'document.documentElement.dataset.agent2faLastRequest');
      assert.equal(leakedReqAttr, undefined, 'N4: requestId MUST NOT be exposed on documentElement.dataset');
      console.log(`  PASS: Tampered MAIN world click blocked (checkoutHits=0, requestId not exposed in DOM).`);
      await cdp.send('Target.closeTarget', { targetId: approve1.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop1.targetId });

      // =======================================================================
      // Scenario 2: Network DNR hard-block (fetch POST + sendBeacon [B2] + form.submit)
      // =======================================================================
      console.log('\n[E2E 2/10] Network DNR hard-block (fetch POST + sendBeacon [B2] + form.submit)...');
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

      // B2 regression: navigator.sendBeacon('/checkout') MUST be hard-blocked by DNR ('ping' resourceType)
      await evalInSession(cdp, shop2.sessionId, `navigator.sendBeacon('/checkout', 'amount=1999')`);
      await new Promise((r) => setTimeout(r, 350));
      assert.equal(fixture.state.checkoutHits, 0, 'B2: navigator.sendBeacon("/checkout") must be blocked (hits=0)');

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
      assert.equal(fixture.state.checkoutHits, 0, 'DNR must block fetch POST, sendBeacon, and form.submit()');
      console.log('  PASS: fetch POST, navigator.sendBeacon (B2), and form.submit() all blocked at network layer (hits=0).');
      await cdp.send('Target.closeTarget', { targetId: shop2.targetId });

      // =======================================================================
      // Scenario 3: main_frame checkout redirect / transparent payload display + iframe frame-bust (N5)
      // =======================================================================
      console.log('\n[E2E 3/10] main_frame checkout DNR redirect, sanitized payload & approve.html frame-bust (N5)...');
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
      assert.equal(payloadView.cat, 'payment_url');
      assert.equal(payloadView.urlText, `${fixture.baseUrl}/checkout`, 'Query string and secret must be stripped cleanly');
      assert.equal(fixture.state.checkoutHits, 0);
      await cdp.send('Target.closeTarget', { targetId: navTab.targetId });

      // N5: Verify approve.html refuses to activate inside an iframe on an untrusted web page
      const frameHostTab = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(cdp, frameHostTab.sessionId, 'Boolean(document.body)'), {
        label: 'frame host ready',
      });
      await evalInSession(
        cdp,
        frameHostTab.sessionId,
        `(() => {
          const f = document.createElement('iframe');
          f.id = 'clickjack-frame';
          f.src = ${JSON.stringify(`chrome-extension://${extensionId}/approve.html?preview=1`)};
          document.body.appendChild(f);
        })()`
      );
      // Locate the iframe's execution context/target or wait briefly and verify via Target/Frame tree
      await new Promise((r) => setTimeout(r, 400));
      const { targetInfos: frameTargets } = await cdp.send('Target.getTargets');
      const oopif = frameTargets.find(
        (t) => t.type === 'iframe' && t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)
      );
      if (oopif) {
        const { sessionId: iframeSess } = await cdp.send('Target.attachToTarget', {
          targetId: oopif.targetId,
          flatten: true,
        });
        await cdp.send('Runtime.enable', {}, iframeSess);
        const frameState = await waitFor(
          () =>
            evalInSession(
              cdp,
              iframeSess,
              `({
                status: document.getElementById('status-badge')?.dataset?.status,
                badge: document.getElementById('status-badge')?.textContent,
                approveDisabled: document.getElementById('btn-approve')?.disabled,
                denyDisabled: document.getElementById('btn-deny')?.disabled
              })`
            ),
          { label: 'iframe frame-bust evaluated' }
        );
        assert.equal(frameState.status, 'framed');
        assert.match(frameState.badge, /Framing blocked|嵌入框架/i);
        assert.equal(frameState.approveDisabled, true);
        assert.equal(frameState.denyDisabled, true);
      }
      await cdp.send('Target.closeTarget', { targetId: frameHostTab.targetId });
      console.log(`  PASS: main_frame redirected cleanly (url=${payloadView.urlText}) and approve.html frame-bust verified.`);

      // =======================================================================
      // Scenario 4: Full WebAuthn E2E + B1 Unconsumed-Grant Network Isolation + Single-Use Replay Rejection
      // =======================================================================
      console.log('\n[E2E 4/10] Full WebAuthn E2E + B1 unconsumed-grant fetch isolation + single-use replay rejection...');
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

      const approve4Amount = await waitFor(
        () => evalInSession(cdp, approve4Session, 'document.getElementById("payload-amount")?.textContent'),
        { label: 'amount shown on approve.html' }
      );
      assert.equal(approve4Amount, '$1,999.00');

      // Step 4a: First click enrolls passkey on chrome-extension://<id>
      await clickSelectorWithMouse(cdp, approve4Session, '#btn-approve');
      await waitFor(
        async () => {
          const enrolled = await evalInSession(
            cdp,
            approve4Session,
            'document.getElementById("btn-approve")?.dataset?.enrolled'
          );
          return enrolled === 'true';
        },
        { label: 'WebAuthn passkey enrolled' }
      );

      // Step 4b: Second click verifies real ECDSA P-256 signature + UV flag and approves once (60s)
      await clickSelectorWithMouse(cdp, approve4Session, '#btn-approve');
      await waitFor(
        async () => {
          const status = await evalInSession(
            cdp,
            approve4Session,
            'document.getElementById("status-badge")?.dataset?.status'
          );
          return status === 'approved';
        },
        { label: 'WebAuthn assertion verified & approved' }
      );

      // Step 4c (B1 CRITICAL REGRESSION): While the DOM grant is approved-but-UNCONSUMED,
      // unauthorized fetch('/checkout') & fetch('/checkout/a-different-cart') MUST ALL BE BLOCKED (hits delta === 0)!
      const hitsBeforeB1Probe = fixture.state.checkoutHits;
      const b1ProbeResults = await evalInSession(
        cdp,
        shop4.sessionId,
        `Promise.all([
          fetch('/checkout', { method: 'POST' }).then(() => 'REACHED', () => 'BLOCKED'),
          fetch('/checkout', { method: 'POST' }).then(() => 'REACHED', () => 'BLOCKED'),
          fetch('/checkout/a-different-cart', { method: 'POST' }).then(() => 'REACHED', () => 'BLOCKED'),
          fetch('/checkout/a-different-cart', { method: 'POST' }).then(() => 'REACHED', () => 'BLOCKED'),
        ])`
      );
      assert.deepEqual(
        b1ProbeResults,
        ['BLOCKED', 'BLOCKED', 'BLOCKED', 'BLOCKED'],
        `B1: All 4 fetches during unconsumed DOM grant must be BLOCKED, got ${JSON.stringify(b1ProbeResults)}`
      );
      assert.equal(
        fixture.state.checkoutHits - hitsBeforeB1Probe,
        0,
        'B1: checkoutHits delta during unconsumed DOM grant MUST be 0'
      );

      // Step 4d: Now consume the single-use grant by clicking #pay ONCE -> server gets exactly 1 hit!
      await cdp.send('Page.bringToFront', {}, shop4.sessionId);
      await clickSelectorWithMouse(cdp, shop4.sessionId, '#pay');
      await waitFor(() => fixture.state.checkoutHits === 1, {
        timeoutMs: 8000,
        label: 'single approved checkout submission reaches server',
      });
      assert.equal(fixture.state.checkoutHits, 1);

      // Step 4e: Replay attempt + sendBeacon after relock -> MUST ALL BE REJECTED!
      await new Promise((r) => setTimeout(r, 1800));
      await cdp.send('Page.navigate', { url: `${fixture.baseUrl}/shop` }, shop4.sessionId);
      await waitFor(() => evalInSession(cdp, shop4.sessionId, 'Boolean(document.getElementById("pay"))'), {
        label: '/shop reloaded for replay test',
      });
      await evalInSession(cdp, shop4.sessionId, `navigator.sendBeacon('/checkout', 'amount=1999')`);
      await clickSelectorWithMouse(cdp, shop4.sessionId, '#pay');
      const replayApproveTarget = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'replay attempt blocked and opened new approve.html',
      });
      const replayReqId = new URL(replayApproveTarget.url).searchParams.get('req');
      if (replayReqId) seenReqIds.add(replayReqId);
      await new Promise((r) => setTimeout(r, 350));
      assert.equal(fixture.state.checkoutHits, 1, 'Replay attempt & sendBeacon MUST NOT hit /checkout a second time');

      const auditDecisions = await evalInSession(
        cdp,
        approve4Session,
        `chrome.runtime.sendMessage({ type: 'GET_STATE' }).then((s) => s.auditLog.map((e) => e.decision))`
      );
      assert.ok(auditDecisions.includes('approved'), 'Audit log must include approved');
      assert.ok(auditDecisions.includes('replayed-rejected'), 'Audit log must include replayed-rejected');
      console.log('  PASS: B1 unconsumed-grant 4x fetch blocked (delta=0), WebAuthn 1x approved (hits=1), replay & beacon rejected.');

      await cdp.send('Target.closeTarget', { targetId: replayApproveTarget.targetId });
      await cdp.send('Target.closeTarget', { targetId: approve4Target.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop4.targetId });

      // =======================================================================
      // Scenario 5: Mocked BYO Telegram Bot API E2E (Approve & Deny + Keepalive Port)
      // =======================================================================
      console.log('\n[E2E 5/10] Mocked BYO Telegram Bot API E2E (Approve & Deny + keepalive port)...');
      const optTab = await createPageSession(cdp, `chrome-extension://${extensionId}/options.html`);
      const mockSecretToken = '999999:E2E_MOCK_BOT_TOKEN_1234567890';
      await evalInSession(
        cdp,
        optTab.sessionId,
        `chrome.runtime.sendMessage({
          type: 'UPDATE_SETTINGS',
          settings: {
            telegram: {
              enabled: true,
              botToken: ${JSON.stringify(mockSecretToken)},
              chatId: '424242',
              apiBase: ${JSON.stringify(mockTg.baseUrl)},
              lastUpdateId: 0
            }
          }
        })`
      );

      // N1 check on trusted GET_STATE: even UI gets hasBotToken=true, NEVER raw botToken
      const uiStateJson = await evalInSession(
        cdp,
        optTab.sessionId,
        `chrome.runtime.sendMessage({ type: 'GET_STATE' }).then((s) => JSON.stringify(s))`
      );
      assert.equal(uiStateJson.includes(mockSecretToken), false, 'N1: GET_STATE must never return raw botToken');
      assert.equal(JSON.parse(uiStateJson).settings.telegram.hasBotToken, true);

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

      const sent1 = await waitFor(
        () => mockTg.sentMessages.find((m) => JSON.stringify(m).includes(`approve:${tgReqId1}`)),
        { label: 'Telegram sendMessage delivered' }
      );
      assert.equal(String(sent1.chat_id), '424242');
      assert.ok(sent1.text.includes('Delete this repository'));

      mockTg.enqueueCallback('424242', `approve:${tgReqId1}`);
      await waitFor(
        async () => {
          const info = await evalInSession(
            cdp,
            tgApproveSession,
            '({ status: document.getElementById("status-badge")?.dataset?.status, channel: document.getElementById("status-badge")?.dataset?.channel })'
          );
          return info && info.status === 'approved' && info.channel === 'telegram';
        },
        { label: 'approve.html live-updated via Telegram approve callback' }
      );
      assert.ok(mockTg.answeredCallbacks.length >= 1, 'answerCallbackQuery must be called');
      await cdp.send('Target.closeTarget', { targetId: tgApproveTarget.targetId });

      // Trigger blocked action #2 -> Deny via Telegram inline callback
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
          const status = await evalInSession(
            cdp,
            tgDenySession,
            'document.getElementById("status-badge")?.dataset?.status'
          );
          return status === 'denied';
        },
        { label: 'approve.html live-updated via Telegram deny callback' }
      );
      console.log('  PASS: Telegram sendMessage + getUpdates Approve & Deny live callbacks + N1 redacted GET_STATE verified.');
      await cdp.send('Target.closeTarget', { targetId: tgDenyTarget.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop5.targetId });
      await cdp.send('Target.closeTarget', { targetId: optTab.targetId });

      // =======================================================================
      // Scenario 6: Zero-False-Positive Regression (incl. N8 /en-us/docs/billing/pay)
      // =======================================================================
      console.log('\n[E2E 6/10] Zero-false-positive regression (/blog, /docs, /en-us/docs [N8], ?q=stripe+checkout, safe buttons)...');
      const safeUrls = [
        `${fixture.baseUrl}/blog/stripe-checkout`,
        `${fixture.baseUrl}/docs/billing/pay`,
        `${fixture.baseUrl}/en-us/docs/billing/pay`,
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
      console.log('  PASS: Zero false positives on editorial paths (incl. /en-us/docs), query strings, and safe buttons.');

      // =======================================================================
      // Scenario 7: B3 Regression — Open Shadow DOM Payment Button Interception
      // =======================================================================
      console.log('\n[E2E 7/10] B3 Regression — Open Shadow DOM <pay-btn> payment button intercepted...');
      const shop7 = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(
        () =>
          evalInSession(
            cdp,
            shop7.sessionId,
            'Boolean(document.getElementById("shadow-pay-host")?.shadowRoot?.getElementById("shadow-pay"))'
          ),
        { label: 'open shadow DOM pay button rendered' }
      );

      // Click the real button coordinates inside the open shadow root via CDP mouse event
      const shadowBox = await evalInSession(
        cdp,
        shop7.sessionId,
        `(() => {
          const btn = document.getElementById('shadow-pay-host').shadowRoot.getElementById('shadow-pay');
          btn.scrollIntoView({ block: 'center' });
          const r = btn.getBoundingClientRect();
          return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
        })()`
      );
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: shadowBox.x, y: shadowBox.y }, shop7.sessionId);
      await cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mousePressed', x: shadowBox.x, y: shadowBox.y, button: 'left', clickCount: 1 },
        shop7.sessionId
      );
      await cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mouseReleased', x: shadowBox.x, y: shadowBox.y, button: 'left', clickCount: 1 },
        shop7.sessionId
      );

      const shadowApprove = await waitFor(() => findApproveTarget(cdp, extensionId, seenReqIds), {
        label: 'approve.html opened for open Shadow DOM click',
      });
      const shadowReqId = new URL(shadowApprove.url).searchParams.get('req');
      if (shadowReqId) seenReqIds.add(shadowReqId);
      await new Promise((r) => setTimeout(r, 250));
      const shadowPayCount = await evalInSession(cdp, shop7.sessionId, 'window.__shadowPay || 0');
      assert.equal(shadowPayCount, 0, 'B3: Open Shadow DOM Pay button click MUST be intercepted (__shadowPay=0)');
      console.log('  PASS: Open Shadow DOM <pay-btn> click hard-blocked via composedPath() (__shadowPay=0).');
      await cdp.send('Target.closeTarget', { targetId: shadowApprove.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop7.targetId });

      // =======================================================================
      // Scenario 8: N1 Regression — Content Script Isolation (No storage.local Bot Token, Privileged Messages Rejected)
      // =======================================================================
      console.log('\n[E2E 8/10] N1 Regression — Content script cannot read Bot Token or send privileged messages...');
      const shop8 = await createPageSession(cdp, 'about:blank');
      let isolatedContextId = null;
      const offCtx = cdp.onEvent((evt) => {
        if (evt.method === 'Runtime.executionContextCreated' && evt.sessionId === shop8.sessionId) {
          const ctx = evt.params?.context;
          if (ctx?.auxData?.type === 'isolated' && String(ctx.origin || '').includes(extensionId)) {
            isolatedContextId = ctx.id;
          }
        }
      });
      await cdp.send('Page.navigate', { url: `${fixture.baseUrl}/shop` }, shop8.sessionId);
      await waitFor(() => isolatedContextId !== null, { label: 'Agent2FA isolated world context' });
      offCtx();

      const csProbe = await cdp.send(
        'Runtime.evaluate',
        {
          contextId: isolatedContextId,
          awaitPromise: true,
          returnByValue: true,
          expression: `(async () => {
            let storageError = null;
            let storageDump = '';
            try {
              const raw = await chrome.storage.local.get(null);
              storageDump = JSON.stringify(raw);
            } catch (e) {
              storageError = String(e?.message || e);
            }
            const getStateRes = await chrome.runtime.sendMessage({ type: 'GET_STATE' });
            const disarmRes = await chrome.runtime.sendMessage({ type: 'SET_AGENT_MODE', enabled: false });
            const clearRes = await chrome.runtime.sendMessage({ type: 'CLEAR_AUDIT_LOG' });
            const configRes = await chrome.runtime.sendMessage({ type: 'GET_GUARD_CONFIG' });
            return {
              storageError,
              storageLeakedToken: storageDump.includes(${JSON.stringify(mockSecretToken)}),
              getStateRes,
              disarmRes,
              clearRes,
              configRes,
            };
          })()`,
        },
        shop8.sessionId
      );
      const probeVal = csProbe.result?.value;
      assert.equal(probeVal.storageLeakedToken, false, 'N1: Content script must NEVER read botToken from storage.local');
      assert.equal(probeVal.getStateRes?.ok, false, 'N1: Content script GET_STATE must be rejected');
      assert.equal(probeVal.disarmRes?.ok, false, 'N1: Content script SET_AGENT_MODE must be rejected');
      assert.equal(probeVal.clearRes?.ok, false, 'N1: Content script CLEAR_AUDIT_LOG must be rejected');
      assert.equal(probeVal.configRes?.agentMode, true, 'N1: Agent mode must remain ARMED after rejected disarm attempt');
      assert.equal(
        JSON.stringify(probeVal.configRes).includes(mockSecretToken),
        false,
        'N1: GET_GUARD_CONFIG must never contain botToken'
      );
      console.log(`  PASS: Content script isolated (storageError=${probeVal.storageError || 'empty'}, privileged messages rejected, agentMode=true).`);
      await cdp.send('Target.closeTarget', { targetId: shop8.targetId });

      // =======================================================================
      // Scenario 9: R2-N1 Regression — PROCEED_APPROVED_DNR navigates token-bearing path ONCE then re-locks
      // =======================================================================
      console.log('\n[E2E 9/10] R2-N1 Regression — PROCEED_APPROVED_DNR navigates token-bearing path once then re-locks...');
      const hitsBeforeR2N1 = fixture.state.checkoutHits;
      const tokenPath = '/checkout/cs_live_testtoken123456';
      const dnrTokenTab = await createPageSession(cdp, `${fixture.baseUrl}${tokenPath}?sig=sk_live_secret9999999999`);
      await waitFor(
        async () => {
          const url = await evalInSession(cdp, dnrTokenTab.sessionId, 'location.href');
          return url.startsWith(`chrome-extension://${extensionId}/approve.html`);
        },
        { label: 'token-bearing /checkout/cs_live_... redirected to approve.html' }
      );

      // Verify UI displays strictly redacted URL (never raw cs_live token)
      const dnrView = await waitFor(
        async () => {
          const urlText = await evalInSession(cdp, dnrTokenTab.sessionId, 'document.getElementById("payload-url")?.textContent');
          const reqShort = await evalInSession(cdp, dnrTokenTab.sessionId, 'document.getElementById("payload-reqid")?.textContent');
          if (urlText && urlText !== '—' && reqShort && reqShort !== '—') return { urlText, reqShort };
          return null;
        },
        { label: 'approve.html loaded redacted token-bearing URL' }
      );
      assert.equal(dnrView.urlText.includes('cs_live_testtoken123456'), false, 'R2-N1: UI URL must remain redacted');
      assert.equal(dnrView.urlText.includes('[REDACTED_TOKEN]'), true, 'R2-N1: UI URL must show [REDACTED_TOKEN]');
      assert.equal(fixture.state.checkoutHits - hitsBeforeR2N1, 0, 'Must not hit server before approval');

      // Approve via WebAuthn on this tab (reusing enrolled passkey via virtual authenticator)
      await cdp.send('WebAuthn.enable', {}, dnrTokenTab.sessionId);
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
        dnrTokenTab.sessionId
      );

      // Re-enroll fresh credential on this virtual authenticator for clean verification
      await evalInSession(
        cdp,
        dnrTokenTab.sessionId,
        `(async () => {
          window.__r2n1PreReload = true;
          await chrome.runtime.sendMessage({ type: 'SAVE_WEBAUTHN_CREDENTIAL', credential: null });
        })()`
      );
      await cdp.send('Page.reload', {}, dnrTokenTab.sessionId);
      await waitFor(
        () =>
          evalInSession(
            cdp,
            dnrTokenTab.sessionId,
            '!window.__r2n1PreReload && document.getElementById("btn-approve")?.dataset?.enrolled === "false" && document.getElementById("payload-url")?.textContent?.includes("[REDACTED_TOKEN]")'
          ),
        { label: 'approve.html reloaded cleanly for R2-N1 WebAuthn' }
      );

      // First click enrolls passkey on this virtual authenticator
      await clickSelectorWithMouse(cdp, dnrTokenTab.sessionId, '#btn-approve');
      await waitFor(
        () =>
          evalInSession(
            cdp,
            dnrTokenTab.sessionId,
            'document.getElementById("btn-approve")?.dataset?.enrolled === "true"'
          ),
        { label: 'R2-N1 passkey enrolled' }
      );
      // Second click approves DNR request
      await clickSelectorWithMouse(cdp, dnrTokenTab.sessionId, '#btn-approve');
      await waitFor(
        () =>
          evalInSession(
            cdp,
            dnrTokenTab.sessionId,
            'document.getElementById("status-badge")?.dataset?.status === "approved" && !document.getElementById("proceed-wrap")?.hidden'
          ),
        { label: 'R2-N1 approved and Continue button visible' }
      );

      // Click Continue to site -> triggers PROCEED_APPROVED_DNR -> navigates to exact unredacted path ONCE!
      await clickSelectorWithMouse(cdp, dnrTokenTab.sessionId, '#btn-proceed');
      await waitFor(
        async () => {
          const cur = await evalInSession(cdp, dnrTokenTab.sessionId, 'location.href');
          return cur === `${fixture.baseUrl}${tokenPath}`;
        },
        { timeoutMs: 8000, label: 'PROCEED_APPROVED_DNR navigated cleanly to exact unredacted token path' }
      );
      await waitFor(() => fixture.state.checkoutHits === hitsBeforeR2N1 + 1, {
        label: 'token-bearing checkout path hit server exactly once',
      });
      assert.equal(fixture.state.checkoutHits, hitsBeforeR2N1 + 1);
      assert.equal(fixture.state.checkoutRequests.at(-1)?.path, tokenPath);

      // Wait briefly for onUpdated grant consumption + DNR relock, then revisit same token path -> MUST redirect back to approve.html!
      await new Promise((r) => setTimeout(r, 400));
      await cdp.send('Page.navigate', { url: `${fixture.baseUrl}${tokenPath}` }, dnrTokenTab.sessionId);
      await waitFor(
        async () => {
          const cur = await evalInSession(cdp, dnrTokenTab.sessionId, 'location.href');
          return cur.startsWith(`chrome-extension://${extensionId}/approve.html`);
        },
        { label: 're-locked token-bearing path redirected back to approve.html' }
      );
      assert.equal(
        fixture.state.checkoutHits,
        hitsBeforeR2N1 + 1,
        'R2-N1: Second navigation to token-bearing path MUST NOT hit server after single-use consumption'
      );
      console.log('  PASS: PROCEED_APPROVED_DNR navigated exact unredacted cs_live path once (hits+1), then re-locked.');
      await cdp.send('Target.closeTarget', { targetId: dnrTokenTab.targetId });

      // =======================================================================
      // Scenario 10: N2 Regression — Repeated clicks / card-field keystrokes reuse single pending request & single approve tab
      // =======================================================================
      console.log('\n[E2E 10/10] N2 Regression — Repeated card-field inputs & clicks reuse single pending request & single approve tab...');
      // Close any leftover approve.html tabs before counting
      const { targetInfos: preN2Targets } = await cdp.send('Target.getTargets');
      for (const t of preN2Targets) {
        if (t.type === 'page' && t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)) {
          await cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => undefined);
        }
      }

      const shop10 = await createPageSession(cdp, `${fixture.baseUrl}/shop`);
      await waitFor(() => evalInSession(cdp, shop10.sessionId, 'Boolean(document.getElementById("card-input"))'), {
        label: '/shop ready for N2 dedup test',
      });

      // Fire 5 rapid input events into the cc-number field (simulating typing a card number)
      await evalInSession(
        cdp,
        shop10.sessionId,
        `(() => {
          const input = document.getElementById('card-input');
          for (const v of ['4', '42', '424', '4242', '4242 4242']) {
            input.value = v;
            input.dispatchEvent(new Event('input', { bubbles: true }));
          }
        })()`
      );

      const cardApprove = await waitFor(
        async () => {
          const { targetInfos } = await cdp.send('Target.getTargets');
          return targetInfos.find(
            (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)
          );
        },
        { label: 'single approve.html opened for card-field inputs' }
      );
      await new Promise((r) => setTimeout(r, 400));

      const { targetInfos: afterCardTargets } = await cdp.send('Target.getTargets');
      const cardApproveTabs = afterCardTargets.filter(
        (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)
      );
      assert.equal(
        cardApproveTabs.length,
        1,
        `N2: Expected exactly 1 approve tab after 5 card-field inputs, got ${cardApproveTabs.length}`
      );
      const cardReqId = new URL(cardApprove.url).searchParams.get('req');
      if (cardReqId) seenReqIds.add(cardReqId);

      // Fire 2 more card-field inputs and confirm STILL only 1 approve tab with the exact same reqId!
      await evalInSession(
        cdp,
        shop10.sessionId,
        `(() => {
          const input = document.getElementById('card-input');
          input.value = '4242 4242 4242';
          input.dispatchEvent(new Event('input', { bubbles: true }));
          input.value = '4242 4242 4242 4242';
          input.dispatchEvent(new Event('input', { bubbles: true }));
        })()`
      );
      await new Promise((r) => setTimeout(r, 400));
      const { targetInfos: afterMoreCardTargets } = await cdp.send('Target.getTargets');
      const cardApproveTabs2 = afterMoreCardTargets.filter(
        (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${extensionId}/approve.html`)
      );
      assert.equal(cardApproveTabs2.length, 1, 'N2: Additional card-field keystrokes must reuse the single approve tab');
      assert.equal(new URL(cardApproveTabs2[0].url).searchParams.get('req'), cardReqId);

      await cdp.send('Target.closeTarget', { targetId: cardApprove.targetId });
      await cdp.send('Target.closeTarget', { targetId: shop10.targetId });
      console.log('  PASS: 7 card-field input events reused 1 pending request and 1 approve.html tab.');

      console.log('\nALL 10 ADVERSARIAL E2E SCENARIOS + PROD PRE-CHECK PASSED!\n');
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
