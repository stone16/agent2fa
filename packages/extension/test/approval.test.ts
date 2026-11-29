import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ApprovalManager,
  PENDING_REQUEST_TTL_MS,
  SINGLE_USE_GRANT_TTL_MS,
} from '../src/background/approval.js';
import { compileDnrSessionRules } from '../src/background/dnr.js';
import { MemoryStorageAdapter } from '../src/shared/storage.js';

describe('ApprovalManager — fail-closed state machine, 60s single-use grant & audit redaction', () => {
  it('enforces exact host + actionHash binding, single-use consumption, and replay rejection', async () => {
    let now = 1_700_000_000_000;
    const manager = new ApprovalManager(new MemoryStorageAdapter(), () => now);

    const req = await manager.createRequest({
      tabId: 1,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_123',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_123?secret=sk_live_1234567890abcdef',
      category: 'payment_action',
      ruleId: 'pay.action.en_keyword',
      actionText: 'Pay $1,999.00 with card 4242 4242 4242 4242',
      amount: '$1,999.00',
      reason: 'Blocked payment button',
      source: 'dom',
    });

    // Sanitization verified on request creation
    assert.equal(req.sanitizedUrl, 'https://checkout.stripe.com/c/pay/cs_123');
    assert.equal(req.actionText.includes('4242'), false);
    assert.equal(req.actionText.includes('[REDACTED_CARD]'), true);

    // Before approval: consume must fail closed
    const pre = await manager.consumeGrant({ host: req.host, actionHash: req.actionHash });
    assert.equal(pre.allowed, false);
    assert.equal(pre.reason, 'no_grant');

    // Approve via WebAuthn
    const approved = await manager.approveRequest(req.requestId, 'webauthn');
    assert.equal(approved.ok, true);
    if (!approved.ok) return;
    assert.equal(approved.grant.expiresAt, now + SINGLE_USE_GRANT_TTL_MS);

    // Wrong host MUST fail closed
    const wrongHost = await manager.consumeGrant({ host: 'evil.example', actionHash: req.actionHash });
    assert.equal(wrongHost.allowed, false);

    // Wrong actionHash MUST fail closed
    const wrongHash = await manager.consumeGrant({ host: req.host, actionHash: '0'.repeat(64) });
    assert.equal(wrongHash.allowed, false);

    // Exact match succeeds ONCE
    const firstConsume = await manager.consumeGrant({ host: req.host, actionHash: req.actionHash });
    assert.equal(firstConsume.allowed, true);
    assert.equal(firstConsume.reason, 'consumed');

    // Second attempt (replay) MUST be rejected and logged as replayed-rejected
    const replay = await manager.consumeGrant({ host: req.host, actionHash: req.actionHash });
    assert.equal(replay.allowed, false);
    assert.equal(replay.reason, 'replayed');

    const state = await manager.getState();
    assert.ok(state.auditLog.some((e) => e.decision === 'replayed-rejected'));
    assert.ok(state.auditLog.every((e) => !e.actionText.includes('4242') && !e.sanitizedUrl.includes('sk_live')));
  });

  it('strictly expires single-use grants after 60s and pending requests after 120s (fail-closed)', async () => {
    let now = 1_700_000_000_000;
    const manager = new ApprovalManager(new MemoryStorageAdapter(), () => now);

    // 1. Grant expiry after 60s
    const req1 = await manager.createRequest({
      tabId: 1,
      host: 'shop.example',
      pathname: '/checkout',
      sanitizedUrl: 'https://shop.example/checkout',
      category: 'payment_action',
      ruleId: 'pay.action.en_keyword',
      actionText: 'Place Order',
      reason: 'Blocked',
      source: 'dom',
    });
    const app1 = await manager.approveRequest(req1.requestId, 'telegram');
    assert.equal(app1.ok, true);

    now += SINGLE_USE_GRANT_TTL_MS + 1;
    const expiredConsume = await manager.consumeGrant({ host: req1.host, actionHash: req1.actionHash });
    assert.equal(expiredConsume.allowed, false);
    assert.equal(expiredConsume.reason, 'expired');

    // 2. Pending request expiry after 120s
    const req2 = await manager.createRequest({
      tabId: 2,
      host: 'github.com',
      pathname: '/stone16/agent2fa/settings',
      sanitizedUrl: 'https://github.com/stone16/agent2fa/settings',
      category: 'destructive_action',
      ruleId: 'danger.action.delete_repo',
      actionText: 'Delete this repository',
      reason: 'Blocked',
      source: 'dom',
    });
    now += PENDING_REQUEST_TTL_MS + 1;
    const lateApprove = await manager.approveRequest(req2.requestId, 'webauthn');
    assert.equal(lateApprove.ok, false);
  });

  it('denying a request keeps DNR locked and blocks subsequent approval', async () => {
    const manager = new ApprovalManager(new MemoryStorageAdapter());
    const req = await manager.createRequest({
      tabId: 3,
      host: 'dash.cloudflare.com',
      pathname: '/dns',
      sanitizedUrl: 'https://dash.cloudflare.com/dns',
      category: 'destructive_action',
      ruleId: 'danger.action.dns_domain',
      actionText: 'Delete DNS record',
      reason: 'Blocked',
      source: 'dom',
    });

    const denied = await manager.denyRequest(req.requestId, 'manual-deny');
    assert.equal(denied.ok, true);
    assert.equal((await manager.listActiveDnrGrants()).length, 0);

    const afterDeny = await manager.approveRequest(req.requestId, 'webauthn');
    assert.equal(afterDeny.ok, false);
  });

  it('keeps unconsumed DOM grants out of DNR, consumes DNR grants by exact grantId, blocks ping, and supports locale prefixes (B1/B2/N8)', async () => {
    const manager = new ApprovalManager(new MemoryStorageAdapter());

    // 1. DOM grant must NOT appear in listActiveDnrGrants() (B1)
    const domReq = await manager.createRequest({
      tabId: 10,
      host: 'localhost',
      pathname: '/shop',
      sanitizedUrl: 'http://localhost:8080/shop',
      category: 'payment_action',
      ruleId: 'pay.action.en_keyword',
      actionText: 'Pay $1,999.00',
      reason: 'Blocked',
      source: 'dom',
    });
    const domApp = await manager.approveRequest(domReq.requestId, 'webauthn');
    assert.equal(domApp.ok, true);
    assert.equal((await manager.listActiveDnrGrants()).length, 0);

    // 2. DNR grant appears in listActiveDnrGrants() and is consumed strictly by grantId
    const dnrReq1 = await manager.createRequest({
      tabId: 11,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cart-a',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cart-a',
      category: 'payment_url',
      ruleId: 'pay.gateway.stripe',
      actionText: 'Navigate to checkout',
      reason: 'Blocked',
      source: 'dnr',
    });
    const dnrReq2 = await manager.createRequest({
      tabId: 12,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cart-b',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cart-b',
      category: 'payment_url',
      ruleId: 'pay.gateway.stripe',
      actionText: 'Navigate to checkout B',
      reason: 'Blocked',
      source: 'dnr',
    });
    const dnrApp1 = await manager.approveRequest(dnrReq1.requestId, 'webauthn');
    const dnrApp2 = await manager.approveRequest(dnrReq2.requestId, 'webauthn');
    assert.equal(dnrApp1.ok, true);
    assert.equal(dnrApp2.ok, true);
    if (!dnrApp1.ok || !dnrApp2.ok) return;

    assert.equal((await manager.listActiveDnrGrants()).length, 2);
    const consumed1 = await manager.consumeGrantById(dnrApp1.grant.grantId);
    assert.equal(consumed1?.grantId, dnrApp1.grant.grantId);
    const remaining = await manager.listActiveDnrGrants();
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0]?.grantId, dnrApp2.grant.grantId);

    // 3. DNR compilation checks: paused=0, ping included (B2), scoped allow has tabIds + pathname + main_frame (B1), locale prefix (N8)
    const paused = compileDnrSessionRules({ agentMode: false, extensionId: 'testid' });
    assert.equal(paused.length, 0);

    const armed = compileDnrSessionRules({
      agentMode: true,
      extensionId: 'testid',
      scopedAllows: [
        {
          host: 'checkout.stripe.com',
          pathname: '/c/pay/cart-b',
          tabId: 12,
          mainFrameOnly: true,
        },
      ],
    });
    assert.ok(armed.length > 10);

    const genericBlock = armed.find((r) => r.priority === 10 && r.action.type === 'block');
    assert.ok(genericBlock);
    assert.ok(genericBlock.condition.resourceTypes?.includes('ping' as chrome.declarativeNetRequest.ResourceType));

    const unlockRule = armed.find((r) => r.priority === 100);
    assert.ok(unlockRule);
    assert.deepEqual(unlockRule.condition.requestDomains, ['checkout.stripe.com']);
    assert.deepEqual(unlockRule.condition.tabIds, [12]);
    assert.deepEqual(unlockRule.condition.resourceTypes, ['main_frame']);
    assert.match(unlockRule.condition.regexFilter ?? '', /\/c\/pay\/cart-b/);

    const editorialAllow = armed.find((r) => r.priority === 20 && r.action.type === 'allow');
    assert.ok(editorialAllow);
    assert.ok(editorialAllow.condition.excludedRequestDomains?.includes('checkout.stripe.com'));
    assert.match(editorialAllow.condition.regexFilter ?? '', /\[a-z\]\{2\}\(\?:-\[a-z\]\{2,4\}\)\?/);
  });

  it('deduplicates repeated pending requests for the same (tabId, host, actionHash) (N2) and preserves targetOrigin for DNR proceed (R2-N1)', async () => {
    let now = 1_700_000_000_000;
    const manager = new ApprovalManager(new MemoryStorageAdapter(), () => now);

    const first = await manager.createOrReusePendingRequest({
      tabId: 42,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_live_testtoken123456',
      targetOrigin: 'https://checkout.stripe.com',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_testtoken123456?secret=sk_live_abc1234567890',
      category: 'payment_form',
      ruleId: 'pay.form.card_field',
      actionText: 'Payment card field input [REDACTED_CARD]',
      reason: 'Blocked card field input',
      source: 'form',
    });
    assert.equal(first.reused, false);
    // Display URL is strictly redacted while unredacted pathname + targetOrigin stay internal for DNR proceed
    assert.equal(first.request.sanitizedUrl, 'https://checkout.stripe.com/c/pay/[REDACTED_TOKEN]');
    assert.equal(first.request.pathname, '/c/pay/cs_live_testtoken123456');
    assert.equal(first.request.targetOrigin, 'https://checkout.stripe.com');

    // Second & third keystrokes on same tab/host/actionHash MUST reuse the exact same pending requestId
    const second = await manager.createOrReusePendingRequest({
      tabId: 42,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_live_testtoken123456',
      targetOrigin: 'https://checkout.stripe.com',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_testtoken123456',
      category: 'payment_form',
      ruleId: 'pay.form.card_field',
      actionText: 'Payment card field input [REDACTED_CARD]',
      reason: 'Blocked card field input',
      source: 'form',
    });
    assert.equal(second.reused, true);
    assert.equal(second.request.requestId, first.request.requestId);

    // Different tabId MUST get its own pending request
    const otherTab = await manager.createOrReusePendingRequest({
      tabId: 99,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_live_testtoken123456',
      targetOrigin: 'https://checkout.stripe.com',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_testtoken123456',
      category: 'payment_form',
      ruleId: 'pay.form.card_field',
      actionText: 'Payment card field input [REDACTED_CARD]',
      reason: 'Blocked card field input',
      source: 'form',
    });
    assert.equal(otherTab.reused, false);
    assert.notEqual(otherTab.request.requestId, first.request.requestId);

    // Audit log must only contain 1 blocked entry for tab 42 (not spammed on keystroke #2)
    const state = await manager.getState();
    assert.equal(state.auditLog.length, 2);
    assert.ok(state.auditLog.every((e) => !e.sanitizedUrl.includes('cs_live_testtoken123456')));
  });
});
