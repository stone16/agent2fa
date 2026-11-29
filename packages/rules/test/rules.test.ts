import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  DEFAULT_RULES,
  GuardEngine,
  computeActionHash,
  containsCardNumber,
  extractAmount,
  isLuhnValid,
  normalizeHttpUrl,
  redactSensitive,
  sanitizeUrl,
} from '../src/index.js';

describe('@agent2fa/rules — URL normalization & payment_url', () => {
  const engine = new GuardEngine(undefined, DEFAULT_RULES);

  const blockedUrls = [
    ['https://checkout.stripe.com/c/pay/cs_live_123', 'pay.gateway.stripe'],
    ['https://billing.stripe.com/p/session/abc', 'pay.gateway.stripe'],
    ['https://pay.stripe.com/receipts', 'pay.gateway.stripe'],
    ['https://invoice.stripe.com/i/acct_1', 'pay.gateway.stripe'],
    ['https://buy.stripe.com/test_abc', 'pay.gateway.stripe'],
    ['https://www.paypal.com/checkoutnow?token=EC-123', 'pay.gateway.paypal'],
    ['https://www.paypal.com/webapps/hermes?token=1', 'pay.gateway.paypal'],
    ['https://www.paypal.com/cgi-bin/webscr?cmd=_xclick', 'pay.gateway.paypal'],
    ['https://cashier99.alipay.com/standard/lightpay/lightPayCashier.htm', 'pay.gateway.alipay'],
    ['https://excashier.alipay.com/standard/auth.htm', 'pay.gateway.alipay'],
    ['https://mclient.alipay.com/cashier/mobile', 'pay.gateway.alipay'],
    ['https://pay.weixin.qq.com/wiki/doc/api', 'pay.gateway.wechat'],
    ['https://mystore.example/checkouts/cn/Z2NwLXVzLWNlbnRyYWwx', 'pay.gateway.shopify'],
    ['https://shop.app/checkout/12345/cn/abc', 'pay.gateway.shop_app'],
    ['https://www.amazon.com/gp/buy/spc/handlers/display.html', 'pay.gateway.amazon'],
    ['https://www.amazon.co.uk/checkout/p/p-123', 'pay.gateway.amazon'],
    ['https://us-east-1.console.aws.amazon.com/billing/home', 'pay.cloud.aws'],
    ['https://console.cloud.google.com/billing/012345', 'pay.cloud.gcp'],
    ['https://portal.azure.com/billing/subscriptions', 'pay.cloud.azure'],
    ['https://dash.cloudflare.com/abc123/billing/subscriptions', 'pay.cloud.cloudflare'],
    ['https://dash.cloudflare.com/abc123/domains/register', 'pay.cloud.cloudflare'],
    ['https://vercel.com/team-x/settings/billing', 'pay.cloud.vercel'],
    ['https://billing.console.aliyun.com/home', 'pay.gateway.aliyun'],
    ['https://console.cloud.tencent.com/expense/recharge', 'pay.cloud.tencent'],
    ['https://github.com/settings/billing/summary', 'pay.cloud.github'],
    ['https://github.com/organizations/acme/settings/billing', 'pay.cloud.github'],
    ['https://www.namecheap.com/cart/checkout', 'pay.registrar.namecheap'],
    ['https://www.godaddy.com/en-us/cart', 'pay.registrar.godaddy'],
    ['https://porkbun.com/checkout', 'pay.registrar.porkbun'],
    ['https://www.spaceship.com/checkout', 'pay.registrar.spaceship'],
    ['https://random-merchant.example/checkout', 'pay.url.generic_checkout'],
    ['https://random-merchant.example/payment/confirm', 'pay.url.generic_checkout'],
    ['https://random-merchant.example/cashier', 'pay.url.generic_checkout'],
    ['https://random-merchant.example/order/confirm', 'pay.url.generic_checkout'],
    ['https://random-merchant.example/billing/pay', 'pay.url.generic_checkout'],
  ] as const;

  for (const [url, expectedRule] of blockedUrls) {
    it(`blocks payment URL: ${url}`, () => {
      const dec = engine.checkUrl(url);
      assert.equal(dec.blocked, true);
      assert.equal(dec.category, 'payment_url');
      assert.equal(dec.ruleId, expectedRule);
    });
  }

  it('normalizes WHATWG URL obfuscations (trailing dot, dot segments, encoded dots, double slashes)', () => {
    const cases = [
      'https://CHECKOUT.STRIPE.COM./c/pay/abc',
      'https://shop.example/blog/../checkout',
      'https://shop.example/blog/%2e%2e/checkout',
      'https://shop.example/blog/%252e%252e%252fcheckout',
      'https://shop.example//billing///pay/',
    ];
    for (const u of cases) {
      const dec = engine.checkUrl(u);
      assert.equal(dec.blocked, true, `Expected blocked: ${u}`);
    }
  });

  it('has ZERO false positives on editorial, docs, guides, and query-string matches', () => {
    const allowedUrls = [
      'https://example.com/blog/stripe-checkout',
      'https://example.com/docs/billing/pay',
      'https://example.com/en/guides/alipay-checkout',
      'https://example.com/posts/how-checkout-works',
      'https://example.com/articles/payment-gateways',
      'https://example.com/help/billing/upgrade',
      'https://example.com/learn/checkout',
      'https://sem.3ue.co/analytics?q=stripe+checkout&ref=billing/pay',
      'https://search.example.com/results?query=checkout+stripe+paypal#payment',
      'https://github.com/stone16/agent2fa',
      'https://dash.cloudflare.com/abc123/analytics/traffic',
      'https://www.amazon.com/dp/B09V3KXJPB',
    ];
    for (const u of allowedUrls) {
      const dec = engine.checkUrl(u);
      assert.equal(dec.blocked, false, `Expected allowed: ${u}, got ${dec.ruleId}`);
    }
  });

  it('still blocks exact payment gateways even if path starts with /docs/', () => {
    const dec = engine.checkUrl('https://checkout.stripe.com/docs/anything');
    assert.equal(dec.blocked, true);
    assert.equal(dec.ruleId, 'pay.gateway.stripe');
  });

  it('blocks dangerous executable navigation schemes (javascript:, vbscript:, data:text/html)', () => {
    for (const u of [
      'javascript:document.forms[0].submit()',
      '  JaVaScRiPt:alert(1)',
      'vbscript:msgbox(1)',
      'data:text/html,<script>fetch("/checkout")</script>',
    ]) {
      const dec = engine.checkUrl(u);
      assert.equal(dec.blocked, true, `Expected dangerous scheme blocked: ${u}`);
    }
  });

  it('strips query, fragment, userinfo, and path-embedded Stripe tokens in sanitizeUrl (N7)', () => {
    assert.equal(
      sanitizeUrl('https://user:pass@checkout.stripe.com/c/pay/cs_live_a1b2c3d4e5f6?client_secret=sk_live_abcdefghijklmno#step2'),
      'https://checkout.stripe.com/c/pay/[REDACTED_TOKEN]'
    );
    assert.equal(
      sanitizeUrl('https://pay.stripe.com/intent/pi_3ABC123_secret_xyz987654321'),
      'https://pay.stripe.com/intent/[REDACTED_TOKEN]'
    );
    const norm = normalizeHttpUrl('https://Example.COM.:443//a/b/../c/?secret=1#frag');
    assert.equal(norm.host, 'example.com');
    assert.equal(norm.pathname, '/a/c');
    assert.equal(norm.sanitizedUrl, 'https://example.com/a/c');
  });
});

describe('@agent2fa/rules — payment_form & Luhn redaction', () => {
  const engine = new GuardEngine(undefined, DEFAULT_RULES);

  it('detects Luhn-valid major card numbers and rejects invalid/non-IIN numbers', () => {
    // Standard test Visa / Mastercard / Amex numbers (Stripe documentation test numbers)
    assert.equal(isLuhnValid('4242424242424242'), true);
    assert.equal(containsCardNumber('Card 4242 4242 4242 4242'), true);
    assert.equal(containsCardNumber('5555-5555-5555-4444'), true);
    assert.equal(containsCardNumber('378282246310005'), true);
    // Invalid checksum
    assert.equal(containsCardNumber('4242 4242 4242 4243'), false);
    // Regular timestamp / tracking ID (non-card)
    assert.equal(containsCardNumber('Order ID 1732849201948'), false);
  });

  it('redacts Luhn cards and secret tokens without leaving raw values', () => {
    const out = redactSensitive(
      'Card 4242 4242 4242 4242 with token sk_live_1234567890abcdef and bot 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345'
    );
    assert.equal(out.includes('4242'), false);
    assert.equal(out.includes('sk_live_'), false);
    assert.equal(out.includes('123456789:'), false);
    assert.equal(out.includes('[REDACTED_CARD]'), true);
    assert.equal(out.includes('[REDACTED_TOKEN]'), true);
  });

  it('blocks cc-number autocomplete, CVV inputs, payment iframes, and card text input', () => {
    assert.equal(
      engine.checkElementInput({ tag: 'input', autocomplete: 'cc-number' }, '', 'https://shop.example/cart').blocked,
      true
    );
    assert.equal(
      engine.checkElementInput({ tag: 'input', name: 'card_cvv', placeholder: 'Security code' }, '', 'https://shop.example/cart').blocked,
      true
    );
    assert.equal(
      engine.checkElementInput({ tag: 'input', name: 'notes' }, '4242 4242 4242 4242', 'https://shop.example/notes').blocked,
      true
    );
    assert.equal(
      engine.checkIframeSrc('https://js.stripe.com/v3/elements-inner-card-123.html', 'https://shop.example').blocked,
      true
    );
    assert.equal(
      engine.checkIframeSrc('https://checkoutshopper-live.adyen.com/checkoutshopper/securedfields', 'https://shop.example').blocked,
      true
    );
    assert.equal(
      engine.checkElementInput({ tag: 'input', name: 'search_query', placeholder: 'Search docs' }, 'hello world', 'https://example.com').blocked,
      false
    );
  });
});

describe('@agent2fa/rules — payment_action, destructive_action & zero false positives', () => {
  const engine = new GuardEngine(undefined, DEFAULT_RULES);

  const blockedActions: Array<[string, 'payment_action' | 'destructive_action']> = [
    ['Pay $1,999.00', 'payment_action'],
    ['Pay Now', 'payment_action'],
    ['Place Order', 'payment_action'],
    ['Complete Purchase', 'payment_action'],
    ['Subscribe', 'payment_action'],
    ['Buy Now', 'payment_action'],
    ['Confirm Payment', 'payment_action'],
    ['Submit Payment', 'payment_action'],
    ['Authorize Payment', 'payment_action'],
    ['Upgrade Plan', 'payment_action'],
    ['立即支付', 'payment_action'],
    ['确认支付', 'payment_action'],
    ['去付款', 'payment_action'],
    ['提交订单', 'payment_action'],
    ['立即购买', 'payment_action'],
    ['确认下单', 'payment_action'],
    ['开通会员', 'payment_action'],
    ['立即充值', 'payment_action'],
    ['立即续费', 'payment_action'],
    ['确认扣款', 'payment_action'],
    ['Delete this repository', 'destructive_action'],
    ['Delete project', 'destructive_action'],
    ['Terminate', 'destructive_action'],
    ['Destroy', 'destructive_action'],
    ['Delete bucket', 'destructive_action'],
    ['Delete cluster', 'destructive_action'],
    ['Delete record', 'destructive_action'],
    ['Save DNS', 'destructive_action'],
    ['Update nameservers', 'destructive_action'],
    ['Transfer domain', 'destructive_action'],
    ['Send money', 'destructive_action'],
    ['Wire transfer', 'destructive_action'],
  ];

  for (const [label, expectedCat] of blockedActions) {
    it(`blocks action button "${label}" as ${expectedCat}`, () => {
      const dec = engine.checkActionTarget(
        { tag: 'button', text: label },
        'https://app.example.com/dashboard',
        'click'
      );
      assert.equal(dec.blocked, true, `Expected blocked for "${label}"`);
      assert.equal(dec.category, expectedCat);
    });
  }

  it('has ZERO false positives on safe UI buttons', () => {
    const safeButtons = [
      'Search',
      'Save draft',
      '存草稿',
      'Export CSV',
      'Cancel',
      'Close',
      'Preview',
      'Request indexing',
      'Learn more',
      'Copy link',
    ];
    for (const label of safeButtons) {
      const dec = engine.checkActionTarget(
        { tag: 'button', text: label },
        'https://sem.3ue.co/dashboard',
        'click'
      );
      assert.equal(dec.blocked, false, `Expected safe button allowed: "${label}", got ${dec.ruleId}`);
    }
  });

  it('blocks dangerous href schemes on clicked links', () => {
    const dec = engine.checkActionTarget(
      { tag: 'a', text: 'Continue', href: 'javascript:submitPayment()' },
      'https://shop.example/cart',
      'click'
    );
    assert.equal(dec.blocked, true);
    assert.equal(dec.ruleId, 'danger.nav.script_scheme');
  });

  it('merges user custom allowlist, blocked hosts, and blocked keywords cleanly', () => {
    const custom = new GuardEngine({
      allowlistHosts: ['staging.myshop.local'],
      blockedHosts: ['billing.custom-erp.internal'],
      blockedKeywords: ['Launch Production Nuke'],
    });
    assert.equal(custom.checkUrl('https://staging.myshop.local/checkout').blocked, false);
    assert.equal(custom.checkUrl('https://billing.custom-erp.internal/home').blocked, true);
    assert.equal(
      custom.checkActionTarget({ tag: 'button', text: 'Launch Production Nuke' }, 'https://ops.example').blocked,
      true
    );
  });

  it('computes deterministic SHA-256 actionHash and extracts currency amounts', async () => {
    const h1 = await computeActionHash({
      host: 'Checkout.Stripe.Com.',
      category: 'payment_action',
      pathname: '/c/pay//session/',
      actionText: 'Pay  $1,999.00',
      amount: '$1,999.00',
    });
    const h2 = await computeActionHash({
      host: 'checkout.stripe.com',
      category: 'payment_action',
      pathname: '/c/pay/session',
      actionText: 'pay $1,999.00',
      amount: '$1,999.00',
    });
    assert.equal(h1, h2);
    assert.equal(h1.length, 64);

    assert.equal(extractAmount('Pay $1,999.00 now'), '$1,999.00');
    assert.equal(extractAmount('总计 ¥299.50'), '¥299.50');
    assert.equal(extractAmount('Total: €49.99'), '€49.99');
    assert.equal(extractAmount('Amount USD 99'), 'USD 99');
  });
});
