import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { formatTelegramApprovalMessage } from '../src/background/telegram.js';
import {
  DICTIONARIES,
  formatRemainingTime,
  formatShortDate,
  formatShortDateTime,
  normalizeLocaleTag,
  resolveLocale,
  t,
  type MessageKey,
} from '../src/shared/i18n.js';

describe('Bilingual i18n (en & zh-CN)', () => {
  it('keeps en and zh-CN dictionary keys 100% aligned with zero empty strings', () => {
    const enKeys = Object.keys(DICTIONARIES.en).sort();
    const zhKeys = Object.keys(DICTIONARIES['zh-CN']).sort();

    assert.deepEqual(zhKeys, enKeys, 'zh-CN and en dictionaries must have identical key sets');

    for (const key of enKeys as MessageKey[]) {
      const enVal = DICTIONARIES.en[key];
      const zhVal = DICTIONARIES['zh-CN'][key];
      assert.equal(typeof enVal, 'string', `en.${key} must be a string`);
      assert.equal(typeof zhVal, 'string', `zh-CN.${key} must be a string`);
      assert.ok(enVal.trim().length > 0, `en.${key} must be non-empty`);
      assert.ok(zhVal.trim().length > 0, `zh-CN.${key} must be non-empty`);
    }
  });

  it('auto-detects zh-CN/zh-TW/en-US and honors explicit preference and preview ?lang= override', () => {
    assert.equal(normalizeLocaleTag('zh-CN'), 'zh-CN');
    assert.equal(normalizeLocaleTag('zh-TW'), 'zh-CN');
    assert.equal(normalizeLocaleTag('zh-HK'), 'zh-CN');
    assert.equal(normalizeLocaleTag('zh'), 'zh-CN');
    assert.equal(normalizeLocaleTag('en-US'), 'en');
    assert.equal(normalizeLocaleTag('en'), 'en');
    assert.equal(normalizeLocaleTag('fr-FR'), 'en');

    assert.equal(resolveLocale('auto', { systemTag: 'zh-CN' }), 'zh-CN');
    assert.equal(resolveLocale('auto', { systemTag: 'zh-TW' }), 'zh-CN');
    assert.equal(resolveLocale('auto', { systemTag: 'en-US' }), 'en');

    // Explicit user preference overrides system locale
    assert.equal(resolveLocale('en', { systemTag: 'zh-CN' }), 'en');
    assert.equal(resolveLocale('zh-CN', { systemTag: 'en-US' }), 'zh-CN');

    // Preview ?lang= overrides preference only in preview mode
    assert.equal(
      resolveLocale('en', { isPreview: true, search: '?preview=1&lang=zh-CN', systemTag: 'en-US' }),
      'zh-CN'
    );
    assert.equal(
      resolveLocale('zh-CN', { isPreview: true, search: '?preview=1&lang=en', systemTag: 'zh-CN' }),
      'en'
    );
    assert.equal(
      resolveLocale('en', { isPreview: false, search: '?lang=zh-CN', systemTag: 'en-US' }),
      'en'
    );
  });

  it('formats timers, dates, interpolations, and Telegram messages naturally in both locales', () => {
    assert.equal(t('en', 'approveStatusApprovedVia', { channel: 'Touch ID' }), 'Approved once via Touch ID');
    assert.equal(t('zh-CN', 'approveStatusApprovedVia', { channel: 'Touch ID' }), '已通过 Touch ID 批准本次操作');

    assert.equal(formatRemainingTime(116, 'en'), '1:56');
    assert.equal(formatRemainingTime(116, 'zh-CN'), '剩 1:56');
    assert.equal(formatRemainingTime(45, 'en'), '45s');
    assert.equal(formatRemainingTime(45, 'zh-CN'), '剩 45s');

    const ts = Date.UTC(2026, 10, 26, 5, 36, 0);
    assert.equal(formatShortDate(ts, 'en'), 'Nov 26');
    assert.equal(formatShortDate(ts, 'zh-CN'), '11月26日');
    assert.equal(formatShortDateTime(ts, 'en'), 'Nov 26, 05:36');
    assert.equal(formatShortDateTime(ts, 'zh-CN'), '11月26日 05:36');

    const req = {
      requestId: '9f4a7c2e18b50d63a1f09e8c7b4d2a11',
      tabId: 1,
      host: 'checkout.stripe.com',
      pathname: '/c/pay/cs_live_123',
      sanitizedUrl: 'https://checkout.stripe.com/c/pay/cs_live_123?token=sk_live_secret123',
      category: 'payment_action' as const,
      ruleId: 'pay.action.en_keyword',
      actionText: 'Pay $1,999.00',
      amount: '$1,999.00',
      reason: 'Blocked',
      source: 'dom' as const,
      actionHash: 'hash',
      createdAt: ts,
      expiresAt: ts + 120_000,
      status: 'pending' as const,
    };

    const enMsg = formatTelegramApprovalMessage(req, 'en');
    const zhMsg = formatTelegramApprovalMessage(req, 'zh-CN');
    assert.ok(enMsg.includes('Confirm AI Action'));
    assert.ok(enMsg.includes('Pay $1,999.00'));
    assert.equal(enMsg.includes('sk_live_secret123'), false);

    assert.ok(zhMsg.includes('请确认 AI 操作'));
    assert.ok(zhMsg.includes('金额: $1,999.00'));
    assert.equal(zhMsg.includes('sk_live_secret123'), false);
  });
});
