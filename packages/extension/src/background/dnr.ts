import {
  DEFAULT_RULES,
  extractHost,
  normalizePathname,
  type RulePackV1,
  type UserPolicyConfig,
} from '@agent2fa/rules';

// Includes 'ping' so navigator.sendBeacon() and <a ping> cannot bypass network hard-block (B2).
const ALL_GUARDED_TYPES: chrome.declarativeNetRequest.ResourceType[] = [
  'main_frame' as chrome.declarativeNetRequest.ResourceType,
  'sub_frame' as chrome.declarativeNetRequest.ResourceType,
  'xmlhttprequest' as chrome.declarativeNetRequest.ResourceType,
  'ping' as chrome.declarativeNetRequest.ResourceType,
  'other' as chrome.declarativeNetRequest.ResourceType,
];

const MAIN_FRAME_ONLY: chrome.declarativeNetRequest.ResourceType[] = [
  'main_frame' as chrome.declarativeNetRequest.ResourceType,
];

const GENERIC_CHECKOUT_SEGMENTS = [
  'checkout',
  'checkouts',
  'cashier',
  'pay',
  'payment',
  'payments/pay',
  'payments/checkout',
  'order/confirm',
  'orders/confirm',
  'order/pay',
  'orders/pay',
  'billing/pay',
  'billing/checkout',
  'billing/payment',
  'billing/upgrade',
  'billing/subscribe',
  'subscribe/checkout',
  'subscription/checkout',
  'cart/checkout',
];

const EDITORIAL_PREFIX_GROUPS = [
  'blog|blogs|docs|doc',
  'documentation|guide|guides|wiki',
  'article|articles|post|posts',
  'news|help|support|learn',
  'tutorial|tutorials|reference|api-docs',
  'changelog|examples|showcase|resources',
  'insights|academy|glossary|kb',
];

function escapeRe2Literal(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export interface ScopedDnrAllow {
  host: string;
  pathname?: string;
  tabId?: number | null;
  mainFrameOnly: boolean;
}

export interface CompileDnrOptions {
  agentMode: boolean;
  extensionId: string;
  policy?: UserPolicyConfig;
  scopedAllows?: ScopedDnrAllow[];
  rulePack?: RulePackV1;
}

/**
 * Compiles deterministic MV3 declarativeNetRequest session rules from default-rules.v1.json
 * and user policy. Each RE2 regex is kept intentionally compact to stay well under Chrome's
 * 2KB per-regex compiled memory ceiling while strictly anchoring to pathname (never query/fragment).
 */
export function compileDnrSessionRules(
  opts: CompileDnrOptions
): chrome.declarativeNetRequest.Rule[] {
  if (!opts.agentMode) {
    return [];
  }
  const paymentUrlEnabled = opts.policy?.enabledCategories?.payment_url ?? true;
  if (!paymentUrlEnabled) {
    return [];
  }

  const rulePack = opts.rulePack ?? DEFAULT_RULES;
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  let nextId = 1000;

  const approveBase = `chrome-extension://${opts.extensionId}/approve.html`;
  const exactGatewayDomains = Array.from(
    new Set(rulePack.paymentUrl.exactGatewayHosts.map((g) => g.host.toLowerCase()))
  );

  // 1. Generic checkout/payment/cashier paths (priority 10 block for all types incl. ping, priority 15 redirect for main_frame).
  // Matches pathname ONLY (never crosses '?' or '#') and matches to '$' so regexSubstitution strips query/fragment.
  for (const seg of GENERIC_CHECKOUT_SEGMENTS) {
    const blockRegex = `^https?://[^/?#]+(?:/[^?#]*)?/${seg}(?:/|[?#]|$)`;
    const redirectRegex = `^(https?://[^/?#]+(?:/[^?#]*)?/${seg}(?:/[^?#]*)?)(?:[?#].*)?$`;
    rules.push({
      id: nextId++,
      priority: 10,
      action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        regexFilter: blockRegex,
        isUrlFilterCaseSensitive: false,
        resourceTypes: ALL_GUARDED_TYPES,
      },
    });
    rules.push({
      id: nextId++,
      priority: 15,
      action: {
        type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
        redirect: {
          regexSubstitution: `${approveBase}?source=dnr&blockedUrl=\\1`,
        },
      },
      condition: {
        regexFilter: redirectRegex,
        isUrlFilterCaseSensitive: false,
        resourceTypes: MAIN_FRAME_ONLY,
      },
    });
  }

  // 2. Editorial / docs / blog allowlist (priority 20 — overrides generic rules, never overrides exact gateways).
  // Supports full locale prefixes like /en-us/docs/... aligned with default-rules.v1.json (N8).
  for (const group of EDITORIAL_PREFIX_GROUPS) {
    rules.push({
      id: nextId++,
      priority: 20,
      action: { type: 'allow' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        regexFilter: `^https?://[^/?#]+/(?:[a-z]{2}(?:-[a-z]{2,4})?/)?(?:${group})(?:/|[?#]|$)`,
        isUrlFilterCaseSensitive: false,
        excludedRequestDomains: exactGatewayDomains,
        resourceTypes: ALL_GUARDED_TYPES,
      },
    });
  }

  // 3. User allowlist hosts (priority 25 — overrides generic path rules).
  const userAllowed = Array.from(
    new Set((opts.policy?.allowlistHosts ?? []).map((h) => extractHost(h)).filter(Boolean))
  );
  if (userAllowed.length > 0) {
    rules.push({
      id: nextId++,
      priority: 25,
      action: { type: 'allow' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        requestDomains: userAllowed,
        resourceTypes: ALL_GUARDED_TYPES,
      },
    });
  }

  // 4. Exact payment gateway hosts + user custom blocked hosts (priority 30 block / 35 redirect).
  const userBlocked = Array.from(
    new Set((opts.policy?.blockedHosts ?? []).map((h) => extractHost(h)).filter(Boolean))
  );
  const allBlockedDomains = Array.from(new Set([...exactGatewayDomains, ...userBlocked]));
  if (allBlockedDomains.length > 0) {
    rules.push({
      id: nextId++,
      priority: 30,
      action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        requestDomains: allBlockedDomains,
        resourceTypes: ALL_GUARDED_TYPES,
      },
    });
    rules.push({
      id: nextId++,
      priority: 35,
      action: {
        type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
        redirect: {
          regexSubstitution: `${approveBase}?source=dnr&blockedUrl=\\1`,
        },
      },
      condition: {
        requestDomains: allBlockedDomains,
        regexFilter: '^(https?://[^/?#]+(?:/[^?#]*)?)(?:[?#].*)?$',
        resourceTypes: MAIN_FRAME_ONLY,
      },
    });
  }

  // 5. High-risk host-specific billing & registrar routes aligned with default-rules.v1.json (N8).
  const compactHostRoutes: Array<{ domain: string; pathExpr: string }> = [
    {
      domain: 'paypal.com',
      pathExpr: '/(?:checkoutnow|webapps/hermes|cgi-bin/webscr|checkoutweb)',
    },
    {
      domain: 'paypal.com',
      pathExpr: '/(?:ncp/payment|myaccount/transfer|pay)',
    },
    { domain: 'shop.app', pathExpr: '/(?:checkout|pay)' },
    { domain: 'lemonsqueezy.com', pathExpr: '(?:/[^?#]*)?/(?:checkout|buy)' },
    { domain: 'squareup.com', pathExpr: '/checkout' },
    { domain: 'amazon.com', pathExpr: '/(?:gp/buy|checkout|hz/checkout)' },
    { domain: 'console.aws.amazon.com', pathExpr: '/(?:billing|payments)' },
    { domain: 'console.cloud.google.com', pathExpr: '/billing' },
    { domain: 'portal.azure.com', pathExpr: '/billing' },
    { domain: 'dash.cloudflare.com', pathExpr: '(?:/[^?#]*)?/(?:billing|domains/register|domains/transfer|registrar)' },
    { domain: 'vercel.com', pathExpr: '(?:/[^?#]*)?/(?:settings/billing|billing)' },
    {
      domain: 'github.com',
      pathExpr: '/(?:settings/billing|organizations/[^/]+/settings/billing)',
    },
    {
      domain: 'github.com',
      pathExpr: '/enterprises/[^/]+/billing',
    },
    { domain: 'console.cloud.tencent.com', pathExpr: '/(?:expense|billing|order)' },
    { domain: 'usercenter2.aliyun.com', pathExpr: '/(?:order|billing|expense|pay)' },
    { domain: 'namecheap.com', pathExpr: '/(?:cart|checkout|domains/registration|domains/transfer|profile/billing)' },
    { domain: 'godaddy.com', pathExpr: '(?:/[a-z]{2}-[a-z]{2})?/(?:cart|checkout|renew|domains/transfer)' },
    { domain: 'porkbun.com', pathExpr: '/(?:checkout|cart|account/billing|transfer)' },
    { domain: 'spaceship.com', pathExpr: '/(?:checkout|cart|billing|transfer|application/billing)' },
  ];

  for (const hr of compactHostRoutes) {
    const blockRegex = `^https?://[^/?#]+${hr.pathExpr}(?:/|[?#]|$)`;
    const redirectRegex = `^(https?://[^/?#]+${hr.pathExpr}(?:/[^?#]*)?)(?:[?#].*)?$`;
    rules.push({
      id: nextId++,
      priority: 32,
      action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        requestDomains: [hr.domain],
        regexFilter: blockRegex,
        isUrlFilterCaseSensitive: false,
        resourceTypes: ALL_GUARDED_TYPES,
      },
    });
    rules.push({
      id: nextId++,
      priority: 37,
      action: {
        type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
        redirect: {
          regexSubstitution: `${approveBase}?source=dnr&blockedUrl=\\1`,
        },
      },
      condition: {
        requestDomains: [hr.domain],
        regexFilter: redirectRegex,
        isUrlFilterCaseSensitive: false,
        resourceTypes: MAIN_FRAME_ONLY,
      },
    });
  }

  // 6. Strictly scoped temporary single-use allow rules (priority 100 — B1 fix).
  // Bound to exact host, exact tabId (when available), anchored pathname (when available),
  // and main_frame-only for DNR/form navigations (never opening whole-host XHR/ping windows).
  for (const allow of opts.scopedAllows ?? []) {
    const host = extractHost(allow.host) || allow.host.toLowerCase();
    if (!host) continue;

    const condition: chrome.declarativeNetRequest.RuleCondition = {
      requestDomains: [host],
      resourceTypes: allow.mainFrameOnly ? MAIN_FRAME_ONLY : ALL_GUARDED_TYPES,
    };

    if (typeof allow.tabId === 'number' && allow.tabId >= 0) {
      condition.tabIds = [allow.tabId];
    }

    if (allow.pathname) {
      const normPath = normalizePathname(allow.pathname);
      const escaped = escapeRe2Literal(normPath);
      condition.regexFilter = `^https?://[^/?#]+${escaped}/?(?:[?#].*)?$`;
      condition.isUrlFilterCaseSensitive = false;
    }

    rules.push({
      id: nextId++,
      priority: 100,
      action: { type: 'allow' as chrome.declarativeNetRequest.RuleActionType },
      condition,
    });
  }

  return rules;
}

export async function syncDnrSessionRules(opts: CompileDnrOptions): Promise<number> {
  const existing = await chrome.declarativeNetRequest.getSessionRules();
  const removeRuleIds = existing.map((r) => r.id);
  const addRules = compileDnrSessionRules(opts);
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds,
    addRules,
  });
  return addRules.length;
}
