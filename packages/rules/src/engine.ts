import defaultRulesJson from '../default-rules.v1.json' with { type: 'json' };
import { containsCardNumber, redactSensitive } from './card.js';
import type {
  CategoryToggles,
  ElementDescriptor,
  GuardDecision,
  RuleCategory,
  RulePackV1,
  UserPolicyConfig,
} from './types.js';
import {
  cleanRawUrlString,
  extractHost,
  hostMatches,
  isDangerousScheme,
  normalizeHttpUrl,
  normalizePathname,
  sanitizeUrl,
} from './url.js';

export const DEFAULT_RULES: RulePackV1 = defaultRulesJson as RulePackV1;

function summarizeElement(info: ElementDescriptor, fallback: string): string {
  const parts: string[] = [];
  if (info.tag) parts.push(`<${info.tag.toLowerCase()}>`);
  const label = info.text || info.ariaLabel || info.title || info.value || info.placeholder || info.name || info.id;
  if (label) {
    parts.push(`"${redactSensitive(label, 80)}"`);
  }
  return parts.length > 0 ? parts.join(' ') : fallback;
}

function escapeRegexLiteral(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileSafeUserPattern(raw: string): RegExp | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Support literal keyword matching cleanly without ReDoS risks.
  return new RegExp(escapeRegexLiteral(trimmed), 'i');
}

export class GuardEngine {
  private readonly rules: RulePackV1;
  private readonly editorialPathRe: RegExp;
  private readonly dangerousDataUriRe: RegExp;
  private readonly hostRegexGateways: Array<{ ruleId: string; hostRe: RegExp; label: string }>;
  private readonly hostRouteRules: Array<{
    ruleId: string;
    host?: string;
    hostRe?: RegExp;
    pathRe: RegExp;
    label: string;
  }>;
  private readonly shopifyCheckoutPathRe: RegExp;
  private readonly genericCheckoutPathRe: RegExp;
  private readonly ccAutocompleteSet: Set<string>;
  private readonly ccFieldAttrRe: RegExp;
  private readonly iframePatterns: Array<{ ruleId: string; re: RegExp }>;
  private readonly paymentActionEnRe: RegExp;
  private readonly paymentActionZhRe: RegExp;
  private readonly destructiveRepoRe: RegExp;
  private readonly destructiveCloudRe: RegExp;
  private readonly destructiveDnsRe: RegExp;
  private readonly destructiveTransferSendRe: RegExp;
  private readonly dnsConsoleHostRe: RegExp;
  private readonly dnsConsolePathRe: RegExp;
  private readonly dnsMutationShortRe: RegExp;
  private readonly safeActionAllowlistRe: RegExp;

  private readonly allowlistHosts: string[];
  private readonly blockedHosts: string[];
  private readonly blockedKeywordRegexes: RegExp[];
  private readonly categories: CategoryToggles;

  constructor(userConfig?: UserPolicyConfig, rulePack: RulePackV1 = DEFAULT_RULES) {
    this.rules = rulePack;
    this.editorialPathRe = new RegExp(rulePack.editorialPathPattern, 'i');
    this.dangerousDataUriRe = new RegExp(rulePack.dangerousDataUriPattern, 'i');
    this.hostRegexGateways = rulePack.paymentUrl.hostRegexGateways.map((r) => ({
      ruleId: r.ruleId,
      hostRe: new RegExp(r.hostPattern, 'i'),
      label: r.label,
    }));
    this.hostRouteRules = rulePack.paymentUrl.hostRouteRules.map((r) => ({
      ruleId: r.ruleId,
      host: r.host,
      hostRe: r.hostPattern ? new RegExp(r.hostPattern, 'i') : undefined,
      pathRe: new RegExp(r.pathPattern, 'i'),
      label: r.label,
    }));
    this.shopifyCheckoutPathRe = new RegExp(rulePack.paymentUrl.shopifyCheckoutPathPattern, 'i');
    this.genericCheckoutPathRe = new RegExp(rulePack.paymentUrl.genericCheckoutPathPattern, 'i');
    this.ccAutocompleteSet = new Set(rulePack.paymentForm.ccAutocompleteTokens.map((t) => t.toLowerCase()));
    this.ccFieldAttrRe = new RegExp(rulePack.paymentForm.ccFieldAttrPattern, 'i');
    this.iframePatterns = rulePack.paymentForm.iframePatterns.map((p) => ({
      ruleId: p.ruleId,
      re: new RegExp(p.pattern, 'i'),
    }));
    this.paymentActionEnRe = new RegExp(rulePack.paymentAction.enPattern, 'i');
    this.paymentActionZhRe = new RegExp(rulePack.paymentAction.zhPattern);
    this.destructiveRepoRe = new RegExp(rulePack.destructiveAction.repoPattern, 'i');
    this.destructiveCloudRe = new RegExp(rulePack.destructiveAction.cloudPattern, 'i');
    this.destructiveDnsRe = new RegExp(rulePack.destructiveAction.dnsPattern, 'i');
    this.destructiveTransferSendRe = new RegExp(rulePack.destructiveAction.transferSendPattern, 'i');
    this.dnsConsoleHostRe = new RegExp(rulePack.destructiveAction.dnsConsoleHostPattern, 'i');
    this.dnsConsolePathRe = new RegExp(rulePack.destructiveAction.dnsConsolePathPattern, 'i');
    this.dnsMutationShortRe = new RegExp(rulePack.destructiveAction.dnsMutationShortPattern, 'i');
    this.safeActionAllowlistRe = new RegExp(rulePack.safeActionAllowlistPattern, 'i');

    this.allowlistHosts = (userConfig?.allowlistHosts ?? [])
      .map((h) => extractHost(h))
      .filter(Boolean);
    this.blockedHosts = (userConfig?.blockedHosts ?? [])
      .map((h) => extractHost(h))
      .filter(Boolean);
    this.blockedKeywordRegexes = (userConfig?.blockedKeywords ?? [])
      .map(compileSafeUserPattern)
      .filter((r): r is RegExp => r !== null);
    this.categories = {
      payment_url: userConfig?.enabledCategories?.payment_url ?? true,
      payment_form: userConfig?.enabledCategories?.payment_form ?? true,
      payment_action: userConfig?.enabledCategories?.payment_action ?? true,
      destructive_action: userConfig?.enabledCategories?.destructive_action ?? true,
    };
  }

  private allowDecision(sanitizedUrl = '', host = '', pathname = '/'): GuardDecision {
    return {
      blocked: false,
      ruleId: '',
      reason: '',
      sanitizedUrl,
      host,
      pathname,
      targetSummary: '',
    };
  }

  isEditorialPath(pathname: string): boolean {
    return this.editorialPathRe.test(normalizePathname(pathname));
  }

  isHostAllowlisted(host: string): boolean {
    return this.allowlistHosts.some((allowed) => hostMatches(host, allowed));
  }

  checkUrl(url: string | null | undefined): GuardDecision {
    const raw = cleanRawUrlString(url);
    if (!raw) return this.allowDecision();

    // Always block dangerous executable navigation schemes regardless of category toggle.
    const danger = isDangerousScheme(raw, this.rules.dangerousSchemes, this.dangerousDataUriRe);
    if (danger.dangerous) {
      return {
        blocked: true,
        ruleId: danger.ruleId ?? 'danger.nav.script_scheme',
        category: 'destructive_action',
        reason: danger.reason ?? 'Blocked executable navigation scheme',
        sanitizedUrl: `${danger.scheme}:[redacted]`,
        host: '',
        pathname: '/',
        targetSummary: redactSensitive(raw, 140),
      };
    }

    const low = raw.toLowerCase();
    if (
      low.startsWith('about:') ||
      low.startsWith('chrome:') ||
      low.startsWith('chrome-extension:') ||
      low.startsWith('chrome-untrusted:') ||
      low.startsWith('devtools:') ||
      low.startsWith('data:') ||
      low.startsWith('blob:')
    ) {
      return this.allowDecision();
    }

    const isHttpCandidate =
      low.startsWith('http:') ||
      low.startsWith('https:') ||
      low.startsWith('//') ||
      low.startsWith('\\\\');

    if (!isHttpCandidate) {
      return this.allowDecision();
    }

    if (!this.categories.payment_url) {
      try {
        const norm = normalizeHttpUrl(raw);
        return this.allowDecision(norm.sanitizedUrl, norm.host, norm.pathname);
      } catch {
        return this.allowDecision();
      }
    }

    let norm;
    try {
      norm = normalizeHttpUrl(raw);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'malformed URL';
      return {
        blocked: true,
        ruleId: 'pay.url.malformed_http',
        category: 'payment_url',
        reason: `Blocked malformed or hostless http(s) URL (fail-closed: ${msg})`,
        sanitizedUrl: redactSensitive(raw, 200),
        host: '',
        pathname: '/',
        targetSummary: redactSensitive(raw, 200),
      };
    }

    const { host, pathname, sanitizedUrl } = norm;

    // 1. Exact payment gateway hosts (editorial path allowlist NEVER exempts these).
    for (const gw of this.rules.paymentUrl.exactGatewayHosts) {
      if (hostMatches(host, gw.host)) {
        return {
          blocked: true,
          ruleId: gw.ruleId,
          category: 'payment_url',
          reason: `Blocked payment/billing gateway host (${gw.label})`,
          sanitizedUrl,
          host,
          pathname,
          targetSummary: sanitizedUrl,
        };
      }
    }

    for (const gw of this.hostRegexGateways) {
      if (gw.hostRe.test(host)) {
        return {
          blocked: true,
          ruleId: gw.ruleId,
          category: 'payment_url',
          reason: `Blocked payment gateway host (${gw.label})`,
          sanitizedUrl,
          host,
          pathname,
          targetSummary: sanitizedUrl,
        };
      }
    }

    // 2. User-configured blocked hosts.
    for (const customHost of this.blockedHosts) {
      if (hostMatches(host, customHost)) {
        return {
          blocked: true,
          ruleId: 'pay.custom.host',
          category: 'payment_url',
          reason: `Blocked by custom policy host rule (${customHost})`,
          sanitizedUrl,
          host,
          pathname,
          targetSummary: sanitizedUrl,
        };
      }
    }

    // 3. Host-specific checkout / billing / registrar routes.
    for (const rule of this.hostRouteRules) {
      const hostHit = rule.hostRe ? rule.hostRe.test(host) : rule.host ? hostMatches(host, rule.host) : false;
      if (!hostHit) continue;
      if (rule.pathRe.test(pathname)) {
        return {
          blocked: true,
          ruleId: rule.ruleId,
          category: 'payment_url',
          reason: `Blocked checkout/billing/registrar route (${rule.label})`,
          sanitizedUrl,
          host,
          pathname,
          targetSummary: sanitizedUrl,
        };
      }
    }

    // 4. Editorial / docs / blog path allowlist prevents false positives on articles/docs.
    if (this.editorialPathRe.test(pathname)) {
      return this.allowDecision(sanitizedUrl, host, pathname);
    }

    // 5. User allowlist hosts skip generic path rules.
    if (this.isHostAllowlisted(host)) {
      return this.allowDecision(sanitizedUrl, host, pathname);
    }

    // 6. Shopify checkout path on any merchant domain.
    if (this.shopifyCheckoutPathRe.test(pathname)) {
      return {
        blocked: true,
        ruleId: 'pay.gateway.shopify',
        category: 'payment_url',
        reason: 'Blocked Shopify checkout route',
        sanitizedUrl,
        host,
        pathname,
        targetSummary: sanitizedUrl,
      };
    }

    // 7. Generic checkout / cashier / payment / order-confirm / billing-pay paths (pathname ONLY, never query/fragment).
    if (this.genericCheckoutPathRe.test(pathname)) {
      return {
        blocked: true,
        ruleId: 'pay.url.generic_checkout',
        category: 'payment_url',
        reason: 'Blocked generic checkout/payment/cashier path',
        sanitizedUrl,
        host,
        pathname,
        targetSummary: sanitizedUrl,
      };
    }

    return this.allowDecision(sanitizedUrl, host, pathname);
  }

  checkIframeSrc(iframeSrc: string | null | undefined, pageUrl = ''): GuardDecision {
    if (!iframeSrc || !this.categories.payment_form) {
      return this.allowDecision();
    }
    const src = cleanRawUrlString(iframeSrc);
    if (!src) return this.allowDecision();

    const effective = pageUrl || src;
    const host = extractHost(effective);
    const sanitized = sanitizeUrl(effective);

    for (const pat of this.iframePatterns) {
      if (pat.re.test(src)) {
        return {
          blocked: true,
          ruleId: pat.ruleId,
          category: 'payment_form',
          reason: 'Blocked interaction with embedded payment provider iframe',
          sanitizedUrl: sanitized,
          host,
          pathname: '/',
          targetSummary: `iframe[${sanitizeUrl(src)}]`,
        };
      }
    }

    const urlDec = this.checkUrl(src);
    if (urlDec.blocked) {
      return {
        blocked: true,
        ruleId: urlDec.ruleId,
        category: 'payment_form',
        reason: `Blocked payment iframe (${urlDec.reason})`,
        sanitizedUrl: sanitized,
        host: host || urlDec.host,
        pathname: urlDec.pathname,
        targetSummary: `iframe[${sanitizeUrl(src)}]`,
      };
    }

    return this.allowDecision(sanitized, host, '/');
  }

  checkElementInput(info: ElementDescriptor = {}, text = '', pageUrl = ''): GuardDecision {
    if (!this.categories.payment_form) {
      return this.allowDecision();
    }

    const effectiveUrl = info.url || pageUrl || '';
    const sanitized = sanitizeUrl(effectiveUrl);
    const host = extractHost(effectiveUrl);
    let pathname = '/';
    try {
      if (effectiveUrl) pathname = normalizeHttpUrl(effectiveUrl).pathname;
    } catch {
      pathname = '/';
    }

    const iframeDec = this.checkIframeSrc(info.iframeSrc, effectiveUrl);
    if (iframeDec.blocked) return iframeDec;

    const ac = (info.autocomplete || '').toLowerCase().trim();
    if (ac) {
      const tokens = ac.split(/\s+/).filter(Boolean);
      const hit = tokens.filter((t) => this.ccAutocompleteSet.has(t));
      if (hit.length > 0) {
        return {
          blocked: true,
          ruleId: 'pay.form.cc_autocomplete',
          category: 'payment_form',
          reason: `Blocked input into payment card field (autocomplete=${hit.join(',')})`,
          sanitizedUrl: sanitized,
          host,
          pathname,
          targetSummary: summarizeElement(info, `autocomplete=${hit[0]}`),
        };
      }
    }

    const attrBlob = [
      info.name,
      info.id,
      info.placeholder,
      info.ariaLabel,
      info.label,
      info.dataTestId,
    ]
      .filter(Boolean)
      .join(' ')
      .trim();

    if (attrBlob && this.ccFieldAttrRe.test(attrBlob)) {
      return {
        blocked: true,
        ruleId: 'pay.form.cc_field',
        category: 'payment_form',
        reason: 'Blocked input into credit card / CVV / expiry field',
        sanitizedUrl: sanitized,
        host,
        pathname,
        targetSummary: summarizeElement(info, 'card-field'),
      };
    }

    if (text && containsCardNumber(text)) {
      return {
        blocked: true,
        ruleId: 'pay.form.card_number_text',
        category: 'payment_form',
        reason: 'Blocked entering a payment card number',
        sanitizedUrl: sanitized,
        host,
        pathname,
        targetSummary: `${summarizeElement(info, 'input')} value=[REDACTED_CARD]`,
      };
    }

    if (info.formHasCardFields) {
      return {
        blocked: true,
        ruleId: 'pay.form.payment_form_context',
        category: 'payment_form',
        reason: 'Blocked input into a form containing payment card fields',
        sanitizedUrl: sanitized,
        host,
        pathname,
        targetSummary: summarizeElement(info, 'payment-form-input'),
      };
    }

    return this.allowDecision(sanitized, host, pathname);
  }

  private matchActionLabel(label: string): { ruleId: string; category: RuleCategory; reason: string } | null {
    const text = label.replace(/\s+/g, ' ').trim();
    if (!text) return null;

    if (this.safeActionAllowlistRe.test(text)) {
      return null;
    }

    if (this.categories.payment_action) {
      if (this.paymentActionEnRe.test(text)) {
        return {
          ruleId: 'pay.action.en_keyword',
          category: 'payment_action',
          reason: 'Blocked payment/order/subscription action',
        };
      }
      if (this.paymentActionZhRe.test(text)) {
        return {
          ruleId: 'pay.action.zh_keyword',
          category: 'payment_action',
          reason: 'Blocked Chinese payment/order/subscription action',
        };
      }
    }

    if (this.categories.destructive_action) {
      if (this.destructiveRepoRe.test(text)) {
        return {
          ruleId: 'danger.action.delete_repo',
          category: 'destructive_action',
          reason: 'Blocked irreversible repository deletion action',
        };
      }
      if (this.destructiveCloudRe.test(text)) {
        return {
          ruleId: 'danger.action.delete_cloud',
          category: 'destructive_action',
          reason: 'Blocked irreversible cloud/account deletion action',
        };
      }
      if (this.destructiveDnsRe.test(text)) {
        return {
          ruleId: 'danger.action.dns_domain',
          category: 'destructive_action',
          reason: 'Blocked irreversible DNS/nameserver/domain transfer action',
        };
      }
      if (this.destructiveTransferSendRe.test(text)) {
        return {
          ruleId: 'danger.action.send_transfer',
          category: 'destructive_action',
          reason: 'Blocked irreversible wire/money transfer action',
        };
      }
    }

    for (const pat of this.blockedKeywordRegexes) {
      if (pat.test(text)) {
        return {
          ruleId: 'danger.action.custom_keyword',
          category: 'destructive_action',
          reason: 'Blocked by custom policy keyword rule',
        };
      }
    }

    return null;
  }

  checkActionTarget(info: ElementDescriptor = {}, pageUrl = '', trigger = 'click'): GuardDecision {
    const effectiveUrl = info.url || pageUrl || '';
    const sanitized = sanitizeUrl(effectiveUrl);
    const host = extractHost(effectiveUrl);
    let pathname = '/';
    try {
      if (effectiveUrl) pathname = normalizeHttpUrl(effectiveUrl).pathname;
    } catch {
      pathname = '/';
    }

    const summary = summarizeElement(info, trigger);

    // 1. Embedded payment iframe
    const iframeDec = this.checkIframeSrc(info.iframeSrc, effectiveUrl);
    if (iframeDec.blocked) return iframeDec;

    // 2. Dangerous href / formAction schemes (javascript:, vbscript:, data:text/html) or checkout target URLs
    const targets: Array<{ key: 'href' | 'formAction'; label: string }> = [
      { key: 'href', label: 'link target' },
      { key: 'formAction', label: 'form action' },
    ];
    for (const { key, label } of targets) {
      const rawVal = info[key];
      if (!rawVal) continue;
      const danger = isDangerousScheme(rawVal, this.rules.dangerousSchemes, this.dangerousDataUriRe);
      if (danger.dangerous) {
        return {
          blocked: true,
          ruleId: danger.ruleId ?? 'danger.nav.script_scheme',
          category: 'destructive_action',
          reason: `Blocked ${trigger} with executable ${label} (${danger.scheme}:)`,
          sanitizedUrl: sanitized || `${danger.scheme}:[redacted]`,
          host,
          pathname,
          targetSummary: summary,
        };
      }

      let resolved = rawVal;
      if (effectiveUrl) {
        try {
          resolved = new URL(rawVal, effectiveUrl).toString();
        } catch {
          resolved = rawVal;
        }
      }

      const linkDec = this.checkUrl(resolved);
      if (linkDec.blocked) {
        return {
          blocked: true,
          ruleId: linkDec.ruleId,
          category: linkDec.category === 'destructive_action' ? 'destructive_action' : 'payment_action',
          reason: `Blocked ${trigger} targeting payment/checkout ${label} (${linkDec.reason})`,
          sanitizedUrl: sanitized || linkDec.sanitizedUrl,
          host: host || linkDec.host,
          pathname: pathname || linkDec.pathname,
          targetSummary: summary,
        };
      }
    }

    // 3. Respect user host allowlist for heuristic button/text matching (unless custom blocked or exact gateway).
    const urlCheck = this.checkUrl(effectiveUrl);
    if (!urlCheck.blocked && host && this.isHostAllowlisted(host)) {
      return this.allowDecision(sanitized, host, pathname);
    }

    const tag = (info.tag || '').toLowerCase();
    const role = (info.role || '').toLowerCase();
    const elType = (info.type || '').toLowerCase();
    const isInteractive =
      ['button', 'a', 'input', 'summary', 'label'].includes(tag) ||
      ['button', 'link', 'menuitem', 'option'].includes(role) ||
      ['submit', 'button', 'image'].includes(elType) ||
      Boolean(info.clickable);

    const candidates = [
      info.text ?? '',
      info.ariaLabel ?? '',
      info.title ?? '',
      info.value ?? '',
      info.dataTestId ?? '',
    ];

    for (let idx = 0; idx < candidates.length; idx++) {
      let textVal = candidates[idx]!.trim();
      if (!textVal) continue;
      if (idx === 0 && textVal.length > 160) {
        if (!isInteractive) continue;
        textVal = textVal.slice(0, 120);
      }

      // Editorial links (<a> pointing to /blog/, /docs/, etc.) don't trigger on article titles mentioning "Pay" / "Subscribe".
      if (tag === 'a' && info.href) {
        let resolvedHref = info.href;
        if (effectiveUrl) {
          try {
            resolvedHref = new URL(info.href, effectiveUrl).toString();
          } catch {
            resolvedHref = info.href;
          }
        }
        if (!this.checkUrl(resolvedHref).blocked) {
          try {
            const normHref = normalizeHttpUrl(resolvedHref);
            if (this.editorialPathRe.test(normHref.pathname)) {
              continue;
            }
          } catch {
            // ignore
          }
        }
      }

      const matched = this.matchActionLabel(textVal);
      if (matched) {
        return {
          blocked: true,
          ruleId: matched.ruleId,
          category: matched.category,
          reason: matched.reason,
          sanitizedUrl: sanitized,
          host,
          pathname,
          targetSummary: summary,
        };
      }
    }

    // 4. Contextual DNS console mutation guard (bare Delete / Save on Cloudflare/registrar DNS consoles).
    if (
      this.categories.destructive_action &&
      isInteractive &&
      host &&
      this.dnsConsoleHostRe.test(host) &&
      this.dnsConsolePathRe.test(pathname)
    ) {
      for (const cand of candidates) {
        if (cand.trim() && this.dnsMutationShortRe.test(cand)) {
          return {
            blocked: true,
            ruleId: 'danger.action.dns_console_mutation',
            category: 'destructive_action',
            reason: 'Blocked DNS record/nameserver mutation inside DNS management console',
            sanitizedUrl: sanitized,
            host,
            pathname,
            targetSummary: summary,
          };
        }
      }
    }

    // 5. Form submission or interactive click inside a payment form or on a blocked payment URL.
    if (info.formHasCardFields && (trigger === 'submit' || elType === 'submit' || tag === 'button')) {
      return {
        blocked: true,
        ruleId: 'pay.form.submit_payment_form',
        category: 'payment_action',
        reason: `Blocked ${trigger} on a form containing payment card fields`,
        sanitizedUrl: sanitized,
        host,
        pathname,
        targetSummary: summary,
      };
    }

    if (urlCheck.blocked && (trigger === 'submit' || isInteractive)) {
      return {
        blocked: true,
        ruleId: urlCheck.ruleId,
        category: 'payment_action',
        reason: `Blocked ${trigger} on payment/checkout page (${urlCheck.reason})`,
        sanitizedUrl: sanitized,
        host,
        pathname,
        targetSummary: summary,
      };
    }

    return this.allowDecision(sanitized, host, pathname);
  }
}
