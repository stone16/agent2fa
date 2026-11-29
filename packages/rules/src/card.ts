const CARD_SEQUENCE_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;

const TOKEN_PATTERNS: RegExp[] = [
  /\bbpg1_[A-Za-z0-9._-]{8,}\b/g,
  /\ba2fa1_[A-Za-z0-9._-]{8,}\b/g,
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bcs_(?:live|test)_[A-Za-z0-9_-]{6,}\b/g, // Stripe Checkout session tokens
  /\b(?:pi|seti)_[A-Za-z0-9]+_secret_[A-Za-z0-9_-]+\b/g, // Stripe PaymentIntent / SetupIntent secrets
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  /\b\d{6,12}:[A-Za-z0-9_-]{25,}\b/g, // Telegram bot tokens
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g, // Slack tokens
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*\b/gi,
];

export function isLuhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function looksLikePaymentCardDigits(digits: string): boolean {
  if (!isLuhnValid(digits)) {
    return false;
  }
  const len = digits.length;
  if (digits.startsWith('4') && (len === 13 || len === 16 || len === 19)) {
    return true; // Visa
  }
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  if (len === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) {
    return true; // Mastercard
  }
  if (len === 15 && (digits.startsWith('34') || digits.startsWith('37'))) {
    return true; // Amex
  }
  if (len === 16 && (digits.startsWith('6011') || digits.startsWith('65') || (p3 >= 644 && p3 <= 649))) {
    return true; // Discover
  }
  if ((len >= 16 && len <= 19) && digits.startsWith('62')) {
    return true; // UnionPay
  }
  if (len === 16 && p4 >= 3528 && p4 <= 3589) {
    return true; // JCB
  }
  if (len === 14 && ((p3 >= 300 && p3 <= 305) || digits.startsWith('36') || digits.startsWith('38'))) {
    return true; // Diners
  }
  return false;
}

export function containsCardNumber(text: string): boolean {
  if (!text) return false;
  CARD_SEQUENCE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CARD_SEQUENCE_RE.exec(text)) !== null) {
    const digits = match[0].replace(/\D/g, '');
    if (looksLikePaymentCardDigits(digits)) {
      return true;
    }
  }
  return false;
}

export function redactSensitive(text: string | null | undefined, maxLen = 220): string {
  if (!text) return '';
  let cleaned = String(text);

  for (const pat of TOKEN_PATTERNS) {
    cleaned = cleaned.replace(pat, '[REDACTED_TOKEN]');
  }

  cleaned = cleaned.replace(CARD_SEQUENCE_RE, (raw) => {
    const digits = raw.replace(/\D/g, '');
    if (looksLikePaymentCardDigits(digits)) {
      return '[REDACTED_CARD]';
    }
    return raw;
  });

  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  if (cleaned.length > maxLen) {
    cleaned = `${cleaned.slice(0, Math.max(0, maxLen - 3))}...`;
  }
  return cleaned;
}
