const AMOUNT_PATTERNS: RegExp[] = [
  /(?:US\$|HK\$|CA\$|AU\$|NT\$|S\$|[$€£¥₹])\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?/i,
  /(?:US\$|HK\$|CA\$|AU\$|NT\$|S\$|[$€£¥₹])\s?\d+(?:\.\d{1,2})?/i,
  /\b(?:USD|EUR|GBP|CNY|RMB|JPY|HKD|CAD|AUD|SGD)\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?\b/i,
  /\b\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|CNY|RMB|元)\b/i,
];

export function extractAmount(...sources: Array<string | null | undefined>): string | undefined {
  for (const source of sources) {
    if (!source) continue;
    const text = source.replace(/\s+/g, ' ').trim();
    if (!text) continue;
    for (const pat of AMOUNT_PATTERNS) {
      const match = pat.exec(text);
      if (match && match[0]) {
        return match[0].trim();
      }
    }
  }
  return undefined;
}
