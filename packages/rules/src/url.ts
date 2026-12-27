import { redactSensitive } from './card.js';

export interface NormalizedHttpUrl {
  scheme: 'http' | 'https';
  host: string;
  port: string;
  pathname: string;
  sanitizedUrl: string;
}

const CONTROL_STRIP_RE = /[\t\r\n]+/g;
const LEADING_TRAILING_C0_SPACE_RE = /^[\u0000-\u0020]+|[\u0000-\u0020]+$/g;
const SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/s;

export function normalizePathname(rawPath: string): string {
  let p = (rawPath || '/').replace(/\\/g, '/');
  // Decode percent-encoded dots and slashes (including double-encoded %252e) before resolving dot segments.
  for (let i = 0; i < 2; i++) {
    p = p.replace(/%2e/gi, '.');
    p = p.replace(/%2f|%5c/gi, '/');
    if (p.toLowerCase().includes('%25')) {
      p = p.replace(/%25(2e|2f|5c)/gi, '%$1');
    }
  }

  const segments: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') {
      continue;
    }
    if (seg === '..') {
      if (segments.length > 0) {
        segments.pop();
      }
      continue;
    }
    segments.push(seg);
  }

  if (segments.length === 0) {
    return '/';
  }
  return '/' + segments.join('/');
}

export function cleanRawUrlString(url: string | null | undefined): string {
  if (!url) return '';
  return String(url)
    .replace(CONTROL_STRIP_RE, '')
    .replace(LEADING_TRAILING_C0_SPACE_RE, '');
}

export function isDangerousScheme(
  url: string | null | undefined,
  dangerousSchemes: readonly string[] = ['javascript:', 'vbscript:'],
  dangerousDataUriRe: RegExp = /^data:\s*(?:text\/html|application\/xhtml\+xml)\b/i
): { dangerous: boolean; scheme?: string; ruleId?: string; reason?: string } {
  const cleaned = cleanRawUrlString(url);
  if (!cleaned) return { dangerous: false };
  const low = cleaned.toLowerCase();

  for (const scheme of dangerousSchemes) {
    if (low.startsWith(scheme.toLowerCase())) {
      const name = scheme.replace(/:$/, '');
      return {
        dangerous: true,
        scheme: name,
        ruleId: 'danger.nav.script_scheme',
        reason: `Blocked executable navigation scheme (${name}:)`,
      };
    }
  }

  if (dangerousDataUriRe.test(low)) {
    return {
      dangerous: true,
      scheme: 'data:text/html',
      ruleId: 'danger.nav.html_data_uri',
      reason: 'Blocked executable HTML data: URI navigation',
    };
  }

  return { dangerous: false };
}

export function normalizeHttpUrl(rawUrl: string): NormalizedHttpUrl {
  let cleaned = cleanRawUrlString(rawUrl);
  if (!cleaned) {
    throw new Error('empty URL');
  }
  if (cleaned.startsWith('//') || cleaned.startsWith('\\\\')) {
    cleaned = 'https://' + cleaned.replace(/^[/\\]+/, '');
  }

  const match = SCHEME_RE.exec(cleaned);
  if (!match) {
    throw new Error('missing URL scheme');
  }
  const scheme = match[1]!.toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    throw new Error(`non-http scheme: ${scheme}`);
  }

  // Strip fragment & query before authority/path parsing so backslashes normalize like WHATWG URL.
  const rest = match[2] ?? '';
  const beforeFrag = rest.split('#', 1)[0] ?? '';
  const beforeQuery = (beforeFrag.split('?', 1)[0] ?? '').replace(/\\/g, '/');
  const trimmed = beforeQuery.replace(/^\/+/, '');
  if (!trimmed) {
    throw new Error('missing host in http(s) URL');
  }

  const slashIdx = trimmed.indexOf('/');
  const authority = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const rawPath = slashIdx === -1 ? '/' : trimmed.slice(slashIdx);
  if (!authority) {
    throw new Error('missing authority in http(s) URL');
  }

  // Use standard WHATWG URL parser for punycode/IDNA, userinfo stripping, and port validation.
  let parsed: URL;
  try {
    parsed = new URL(`${scheme}://${authority}${rawPath}`);
  } catch {
    throw new Error('malformed http(s) URL');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!host) {
    throw new Error('empty hostname in http(s) URL');
  }

  const port = parsed.port;
  const pathname = normalizePathname(parsed.pathname || '/');
  const isDefaultPort = (scheme === 'https' && port === '443') || (scheme === 'http' && port === '80');
  const netloc = port && !isDefaultPort ? `${host}:${port}` : host;
  const sanitizedUrl = redactSensitive(`${scheme}://${netloc}${pathname}`, 260);

  return {
    scheme,
    host,
    port: isDefaultPort ? '' : port,
    pathname,
    sanitizedUrl,
  };
}

export function sanitizeUrl(url: string | null | undefined): string {
  const cleaned = cleanRawUrlString(url);
  if (!cleaned) return '';

  const danger = isDangerousScheme(cleaned);
  if (danger.dangerous) {
    return `${danger.scheme}:[redacted]`;
  }

  try {
    return normalizeHttpUrl(cleaned).sanitizedUrl;
  } catch {
    // Non-http(s) URLs (e.g. chrome-extension://, mailto:, relative)
    try {
      const parsed = new URL(cleaned);
      const host = parsed.hostname ? parsed.hostname.toLowerCase().replace(/\.+$/, '') : '';
      const port = parsed.port ? `:${parsed.port}` : '';
      const path = parsed.pathname || '/';
      return redactSensitive(`${parsed.protocol}//${host}${port}${path}`, 260);
    } catch {
      return redactSensitive(cleaned.split('?', 1)[0]?.split('#', 1)[0] ?? cleaned, 220);
    }
  }
}

export function extractHost(url: string | null | undefined): string {
  const cleaned = cleanRawUrlString(url);
  if (!cleaned) return '';
  if (!cleaned.includes('://') && !cleaned.includes(':') && !cleaned.includes('/') && !cleaned.includes('\\') && !cleaned.includes(' ')) {
    return cleaned.toLowerCase().replace(/\.+$/, '');
  }
  try {
    return normalizeHttpUrl(cleaned).host;
  } catch {
    try {
      return new URL(cleaned).hostname.toLowerCase().replace(/\.+$/, '');
    } catch {
      return '';
    }
  }
}

export function hostMatches(host: string, domain: string): boolean {
  const h = host.toLowerCase().replace(/\.+$/, '');
  const d = domain.toLowerCase().replace(/\.+$/, '');
  if (!h || !d) return false;
  return h === d || h.endsWith(`.${d}`);
}

/** Validate configured notification destinations while allowing local HTTP integrations. */
export function validateOutboundEndpointUrl(rawUrl: string): URL {
  const url = new URL(rawUrl);
  const host = url.hostname.replace(/\.$/, '');
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    host === 'metadata.google.internal' || host === 'metadata.goog' ||
    host === '0.0.0.0' || host === '[::]' || host === '[fd00:ec2::254]' ||
    host.startsWith('169.254.') || /^\[fe[89ab][\da-f]:/.test(host) ||
    /^\[::ffff:(?:a9fe:[\da-f]+|0:0)\]$/.test(host)
  ) {
    throw new Error('Invalid notification endpoint');
  }
  return url;
}
