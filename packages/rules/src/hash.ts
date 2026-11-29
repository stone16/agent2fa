import type { ActionHashInput } from './types.js';
import { normalizePathname } from './url.js';

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function canonicalizeActionPayload(input: ActionHashInput): string {
  const host = (input.host || '').trim().toLowerCase().replace(/\.+$/, '');
  const category = (input.category || '').trim().toLowerCase();
  const pathname = normalizePathname(input.pathname || '/').toLowerCase();
  const actionText = (input.actionText || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const amount = (input.amount || '').replace(/\s+/g, ' ').trim().toUpperCase();
  return JSON.stringify([host, category, pathname, actionText, amount]);
}

export async function computeActionHash(input: ActionHashInput): Promise<string> {
  const canonical = canonicalizeActionPayload(input);
  const data = new TextEncoder().encode(canonical);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}
