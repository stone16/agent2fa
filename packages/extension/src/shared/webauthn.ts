export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const buf = new Uint8Array(data.byteLength);
  buf.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buf);
  return new Uint8Array(digest);
}

export async function buildBoundChallenge(params: {
  nonce: Uint8Array;
  requestId: string;
  host: string;
  actionHash: string;
  timestamp: number;
}): Promise<Uint8Array> {
  const meta = new TextEncoder().encode(
    `${params.requestId}|${params.host.toLowerCase()}|${params.actionHash}|${params.timestamp}`
  );
  const combined = new Uint8Array(params.nonce.length + 1 + meta.length);
  combined.set(params.nonce, 0);
  combined[params.nonce.length] = 0x7c; // '|'
  combined.set(meta, params.nonce.length + 1);
  return sha256Bytes(combined);
}

export function resolveExpectedRpId(origin: string): string {
  // Chrome WebAuthn for chrome-extension://<extId> hashes the full origin ("chrome-extension://<extId>") as rpIdHash
  // when rp.id is omitted (empirically verified on Chrome 158). For http(s) origins, rpId is the hostname.
  if (origin.startsWith('chrome-extension://')) {
    return origin.replace(/\/+$/, '');
  }
  try {
    return new URL(origin).hostname;
  } catch {
    return origin;
  }
}

/**
 * Convert an ASN.1 DER encoded ECDSA P-256 signature into a 64-byte raw IEEE P1363 (r || s) buffer
 * as required by Web Crypto SubtleCrypto.verify({ name: 'ECDSA', hash: 'SHA-256' }).
 */
export function derToRawEcdsaP256(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('Invalid DER signature: missing SEQUENCE tag');
  }
  let offset = 1;
  let seqLen = der[offset++]!;
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > der.length) {
      throw new Error('Invalid DER signature: malformed SEQUENCE length');
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | der[offset++]!;
    }
  }
  if (offset + seqLen !== der.length) {
    throw new Error('Invalid DER signature: SEQUENCE length mismatch');
  }

  function readInteger(): Uint8Array {
    if (offset >= der.length || der[offset++] !== 0x02) {
      throw new Error('Invalid DER signature: missing INTEGER tag');
    }
    if (offset >= der.length) {
      throw new Error('Invalid DER signature: missing INTEGER length');
    }
    const len = der[offset++]!;
    if (len === 0 || offset + len > der.length) {
      throw new Error('Invalid DER signature: invalid INTEGER length');
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;
    // Strip single leading 0x00 sign-padding byte if present
    if (slice.length === 33 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    if (slice.length > 32) {
      throw new Error('Invalid DER signature: integer exceeds 32 bytes for P-256');
    }
    const out = new Uint8Array(32);
    out.set(slice, 32 - slice.length);
    return out;
  }

  const r = readInteger();
  const s = readInteger();
  if (offset !== der.length) {
    throw new Error('Invalid DER signature: trailing bytes after r,s');
  }

  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

export interface VerifyAssertionInput {
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  signature: Uint8Array;
  expectedChallenge: Uint8Array;
  expectedOrigin: string;
  expectedRpId?: string;
  publicKeySpki: Uint8Array;
  previousSignCount?: number;
}

export type VerifyAssertionResult =
  | { ok: true; signCount: number }
  | { ok: false; error: string };

export async function verifyWebAuthnAssertion(
  input: VerifyAssertionInput
): Promise<VerifyAssertionResult> {
  try {
    // 1. Parse and verify clientDataJSON
    const clientDataText = new TextDecoder().decode(input.clientDataJSON);
    const clientData = JSON.parse(clientDataText) as {
      type?: unknown;
      challenge?: unknown;
      origin?: unknown;
    };

    if (clientData.type !== 'webauthn.get') {
      return { ok: false, error: `Invalid clientData.type: ${String(clientData.type)}` };
    }

    if (typeof clientData.challenge !== 'string') {
      return { ok: false, error: 'Missing clientData.challenge' };
    }
    const receivedChallenge = base64UrlToBytes(clientData.challenge);
    if (!constantTimeEqual(receivedChallenge, input.expectedChallenge)) {
      return { ok: false, error: 'WebAuthn challenge mismatch' };
    }

    const expectedOriginNorm = input.expectedOrigin.replace(/\/+$/, '');
    const receivedOriginNorm =
      typeof clientData.origin === 'string' ? clientData.origin.replace(/\/+$/, '') : '';
    if (!receivedOriginNorm || receivedOriginNorm !== expectedOriginNorm) {
      return {
        ok: false,
        error: `WebAuthn origin mismatch (expected ${expectedOriginNorm}, got ${receivedOriginNorm})`,
      };
    }

    // 2. Parse and verify authenticatorData (>= 37 bytes: 32 rpIdHash + 1 flags + 4 signCount)
    const authData = input.authenticatorData;
    if (authData.length < 37) {
      return { ok: false, error: 'authenticatorData shorter than 37 bytes' };
    }

    const rpIdHash = authData.subarray(0, 32);
    const expectedRpId = input.expectedRpId ?? resolveExpectedRpId(expectedOriginNorm);
    const expectedRpIdHash = await sha256Bytes(new TextEncoder().encode(expectedRpId));
    // Chrome may hash either chrome-extension://<id> or bare <id> depending on rp.id handling;
    // accept exact expectedRpIdHash OR (for chrome-extension://) sha256(extId) strictly bound to expectedOrigin.
    let rpIdValid = constantTimeEqual(rpIdHash, expectedRpIdHash);
    if (!rpIdValid && expectedOriginNorm.startsWith('chrome-extension://')) {
      const extId = expectedOriginNorm.slice('chrome-extension://'.length);
      const altHash = await sha256Bytes(new TextEncoder().encode(extId));
      rpIdValid = constantTimeEqual(rpIdHash, altHash);
    }
    if (!rpIdValid) {
      return { ok: false, error: 'authenticatorData rpIdHash mismatch' };
    }

    const flags = authData[32]!;
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    if (!userPresent) {
      return { ok: false, error: 'User Presence (UP) flag is not set' };
    }
    if (!userVerified) {
      return { ok: false, error: 'User Verification (UV) flag is not set' };
    }

    const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
    const signCount = view.getUint32(33, false);
    const prevCount = input.previousSignCount ?? 0;
    if (prevCount > 0 && signCount > 0 && signCount <= prevCount) {
      return { ok: false, error: `Authenticator signCount did not advance (${signCount} <= ${prevCount})` };
    }

    // 3. Verify ECDSA P-256 signature over (authenticatorData || SHA-256(clientDataJSON))
    const clientDataHash = await sha256Bytes(input.clientDataJSON);
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);

    const rawSig = derToRawEcdsaP256(input.signature);
    const spkiCopy = new Uint8Array(input.publicKeySpki.byteLength);
    spkiCopy.set(input.publicKeySpki);

    const publicKey = await globalThis.crypto.subtle.importKey(
      'spki',
      spkiCopy,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );

    const rawSigCopy = new Uint8Array(rawSig.byteLength);
    rawSigCopy.set(rawSig);
    const signedDataCopy = new Uint8Array(signedData.byteLength);
    signedDataCopy.set(signedData);

    const valid = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      rawSigCopy,
      signedDataCopy
    );

    if (!valid) {
      return { ok: false, error: 'ECDSA P-256 signature verification failed' };
    }

    return { ok: true, signCount };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'WebAuthn verification failed',
    };
  }
}
