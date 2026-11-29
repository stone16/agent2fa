import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildBoundChallenge,
  bytesToBase64Url,
  sha256Bytes,
  verifyWebAuthnAssertion,
} from '../src/shared/webauthn.js';

function rawEcdsaToDer(raw64: Uint8Array): Uint8Array {
  function encodeInt(part: Uint8Array): Uint8Array {
    let i = 0;
    while (i < part.length - 1 && part[i] === 0) i++;
    let trimmed = part.subarray(i);
    if ((trimmed[0]! & 0x80) !== 0) {
      const prefixed = new Uint8Array(trimmed.length + 1);
      prefixed[0] = 0;
      prefixed.set(trimmed, 1);
      trimmed = prefixed;
    }
    const out = new Uint8Array(2 + trimmed.length);
    out[0] = 0x02;
    out[1] = trimmed.length;
    out.set(trimmed, 2);
    return out;
  }
  const r = encodeInt(raw64.subarray(0, 32));
  const s = encodeInt(raw64.subarray(32, 64));
  const seq = new Uint8Array(2 + r.length + s.length);
  seq[0] = 0x30;
  seq[1] = r.length + s.length;
  seq.set(r, 2);
  seq.set(s, 2 + r.length);
  return seq;
}

async function createSignedFixture(opts: {
  origin?: string;
  rpId?: string;
  flags?: number;
  signCount?: number;
  tamperChallenge?: boolean;
  tamperSignature?: boolean;
} = {}) {
  const origin = opts.origin ?? 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
  const rpId = opts.rpId ?? origin;

  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey));

  const nonce = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonce);
  const expectedChallenge = await buildBoundChallenge({
    nonce,
    requestId: 'req-1234',
    host: 'checkout.stripe.com',
    actionHash: 'a'.repeat(64),
    timestamp: 1_700_000_000_000,
  });

  const challengeInClientData = opts.tamperChallenge ? new Uint8Array(32).fill(7) : expectedChallenge;
  const clientDataJSON = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64Url(challengeInClientData),
      origin,
      crossOrigin: false,
    })
  );

  const rpIdHash = await sha256Bytes(new TextEncoder().encode(rpId));
  const authenticatorData = new Uint8Array(37);
  authenticatorData.set(rpIdHash, 0);
  authenticatorData[32] = opts.flags ?? 0x05; // UP (0x01) + UV (0x04)
  new DataView(authenticatorData.buffer).setUint32(33, opts.signCount ?? 1, false);

  const clientDataHash = await sha256Bytes(clientDataJSON);
  const signedData = new Uint8Array(authenticatorData.length + clientDataHash.length);
  signedData.set(authenticatorData, 0);
  signedData.set(clientDataHash, authenticatorData.length);

  const rawSig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedData)
  );
  if (opts.tamperSignature) {
    rawSig[0] = rawSig[0]! ^ 0xff;
  }
  const derSig = rawEcdsaToDer(rawSig);

  return {
    origin,
    rpId,
    spki,
    expectedChallenge,
    clientDataJSON,
    authenticatorData,
    derSig,
  };
}

describe('WebAuthn ECDSA P-256 assertion verifier (fail-closed)', () => {
  it('accepts a valid extension-origin assertion with UP+UV flags and valid ECDSA signature', async () => {
    const f = await createSignedFixture({ flags: 0x05, signCount: 3 });
    const res = await verifyWebAuthnAssertion({
      clientDataJSON: f.clientDataJSON,
      authenticatorData: f.authenticatorData,
      signature: f.derSig,
      expectedChallenge: f.expectedChallenge,
      expectedOrigin: f.origin,
      publicKeySpki: f.spki,
      previousSignCount: 2,
    });
    assert.equal(res.ok, true);
    if (res.ok) assert.equal(res.signCount, 3);
  });

  it('rejects missing UV (User Verification) flag (fail-closed)', async () => {
    const f = await createSignedFixture({ flags: 0x01 }); // UP only, NO UV
    const res = await verifyWebAuthnAssertion({
      clientDataJSON: f.clientDataJSON,
      authenticatorData: f.authenticatorData,
      signature: f.derSig,
      expectedChallenge: f.expectedChallenge,
      expectedOrigin: f.origin,
      publicKeySpki: f.spki,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /UV/);
  });

  it('rejects challenge mismatch', async () => {
    const f = await createSignedFixture({ tamperChallenge: true });
    const res = await verifyWebAuthnAssertion({
      clientDataJSON: f.clientDataJSON,
      authenticatorData: f.authenticatorData,
      signature: f.derSig,
      expectedChallenge: f.expectedChallenge,
      expectedOrigin: f.origin,
      publicKeySpki: f.spki,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /challenge/i);
  });

  it('rejects tampered ECDSA signature', async () => {
    const f = await createSignedFixture({ tamperSignature: true });
    const res = await verifyWebAuthnAssertion({
      clientDataJSON: f.clientDataJSON,
      authenticatorData: f.authenticatorData,
      signature: f.derSig,
      expectedChallenge: f.expectedChallenge,
      expectedOrigin: f.origin,
      publicKeySpki: f.spki,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /signature/i);
  });

  it('accepts alternate SHA-256(extId) rpIdHash bound to the exact extension origin and rejects a different extId (N3)', async () => {
    const extId = 'abcdefghijklmnopabcdefghijklmnop';
    const origin = `chrome-extension://${extId}`;
    const validAlt = await createSignedFixture({ origin, rpId: extId, flags: 0x05 });
    const okRes = await verifyWebAuthnAssertion({
      clientDataJSON: validAlt.clientDataJSON,
      authenticatorData: validAlt.authenticatorData,
      signature: validAlt.derSig,
      expectedChallenge: validAlt.expectedChallenge,
      expectedOrigin: origin,
      publicKeySpki: validAlt.spki,
    });
    assert.equal(okRes.ok, true);

    const wrongExt = await createSignedFixture({
      origin,
      rpId: 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
      flags: 0x05,
    });
    const badRes = await verifyWebAuthnAssertion({
      clientDataJSON: wrongExt.clientDataJSON,
      authenticatorData: wrongExt.authenticatorData,
      signature: wrongExt.derSig,
      expectedChallenge: wrongExt.expectedChallenge,
      expectedOrigin: origin,
      publicKeySpki: wrongExt.spki,
    });
    assert.equal(badRes.ok, false);
    if (!badRes.ok) assert.match(badRes.error, /rpIdHash/i);
  });

  it('rejects wrong origin and wrong rpIdHash', async () => {
    const f = await createSignedFixture({ rpId: 'evil.example' });
    const res = await verifyWebAuthnAssertion({
      clientDataJSON: f.clientDataJSON,
      authenticatorData: f.authenticatorData,
      signature: f.derSig,
      expectedChallenge: f.expectedChallenge,
      expectedOrigin: f.origin,
      publicKeySpki: f.spki,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /rpIdHash/i);
  });
});
