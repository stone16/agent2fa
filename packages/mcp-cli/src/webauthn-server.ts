import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { redactSensitive, sanitizeUrl, type RuleCategory } from '@agent2fa/rules';
import { resolveStateDir } from './audit.js';

export interface StoredLocalCredential {
  credentialId: string; // base64url
  publicKeySpki: string; // base64url DER SPKI
  signCount: number;
  enrolledAt: number;
}

export interface NodeWebAuthnVerifyInput {
  clientDataJSON: Buffer;
  authenticatorData: Buffer;
  signatureDer: Buffer;
  expectedChallenge: Buffer;
  expectedOrigin: string;
  expectedRpId?: string;
  publicKeySpkiDer: Buffer;
  previousSignCount?: number;
}

export type NodeWebAuthnVerifyResult =
  | { ok: true; signCount: number }
  | { ok: false; error: string };

export function buildBoundChallengeNode(params: {
  nonce: Buffer;
  requestId: string;
  host: string;
  actionHash: string;
  timestamp: number;
}): Buffer {
  const meta = Buffer.from(
    `${params.requestId}|${params.host.toLowerCase()}|${params.actionHash}|${params.timestamp}`,
    'utf8'
  );
  return crypto
    .createHash('sha256')
    .update(params.nonce)
    .update('|')
    .update(meta)
    .digest();
}

export function verifyNodeWebAuthnAssertion(input: NodeWebAuthnVerifyInput): NodeWebAuthnVerifyResult {
  try {
    const clientData = JSON.parse(input.clientDataJSON.toString('utf8')) as {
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
    const receivedChallenge = Buffer.from(clientData.challenge, 'base64url');
    if (
      receivedChallenge.length !== input.expectedChallenge.length ||
      !crypto.timingSafeEqual(receivedChallenge, input.expectedChallenge)
    ) {
      return { ok: false, error: 'WebAuthn challenge mismatch' };
    }

    const expectedOrigin = input.expectedOrigin.replace(/\/+$/, '');
    const receivedOrigin = typeof clientData.origin === 'string' ? clientData.origin.replace(/\/+$/, '') : '';
    if (!receivedOrigin || receivedOrigin !== expectedOrigin) {
      return { ok: false, error: `Origin mismatch (expected ${expectedOrigin}, got ${receivedOrigin})` };
    }

    const authData = input.authenticatorData;
    if (authData.length < 37) {
      return { ok: false, error: 'authenticatorData shorter than 37 bytes' };
    }

    const expectedRpId = input.expectedRpId ?? 'localhost';
    const expectedRpIdHash = crypto.createHash('sha256').update(expectedRpId, 'utf8').digest();
    const actualRpIdHash = authData.subarray(0, 32);
    if (!crypto.timingSafeEqual(actualRpIdHash, expectedRpIdHash)) {
      return { ok: false, error: 'rpIdHash mismatch (expected SHA-256("localhost"))' };
    }

    const flags = authData[32]!;
    if ((flags & 0x01) === 0) {
      return { ok: false, error: 'User Presence (UP) flag missing' };
    }
    if ((flags & 0x04) === 0) {
      return { ok: false, error: 'User Verification (UV) flag missing' };
    }

    const signCount = authData.readUInt32BE(33);
    const prevCount = input.previousSignCount ?? 0;
    if (prevCount > 0 && signCount > 0 && signCount <= prevCount) {
      return { ok: false, error: `signCount did not advance (${signCount} <= ${prevCount})` };
    }

    const publicKey = crypto.createPublicKey({
      key: input.publicKeySpkiDer,
      format: 'der',
      type: 'spki',
    });
    if (publicKey.asymmetricKeyType !== 'ec') {
      return { ok: false, error: 'Public key must be ECDSA P-256' };
    }
    const keyDetails = publicKey.asymmetricKeyDetails;
    if (keyDetails?.namedCurve && keyDetails.namedCurve !== 'prime256v1' && keyDetails.namedCurve !== 'P-256') {
      return { ok: false, error: `Unsupported EC curve: ${keyDetails.namedCurve}` };
    }

    const clientDataHash = crypto.createHash('sha256').update(input.clientDataJSON).digest();
    const signedData = Buffer.concat([authData, clientDataHash]);
    const valid = crypto.verify('sha256', signedData, publicKey, input.signatureDer);
    if (!valid) {
      return { ok: false, error: 'ECDSA P-256 signature verification failed' };
    }

    return { ok: true, signCount };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'WebAuthn verification error',
    };
  }
}

function loadCredential(stateDir?: string): StoredLocalCredential | null {
  const dir = resolveStateDir(stateDir);
  const credPath = path.join(dir, 'webauthn.json');
  if (!fs.existsSync(credPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(credPath, 'utf8')) as Partial<StoredLocalCredential>;
    if (typeof raw.credentialId === 'string' && typeof raw.publicKeySpki === 'string') {
      return {
        credentialId: raw.credentialId,
        publicKeySpki: raw.publicKeySpki,
        signCount: Number(raw.signCount ?? 0),
        enrolledAt: Number(raw.enrolledAt ?? Date.now()),
      };
    }
  } catch {
    return null;
  }
  return null;
}

function saveCredential(cred: StoredLocalCredential, stateDir?: string): void {
  const dir = resolveStateDir(stateDir);
  const credPath = path.join(dir, 'webauthn.json');
  fs.writeFileSync(credPath, `${JSON.stringify(cred, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(credPath, 0o600);
  } catch {
    // ignore
  }
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderApprovalHtml(req: {
  requestId: string;
  host: string;
  action: string;
  amount?: string;
  reason?: string;
  sanitizedUrl: string;
  category: RuleCategory;
  ruleId: string;
  expiresAt: number;
}): string {
  const prompt =
    req.category === 'destructive_action'
      ? 'An AI tried to delete something'
      : req.category === 'payment_form'
        ? 'An AI entered card details'
        : 'An AI tried to pay';

  const heroMarkup = req.amount
    ? `<div class="amount">${escapeHtml(req.amount)}</div>`
    : `<div class="action-hero">${escapeHtml(req.action)}</div>`;

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Agent2FA — Approve Action</title>
    <style>
      :root {
        --bg: #f7f7f8;
        --surface: #ffffff;
        --ink: #111317;
        --ink-secondary: #4b5563;
        --ink-muted: #636975;
        --border: #e5e7eb;
        --primary: #111827;
        --primary-hover: #1f2937;
        --accent: #0d6e5b;
        --danger: #b42318;
        --danger-surface: #fef3f2;
        --danger-border: #f5c2be;
        --ok: #15803d;
        --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Segoe UI", system-ui, sans-serif;
        --mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        min-height: 100vh;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 28px 20px;
        background: var(--bg);
        color: var(--ink);
        font-family: var(--sans);
        -webkit-font-smoothing: antialiased;
      }
      .sheet {
        width: 100%;
        max-width: 440px;
        background: var(--surface);
        border: 1px solid rgba(17, 24, 39, 0.08);
        border-radius: 16px;
        box-shadow: 0 1px 2px rgba(17, 24, 39, 0.04), 0 12px 32px rgba(17, 24, 39, 0.06);
        padding: 22px 28px;
      }
      .topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 32px;
        font-size: 13.5px;
        font-weight: 600;
        color: var(--ink-secondary);
      }
      .timer { font-size: 12.5px; font-weight: 500; color: var(--ink-muted); font-variant-numeric: tabular-nums; }
      .hero { text-align: center; margin-bottom: 28px; }
      .prompt { margin: 0 0 10px; font-size: 17px; font-weight: 500; color: var(--ink-secondary); letter-spacing: -0.01em; }
      .amount {
        margin: 0 0 8px;
        font-size: 48px;
        font-weight: 700;
        line-height: 1.05;
        letter-spacing: -0.03em;
        font-variant-numeric: tabular-nums lining-nums;
      }
      .action-hero { margin: 0 0 8px; font-size: 26px; font-weight: 600; line-height: 1.2; letter-spacing: -0.02em; }
      .host { font-size: 15px; font-weight: 500; color: var(--ink-muted); word-break: break-word; }
      .feedback {
        margin-bottom: 16px;
        padding: 10px 12px;
        border-radius: 8px;
        font-size: 13px;
        text-align: center;
        background: #f3f4f6;
        color: var(--ink-secondary);
      }
      .feedback.ok { background: #f0fdf4; color: var(--ok); }
      .feedback.err { background: var(--danger-surface); color: var(--danger); }
      .actions { display: flex; flex-direction: column; gap: 10px; }
      .btn {
        width: 100%;
        height: 46px;
        border-radius: 10px;
        border: 1px solid transparent;
        font-family: var(--sans);
        font-size: 14.5px;
        font-weight: 600;
        cursor: pointer;
        transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), border-color 120ms;
      }
      .btn:disabled { opacity: 0.48; cursor: not-allowed; }
      .btn-primary { background: var(--primary); color: #ffffff; }
      .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
      .btn-danger { background: #ffffff; color: var(--danger); border-color: var(--danger-border); }
      .btn-danger:hover:not(:disabled) { background: var(--danger-surface); }
      details { margin-top: 20px; border-top: 1px solid #eceef1; padding-top: 12px; }
      summary { cursor: pointer; font-size: 13px; font-weight: 500; color: var(--ink-muted); list-style: none; }
      dl { margin: 12px 0 0; display: grid; grid-template-columns: 82px minmax(0, 1fr); gap: 8px 12px; font-size: 12.5px; }
      dt { color: var(--ink-muted); font-weight: 500; }
      dd { margin: 0; color: var(--ink-secondary); word-break: break-word; }
      .mono { font-family: var(--mono); font-size: 12px; }
    </style>
  </head>
  <body>
    <main class="sheet">
      <header class="topbar">
        <span>Agent2FA</span>
        <span id="timer" class="timer">2:00</span>
      </header>
      <section class="hero">
        <h1 id="prompt" class="prompt">${escapeHtml(prompt)}</h1>
        ${heroMarkup}
        <div class="host">${escapeHtml(req.host)}</div>
      </section>
      <div id="feedback" class="feedback" hidden></div>
      <div class="actions">
        <button id="btn-approve" type="button" class="btn btn-primary">Approve with Touch ID</button>
        <button id="btn-deny" type="button" class="btn btn-danger">Block</button>
      </div>
      <details>
        <summary>Details</summary>
        <dl>
          <dt>Action</dt><dd>${escapeHtml(req.action)}</dd>
          ${req.reason ? `<dt>Reason</dt><dd>${escapeHtml(req.reason)}</dd>` : ''}
          <dt>URL</dt><dd class="mono">${escapeHtml(req.sanitizedUrl)}</dd>
          <dt>Rule</dt><dd class="mono">${escapeHtml(req.ruleId)}</dd>
          <dt>Request ID</dt><dd class="mono">${escapeHtml(req.requestId.slice(0, 16))}</dd>
        </dl>
      </details>
    </main>
    <script>
      const reqId = ${JSON.stringify(req.requestId).replace(/</g, '\\u003c').replace(/>/g, '\\u003e')};
      const expiresAt = ${JSON.stringify(req.expiresAt)};
      const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
      const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), c => c.charCodeAt(0));
      const feedback = document.getElementById('feedback');
      const btnApprove = document.getElementById('btn-approve');
      const btnDeny = document.getElementById('btn-deny');
      const timerEl = document.getElementById('timer');
      let state = { hasCredential: false, credentialId: null };

      function showMsg(text, cls) {
        feedback.textContent = text;
        feedback.className = 'feedback' + (cls ? ' ' + cls : '');
        feedback.hidden = !text;
      }

      function updateTimer() {
        const sec = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
        timerEl.textContent = sec >= 60 ? Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0') : sec + 's';
        if (sec === 0) {
          btnApprove.disabled = true;
          btnDeny.disabled = true;
          showMsg('Request expired. Action stayed blocked.', 'err');
        }
      }
      setInterval(updateTimer, 500);
      updateTimer();

      async function loadInfo() {
        const res = await fetch('/api/request?req=' + encodeURIComponent(reqId));
        if (!res.ok) return;
        state = await res.json();
        btnApprove.textContent = state.hasCredential ? 'Approve with Touch ID' : 'Set up Touch ID';
      }
      loadInfo();

      btnApprove.addEventListener('click', async () => {
        try {
          if (!state.hasCredential) {
            showMsg('Follow your device prompt to set up Touch ID…', '');
            const challenge = new Uint8Array(32);
            crypto.getRandomValues(challenge);
            const userId = new Uint8Array(16);
            crypto.getRandomValues(userId);
            const cred = await navigator.credentials.create({
              publicKey: {
                rp: { name: 'Agent2FA', id: 'localhost' },
                user: { id: userId, name: 'owner@agent2fa.local', displayName: 'Agent2FA Owner' },
                challenge,
                pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
                authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
                timeout: 60000
              }
            });
            const spki = cred.response.getPublicKey();
            const enrollRes = await fetch('/api/enroll', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ requestId: reqId, credentialId: b64u(cred.rawId), publicKeySpki: b64u(spki) })
            });
            if (!enrollRes.ok) throw new Error((await enrollRes.json()).error || 'Enroll failed');
            await loadInfo();
            showMsg('Touch ID is ready. Click again to allow this once.', 'ok');
            return;
          }

          showMsg('Waiting for Touch ID…', '');
          const chRes = await fetch('/api/challenge', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ requestId: reqId })
          });
          const chData = await chRes.json();
          if (!chRes.ok) throw new Error(chData.error || 'Challenge failed');

          const assertion = await navigator.credentials.get({
            publicKey: {
              rpId: 'localhost',
              challenge: fromB64u(chData.challenge),
              allowCredentials: [{ type: 'public-key', id: fromB64u(state.credentialId) }],
              userVerification: 'required',
              timeout: 60000
            }
          });
          const verRes = await fetch('/api/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              requestId: reqId,
              credentialId: b64u(assertion.rawId),
              clientDataJSON: b64u(assertion.response.clientDataJSON),
              authenticatorData: b64u(assertion.response.authenticatorData),
              signature: b64u(assertion.response.signature)
            })
          });
          const verData = await verRes.json();
          if (!verRes.ok || !verData.ok) throw new Error(verData.error || 'Verification failed');
          btnApprove.disabled = true;
          btnDeny.disabled = true;
          document.getElementById('prompt').textContent = 'Allowed once';
          showMsg('Approved once (60s). You can return to your agent.', 'ok');
        } catch (err) {
          showMsg(err instanceof Error ? err.message : 'Verification failed', 'err');
        }
      });

      btnDeny.addEventListener('click', async () => {
        const res = await fetch('/api/deny', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ requestId: reqId })
        });
        if (res.ok) {
          btnApprove.disabled = true;
          btnDeny.disabled = true;
          document.getElementById('prompt').textContent = 'Blocked';
          showMsg('Blocked by owner. You can close this tab.', 'err');
        }
      });
    </script>
  </body>
</html>`;
}

export interface LocalWebAuthnServerRequest {
  requestId: string;
  host: string;
  actionHash: string;
  action: string;
  amount?: string;
  reason?: string;
  sanitizedUrl: string;
  category: RuleCategory;
  ruleId: string;
  timeoutMs: number;
  stateDir?: string;
}

export interface LocalWebAuthnServerHandle {
  port: number;
  origin: string;
  approvalUrl: string;
  waitForDecision: () => Promise<{
    approved: boolean;
    decision: 'approved' | 'denied' | 'expired';
    channel: 'webauthn' | 'manual-deny' | 'auto-deny';
  }>;
  close: () => Promise<void>;
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 64 * 1024) {
      throw new Error('Request body too large');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

export async function startLocalWebAuthnApprovalServer(
  reqData: LocalWebAuthnServerRequest
): Promise<LocalWebAuthnServerHandle> {
  const expiresAt = Date.now() + Math.max(250, reqData.timeoutMs);
  const safeHost = redactSensitive(reqData.host, 120);
  const safeAction = redactSensitive(reqData.action, 140);
  const safeAmount = reqData.amount ? redactSensitive(reqData.amount, 40) : undefined;
  const safeReason = reqData.reason ? redactSensitive(reqData.reason, 160) : undefined;
  const safeUrl = sanitizeUrl(reqData.sanitizedUrl);

  let activeChallenge: Buffer | null = null;
  let settled = false;
  let resolveDecision!: (val: {
    approved: boolean;
    decision: 'approved' | 'denied' | 'expired';
    channel: 'webauthn' | 'manual-deny' | 'auto-deny';
  }) => void;

  const decisionPromise = new Promise<{
    approved: boolean;
    decision: 'approved' | 'denied' | 'expired';
    channel: 'webauthn' | 'manual-deny' | 'auto-deny';
  }>((resolve) => {
    resolveDecision = resolve;
  });

  let boundPort = 0;
  let expectedOrigin = '';

  const finish = (val: {
    approved: boolean;
    decision: 'approved' | 'denied' | 'expired';
    channel: 'webauthn' | 'manual-deny' | 'auto-deny';
  }) => {
    if (settled) return;
    settled = true;
    clearTimeout(timeoutHandle);
    resolveDecision(val);
  };

  async function handleRequest(req: http.IncomingMessage, res: http.ServerResponse) {
    const securityHeaders: Record<string, string> = {
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
      'Cache-Control': 'no-store',
    };

    // Guard against DNS rebinding: only allow localhost:<boundPort>
    const hostHeader = String(req.headers.host || '').toLowerCase();
    if (hostHeader !== `localhost:${boundPort}`) {
      res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Host must be localhost (never 127.0.0.1 or external host)' }));
      return;
    }

    // B1: Reject any cross-origin request (including CORS-simple no-cors requests)
    if (req.headers.origin !== undefined) {
      const originNorm = String(req.headers.origin).trim().replace(/\/+$/, '');
      if (originNorm !== expectedOrigin) {
        res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Cross-origin request rejected (fail-closed)' }));
        return;
      }
    }

    // B1: Require application/json on every POST to force CORS preflight and block text/plain CSRF
    if (req.method === 'POST') {
      const rawContentType = String(req.headers['content-type'] || '').trim().toLowerCase();
      const mediaType = rawContentType.split(';', 1)[0]?.trim() || '';
      if (mediaType !== 'application/json') {
        res.writeHead(415, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Content-Type must be application/json' }));
        return;
      }
    }

    const parsedUrl = new URL(req.url || '/', expectedOrigin);

    if (req.method === 'GET' && parsedUrl.pathname === '/approve') {
      if (parsedUrl.searchParams.get('req') !== reqData.requestId) {
        res.writeHead(404, { ...securityHeaders, 'Content-Type': 'text/plain' });
        res.end('Unknown request ID');
        return;
      }
      res.writeHead(200, { ...securityHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        renderApprovalHtml({
          requestId: reqData.requestId,
          host: safeHost,
          action: safeAction,
          amount: safeAmount,
          reason: safeReason,
          sanitizedUrl: safeUrl,
          category: reqData.category,
          ruleId: reqData.ruleId,
          expiresAt,
        })
      );
      return;
    }

    if (req.method === 'GET' && parsedUrl.pathname === '/api/request') {
      if (parsedUrl.searchParams.get('req') !== reqData.requestId) {
        res.writeHead(404, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Unknown request' }));
        return;
      }
      const cred = loadCredential(reqData.stateDir);
      res.writeHead(200, { ...securityHeaders, 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          requestId: reqData.requestId,
          host: safeHost,
          action: safeAction,
          amount: safeAmount,
          sanitizedUrl: safeUrl,
          hasCredential: Boolean(cred),
          credentialId: cred?.credentialId ?? null,
          expiresAt,
        })
      );
      return;
    }

    if (req.method === 'POST') {
      if (parsedUrl.pathname === '/api/enroll') {
        if (settled || Date.now() > expiresAt) {
          res.writeHead(410, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request expired or already finalized' }));
          return;
        }
        const body = await readJsonBody(req);
        if (body.requestId !== reqData.requestId) {
          res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request ID mismatch' }));
          return;
        }
        const existing = loadCredential(reqData.stateDir);
        if (existing) {
          res.writeHead(409, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Passkey already enrolled (remove ~/.agent2fa/webauthn.json to reset)' }));
          return;
        }
        const credentialId = typeof body.credentialId === 'string' ? body.credentialId.trim() : '';
        const publicKeySpki = typeof body.publicKeySpki === 'string' ? body.publicKeySpki.trim() : '';
        if (!credentialId || !publicKeySpki) {
          res.writeHead(400, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Missing credentialId or publicKeySpki' }));
          return;
        }
        // Validate SPKI is a valid ECDSA P-256 public key
        const spkiBuf = Buffer.from(publicKeySpki, 'base64url');
        const pubKey = crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
        const curve = pubKey.asymmetricKeyDetails?.namedCurve;
        if (pubKey.asymmetricKeyType !== 'ec' || (curve && curve !== 'prime256v1' && curve !== 'P-256')) {
          res.writeHead(400, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Public key must be EC P-256' }));
          return;
        }

        saveCredential(
          {
            credentialId,
            publicKeySpki,
            signCount: 0,
            enrolledAt: Date.now(),
          },
          reqData.stateDir
        );
        res.writeHead(200, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (parsedUrl.pathname === '/api/challenge') {
        const body = await readJsonBody(req);
        if (settled || Date.now() > expiresAt) {
          res.writeHead(410, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request expired or already finalized' }));
          return;
        }
        if (body.requestId !== reqData.requestId) {
          res.writeHead(400, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request ID mismatch' }));
          return;
        }
        activeChallenge = buildBoundChallengeNode({
          nonce: crypto.randomBytes(32),
          requestId: reqData.requestId,
          host: reqData.host,
          actionHash: reqData.actionHash,
          timestamp: Date.now(),
        });
        res.writeHead(200, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, challenge: activeChallenge.toString('base64url') }));
        return;
      }

      if (parsedUrl.pathname === '/api/verify') {
        if (settled || Date.now() > expiresAt) {
          res.writeHead(410, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request expired or already finalized' }));
          return;
        }

        const body = await readJsonBody(req);
        // N4: Verify requestId BEFORE consuming activeChallenge so invalid requests cannot wipe an in-flight challenge.
        if (body.requestId !== reqData.requestId) {
          res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request ID mismatch' }));
          return;
        }

        const challenge = activeChallenge;
        activeChallenge = null; // Consume immediately (single-use challenge, fail-closed)

        if (!challenge) {
          res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'No active WebAuthn challenge (fail-closed)' }));
          return;
        }

        const cred = loadCredential(reqData.stateDir);
        if (!cred || body.credentialId !== cred.credentialId) {
          res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Unknown or mismatched credentialId' }));
          return;
        }

        const verifyRes = verifyNodeWebAuthnAssertion({
          clientDataJSON: Buffer.from(String(body.clientDataJSON || ''), 'base64url'),
          authenticatorData: Buffer.from(String(body.authenticatorData || ''), 'base64url'),
          signatureDer: Buffer.from(String(body.signature || ''), 'base64url'),
          expectedChallenge: challenge,
          expectedOrigin,
          expectedRpId: 'localhost',
          publicKeySpkiDer: Buffer.from(cred.publicKeySpki, 'base64url'),
          previousSignCount: cred.signCount,
        });

        if (!verifyRes.ok) {
          res.writeHead(403, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: verifyRes.error }));
          return;
        }

        saveCredential({ ...cred, signCount: verifyRes.signCount }, reqData.stateDir);
        res.writeHead(200, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        finish({ approved: true, decision: 'approved', channel: 'webauthn' });
        return;
      }

      if (parsedUrl.pathname === '/api/deny') {
        const body = await readJsonBody(req);
        if (body.requestId !== reqData.requestId) {
          res.writeHead(400, { ...securityHeaders, 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Request ID mismatch' }));
          return;
        }
        res.writeHead(200, { ...securityHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        finish({ approved: false, decision: 'denied', channel: 'manual-deny' });
        return;
      }
    }

    res.writeHead(404, { ...securityHeaders, 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Not found' }));
  }

  const server = http.createServer(async (req, res) => {
    try {
      await handleRequest(req, res);
    } catch {
      if (!res.headersSent) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'Bad request' }));
      } else {
        res.destroy();
      }
    }
  });

  const timeoutHandle = setTimeout(() => {
    finish({ approved: false, decision: 'expired', channel: 'auto-deny' });
  }, Math.max(250, reqData.timeoutMs));

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind local WebAuthn server'));
        return;
      }
      boundPort = addr.port;
      // CRITICAL: WebAuthn rejects http://127.0.0.1:<port> with SecurityError. MUST use http://localhost:<port>!
      expectedOrigin = `http://localhost:${boundPort}`;
      resolve();
    });
  });

  const approvalUrl = `${expectedOrigin}/approve?req=${encodeURIComponent(reqData.requestId)}`;
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    clearTimeout(timeoutHandle);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };

  return {
    port: boundPort,
    origin: expectedOrigin,
    approvalUrl,
    waitForDecision: () => decisionPromise,
    close,
  };
}
