import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { redactSensitive, sanitizeUrl, type RuleCategory } from '@agent2fa/rules';

export const GRANT_TOKEN_PREFIX = 'a2fa1_';
export const DEFAULT_GRANT_TTL_MS = 60_000;

export interface CliAuditRecord {
  ts: string;
  requestId: string;
  host: string;
  category: RuleCategory;
  ruleId: string;
  action: string;
  amount?: string;
  sanitizedUrl: string;
  channel: 'telegram' | 'webauthn' | 'manual-deny' | 'auto-deny';
  decision: 'approved' | 'denied' | 'expired';
  expiresAt?: number;
}

export interface GrantPayload {
  v: 1;
  jti: string;
  reqId: string;
  host: string;
  actionHash: string;
  iat: number;
  exp: number;
}

const consumedJtis = new Map<string, number>();

export function resolveStateDir(override?: string): string {
  const dir = override || process.env.AGENT2FA_STATE_DIR || path.join(os.homedir(), '.agent2fa');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod
  }
  return dir;
}

export function writePrivateFile(file: string, data: string, exclusive = false): void {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, data);
      fs.chmodSync(tmp, 0o600);
    } finally {
      fs.closeSync(fd);
    }
    // Publish a complete file without exposing a partially written key to other processes.
    if (exclusive) fs.linkSync(tmp, file);
    else fs.renameSync(tmp, file);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

export function loadOrCreateSecretKey(stateDir?: string): Buffer {
  const keyPath = path.join(resolveStateDir(stateDir), 'secret.key');
  const readKey = () => {
    const raw = fs.readFileSync(keyPath, 'utf8').trim();
    fs.chmodSync(keyPath, 0o600);
    return /^[a-f0-9]{64}$/i.test(raw) ? Buffer.from(raw, 'hex') : null;
  };
  if (fs.existsSync(keyPath)) {
    const key = readKey();
    if (key) return key;
  }
  const secret = crypto.randomBytes(32);
  const data = `${secret.toString('hex')}\n`;
  try {
    writePrivateFile(keyPath, data, true);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    const winner = readKey();
    if (winner) return winner;
    writePrivateFile(keyPath, data);
  }
  return secret;
}

export function mintSingleUseGrantToken(params: {
  requestId: string;
  host: string;
  actionHash: string;
  stateDir?: string;
  ttlMs?: number;
  nowMs?: number;
}): { token: string; expiresAt: number; payload: GrantPayload } {
  const now = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? DEFAULT_GRANT_TTL_MS;
  const expiresAt = now + ttlMs;
  const payload: GrantPayload = {
    v: 1,
    jti: crypto.randomBytes(12).toString('hex'),
    reqId: params.requestId,
    host: params.host.toLowerCase().replace(/\.+$/, ''),
    actionHash: params.actionHash.toLowerCase(),
    iat: now,
    exp: expiresAt,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const secret = loadOrCreateSecretKey(params.stateDir);
  const sigB64 = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
  return {
    token: `${GRANT_TOKEN_PREFIX}${payloadB64}.${sigB64}`,
    expiresAt,
    payload,
  };
}

export function verifySingleUseGrantToken(params: {
  token: string;
  expectedHost: string;
  expectedActionHash: string;
  stateDir?: string;
  consume?: boolean;
  nowMs?: number;
}): { valid: true; payload: GrantPayload } | { valid: false; error: string } {
  const { token } = params;
  if (!token || !token.startsWith(GRANT_TOKEN_PREFIX)) {
    return { valid: false, error: 'Invalid grant token prefix' };
  }
  const body = token.slice(GRANT_TOKEN_PREFIX.length);
  const dotIdx = body.indexOf('.');
  if (dotIdx <= 0 || dotIdx === body.length - 1) {
    return { valid: false, error: 'Malformed grant token' };
  }
  const payloadB64 = body.slice(0, dotIdx);
  const sigB64 = body.slice(dotIdx + 1);

  const secret = loadOrCreateSecretKey(params.stateDir);
  const expectedSig = crypto.createHmac('sha256', secret).update(payloadB64).digest();
  const actualSig = Buffer.from(sigB64, 'base64url');
  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return { valid: false, error: 'Grant token signature mismatch' };
  }

  let payload: GrantPayload;
  try {
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as GrantPayload;
  } catch {
    return { valid: false, error: 'Corrupt grant payload' };
  }

  const now = params.nowMs ?? Date.now();
  if (payload.v !== 1 || !payload.jti || !payload.host || !payload.actionHash) {
    return { valid: false, error: 'Incomplete grant payload' };
  }
  if (now > payload.exp) {
    return { valid: false, error: 'Grant token expired' };
  }
  const normHost = params.expectedHost.toLowerCase().replace(/\.+$/, '');
  if (payload.host !== normHost) {
    return { valid: false, error: 'Grant token host mismatch' };
  }
  if (payload.actionHash !== params.expectedActionHash.toLowerCase()) {
    return { valid: false, error: 'Grant token actionHash mismatch' };
  }

  // Prune old jtis
  for (const [jti, exp] of consumedJtis.entries()) {
    if (now > exp + 60_000) consumedJtis.delete(jti);
  }
  if (consumedJtis.has(payload.jti)) {
    return { valid: false, error: 'Grant token already consumed (replay rejected)' };
  }
  if (params.consume !== false) {
    consumedJtis.set(payload.jti, payload.exp);
  }

  return { valid: true, payload };
}

export function appendSanitizedAuditLog(
  entry: Omit<CliAuditRecord, 'ts'>,
  stateDir?: string
): { path: string; record: CliAuditRecord } {
  const dir = resolveStateDir(stateDir);
  const logPath = path.join(dir, 'audit.jsonl');

  const sanitized: CliAuditRecord = {
    ts: new Date().toISOString(),
    requestId: redactSensitive(entry.requestId, 64),
    host: redactSensitive(entry.host, 120).toLowerCase(),
    category: entry.category,
    ruleId: redactSensitive(entry.ruleId, 80),
    action: redactSensitive(entry.action, 140),
    ...(entry.amount ? { amount: redactSensitive(entry.amount, 40) } : {}),
    sanitizedUrl: sanitizeUrl(entry.sanitizedUrl),
    channel: entry.channel,
    decision: entry.decision,
    ...(entry.expiresAt ? { expiresAt: entry.expiresAt } : {}),
  };

  const fd = fs.openSync(logPath, 'a', 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(sanitized)}\n`, null, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(logPath, 0o600);
  } catch {
    // ignore
  }
  return { path: logPath, record: sanitized };
}
