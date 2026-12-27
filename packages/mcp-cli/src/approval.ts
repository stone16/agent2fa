import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import {
  DEFAULT_RULES,
  GuardEngine,
  computeActionHash,
  extractAmount,
  extractHost,
  normalizePathname,
  redactSensitive,
  sanitizeUrl,
  type RuleCategory,
} from '@agent2fa/rules';
import { appendSanitizedAuditLog, mintSingleUseGrantToken } from './audit.js';
import {
  requestTelegramApproval,
  resolveTelegramConfigFromEnv,
  type TelegramCliConfig,
} from './telegram.js';
import { startLocalWebAuthnApprovalServer } from './webauthn-server.js';

export const DEFAULT_APPROVAL_TIMEOUT_MS = 120_000;

export interface RequestApprovalInput {
  action: string;
  url: string;
  amount?: string;
  reason?: string;
  category?: RuleCategory;
}

export interface RequestApprovalResult {
  approved: boolean;
  grantToken?: string;
  decision: 'approved' | 'denied' | 'expired';
  requestId: string;
  channel: 'webauthn' | 'telegram' | 'manual-deny' | 'auto-deny';
  host: string;
  actionHash: string;
  sanitizedUrl: string;
  ruleId: string;
  category: RuleCategory;
  expiresAt?: number;
  error?: string;
}

export interface RequestApprovalOptions {
  timeoutMs?: number;
  stateDir?: string;
  telegramConfig?: TelegramCliConfig | null;
  openBrowser?: boolean;
  onApprovalUrl?: (url: string) => void;
}

function tryOpenBrowser(url: string): void {
  if (process.env.AGENT2FA_NO_OPEN === '1') return;
  try {
    const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
    const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
    const child = spawn(cmd, args, { detached: true, stdio: 'ignore' });
    child.on('error', () => { /* Best-effort only. The approval URL is already available. */ });
    child.unref();
  } catch {
    // Best-effort only; URL is always printed to stderr
  }
}

export function parseApprovalTimeout(raw: string | undefined): number {
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? Math.min(parsed, 1_800_000) : DEFAULT_APPROVAL_TIMEOUT_MS;
}

export async function requestApproval(
  input: RequestApprovalInput,
  options: RequestApprovalOptions = {}
): Promise<RequestApprovalResult> {
  const timeoutMs = options.timeoutMs ?? parseApprovalTimeout(process.env.AGENT2FA_TIMEOUT_MS);

  const engine = new GuardEngine(undefined, DEFAULT_RULES);
  const urlDecision = engine.checkUrl(input.url);
  const actionDecision = engine.checkActionTarget(
    { text: input.action, tag: 'button', clickable: true, url: input.url },
    input.url,
    'click'
  );

  const host = urlDecision.host || extractHost(input.url) || 'unknown';
  let pathname = urlDecision.pathname || '/';
  try {
    pathname = normalizePathname(new URL(input.url).pathname);
  } catch {
    pathname = normalizePathname(pathname);
  }
  const sanitizedUrl = sanitizeUrl(input.url) || `https://${host}${pathname}`;
  const safeAction = redactSensitive(input.action, 140);
  const safeAmount = redactSensitive(input.amount || extractAmount(input.action, input.reason) || '', 40) || undefined;
  const safeReason = input.reason ? redactSensitive(input.reason, 160) : undefined;
  const category: RuleCategory =
    input.category ||
    (urlDecision.blocked ? urlDecision.category : undefined) ||
    (actionDecision.blocked ? actionDecision.category : undefined) ||
    'payment_action';
  const ruleId =
    (urlDecision.blocked && urlDecision.ruleId) ||
    (actionDecision.blocked && actionDecision.ruleId) ||
    'mcp.request_approval';

  const requestId = crypto.randomBytes(16).toString('hex');
  const actionHash = await computeActionHash({
    host,
    category,
    pathname,
    actionText: safeAction,
    amount: safeAmount,
  });

  const telegramConfig =
    options.telegramConfig !== undefined ? options.telegramConfig : resolveTelegramConfigFromEnv();

  let approved = false;
  let decision: 'approved' | 'denied' | 'expired' = 'expired';
  let channel: 'webauthn' | 'telegram' | 'manual-deny' | 'auto-deny' = 'auto-deny';
  let error: string | undefined;

  if (telegramConfig) {
    const tgRes = await requestTelegramApproval({
      config: telegramConfig,
      payload: {
        requestId,
        host,
        action: safeAction,
        amount: safeAmount,
        reason: safeReason,
        sanitizedUrl,
      },
      timeoutMs,
    });
    approved = tgRes.approved;
    decision = tgRes.decision;
    channel = tgRes.decision === 'expired' ? 'auto-deny' : 'telegram';
    error = tgRes.error;
  } else {
    const server = await startLocalWebAuthnApprovalServer({
      requestId,
      host,
      actionHash,
      action: safeAction,
      amount: safeAmount,
      reason: safeReason,
      sanitizedUrl,
      category,
      ruleId,
      timeoutMs,
      stateDir: options.stateDir,
    });
    try {
      if (options.onApprovalUrl) {
        options.onApprovalUrl(server.approvalUrl);
      } else {
        process.stderr.write(`[agent2fa] Approve in browser: ${server.approvalUrl}\n`);
      }
      if (options.openBrowser !== false) {
        tryOpenBrowser(server.approvalUrl);
      }
      const res = await server.waitForDecision();
      approved = res.approved;
      decision = res.decision;
      channel = res.channel;
    } finally {
      await server.close();
    }
  }

  let grantToken: string | undefined;
  let expiresAt: number | undefined;
  if (approved) {
    const minted = mintSingleUseGrantToken({
      requestId,
      host,
      actionHash,
      stateDir: options.stateDir,
    });
    grantToken = minted.token;
    expiresAt = minted.expiresAt;
  }

  appendSanitizedAuditLog(
    {
      requestId,
      host,
      category,
      ruleId,
      action: safeAction,
      amount: safeAmount,
      sanitizedUrl,
      channel,
      decision,
      expiresAt,
    },
    options.stateDir
  );

  return {
    approved,
    ...(grantToken ? { grantToken } : {}),
    decision,
    requestId,
    channel,
    host,
    actionHash,
    sanitizedUrl,
    ruleId,
    category,
    ...(expiresAt ? { expiresAt } : {}),
    ...(error ? { error } : {}),
  };
}
