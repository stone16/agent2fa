import {
  computeActionHash,
  extractHost,
  normalizePathname,
  redactSensitive,
  sanitizeUrl,
  type RuleCategory,
} from '@agent2fa/rules';
import {
  MAX_AUDIT_ENTRIES,
  sanitizeAuditEntry,
  type StateStorageAdapter,
} from '../shared/storage.js';
import type {
  ApprovalChannel,
  ApprovalRequest,
  AuditDecision,
  AuditEntry,
  ExtensionStorageShape,
  SingleUseGrant,
} from '../shared/types.js';

export const PENDING_REQUEST_TTL_MS = 120_000;
export const SINGLE_USE_GRANT_TTL_MS = 60_000;
const CONSUMED_MEMORY_WINDOW_MS = 10 * 60_000;

function randomHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function grantKey(host: string, actionHash: string): string {
  return `${host.toLowerCase().replace(/\.+$/, '')}::${actionHash.toLowerCase()}`;
}

export interface CreateApprovalInput {
  tabId: number | null;
  host: string;
  pathname: string;
  targetOrigin?: string;
  sanitizedUrl: string;
  category: RuleCategory;
  ruleId: string;
  actionText: string;
  amount?: string;
  reason: string;
  source: 'dom' | 'dnr' | 'form' | 'webmcp';
  actionHash?: string;
}

export interface ConsumeGrantResult {
  allowed: boolean;
  reason: 'consumed' | 'no_grant' | 'expired' | 'replayed';
  grant?: SingleUseGrant;
}

export class ApprovalManager {
  private readonly storage: StateStorageAdapter;
  private readonly nowFn: () => number;
  private state: ExtensionStorageShape | null = null;
  private opQueue: Promise<unknown> = Promise.resolve();

  constructor(storage: StateStorageAdapter, nowFn: () => number = () => Date.now()) {
    this.storage = storage;
    this.nowFn = nowFn;
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opQueue.then(fn, fn);
    this.opQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  private async ensureLoaded(): Promise<ExtensionStorageShape> {
    if (!this.state) {
      this.state = await this.storage.load();
    }
    return this.state;
  }

  private async persist(): Promise<void> {
    if (this.state) {
      await this.storage.save(this.state);
    }
  }

  private pushAudit(
    state: ExtensionStorageShape,
    entry: Omit<AuditEntry, 'id' | 'ts'>
  ): AuditEntry {
    const full = sanitizeAuditEntry({
      ...entry,
      id: randomHex(8),
      ts: this.nowFn(),
    });
    state.auditLog.push(full);
    if (state.auditLog.length > MAX_AUDIT_ENTRIES) {
      state.auditLog = state.auditLog.slice(-MAX_AUDIT_ENTRIES);
    }
    return full;
  }

  private sweepState(state: ExtensionStorageShape): boolean {
    const now = this.nowFn();
    let changed = false;

    for (const req of Object.values(state.pendingRequests)) {
      if (req.status === 'pending' && now > req.expiresAt) {
        req.status = 'expired';
        req.decidedAt = now;
        req.decidedChannel = 'auto-deny';
        this.pushAudit(state, {
          host: req.host,
          category: req.category,
          ruleId: req.ruleId,
          actionText: req.actionText,
          amount: req.amount,
          sanitizedUrl: req.sanitizedUrl,
          channel: 'auto-deny',
          decision: 'expired',
        });
        changed = true;
      }
    }

    // Prune very old decided requests (keep last 100 for UI display)
    const allReqs = Object.values(state.pendingRequests);
    if (allReqs.length > 100) {
      allReqs.sort((a, b) => a.createdAt - b.createdAt);
      for (const old of allReqs.slice(0, allReqs.length - 100)) {
        if (old.status !== 'pending') {
          delete state.pendingRequests[old.requestId];
          changed = true;
        }
      }
    }

    for (const [k, grant] of Object.entries(state.grants)) {
      if (grant.consumed || now > grant.expiresAt) {
        delete state.grants[k];
        changed = true;
      }
    }

    for (const [k, ts] of Object.entries(state.consumedHashes)) {
      if (now - ts > CONSUMED_MEMORY_WINDOW_MS) {
        delete state.consumedHashes[k];
        changed = true;
      }
    }

    return changed;
  }

  async getState(): Promise<ExtensionStorageShape> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      if (this.sweepState(state)) {
        await this.persist();
      }
      return structuredClone(state);
    });
  }

  async updateState(mutator: (state: ExtensionStorageShape) => void): Promise<ExtensionStorageShape> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      this.sweepState(state);
      mutator(state);
      await this.persist();
      return structuredClone(state);
    });
  }

  private async createRequestUnlocked(
    state: ExtensionStorageShape,
    input: CreateApprovalInput,
    deduplicatePending: boolean
  ): Promise<{ request: ApprovalRequest; reused: boolean }> {
    const now = this.nowFn();
    const host = extractHost(input.host || input.sanitizedUrl) || input.host.toLowerCase();
    const pathname = normalizePathname(input.pathname || '/');
    const sanitizedUrl = sanitizeUrl(input.sanitizedUrl) || (host ? `https://${host}${pathname}` : '');
    const actionText = redactSensitive(input.actionText || input.reason || input.category, 120);
    const amount = input.amount ? redactSensitive(input.amount, 40) : undefined;
    const actionHash =
      input.actionHash ||
      (await computeActionHash({
        host,
        category: input.category,
        pathname,
        actionText,
        amount,
      }));

    if (deduplicatePending) {
      const existing = Object.values(state.pendingRequests).find(
        (r) =>
          r.status === 'pending' &&
          now <= r.expiresAt &&
          r.tabId === input.tabId &&
          r.host === host &&
          r.actionHash === actionHash
      );
      if (existing) {
        return { request: structuredClone(existing), reused: true };
      }
    }

    const requestId = randomHex(16);
    const req: ApprovalRequest = {
      requestId,
      tabId: input.tabId,
      host,
      pathname,
      targetOrigin: input.targetOrigin,
      sanitizedUrl,
      category: input.category,
      ruleId: redactSensitive(input.ruleId, 80),
      actionText,
      amount,
      reason: redactSensitive(input.reason, 200),
      source: input.source,
      actionHash,
      createdAt: now,
      expiresAt: now + PENDING_REQUEST_TTL_MS,
      status: 'pending',
    };

    state.pendingRequests[requestId] = req;
    this.pushAudit(state, {
      host: req.host,
      category: req.category,
      ruleId: req.ruleId,
      actionText: req.actionText,
      amount: req.amount,
      sanitizedUrl: req.sanitizedUrl,
      channel: 'auto-deny',
      decision: 'blocked',
    });

    await this.persist();
    return { request: structuredClone(req), reused: false };
  }

  async createRequest(input: CreateApprovalInput): Promise<ApprovalRequest> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      this.sweepState(state);
      const { request } = await this.createRequestUnlocked(state, input, false);
      return request;
    });
  }

  /**
   * N2: Deduplicates active pending requests for the same (tabId, host, actionHash)
   * so repeated clicks or card-field keystrokes reuse the existing pending request & approve tab.
   */
  async createOrReusePendingRequest(
    input: CreateApprovalInput
  ): Promise<{ request: ApprovalRequest; reused: boolean }> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      this.sweepState(state);
      return this.createRequestUnlocked(state, input, true);
    });
  }

  async getRequest(requestId: string): Promise<ApprovalRequest | null> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      if (this.sweepState(state)) {
        await this.persist();
      }
      const req = state.pendingRequests[requestId];
      return req ? structuredClone(req) : null;
    });
  }

  async getLatestPendingRequest(): Promise<ApprovalRequest | null> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      if (this.sweepState(state)) {
        await this.persist();
      }
      const pending = Object.values(state.pendingRequests)
        .filter((r) => r.status === 'pending')
        .sort((a, b) => b.createdAt - a.createdAt);
      return pending[0] ? structuredClone(pending[0]) : null;
    });
  }

  async approveRequest(
    requestId: string,
    channel: Extract<ApprovalChannel, 'webauthn' | 'telegram'>
  ): Promise<{ ok: true; request: ApprovalRequest; grant: SingleUseGrant } | { ok: false; error: string }> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      this.sweepState(state);

      const req = state.pendingRequests[requestId];
      if (!req) {
        await this.persist();
        return { ok: false, error: 'Approval request not found' };
      }
      const now = this.nowFn();
      if (req.status !== 'pending') {
        await this.persist();
        return { ok: false, error: `Request already finalized (${req.status})` };
      }
      if (now > req.expiresAt) {
        req.status = 'expired';
        req.decidedAt = now;
        req.decidedChannel = 'auto-deny';
        await this.persist();
        return { ok: false, error: 'Approval request expired' };
      }

      const grantId = randomHex(12);
      const grant: SingleUseGrant = {
        grantId,
        requestId: req.requestId,
        tabId: req.tabId,
        host: req.host,
        pathname: req.pathname,
        targetOrigin: req.targetOrigin,
        source: req.source,
        actionHash: req.actionHash,
        createdAt: now,
        expiresAt: now + SINGLE_USE_GRANT_TTL_MS,
        consumed: false,
      };

      const key = grantKey(grant.host, grant.actionHash);
      state.grants[key] = grant;
      delete state.consumedHashes[key];

      req.status = 'approved';
      req.decidedAt = now;
      req.decidedChannel = channel;
      req.grantId = grantId;

      this.pushAudit(state, {
        host: req.host,
        category: req.category,
        ruleId: req.ruleId,
        actionText: req.actionText,
        amount: req.amount,
        sanitizedUrl: req.sanitizedUrl,
        channel,
        decision: 'approved',
        grantId,
      });

      await this.persist();
      return {
        ok: true,
        request: structuredClone(req),
        grant: structuredClone(grant),
      };
    });
  }

  async denyRequest(
    requestId: string,
    channel: ApprovalChannel = 'manual-deny'
  ): Promise<{ ok: true; request: ApprovalRequest } | { ok: false; error: string }> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      this.sweepState(state);

      const req = state.pendingRequests[requestId];
      if (!req) {
        await this.persist();
        return { ok: false, error: 'Approval request not found' };
      }
      if (req.status !== 'pending') {
        await this.persist();
        return { ok: false, error: `Request already finalized (${req.status})` };
      }

      const now = this.nowFn();
      req.status = 'denied';
      req.decidedAt = now;
      req.decidedChannel = channel;

      // Ensure no lingering grant exists for this action
      const key = grantKey(req.host, req.actionHash);
      delete state.grants[key];

      this.pushAudit(state, {
        host: req.host,
        category: req.category,
        ruleId: req.ruleId,
        actionText: req.actionText,
        amount: req.amount,
        sanitizedUrl: req.sanitizedUrl,
        channel,
        decision: 'denied',
      });

      await this.persist();
      return { ok: true, request: structuredClone(req) };
    });
  }

  async consumeGrant(params: {
    host: string;
    actionHash: string;
    category?: RuleCategory;
    ruleId?: string;
    actionText?: string;
    sanitizedUrl?: string;
  }): Promise<ConsumeGrantResult> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      const now = this.nowFn();
      const host = extractHost(params.host) || params.host.toLowerCase();
      const key = grantKey(host, params.actionHash);
      const grant = state.grants[key];

      if (!grant) {
        this.sweepState(state);
        if (state.consumedHashes[key]) {
          this.pushAudit(state, {
            host,
            category: params.category ?? 'payment_action',
            ruleId: params.ruleId ?? 'grant.replay',
            actionText: params.actionText ?? 'Replay attempt rejected',
            sanitizedUrl: params.sanitizedUrl ?? (host ? `https://${host}/` : ''),
            channel: 'auto-deny',
            decision: 'replayed-rejected',
          });
          await this.persist();
          return { allowed: false, reason: 'replayed' };
        }
        await this.persist();
        return { allowed: false, reason: 'no_grant' };
      }

      if (grant.consumed) {
        delete state.grants[key];
        state.consumedHashes[key] = now;
        this.pushAudit(state, {
          host,
          category: params.category ?? 'payment_action',
          ruleId: params.ruleId ?? 'grant.replay',
          actionText: params.actionText ?? 'Replay attempt rejected',
          sanitizedUrl: params.sanitizedUrl ?? (host ? `https://${host}/` : ''),
          channel: 'auto-deny',
          decision: 'replayed-rejected',
          grantId: grant.grantId,
        });
        await this.persist();
        return { allowed: false, reason: 'replayed' };
      }

      if (now > grant.expiresAt) {
        delete state.grants[key];
        this.pushAudit(state, {
          host,
          category: params.category ?? 'payment_action',
          ruleId: params.ruleId ?? 'grant.expired',
          actionText: params.actionText ?? 'Expired single-use grant rejected',
          sanitizedUrl: params.sanitizedUrl ?? (host ? `https://${host}/` : ''),
          channel: 'auto-deny',
          decision: 'expired',
          grantId: grant.grantId,
        });
        await this.persist();
        return { allowed: false, reason: 'expired' };
      }

      if (grant.host !== host || grant.actionHash !== params.actionHash) {
        return { allowed: false, reason: 'no_grant' };
      }

      // Atomically consume and delete single-use grant immediately.
      grant.consumed = true;
      grant.consumedAt = now;
      delete state.grants[key];
      state.consumedHashes[key] = now;
      this.sweepState(state);
      await this.persist();
      return { allowed: true, reason: 'consumed', grant: structuredClone(grant) };
    });
  }

  async consumeGrantById(grantId: string): Promise<SingleUseGrant | null> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      const now = this.nowFn();
      for (const [k, grant] of Object.entries(state.grants)) {
        if (grant.grantId === grantId && !grant.consumed && now <= grant.expiresAt) {
          grant.consumed = true;
          grant.consumedAt = now;
          delete state.grants[k];
          state.consumedHashes[k] = now;
          await this.persist();
          return structuredClone(grant);
        }
      }
      return null;
    });
  }

  async updateGrantTabId(grantId: string, tabId: number): Promise<SingleUseGrant | null> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      const now = this.nowFn();
      for (const grant of Object.values(state.grants)) {
        if (grant.grantId === grantId && !grant.consumed && now <= grant.expiresAt) {
          grant.tabId = tabId;
          await this.persist();
          return structuredClone(grant);
        }
      }
      return null;
    });
  }

  /**
   * Returns ONLY active unconsumed grants whose source is 'dnr' (main_frame redirect).
   * Unconsumed DOM/form grants MUST NEVER open DNR network rules before consumption (B1).
   */
  async listActiveDnrGrants(): Promise<SingleUseGrant[]> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      if (this.sweepState(state)) {
        await this.persist();
      }
      const now = this.nowFn();
      const out: SingleUseGrant[] = [];
      for (const g of Object.values(state.grants)) {
        if (g.source === 'dnr' && !g.consumed && now <= g.expiresAt && g.host) {
          out.push(structuredClone(g));
        }
      }
      return out;
    });
  }

  async hasPendingRequests(): Promise<boolean> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      if (this.sweepState(state)) {
        await this.persist();
      }
      return Object.values(state.pendingRequests).some((r) => r.status === 'pending');
    });
  }

  async recordAudit(entry: Omit<AuditEntry, 'id' | 'ts'> & { decision: AuditDecision }): Promise<AuditEntry> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      const created = this.pushAudit(state, entry);
      await this.persist();
      return created;
    });
  }

  async sweepExpired(): Promise<boolean> {
    return this.enqueue(async () => {
      const state = await this.ensureLoaded();
      const changed = this.sweepState(state);
      if (changed) {
        await this.persist();
      }
      return changed;
    });
  }
}
