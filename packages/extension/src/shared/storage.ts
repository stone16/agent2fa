import { redactSensitive, sanitizeUrl } from '@agent2fa/rules';
import type {
  AuditEntry,
  ExtensionSettings,
  ExtensionStorageShape,
} from './types.js';

export const MAX_AUDIT_ENTRIES = 500;

export function createDefaultSettings(): ExtensionSettings {
  return {
    agentMode: true,
    autoActivateOnAutomation: true,
    language: 'auto',
    policy: {
      allowlistHosts: [],
      blockedHosts: [],
      blockedKeywords: [],
      enabledCategories: {
        payment_url: true,
        payment_form: true,
        payment_action: true,
        destructive_action: true,
      },
    },
    telegram: {
      enabled: false,
      botToken: '',
      chatId: '',
      authorizedUserId: '',
      apiBase: 'https://api.telegram.org',
      lastUpdateId: 0,
    },
    webhook: {
      enabled: false,
      url: '',
      provider: 'slack',
    },
  };
}

export function createDefaultStorageState(): ExtensionStorageShape {
  return {
    settings: createDefaultSettings(),
    webauthn: null,
    pendingRequests: {},
    grants: {},
    consumedHashes: {},
    auditLog: [],
  };
}

export function sanitizeAuditEntry(entry: AuditEntry): AuditEntry {
  return {
    id: String(entry.id),
    ts: Number(entry.ts),
    host: redactSensitive(entry.host, 120).toLowerCase(),
    category: entry.category,
    ruleId: redactSensitive(entry.ruleId, 80),
    actionText: redactSensitive(entry.actionText, 120),
    amount: entry.amount ? redactSensitive(entry.amount, 40) : undefined,
    sanitizedUrl: sanitizeUrl(entry.sanitizedUrl),
    channel: entry.channel,
    decision: entry.decision,
    grantId: entry.grantId ? redactSensitive(entry.grantId, 64) : undefined,
  };
}

export function mergeSettings(
  current: ExtensionSettings,
  patch: Partial<ExtensionSettings>
): ExtensionSettings {
  return {
    agentMode: patch.agentMode ?? current.agentMode,
    autoActivateOnAutomation:
      patch.autoActivateOnAutomation ?? current.autoActivateOnAutomation,
    language: patch.language ?? current.language,
    policy: {
      allowlistHosts: patch.policy?.allowlistHosts ?? current.policy.allowlistHosts,
      blockedHosts: patch.policy?.blockedHosts ?? current.policy.blockedHosts,
      blockedKeywords: patch.policy?.blockedKeywords ?? current.policy.blockedKeywords,
      enabledCategories: {
        payment_url:
          patch.policy?.enabledCategories?.payment_url ??
          current.policy.enabledCategories.payment_url,
        payment_form:
          patch.policy?.enabledCategories?.payment_form ??
          current.policy.enabledCategories.payment_form,
        payment_action:
          patch.policy?.enabledCategories?.payment_action ??
          current.policy.enabledCategories.payment_action,
        destructive_action:
          patch.policy?.enabledCategories?.destructive_action ??
          current.policy.enabledCategories.destructive_action,
      },
    },
    telegram: {
      enabled: patch.telegram?.enabled ?? current.telegram.enabled,
      botToken: patch.telegram?.botToken ?? current.telegram.botToken,
      chatId: patch.telegram?.chatId ?? current.telegram.chatId,
      authorizedUserId: (
        patch.telegram?.authorizedUserId ??
        current.telegram.authorizedUserId ??
        ''
      ).trim(),
      apiBase: (patch.telegram?.apiBase ?? current.telegram.apiBase).replace(/\/+$/, '') || 'https://api.telegram.org',
      lastUpdateId: patch.telegram?.lastUpdateId ?? current.telegram.lastUpdateId,
    },
    webhook: {
      enabled: patch.webhook?.enabled ?? current.webhook.enabled,
      url: patch.webhook?.url ?? current.webhook.url,
      provider: patch.webhook?.provider ?? current.webhook.provider,
    },
  };
}

export interface StateStorageAdapter {
  load(): Promise<ExtensionStorageShape>;
  save(state: ExtensionStorageShape): Promise<void>;
}

const STORAGE_KEY = 'agent2fa_state_v1';

export class ChromeLocalStorageAdapter implements StateStorageAdapter {
  async load(): Promise<ExtensionStorageShape> {
    const raw = await chrome.storage.local.get(STORAGE_KEY);
    const saved = raw[STORAGE_KEY] as Partial<ExtensionStorageShape> | undefined;
    const defaults = createDefaultStorageState();
    if (!saved) return defaults;

    return {
      settings: mergeSettings(defaults.settings, saved.settings ?? {}),
      webauthn: saved.webauthn ?? null,
      pendingRequests: saved.pendingRequests ?? {},
      grants: saved.grants ?? {},
      consumedHashes: saved.consumedHashes ?? {},
      auditLog: Array.isArray(saved.auditLog) ? saved.auditLog.slice(-MAX_AUDIT_ENTRIES) : [],
    };
  }

  async save(state: ExtensionStorageShape): Promise<void> {
    const trimmed: ExtensionStorageShape = {
      ...state,
      auditLog: state.auditLog.slice(-MAX_AUDIT_ENTRIES),
    };
    await chrome.storage.local.set({ [STORAGE_KEY]: trimmed });
  }
}

export class MemoryStorageAdapter implements StateStorageAdapter {
  private data: ExtensionStorageShape;

  constructor(initial?: ExtensionStorageShape) {
    this.data = initial ?? createDefaultStorageState();
  }

  async load(): Promise<ExtensionStorageShape> {
    return structuredClone(this.data);
  }

  async save(state: ExtensionStorageShape): Promise<void> {
    this.data = structuredClone({
      ...state,
      auditLog: state.auditLog.slice(-MAX_AUDIT_ENTRIES),
    });
  }
}
