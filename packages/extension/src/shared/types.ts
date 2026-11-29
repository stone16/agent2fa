import type { RuleCategory, UserPolicyConfig } from '@agent2fa/rules';

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export type ApprovalChannel = 'webauthn' | 'telegram' | 'auto-deny' | 'manual-deny';

export type AuditDecision =
  | 'blocked'
  | 'approved'
  | 'denied'
  | 'expired'
  | 'replayed-rejected';

export interface ApprovalRequest {
  requestId: string;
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
  actionHash: string;
  createdAt: number;
  expiresAt: number;
  status: ApprovalStatus;
  decidedAt?: number;
  decidedChannel?: ApprovalChannel;
  grantId?: string;
}

export interface SingleUseGrant {
  grantId: string;
  requestId: string;
  tabId: number | null;
  host: string;
  pathname: string;
  targetOrigin?: string;
  source: 'dom' | 'dnr' | 'form' | 'webmcp';
  actionHash: string;
  createdAt: number;
  expiresAt: number;
  consumed: boolean;
  consumedAt?: number;
}

export interface AuditEntry {
  id: string;
  ts: number;
  host: string;
  category: RuleCategory;
  ruleId: string;
  actionText: string;
  amount?: string;
  sanitizedUrl: string;
  channel: ApprovalChannel;
  decision: AuditDecision;
  grantId?: string;
}

export interface WebAuthnCredentialRecord {
  credentialId: string; // base64url
  publicKeySpki: string; // base64url SPKI DER
  algorithm: number; // -7 (ES256)
  authenticatorAttachment: 'platform' | 'any';
  enrolledAt: number;
  signCount: number;
  label: string;
}

export interface TelegramConfig {
  enabled: boolean;
  botToken: string;
  chatId: string;
  authorizedUserId?: string;
  apiBase: string;
  lastUpdateId: number;
}

export interface WebhookConfig {
  enabled: boolean;
  url: string;
  provider: 'slack' | 'ntfy';
}

export type Locale = 'en' | 'zh-CN';

export type LanguagePreference = 'auto' | Locale;

export interface ExtensionSettings {
  agentMode: boolean;
  autoActivateOnAutomation: boolean;
  language: LanguagePreference;
  policy: Required<UserPolicyConfig> & {
    enabledCategories: {
      payment_url: boolean;
      payment_form: boolean;
      payment_action: boolean;
      destructive_action: boolean;
    };
  };
  telegram: TelegramConfig;
  webhook: WebhookConfig;
}

export interface AutomationSignal {
  tabId: number;
  host: string;
  webdriver: boolean;
  markers: string[];
  detectedAt: number;
}

export interface ExtensionStorageShape {
  settings: ExtensionSettings;
  webauthn: WebAuthnCredentialRecord | null;
  pendingRequests: Record<string, ApprovalRequest>;
  grants: Record<string, SingleUseGrant>;
  consumedHashes: Record<string, number>;
  auditLog: AuditEntry[];
}

export interface WebAuthnChallengeTicket {
  requestId: string;
  challenge: string; // base64url 32 bytes
  expectedOrigin: string;
  expectedRpId: string;
  issuedAt: number;
}

export interface RedactedTelegramConfig {
  enabled: boolean;
  hasBotToken: boolean;
  chatId: string;
  authorizedUserId?: string;
  apiBase: string;
  lastUpdateId: number;
}

export interface RedactedExtensionSettings extends Omit<ExtensionSettings, 'telegram'> {
  telegram: RedactedTelegramConfig;
}

export interface GuardConfigPayload {
  agentMode: boolean;
  language: LanguagePreference;
  policy: ExtensionSettings['policy'];
}

export type RuntimeMessage =
  | { type: 'GET_STATE' }
  | { type: 'GET_GUARD_CONFIG' }
  | { type: 'SET_AGENT_MODE'; enabled: boolean }
  | { type: 'UPDATE_SETTINGS'; settings: Partial<ExtensionSettings>; clearBotToken?: boolean }
  | { type: 'SAVE_WEBAUTHN_CREDENTIAL'; credential: WebAuthnCredentialRecord | null }
  | { type: 'CLEAR_AUDIT_LOG' }
  | { type: 'AUTOMATION_DETECTED'; host: string; webdriver: boolean; markers: string[] }
  | {
      type: 'CHECK_OR_REQUEST_APPROVAL';
      payload: {
        host: string;
        pathname: string;
        targetPathname?: string;
        isFormOrLinkNavigation?: boolean;
        sanitizedUrl: string;
        category: RuleCategory;
        ruleId: string;
        actionText: string;
        amount?: string;
        reason: string;
        source: 'dom' | 'dnr' | 'form' | 'webmcp';
        actionHash: string;
      };
    }
  | {
      type: 'CONSUME_GRANT';
      host: string;
      actionHash: string;
      keepDnrBriefMs?: number;
    }
  | { type: 'GET_REQUEST'; requestId?: string; blockedUrl?: string }
  | { type: 'ISSUE_WEBAUTHN_CHALLENGE'; requestId: string }
  | {
      type: 'VERIFY_WEBAUTHN_AND_APPROVE';
      requestId: string;
      assertion: {
        credentialId: string;
        clientDataJSON: string; // base64url
        authenticatorData: string; // base64url
        signature: string; // base64url
      };
    }
  | { type: 'DENY_REQUEST'; requestId: string; reason?: string }
  | { type: 'PROCEED_APPROVED_DNR'; requestId: string }
  | { type: 'TEST_TELEGRAM' }
  | { type: 'TEST_WEBHOOK' }
  | { type: 'SYNC_ALL_SITES_PERMISSION' };
