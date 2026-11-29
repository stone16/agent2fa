import type { RuleCategory } from '@agent2fa/rules';

export interface RequestApprovalInput {
  action: string;
  url: string;
  amount?: string;
  reason?: string;
  category?: RuleCategory;
}

export interface RequestApprovalResult {
  approved: boolean;
  decision: 'approved' | 'denied' | 'expired';
  requestId: string;
  channel: 'webauthn' | 'telegram' | 'manual-deny' | 'auto-deny';
  sanitizedUrl: string;
  expiresAt?: number;
}

export const REQUEST_APPROVAL_TOOL_SCHEMA = {
  name: 'request_approval',
  description:
    'Request explicit out-of-band human 2FA approval (Touch ID / Passkey or Telegram) before executing a payment, checkout, deletion, DNS change, or external send.',
  inputSchema: {
    type: 'object',
    required: ['action', 'url'],
    properties: {
      action: { type: 'string', description: 'Short summary of the high-risk action (e.g. "Pay $1,999.00" or "Delete repository")' },
      url: { type: 'string', description: 'Target URL (query parameters and fragments will be stripped before display/logging)' },
      amount: { type: 'string', description: 'Optional monetary amount (e.g. "$1,999.00")' },
      reason: { type: 'string', description: 'Why the agent believes this action is needed' },
      category: {
        type: 'string',
        enum: ['payment_url', 'payment_form', 'payment_action', 'destructive_action'],
      },
    },
  },
} as const;

export function getMcpCliStatus(): { milestone: string; implemented: boolean } {
  return {
    milestone: 'M2',
    implemented: false,
  };
}
