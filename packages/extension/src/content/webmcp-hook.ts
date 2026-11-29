import type { GuardDecision, GuardEngine } from '@agent2fa/rules';

/**
 * Reserved v0.2 W3C WebMCP Hook Seam (`navigator.modelContext` / `document.modelContext.registerTool()`).
 *
 * When W3C WebMCP tool registration reaches general browser availability, Agent2FA will wrap
 * registered checkout, payment, and destructive tool handlers through this typed seam so
 * declarative browser agent tool calls undergo the exact same deterministic rule engine and
 * out-of-band 2FA approval gate as DOM clicks and DNR network requests.
 */
export interface WebMcpToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface WebMcpToolInvocation {
  toolName: string;
  description?: string;
  arguments: Record<string, unknown>;
  pageUrl: string;
}

export interface WebMcpHookAdapter {
  readonly version: '0.2-reserved';
  isSupported(): boolean;
  evaluateInvocation(engine: GuardEngine, invocation: WebMcpToolInvocation): GuardDecision;
}

export function createWebMcpHookAdapter(): WebMcpHookAdapter {
  return {
    version: '0.2-reserved',
    isSupported(): boolean {
      const nav = globalThis.navigator as unknown as { modelContext?: { registerTool?: unknown } } | undefined;
      const doc = globalThis.document as unknown as { modelContext?: { registerTool?: unknown } } | undefined;
      return Boolean(
        (nav?.modelContext && typeof nav.modelContext.registerTool === 'function') ||
          (doc?.modelContext && typeof doc.modelContext.registerTool === 'function')
      );
    },
    evaluateInvocation(engine: GuardEngine, invocation: WebMcpToolInvocation): GuardDecision {
      const combinedLabel = [invocation.toolName, invocation.description ?? '']
        .filter(Boolean)
        .join(' ');
      return engine.checkActionTarget(
        {
          tag: 'button',
          role: 'button',
          text: combinedLabel,
          clickable: true,
          url: invocation.pageUrl,
        },
        invocation.pageUrl,
        'webmcp'
      );
    },
  };
}
