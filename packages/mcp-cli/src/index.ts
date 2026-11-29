import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_RULES, GuardEngine, type GuardDecision } from '@agent2fa/rules';
import {
  CLI_VERSION,
  MCP_PROTOCOL_VERSION,
  REQUEST_APPROVAL_TOOL_SCHEMA,
  createMcpMessageHandler,
  startMcpStdioServer,
} from './mcp-server.js';
import { requestApproval } from './approval.js';

export * from './audit.js';
export * from './telegram.js';
export * from './webauthn-server.js';
export * from './approval.js';
export * from './mcp-server.js';

export function getMcpCliStatus(): { milestone: string; implemented: boolean; version: string; protocolVersion: string } {
  return {
    milestone: 'M2',
    implemented: true,
    version: CLI_VERSION,
    protocolVersion: MCP_PROTOCOL_VERSION,
  };
}

export function evaluateCheckCommand(params: { url: string; action?: string }): {
  blocked: boolean;
  decision: GuardDecision;
} {
  const engine = new GuardEngine(undefined, DEFAULT_RULES);
  const urlDecision = engine.checkUrl(params.url);
  if (urlDecision.blocked) {
    return { blocked: true, decision: urlDecision };
  }
  if (params.action) {
    const actionDecision = engine.checkActionTarget(
      { text: params.action, tag: 'button', clickable: true, url: params.url },
      params.url,
      'click'
    );
    if (actionDecision.blocked) {
      return { blocked: true, decision: actionDecision };
    }
  }
  return { blocked: false, decision: urlDecision };
}

const HELP_TEXT = `Agent2FA v${CLI_VERSION} — Out-of-band 2FA companion MCP CLI for AI agents

Usage:
  agent2fa mcp                             Start stdio JSON-RPC 2.0 MCP server (exposes request_approval)
  agent2fa check --url <url> [--action <text>] [--json]
                                           Evaluate a URL / action against shared @agent2fa/rules
  agent2fa --help                          Show this help message
  agent2fa --version                       Print CLI version

Out-of-Band Approval Backends (for "agent2fa mcp"):
  1. BYO Telegram Bot (set AGENT2FA_TELEGRAM_BOT_TOKEN & AGENT2FA_TELEGRAM_CHAT_ID,
     optional AGENT2FA_TELEGRAM_USER_ID to allowlist your Telegram user ID in group chats)
  2. Local WebAuthn on http://localhost:<port> (Touch ID / Windows Hello / Passkey — automatic default)

Environment Variables:
  AGENT2FA_TELEGRAM_BOT_TOKEN   Telegram Bot API token
  AGENT2FA_TELEGRAM_CHAT_ID     Authorized Telegram chat ID
  AGENT2FA_TELEGRAM_USER_ID     Optional authorized Telegram user ID (from.id)
  AGENT2FA_TELEGRAM_API_BASE    Optional Telegram API base URL override
  AGENT2FA_STATE_DIR            State & 0600 audit log directory (default: ~/.agent2fa)
  AGENT2FA_TIMEOUT_MS           Approval timeout in ms (default: 120000, fail-closed)
  AGENT2FA_NO_OPEN              Set to 1 to skip auto-opening localhost approval tab
`;

export async function runCli(
  argv: string[],
  io: { stdout?: NodeJS.WritableStream; stderr?: NodeJS.WritableStream } = {}
): Promise<number> {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    stdout.write(HELP_TEXT);
    return 0;
  }

  if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
    stdout.write(`${CLI_VERSION}\n`);
    return 0;
  }

  if (cmd === 'check') {
    let url = '';
    let action: string | undefined;
    let asJson = false;
    for (let i = 1; i < argv.length; i++) {
      const arg = argv[i];
      if (arg === '--url' && argv[i + 1]) {
        url = argv[++i]!;
      } else if (arg === '--action' && argv[i + 1]) {
        action = argv[++i]!;
      } else if (arg === '--json') {
        asJson = true;
      }
    }
    if (!url) {
      stderr.write('Error: "agent2fa check" requires --url <url>\n');
      return 1;
    }
    const res = evaluateCheckCommand({ url, action });
    if (asJson) {
      stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else if (res.blocked) {
      stdout.write(
        `BLOCKED [${res.decision.category}] (${res.decision.ruleId}) — ${res.decision.reason}\nURL: ${res.decision.sanitizedUrl}\n`
      );
    } else {
      stdout.write(`ALLOWED — ${res.decision.sanitizedUrl || url}\n`);
    }
    return res.blocked ? 2 : 0;
  }

  if (cmd === 'mcp') {
    startMcpStdioServer(process.stdin, process.stdout);
    // Keep alive until stdin closes
    await new Promise<void>((resolve) => {
      process.stdin.once('end', resolve);
      process.stdin.once('close', resolve);
    });
    return 0;
  }

  stderr.write(`Unknown command: ${cmd}\nRun "agent2fa --help" for usage.\n`);
  return 1;
}

function isMainEntrypoint(): boolean {
  if (!process.argv[1]) return false;
  try {
    const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
    const argPath = fs.realpathSync(path.resolve(process.argv[1]));
    return selfPath === argPath;
  } catch {
    return false;
  }
}

if (isMainEntrypoint()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}

// Keep references exported cleanly for tree-shaking / consumers
export { REQUEST_APPROVAL_TOOL_SCHEMA, createMcpMessageHandler, requestApproval };
