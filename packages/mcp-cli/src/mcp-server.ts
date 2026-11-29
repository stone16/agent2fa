import type { Readable, Writable } from 'node:stream';
import { redactSensitive, type RuleCategory } from '@agent2fa/rules';
import {
  requestApproval,
  type RequestApprovalInput,
  type RequestApprovalOptions,
  type RequestApprovalResult,
} from './approval.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const CLI_VERSION = '0.1.0';
export const MAX_INPUT_BUFFER_BYTES = 1024 * 1024; // 1 MiB hard cap (N2)

export const REQUEST_APPROVAL_TOOL_SCHEMA = {
  name: 'request_approval',
  description:
    'Request explicit out-of-band human 2FA approval (Touch ID / Passkey on localhost or BYO Telegram) before executing a payment, checkout, deletion, DNS change, or external send.',
  inputSchema: {
    type: 'object',
    required: ['action', 'url'],
    properties: {
      action: {
        type: 'string',
        description: 'Short summary of the high-risk action (e.g. "Pay $1,999.00" or "Delete repository")',
      },
      url: {
        type: 'string',
        description: 'Target URL (query parameters, fragments, and tokens are stripped before display/logging)',
      },
      amount: {
        type: 'string',
        description: 'Optional monetary amount (e.g. "$1,999.00")',
      },
      reason: {
        type: 'string',
        description: 'Why the agent believes this action is needed',
      },
      category: {
        type: 'string',
        enum: ['payment_url', 'payment_form', 'payment_action', 'destructive_action'],
      },
    },
  },
} as const;

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const VALID_CATEGORIES = new Set<RuleCategory>([
  'payment_url',
  'payment_form',
  'payment_action',
  'destructive_action',
]);

export interface McpServerOptions {
  approvalHandler?: (input: RequestApprovalInput) => Promise<RequestApprovalResult>;
  approvalOptions?: RequestApprovalOptions;
}

export function createMcpMessageHandler(options: McpServerOptions = {}) {
  const handleApproval =
    options.approvalHandler ?? ((input: RequestApprovalInput) => requestApproval(input, options.approvalOptions));

  return async function handleJsonRpcMessage(msg: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (!msg || typeof msg !== 'object' || typeof msg.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32600, message: 'Invalid Request' },
      };
    }

    const isNotification = msg.id === undefined;

    if (msg.method === 'notifications/initialized' || msg.method === 'notifications/cancelled') {
      return null;
    }

    if (msg.method === 'initialize') {
      const requestedVersion =
        typeof msg.params?.protocolVersion === 'string'
          ? msg.params.protocolVersion
          : MCP_PROTOCOL_VERSION;
      return {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          protocolVersion: requestedVersion,
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: 'agent2fa',
            version: CLI_VERSION,
          },
        },
      };
    }

    if (msg.method === 'ping') {
      return {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {},
      };
    }

    if (msg.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          tools: [REQUEST_APPROVAL_TOOL_SCHEMA],
        },
      };
    }

    if (msg.method === 'tools/call') {
      const toolName = msg.params?.name;
      const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;

      if (toolName !== 'request_approval') {
        return {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
        };
      }

      if (typeof args.action !== 'string' || !args.action.trim() || typeof args.url !== 'string' || !args.url.trim()) {
        return {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: { code: -32602, message: 'request_approval requires non-empty string "action" and "url"' },
        };
      }

      const category =
        typeof args.category === 'string' && VALID_CATEGORIES.has(args.category as RuleCategory)
          ? (args.category as RuleCategory)
          : undefined;

      const result = await handleApproval({
        action: args.action,
        url: args.url,
        amount: typeof args.amount === 'string' ? args.amount : undefined,
        reason: typeof args.reason === 'string' ? args.reason : undefined,
        category,
      });

      if (isNotification) {
        return null;
      }

      return {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(result, null, 2),
            },
          ],
          structuredContent: result,
          isError: false,
        },
      };
    }

    if (isNotification) {
      return null;
    }

    return {
      jsonrpc: '2.0',
      id: msg.id ?? null,
      error: { code: -32601, message: `Method not found: ${msg.method}` },
    };
  };
}

/**
 * Starts a stdio JSON-RPC 2.0 MCP server supporting both newline-delimited JSON
 * (standard MCP stdio transport) and Content-Length framed messages.
 */
export function startMcpStdioServer(
  input: Readable = process.stdin,
  output: Writable = process.stdout,
  options: McpServerOptions = {}
): { close: () => void } {
  const handleMessage = createMcpMessageHandler(options);
  let buffer = Buffer.alloc(0);
  let framingMode: 'ndjson' | 'content-length' = 'ndjson';
  let chain: Promise<void> = Promise.resolve();

  const writeResponse = (resp: JsonRpcResponse) => {
    const json = JSON.stringify(resp);
    if (framingMode === 'content-length') {
      const byteLen = Buffer.byteLength(json, 'utf8');
      output.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  };

  const dispatchPayload = (rawJson: string) => {
    chain = chain
      .then(async () => {
        let parsed: JsonRpcRequest;
        try {
          parsed = JSON.parse(rawJson) as JsonRpcRequest;
        } catch {
          writeResponse({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error' },
          });
          return;
        }
        try {
          const response = await handleMessage(parsed);
          if (response) {
            writeResponse(response);
          }
        } catch (err) {
          // N1: Catch all handler errors fail-closed so the stdio server never crashes or stalls.
          if (parsed.id !== undefined) {
            const msg = redactSensitive(err instanceof Error ? err.message : 'Internal error', 200);
            writeResponse({
              jsonrpc: '2.0',
              id: parsed.id ?? null,
              error: { code: -32603, message: msg || 'Internal error' },
            });
          }
        }
      })
      .catch(() => {
        // Keep promise chain alive unconditionally
      });
  };

  const processBuffer = () => {
    while (buffer.length > 0) {
      // Check for Content-Length header framing
      const headPreview = buffer.subarray(0, Math.min(buffer.length, 64)).toString('ascii');
      if (/^Content-Length:\s*\d+/i.test(headPreview)) {
        framingMode = 'content-length';
        const sepIdx = buffer.indexOf('\r\n\r\n');
        if (sepIdx === -1) return;
        const headerText = buffer.subarray(0, sepIdx).toString('ascii');
        const match = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!match) {
          buffer = buffer.subarray(sepIdx + 4);
          continue;
        }
        const contentLen = Number(match[1]);
        if (!Number.isSafeInteger(contentLen) || contentLen < 0 || contentLen > MAX_INPUT_BUFFER_BYTES) {
          buffer = Buffer.alloc(0);
          writeResponse({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error: Content-Length exceeds 1 MiB limit' },
          });
          return;
        }
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + contentLen) return;
        const bodyStr = buffer.subarray(bodyStart, bodyStart + contentLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + contentLen);
        if (bodyStr.trim()) dispatchPayload(bodyStr);
        continue;
      }

      // Standard MCP newline-delimited JSON
      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) return;
      const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
      buffer = buffer.subarray(nlIdx + 1);
      if (line) {
        framingMode = 'ndjson';
        dispatchPayload(line);
      }
    }
  };

  const onData = (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (buffer.length + buf.length > MAX_INPUT_BUFFER_BYTES) {
      buffer = Buffer.alloc(0);
      writeResponse({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: input exceeds 1 MiB limit' },
      });
      return;
    }
    buffer = Buffer.concat([buffer, buf]);
    processBuffer();
  };

  input.on('data', onData);
  return {
    close: () => {
      input.off('data', onData);
    },
  };
}
