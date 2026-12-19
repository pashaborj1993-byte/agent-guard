import { Guard, GuardDeniedError } from './guard.js';

/** Shape of an MCP `tools/call` request, kept structural so the SDK is not a dependency. */
export interface McpCallToolRequest {
  params: { name: string; arguments?: Record<string, unknown> };
}

export interface McpCallToolResult {
  content: Array<{ type: string; text?: string; [k: string]: unknown }>;
  isError?: boolean;
  [k: string]: unknown;
}

/**
 * Middleware for an MCP server's CallTool handler:
 *
 *   server.setRequestHandler(CallToolRequestSchema, guardMcpCallTool(guard, originalHandler));
 *
 * Blocked calls come back as `isError: true` tool results, so the model sees why and can recover,
 * instead of the server crashing.
 */
export function guardMcpCallTool<Extra>(
  guard: Guard,
  handler: (request: McpCallToolRequest, extra: Extra) => Promise<McpCallToolResult>,
) {
  return async (request: McpCallToolRequest, extra: Extra): Promise<McpCallToolResult> => {
    const call = { tool: request.params.name, args: request.params.arguments ?? {} };
    try {
      return await guard.run(call, () => handler(request, extra));
    } catch (err) {
      if (err instanceof GuardDeniedError) {
        return {
          isError: true,
          content: [{ type: 'text', text: err.message }],
          _meta: { agentGuard: { action: err.decision.action, approvalRejected: err.approvalRejected, reasons: err.decision.reasons } },
        };
      }
      throw err;
    }
  };
}
