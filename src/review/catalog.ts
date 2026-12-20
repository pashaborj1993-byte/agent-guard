import type { AreaId, AsiId } from './types.js';
// agent-guard-ignore-file all  (category descriptions quote the patterns they describe)

export interface CategoryInfo {
  id: AsiId;
  title: string;
  area: AreaId;
  /** What an engine should look for. Also used in the LLM prompt. */
  lookFor: string;
  /** Generic fix steps, used when a finding brings none of its own. */
  fix: string[];
}

export interface AreaInfo {
  id: AreaId;
  title: string;
  summary: string;
  learn: string[];
}

/** The six areas from the startup distillation of the OWASP Top 10 for Agentic Applications (2026). */
export const AREAS: Record<AreaId, AreaInfo> = {
  A: {
    id: 'A',
    title: 'Indirect prompt injection & the lethal trifecta',
    summary: 'Private data + untrusted content + a way to act or communicate externally, with no deterministic gate between them.',
    learn: ['https://simonwillison.net/tags/lethal-trifecta/', 'https://genai.owasp.org/'],
  },
  B: {
    id: 'B',
    title: 'Tool misuse, excessive agency & sandboxing',
    summary: 'Permissions, argument validation and rate limits enforced in code; generated code sandboxed; humans approve irreversible actions.',
    learn: ['https://genai.owasp.org/', 'https://www.promptfoo.dev/docs/red-team/'],
  },
  C: {
    id: 'C',
    title: 'Identity, permissions & secret handling',
    summary: 'No secrets in the context window; the agent acts with the end user\'s scoped permissions, never a global admin key.',
    learn: ['https://genai.owasp.org/', 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html'],
  },
  D: {
    id: 'D',
    title: 'MCP & supply chain',
    summary: 'Tool descriptions are prompt text; pin and review third-party MCP servers and skills; authenticate them with OAuth 2.1.',
    learn: ['https://modelcontextprotocol.io/specification/latest/basic/security_best_practices', 'https://github.com/harishsg993010/damn-vulnerable-MCP-server'],
  },
  E: {
    id: 'E',
    title: 'Memory & RAG poisoning',
    summary: 'Vector queries filtered by tenant at the database; untrusted content validated before it is written to long-term memory.',
    learn: ['https://genai.owasp.org/'],
  },
  F: {
    id: 'F',
    title: 'Cascading failures, kill switches & observability',
    summary: 'Step limits, spend circuit breakers, timeouts, a kill switch, and a trace of every prompt and tool call.',
    learn: ['https://genai.owasp.org/', 'https://github.com/pashaborj1993-byte/llm-gateway'],
  },
};

export const CATEGORIES: Record<AsiId, CategoryInfo> = {
  ASI01: {
    id: 'ASI01',
    title: 'Agent goal hijack (indirect prompt injection)',
    area: 'A',
    lookFor:
      'Untrusted content (web pages, e-mails, PDFs, tickets, tool output) reaching the model in the same context that can call sensitive tools; the lethal trifecta (private data + untrusted content + external action); no taint tracking or deterministic gate between reading and acting; markdown/URL rendering that can exfiltrate data.',
    fix: [
      'Break one leg of the trifecta for this agent: remove the outbound tool, the private-data tool, or the untrusted input source.',
      'If all three must stay, mark the session as tainted after any untrusted read and require a human approval (or deny) for outbound/sensitive tools while tainted, enforced in code.',
      'Wrap untrusted content in clear delimiters and never let it change the tool list or system prompt.',
      'Block markdown images and links to non-allowlisted domains in model output.',
    ],
  },
  ASI02: {
    id: 'ASI02',
    title: 'Tool misuse & exploitation',
    area: 'B',
    lookFor:
      'Security rules that live only in the system prompt ("never delete..."); tools with free-form arguments and no validation (paths, SQL, URLs, amounts); no per-tool allowlist, rate limit or call cap; path traversal, SQL injection or SSRF reachable through tool arguments.',
    fix: [
      'Move every security rule out of the prompt into code that runs before the tool executes (allowlists, regex/enum/range checks, per-tool call caps).',
      'Validate tool arguments with a schema: resolve file paths and reject anything outside a base directory, use parameterised SQL, allowlist outbound hosts and block private/metadata IPs.',
      'Default-deny: tools not explicitly allowed for this agent are rejected.',
    ],
  },
  ASI03: {
    id: 'ASI03',
    title: 'Identity & privilege abuse',
    area: 'C',
    lookFor:
      'API keys, passwords or tokens hard-coded or placed in prompts/messages; tools that run with a global admin or service-role key instead of the end user\'s scoped credential (confused deputy); missing per-user authorization / row-level security on data tools.',
    fix: [
      'Remove secrets from source and prompts; load them from a secret manager and inject them only in the tool execution layer.',
      'Pass the authenticated user\'s identity to every tool and enforce RBAC / row-level security in the tool, not in the prompt.',
      'Replace global admin / service-role keys with per-user or least-privilege scoped tokens.',
      'Rotate any key that was ever committed.',
    ],
  },
  ASI04: {
    id: 'ASI04',
    title: 'Agentic supply chain (MCP, plugins, skills)',
    area: 'D',
    lookFor:
      'MCP servers or agent plugins installed unpinned (npx -y pkg, uvx pkg, :latest images); remote MCP servers over plain HTTP or without OAuth; long-lived static tokens in MCP config; tool descriptions containing instructions to the model (tool poisoning); no review of tool schema changes (rug pulls).',
    fix: [
      'Pin every MCP server / plugin to an exact version or digest (pkg@1.2.3, image@sha256:...).',
      'Review tool names, descriptions and schemas before enabling a server; store a hash and alert when they change.',
      'Use HTTPS + OAuth 2.1 for remote servers; avoid long-lived static tokens.',
      'Run third-party local servers with the least privileges possible (no home directory, no SSH keys, no broad env vars).',
    ],
  },
  ASI05: {
    id: 'ASI05',
    title: 'Unexpected code execution',
    area: 'B',
    lookFor:
      'eval/exec/new Function on model output; shell commands built from model output (shell=True, child_process.exec, os.system); Python REPL / shell tools; allow_dangerous_code flags; generated code run outside an isolated sandbox.',
    fix: [
      'Never eval or shell-execute model output in the app process.',
      'Run generated code in an ephemeral sandbox: a container with no network, read-only filesystem, CPU/memory/time limits (or gVisor / Firecracker).',
      'Use argument arrays (no shell) and an allowlist of commands if a shell tool is unavoidable.',
    ],
  },
  ASI06: {
    id: 'ASI06',
    title: 'Memory & context poisoning',
    area: 'E',
    lookFor:
      'Vector-store / RAG queries without a tenant_id or user_id filter at the database level; long-term memory written directly from untrusted web/e-mail/tool content; shared memory across users.',
    fix: [
      'Filter every vector query by tenant_id / user_id in the database query itself (metadata filter, namespace or separate collection), not after retrieval.',
      'Validate and label content before writing it to long-term memory; never store raw untrusted content as instructions.',
      'Give memories provenance and an expiry, and a way to purge one poisoned entry.',
    ],
  },
  ASI07: {
    id: 'ASI07',
    title: 'Insecure inter-agent communication',
    area: 'F',
    lookFor:
      'Agents passing messages to each other without authentication or schema validation; one agent\'s output treated as trusted instructions by another; unauthenticated webhooks between workflow steps.',
    fix: [
      'Authenticate agent-to-agent and webhook calls (signed requests, mTLS or tokens).',
      'Exchange structured messages validated against a schema, and treat another agent\'s output as untrusted data.',
    ],
  },
  ASI08: {
    id: 'ASI08',
    title: 'Cascading failures',
    area: 'F',
    lookFor:
      'Agent loops with no max-step / recursion limit; unbounded retries; no token or spend circuit breaker; HTTP calls without timeouts; workflow cycles without a bounded iterator; no error handling on external calls.',
    fix: [
      'Set a hard max-step / recursion limit on every agent loop (e.g. max_iterations, recursion_limit, max_turns).',
      'Add a token and dollar budget per run that stops the agent when exceeded, plus timeouts on every outbound call.',
      'Route model calls through a gateway with per-team budgets and circuit breakers.',
    ],
  },
  ASI09: {
    id: 'ASI09',
    title: 'Human-agent trust exploitation',
    area: 'B',
    lookFor:
      'Irreversible or high-impact actions (payments, refunds, deletes, outbound e-mail/messages, deployments) executed without an explicit human confirmation step; approvals that fail open.',
    fix: [
      'Require explicit human approval for destructive or irreversible actions, enforced in code before the tool runs.',
      'Make approvals fail closed: no answer means no action.',
      'Show the approver the exact arguments that will be executed.',
    ],
  },
  ASI10: {
    id: 'ASI10',
    title: 'Rogue agents (no kill switch, no audit trail)',
    area: 'F',
    lookFor:
      'No emergency stop / kill switch; no logging of prompts, tool calls, arguments and results; no way to reconstruct why the agent acted.',
    fix: [
      'Log every prompt, tool call, argument and tool result with a run id (OpenTelemetry or an append-only audit log).',
      'Add a kill switch (feature flag or env var checked before every step) that stops all agents immediately.',
    ],
  },
};

export const ASI_IDS = Object.keys(CATEGORIES) as AsiId[];

export function areaOf(id: AsiId): AreaId {
  return CATEGORIES[id].area;
}
