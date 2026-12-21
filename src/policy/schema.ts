import type { PiiKind } from '../detectors/pii.js';

export type ArgType = 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object';

export interface ArgRule {
  type?: ArgType;
  required?: boolean;
  min?: number;
  max?: number;
  enum?: unknown[];
  /** Value (stringified) must match this regex. */
  pattern?: string;
  /** Value (stringified) must NOT match this regex. */
  not_pattern?: string;
  max_length?: number;
  /** Every URL host and e-mail domain in the value must be in this list (subdomains included). */
  allowed_domains?: string[];
  /** Deny if PII is found. `true` = all kinds, or a list of kinds. */
  no_pii?: boolean | PiiKind[];
  /** Deny if the value looks like a prompt injection. */
  no_injection?: boolean;
}

export interface ApprovalRule {
  /** Require approval only when the args match (matcher language, see matchers.ts). */
  when?: Record<string, unknown>;
}

export interface ToolPolicy {
  /** Explicitly block this tool. */
  deny?: boolean;
  reason?: string;
  /** `true` = always ask a human; object = ask when `when` matches. */
  approval?: boolean | ApprovalRule;
  args?: Record<string, ArgRule>;
  /** Sensitive tools are gated when the context is tainted by a prompt injection. */
  sensitive?: boolean;
  /** Max successful+attempted calls per session. */
  max_calls?: number;
}

export interface BudgetPolicy {
  max_steps?: number;
  max_tokens?: number;
  max_cost_usd?: number;
}

export interface InjectionPolicy {
  /** Scan tool outputs (RAG chunks, tickets, web pages) and taint the session on a hit. Default true. */
  scan_tool_outputs?: boolean;
  /** Scan all string args of every call. Default true. */
  scan_args?: boolean;
  /** Score threshold 0..1 for the heuristic detector. Default 0.5. */
  threshold?: number;
  /** What happens to sensitive tools once the session is tainted. Default require_approval. */
  on_taint?: 'deny' | 'require_approval';
}

export interface ExfiltrationPolicy {
  /** URLs in tool args must point to these domains (subdomains included). */
  allowed_domains?: string[];
  block_markdown_images?: boolean;
}

/**
 * Network egress boundary. Deny by default: an agent or workflow may only reach the
 * hosts listed here. `allow_internet` defaults to false.
 */
export interface EgressPolicy {
  /** Explicit statement that the agent may reach the public internet. Default false. */
  allow_internet?: boolean;
  /** Hosts/domains the agent may reach. `example.com` also covers its subdomains. */
  allowed_hosts?: string[];
}

export interface NetworkPolicy {
  /** Either a full egress block or a plain list of allowed hosts (shorthand). */
  egress?: EgressPolicy | string[];
}

export type ApprovalCategory = 'external_writes' | 'payments' | 'email_sends';

export interface ContainmentPolicy {
  /** The agent must declare that it runs in a sandbox. Default false. */
  sandbox_required?: boolean;
  /** Hard cap on tool calls per session. Combined with budgets.max_steps (the lower wins). */
  max_steps?: number;
  /** Cost cap per session in EUR, enforced against usage.cost_eur. */
  max_cost_eur?: number;
  /** Actions that must pass a human approval gate. Default: all three. */
  require_human_approval_for?: ApprovalCategory[];
}

export interface Policy {
  version: 1;
  name?: string;
  /** What happens to tools that are not listed. Default deny. */
  default?: 'allow' | 'deny' | 'require_approval';
  tools: Record<string, ToolPolicy>;
  budgets?: BudgetPolicy;
  injection?: InjectionPolicy;
  exfiltration?: ExfiltrationPolicy;
  network?: NetworkPolicy;
  containment?: ContainmentPolicy;
}
