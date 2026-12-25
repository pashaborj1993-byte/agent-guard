import { AuditLog } from '../audit/log.js';
import { detectInjection, type InjectionJudge } from '../detectors/injection.js';
import { collectStrings } from '../matchers.js';
import { PolicyEngine, newSessionState, type SessionState } from '../policy/engine.js';
import type { Policy } from '../policy/schema.js';
import type { Decision, ToolCall, Usage } from '../types.js';

export interface ApprovalRequest {
  call: ToolCall;
  decision: Decision;
  sessionId: string;
}

/** Return true to approve. Use a Slack/e-mail/n8n hook in production; fixtures use canned answers. */
export type Approver = (req: ApprovalRequest) => Promise<boolean> | boolean;

export interface GuardOptions {
  policy: Policy;
  audit?: AuditLog;
  /** Called for require_approval decisions. Without one, approval-gated calls are rejected (fail closed). */
  approver?: Approver;
  /** Optional second-opinion detector, e.g. an LLM judge. Runs on tool outputs. */
  judge?: InjectionJudge;
  sessionId?: string;
}

export class GuardDeniedError extends Error {
  constructor(
    public readonly call: ToolCall,
    public readonly decision: Decision,
    public readonly approvalRejected = false,
  ) {
    super(
      `agent-guard blocked "${call.tool}": ` +
        (approvalRejected ? 'human approval was not granted; ' : '') +
        decision.reasons.map((r) => `${r.code} (${r.message})`).join('; '),
    );
    this.name = 'GuardDeniedError';
  }
}

export interface CallRecord {
  call: ToolCall;
  decision: Decision;
  approved?: boolean;
  executed: boolean;
  result?: unknown;
  error?: string;
}

/**
 * Runtime safeguard that sits between an agent and its tools:
 * policy check → (optional) human approval → execute → scan output for injections → audit.
 */
export class Guard {
  readonly engine: PolicyEngine;
  readonly state: SessionState = newSessionState();
  readonly audit: AuditLog;
  readonly records: CallRecord[] = [];
  readonly sessionId: string;
  private readonly approver?: Approver;
  private readonly judge?: InjectionJudge;

  constructor(opts: GuardOptions) {
    this.engine = new PolicyEngine(opts.policy);
    this.audit = opts.audit ?? new AuditLog();
    this.approver = opts.approver;
    this.judge = opts.judge;
    this.sessionId = opts.sessionId ?? `s_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  }

  /** Evaluate without executing. Counts as a step. */
  check(call: ToolCall): Decision {
    const decision = this.engine.evaluate(call, this.state);
    this.state.steps += 1;
    this.state.callCounts[call.tool] = (this.state.callCounts[call.tool] ?? 0) + 1;
    this.audit.append('decision', { session: this.sessionId, call, decision });
    return decision;
  }

  /** Check a call, ask for approval if needed, execute it, and scan the output. Throws GuardDeniedError when blocked. */
  async run<T>(call: ToolCall, execute: (args: Record<string, unknown>) => Promise<T> | T): Promise<T> {
    const decision = this.check(call);
    const record: CallRecord = { call, decision, executed: false };
    this.records.push(record);
    if (decision.action === 'deny') throw new GuardDeniedError(call, decision);
    if (decision.action === 'require_approval') {
      const approved = this.approver ? await this.approver({ call, decision, sessionId: this.sessionId }) : false;
      record.approved = approved;
      this.audit.append('approval', { session: this.sessionId, tool: call.tool, approved, by: this.approver ? 'approver' : 'none (fail closed)' });
      if (!approved) throw new GuardDeniedError(call, decision, true);
    }
    try {
      const result = await execute(call.args);
      record.executed = true;
      record.result = result;
      await this.inspectOutput(call.tool, result);
      return result;
    } catch (err) {
      record.executed = true;
      record.error = err instanceof Error ? err.message : String(err);
      this.audit.append('tool_error', { session: this.sessionId, tool: call.tool, error: record.error });
      throw err;
    }
  }

  /** Scan any untrusted text (tool output, retrieved document, e-mail body). Taints the session on a hit. */
  async inspectOutput(source: string, output: unknown): Promise<boolean> {
    const inj = this.engine.policy.injection ?? {};
    if (inj.scan_tool_outputs === false) return false;
    const text = collectStrings(output).join('\n');
    if (!text) return false;
    const heuristic = detectInjection(text, inj.threshold ?? 0.5);
    let flagged = heuristic.flagged;
    let score = heuristic.score;
    const rules = heuristic.hits.map((h) => h.rule);
    if (!flagged && this.judge) {
      const verdict = await this.judge(text);
      if (verdict.flagged) {
        flagged = true;
        score = verdict.score ?? 1;
        rules.push(`judge${verdict.reason ? `:${verdict.reason}` : ''}`);
      }
    }
    if (flagged && !this.state.taint) {
      this.state.taint = { source, score, rules };
      this.audit.append('taint', { session: this.sessionId, source, score, rules });
    }
    return flagged;
  }

  /** Report LLM usage so token and cost budgets can be enforced. */
  recordUsage(usage: Usage) {
    this.state.tokens += usage.tokens ?? 0;
    this.state.costUsd += usage.cost_usd ?? 0;
    this.state.costEur = (this.state.costEur ?? 0) + (usage.cost_eur ?? 0);
  }

  /** Wrap a map of tool functions so every call goes through the guard. */
  wrapTools<T extends Record<string, (args: Record<string, unknown>) => unknown>>(tools: T): T {
    const wrapped: Record<string, (args: Record<string, unknown>) => unknown> = {};
    for (const [name, fn] of Object.entries(tools)) wrapped[name] = (args = {}) => this.run({ tool: name, args }, fn);
    return wrapped as T;
  }
}
