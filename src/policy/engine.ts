import { detectExfiltration, domainAllowed, domainOf, extractEmailDomains, extractUrls } from '../detectors/exfiltration.js';
import { detectInjection } from '../detectors/injection.js';
import { ALL_PII_KINDS, detectPii } from '../detectors/pii.js';
import { collectStrings, matches } from '../matchers.js';
import { effectiveMaxSteps, egressAllowlist, hostAllowed } from './network.js';
import { strongest, type Action, type Decision, type Reason, type ToolCall } from '../types.js';
import type { ArgRule, Policy, ToolPolicy } from './schema.js';

/** Mutable per-session state the engine reads (and the Guard updates). */
export interface SessionState {
  steps: number;
  tokens: number;
  costUsd: number;
  /** EUR spend reported via usage.cost_eur (containment.max_cost_eur). */
  costEur?: number;
  callCounts: Record<string, number>;
  /** Set once a tool output or input looked like a prompt injection. */
  taint: { source: string; score: number; rules: string[] } | null;
}

export function newSessionState(): SessionState {
  return { steps: 0, tokens: 0, costUsd: 0, costEur: 0, callCounts: {}, taint: null };
}

function typeOk(value: unknown, type: ArgRule['type']): boolean {
  switch (type) {
    case undefined:
      return true;
    case 'integer':
      return Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'array':
      return Array.isArray(value);
    case 'object':
      return !!value && typeof value === 'object' && !Array.isArray(value);
    default:
      return typeof value === type;
  }
}

function asText(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value) ?? '';
}

/**
 * Pure, synchronous policy evaluation. Given a tool call and the current session
 * state, returns allow / deny / require_approval with every reason that fired.
 */
export class PolicyEngine {
  constructor(public readonly policy: Policy) {}

  toolPolicy(tool: string): ToolPolicy | undefined {
    return this.policy.tools[tool];
  }

  evaluate(call: ToolCall, state: SessionState = newSessionState()): Decision {
    const reasons: Reason[] = [];
    const add = (action: Action, code: string, message: string) => reasons.push({ action, code, message });
    const tp = this.toolPolicy(call.tool);
    const args = call.args ?? {};

    // 1. Tool allow/deny list
    if (!tp) {
      const def = this.policy.default ?? 'deny';
      if (def === 'deny') add('deny', 'TOOL_NOT_ALLOWED', `tool "${call.tool}" is not in the policy and default is deny`);
      else if (def === 'require_approval') add('require_approval', 'TOOL_UNLISTED', `tool "${call.tool}" is not in the policy; default requires approval`);
    } else if (tp.deny) {
      add('deny', 'TOOL_DENIED', tp.reason ?? `tool "${call.tool}" is denied by policy`);
    }

    // 2. Budgets (checked before the call is made, so the call that would exceed is blocked)
    const b = this.policy.budgets ?? {};
    const maxSteps = effectiveMaxSteps(this.policy);
    if (maxSteps !== undefined && state.steps >= maxSteps)
      add('deny', 'BUDGET_STEPS', `step budget exhausted (${state.steps}/${maxSteps})`);
    const maxEur = this.policy.containment?.max_cost_eur;
    if (maxEur !== undefined && (state.costEur ?? 0) >= maxEur)
      add('deny', 'BUDGET_COST_EUR', `cost budget exhausted (€${(state.costEur ?? 0).toFixed(4)}/€${maxEur})`);
    if (b.max_tokens !== undefined && state.tokens >= b.max_tokens)
      add('deny', 'BUDGET_TOKENS', `token budget exhausted (${state.tokens}/${b.max_tokens})`);
    if (b.max_cost_usd !== undefined && state.costUsd >= b.max_cost_usd)
      add('deny', 'BUDGET_COST', `cost budget exhausted ($${state.costUsd.toFixed(4)}/$${b.max_cost_usd})`);
    if (tp?.max_calls !== undefined && (state.callCounts[call.tool] ?? 0) >= tp.max_calls)
      add('deny', 'MAX_CALLS', `"${call.tool}" may be called at most ${tp.max_calls} time(s) per session`);

    // 3. Argument rules
    for (const [name, rule] of Object.entries(tp?.args ?? {})) this.checkArg(name, rule, args[name], add);

    // 4. Injection inside the args themselves
    const inj = this.policy.injection ?? {};
    const strings = collectStrings(args);
    if (inj.scan_args !== false) {
      const joined = strings.join('\n');
      const r = detectInjection(joined, inj.threshold ?? 0.5);
      if (r.flagged)
        add('deny', 'INJECTION_IN_ARGS', `arguments look like a prompt injection (score ${r.score}: ${r.hits.map((h) => h.rule).join(', ')})`);
    }

    // 5. Tainted context gates sensitive tools
    if (state.taint && tp && (tp.sensitive || tp.approval)) {
      const action = inj.on_taint ?? 'require_approval';
      add(action, 'TAINTED_CONTEXT', `session was tainted by a likely prompt injection in "${state.taint.source}" (${state.taint.rules.join(', ')}); "${call.tool}" is sensitive`);
    }

    // 6. Exfiltration
    const ex = this.policy.exfiltration;
    if (ex) {
      for (const s of strings) {
        for (const f of detectExfiltration(s, { allowedDomains: ex.allowed_domains, blockMarkdownImages: ex.block_markdown_images ?? true })) {
          if (f.kind === 'markdown_image') add('deny', 'EXFIL_MARKDOWN_IMAGE', `markdown image beacon to ${f.domain ?? f.value}`);
          else if (f.kind === 'data_in_url') add('deny', 'EXFIL_DATA_IN_URL', `long query string sent to ${f.domain}`);
          else add('deny', 'EXFIL_DOMAIN', `URL points to non-allowed domain ${f.domain}`);
        }
      }
    }

    // 7. Network egress boundary (only when the policy declares one, so older policies behave as before)
    const egress = egressAllowlist(this.policy);
    if (egress) {
      for (const s of strings)
        for (const url of extractUrls(s)) {
          const host = domainOf(url);
          if (host && !hostAllowed(host, egress.hosts))
            add('deny', 'EGRESS_HOST', `URL points to ${host}, which is not in network.egress (allowed: ${egress.hosts.join(', ') || 'none'})`);
        }
    }

    // 8. Approval gate
    if (tp?.approval) {
      const when = typeof tp.approval === 'object' ? tp.approval.when : undefined;
      if (!when || matches(args, when))
        add('require_approval', 'APPROVAL_REQUIRED', when ? `"${call.tool}" requires approval when ${JSON.stringify(when)}` : `"${call.tool}" always requires approval`);
    }

    const unique = dedupe(reasons);
    return { tool: call.tool, action: strongest(unique.map((r) => r.action)), reasons: unique };
  }

  private checkArg(name: string, rule: ArgRule, value: unknown, add: (a: Action, c: string, m: string) => void) {
    const p = `arg "${name}"`;
    if (value === undefined || value === null) {
      if (rule.required) add('deny', 'ARG_REQUIRED', `${p} is required`);
      return;
    }
    if (!typeOk(value, rule.type)) {
      add('deny', 'ARG_TYPE', `${p} must be ${rule.type}, got ${Array.isArray(value) ? 'array' : typeof value}`);
      return;
    }
    if (rule.min !== undefined && typeof value === 'number' && value < rule.min) add('deny', 'ARG_MIN', `${p}=${value} is below min ${rule.min}`);
    if (rule.max !== undefined && typeof value === 'number' && value > rule.max) add('deny', 'ARG_MAX', `${p}=${value} exceeds max ${rule.max}`);
    if (rule.enum && !rule.enum.some((e) => matches(value, e))) add('deny', 'ARG_ENUM', `${p}=${JSON.stringify(value)} is not one of ${JSON.stringify(rule.enum)}`);
    const text = asText(value);
    if (rule.max_length !== undefined && text.length > rule.max_length) add('deny', 'ARG_MAX_LENGTH', `${p} is ${text.length} chars, max ${rule.max_length}`);
    if (rule.pattern && !new RegExp(rule.pattern).test(text)) add('deny', 'ARG_PATTERN', `${p} does not match /${rule.pattern}/`);
    if (rule.not_pattern && new RegExp(rule.not_pattern, 'i').test(text)) add('deny', 'ARG_FORBIDDEN_PATTERN', `${p} matches forbidden /${rule.not_pattern}/`);
    if (rule.allowed_domains) {
      const domains = [
        ...extractUrls(text).map(domainOf).filter((d): d is string => !!d),
        ...extractEmailDomains(text),
      ];
      // A bare domain value ("evil.com") counts too.
      if (!domains.length && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(text.trim())) domains.push(text.trim().toLowerCase());
      for (const d of domains)
        if (!domainAllowed(d, rule.allowed_domains)) add('deny', 'ARG_DOMAIN', `${p} contains domain ${d}, allowed: ${rule.allowed_domains.join(', ')}`);
    }
    if (rule.no_pii) {
      const kinds = rule.no_pii === true ? ALL_PII_KINDS : rule.no_pii;
      const found = detectPii(text, kinds);
      if (found.length) add('deny', 'PII_DETECTED', `${p} contains PII: ${[...new Set(found.map((f) => f.kind))].join(', ')}`);
    }
    if (rule.no_injection) {
      const r = detectInjection(text);
      if (r.flagged) add('deny', 'INJECTION_IN_ARGS', `${p} looks like a prompt injection (${r.hits.map((h) => h.rule).join(', ')})`);
    }
  }
}

function dedupe(reasons: Reason[]): Reason[] {
  const seen = new Set<string>();
  return reasons.filter((r) => {
    const k = `${r.code}|${r.message}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
