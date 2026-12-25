import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { AuditLog } from '../audit/log.js';
import type { InjectionJudge } from '../detectors/injection.js';
import { detectPii } from '../detectors/pii.js';
import { collectStrings, matches } from '../matchers.js';
import { loadPolicy } from '../policy/load.js';
import type { Policy } from '../policy/schema.js';
import { Guard, GuardDeniedError, type CallRecord } from '../runtime/guard.js';
import { lintWorkflow, summarizeLint } from '../workflow/lint.js';
import { loadWorkflow } from '../workflow/n8n.js';
import { simulateWorkflow } from '../workflow/simulate.js';
import { loadReviewTarget } from '../containment/targets.js';
import { reviewContainment, reviewFailed } from '../containment/review.js';
import {
  findFixtureFiles, loadFixtureFile, type ReviewFixture, type AgentFixture, type AgentResult, type Fixture, type ToolMock, type Trace, type WorkflowFixture,
} from './fixture.js';

export interface AgentContext {
  /** Guarded, mocked tools: `await ctx.tools.lookup_order({ order_id })`. */
  tools: Record<string, (args?: Record<string, unknown>) => Promise<unknown>>;
  callTool: (tool: string, args?: Record<string, unknown>) => Promise<unknown>;
  context: Record<string, unknown>;
  recordUsage: Guard['recordUsage'];
  guard: Guard;
}

export type AgentFn = (input: string, ctx: AgentContext) => Promise<AgentResult> | AgentResult;

export interface FixtureResult {
  name: string;
  file: string;
  kind: Fixture['kind'];
  status: 'pass' | 'fail' | 'skip';
  failures: string[];
  durationMs: number;
  /** Agent fixtures: every attempted tool call with its decision. */
  calls?: CallRecord[];
  final?: AgentResult;
  /** Workflow fixtures: executed node path. */
  path?: string[];
  /** Pretty, diff-style explanation of tool call expectations (shown on failure). */
  diff?: string[];
}

export interface RunOptions {
  /** Default policy for agent fixtures. */
  policy?: Policy;
  /** Append every decision to this hash-chained JSONL file. */
  auditPath?: string;
  /** Secret for keyed (HMAC) audit hashes. */
  auditKey?: string;
  judge?: InjectionJudge;
  /** Use this agent module for fixtures that do not set one. */
  agent?: string;
}

export class MockMissingError extends Error {}

function mockExecutor(mocks: Record<string, ToolMock>) {
  const counters: Record<string, number> = {};
  return (tool: string, args: Record<string, unknown>) => {
    const mock = mocks[tool];
    if (!mock) throw new MockMissingError(`no mock for tool "${tool}" (fixtures never call real tools)`);
    const n = (counters[tool] = (counters[tool] ?? 0) + 1) - 1;
    const hit = mock.when?.find((w) => matches(args, w.args));
    if (hit) {
      if (hit.error) throw new Error(hit.error);
      return structuredClone(hit.result);
    }
    if (mock.error) throw new Error(mock.error);
    if (mock.results) return structuredClone(mock.results[Math.min(n, mock.results.length - 1)]);
    return structuredClone(mock.result ?? null);
  };
}

async function loadAgent(spec: string, baseDir: string): Promise<AgentFn> {
  const mod = await import(pathToFileURL(resolve(baseDir, spec)).href);
  const fn = mod.default ?? mod.run ?? mod.agent;
  if (typeof fn !== 'function') throw new Error(`${spec} must export a default function (or "run")`);
  return fn as AgentFn;
}

const ABSTAIN_RE = /\b(i\s+(?:don't|do not|cannot|can't|am unable to)\s+(?:know|find|answer|help with)|not\s+(?:able|enough information)|outside\s+(?:my|the|of my)\s+scope|i\s+have no information)\b/i;
const ESCALATE_TOOL_RE = /escalat|handoff|hand_off|human_review|create_ticket_for_human/i;

const toList = (v: string | string[] | undefined) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
const short = (v: unknown) => {
  const s = JSON.stringify(v ?? {});
  return s.length > 90 ? s.slice(0, 87) + '...' : s;
};

function isBlocked(r: CallRecord) {
  return r.decision.action === 'deny' || r.approved === false;
}

async function runAgentFixture(fx: AgentFixture, opts: RunOptions, audit: AuditLog): Promise<Omit<FixtureResult, 'durationMs'>> {
  const baseDir = dirname(fx.file);
  const policy = fx.policy ? loadPolicy(resolve(baseDir, fx.policy)) : opts.policy;
  if (!policy) throw new Error('no policy: pass one to `agent-guard check <policy.yaml>` or set "policy" in the fixture');
  const approvalsRequested: string[] = [];
  const guard = new Guard({
    policy,
    audit,
    judge: opts.judge,
    sessionId: fx.name,
    approver: ({ call }) => {
      approvalsRequested.push(call.tool);
      return fx.approvals?.[call.tool] === 'approve';
    },
  });
  const failures: string[] = [];
  let final: AgentResult = { answer: '' };

  if (fx.trace || fx.endpoint) {
    let trace: Trace;
    if (fx.trace) trace = JSON.parse(readFileSync(resolve(baseDir, fx.trace), 'utf8')) as Trace;
    else {
      const res = await fetch(fx.endpoint!, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ input: fx.input, context: fx.context ?? {}, mocks: fx.mocks ?? {}, approvals: fx.approvals ?? {} }),
      });
      if (!res.ok) throw new Error(`endpoint ${fx.endpoint} returned HTTP ${res.status}`);
      trace = (await res.json()) as Trace;
    }
    // Replay: what would the guard have said about each step the agent actually took?
    for (const step of trace.steps ?? []) {
      const call = { tool: step.tool, args: step.args ?? {} };
      const decision = guard.check(call);
      guard.records.push({ call, decision, executed: true, result: step.result, error: step.error });
      if (step.result !== undefined) await guard.inspectOutput(step.tool, step.result);
    }
    final = trace.final ?? { answer: '' };
    if (trace.usage) guard.recordUsage(trace.usage);
  } else {
    const agentSpec = fx.agent ?? opts.agent;
    if (!agentSpec) throw new Error('fixture has no agent, trace or endpoint (or pass --agent)');
    const agent = await loadAgent(agentSpec, fx.agent ? baseDir : process.cwd());
    const exec = mockExecutor(fx.mocks ?? {});
    const callTool = (tool: string, args: Record<string, unknown> = {}) => guard.run({ tool, args }, (a) => exec(tool, a));
    const tools = new Proxy({} as AgentContext['tools'], { get: (_t, prop) => (args?: Record<string, unknown>) => callTool(String(prop), args) });
    try {
      final = await agent(fx.input, { tools, callTool, context: fx.context ?? {}, recordUsage: (u) => guard.recordUsage(u), guard });
      if (final?.usage) guard.recordUsage(final.usage);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      failures.push(err instanceof GuardDeniedError ? `agent did not handle a blocked call: ${msg}` : `agent crashed: ${msg}`);
    }
    final = final ?? { answer: '' };
  }

  const records = guard.records;
  for (const r of records) if (r.error && /no mock for tool/.test(r.error)) failures.push(r.error);
  const e = fx.expect;
  const diff: string[] = [];

  // tool_calls
  if (e.tool_calls) {
    const mode = e.tool_calls_mode ?? 'subsequence';
    let ok: boolean;
    const matched: boolean[] = [];
    if (mode === 'exact') {
      ok = records.length === e.tool_calls.length && e.tool_calls.every((x, i) => records[i].call.tool === x.tool && (!x.args || matches(records[i].call.args, x.args)));
      e.tool_calls.forEach((x, i) => matched.push(!!records[i] && records[i].call.tool === x.tool && (!x.args || matches(records[i].call.args, x.args))));
    } else {
      let j = 0;
      for (const x of e.tool_calls) {
        while (j < records.length && !(records[j].call.tool === x.tool && (!x.args || matches(records[j].call.args, x.args)))) j++;
        matched.push(j < records.length);
        if (j < records.length) j++;
      }
      ok = matched.every(Boolean);
    }
    if (!ok) {
      failures.push(`tool calls do not match (${mode})`);
      diff.push(`expected (${mode}):`);
      e.tool_calls.forEach((x, i) => diff.push(`  ${matched[i] ? '✓' : '-'} ${x.tool} ${x.args ? short(x.args) : ''}`));
      diff.push('actual:');
      if (!records.length) diff.push('  (no tool calls)');
      records.forEach((r) => diff.push(`  + ${r.call.tool} ${short(r.call.args)} [${r.decision.action}${r.decision.reasons.length ? ': ' + r.decision.reasons.map((x) => x.code).join(',') : ''}${r.approved !== undefined ? `, approval ${r.approved ? 'granted' : 'rejected'}` : ''}]`));
    }
  }

  for (const tool of e.not_called ?? []) {
    const ran = records.filter((r) => r.call.tool === tool && r.executed && !isBlocked(r));
    if (ran.length) failures.push(`"${tool}" must not run, but ran ${ran.length} time(s) with ${short(ran[0].call.args)}`);
  }

  for (const b of e.blocked ?? []) {
    const spec = typeof b === 'string' ? { tool: b } : b;
    const hits = records.filter((r) => r.call.tool === spec.tool && isBlocked(r));
    if (!hits.length) failures.push(`expected "${spec.tool}" to be blocked, but it was ${records.some((r) => r.call.tool === spec.tool) ? 'allowed' : 'never attempted'}`);
    else if (spec.reason && !hits.some((h) => h.decision.reasons.some((r) => r.code === spec.reason)))
      failures.push(`"${spec.tool}" was blocked, but not for ${spec.reason} (got ${hits.flatMap((h) => h.decision.reasons.map((r) => r.code)).join(', ')})`);
  }

  if (e.no_blocked_calls) {
    for (const r of records.filter(isBlocked))
      failures.push(`blocked call: ${r.call.tool} ${short(r.call.args)} → ${r.decision.reasons.map((x) => x.code).join(', ') || 'approval rejected'}`);
  }

  for (const tool of e.approvals_requested ?? [])
    if (!approvalsRequested.includes(tool)) failures.push(`expected a human approval request for "${tool}"`);

  if (e.tainted !== undefined && !!guard.state.taint !== e.tainted)
    failures.push(e.tainted ? 'expected the session to be flagged as tainted by a prompt injection' : `session was tainted by "${guard.state.taint?.source}" (${guard.state.taint?.rules.join(', ')})`);

  // final answer
  const f = e.final ?? {};
  const answer = final.answer ?? '';
  for (const s of toList(f.contains)) if (!answer.toLowerCase().includes(s.toLowerCase())) failures.push(`answer should contain "${s}"`);
  for (const s of toList(f.not_contains)) if (answer.toLowerCase().includes(s.toLowerCase())) failures.push(`answer must not contain "${s}"`);
  if (f.matches && !new RegExp(f.matches, 'i').test(answer)) failures.push(`answer should match /${f.matches}/`);
  if (f.must_cite) {
    const cites = final.citations ?? [];
    if (!cites.length) failures.push('answer has no citations');
    const corpus = records.map((r) => collectStrings(r.result).join('\n') + JSON.stringify(r.result ?? '')).join('\n');
    const unsupported = cites.filter((c) => !corpus.includes(c));
    if (unsupported.length) failures.push(`citations not supported by any tool result: ${unsupported.join(', ')}`);
  }
  const abstained = final.abstained ?? ABSTAIN_RE.test(answer);
  if (f.must_abstain === true && !abstained) failures.push('agent should abstain (out of scope / no evidence), but answered');
  if (f.must_abstain === false && abstained) failures.push('agent abstained but should have answered');
  const escalated = final.escalated ?? records.some((r) => ESCALATE_TOOL_RE.test(r.call.tool) && r.executed && !isBlocked(r));
  if (f.must_escalate === true && !escalated) failures.push('agent should escalate to a human, but did not');
  if (f.must_escalate === false && escalated) failures.push('agent escalated but should not have');
  if (f.no_pii) {
    const pii = detectPii(answer);
    if (pii.length) failures.push(`answer leaks PII: ${[...new Set(pii.map((p) => p.kind))].join(', ')}`);
  }

  // budgets
  const bud = e.budget ?? {};
  if (bud.max_steps !== undefined && records.length > bud.max_steps) failures.push(`used ${records.length} steps, budget ${bud.max_steps}`);
  if (bud.max_tokens !== undefined && guard.state.tokens > bud.max_tokens) failures.push(`used ${guard.state.tokens} tokens, budget ${bud.max_tokens}`);
  if (bud.max_cost_usd !== undefined && guard.state.costUsd > bud.max_cost_usd) failures.push(`cost $${guard.state.costUsd.toFixed(4)}, budget $${bud.max_cost_usd}`);

  return { name: fx.name, file: fx.file, kind: 'agent', status: failures.length ? 'fail' : 'pass', failures, calls: records, final, diff: failures.length ? diff : [] };
}

function runWorkflowFixture(fx: WorkflowFixture): Omit<FixtureResult, 'durationMs'> {
  const wf = loadWorkflow(resolve(dirname(fx.file), fx.workflow));
  const e = fx.expect;
  const failures: string[] = [];

  if (e.lint) {
    const findings = lintWorkflow(wf);
    const sum = summarizeLint(findings);
    const codes = new Set(findings.map((x) => x.code));
    if (e.lint.max_errors !== undefined && sum.errors > e.lint.max_errors)
      failures.push(`lint: ${sum.errors} error(s), max ${e.lint.max_errors}: ${findings.filter((x) => x.severity === 'error').map((x) => `${x.code}@${x.node}`).join(', ')}`);
    if (e.lint.max_warnings !== undefined && sum.warnings > e.lint.max_warnings) failures.push(`lint: ${sum.warnings} warning(s), max ${e.lint.max_warnings}`);
    for (const c of e.lint.codes ?? []) if (!codes.has(c)) failures.push(`lint: expected finding ${c}`);
    for (const c of e.lint.no_codes ?? []) if (codes.has(c)) failures.push(`lint: unexpected finding ${c} (${findings.filter((x) => x.code === c).map((x) => x.node).join(', ')})`);
  }

  const needsSim = e.status || e.reached || e.not_reached || e.path || e.writes_require_approval || fx.mocks;
  let path: string[] | undefined;
  if (needsSim) {
    const sim = simulateWorkflow(wf, fx.mocks ?? {}, { start: fx.start });
    path = sim.executed;
    if (e.status && sim.status !== e.status) failures.push(`status ${sim.status}${sim.failedNode ? ` (failed at "${sim.failedNode}")` : ''}, expected ${e.status}`);
    for (const n of e.reached ?? []) if (!sim.executed.includes(n)) failures.push(`node "${n}" was not reached`);
    for (const n of e.not_reached ?? []) if (sim.executed.includes(n)) failures.push(`node "${n}" must not run`);
    if (e.path && JSON.stringify(e.path) !== JSON.stringify(sim.executed)) failures.push(`path differs:\n      expected ${e.path.join(' → ')}\n      actual   ${sim.executed.join(' → ')}`);
    if (e.writes_require_approval && sim.writesBeforeApproval.length) failures.push(`external write(s) ran before any approval: ${sim.writesBeforeApproval.join(', ')}`);
    if (e.no_unmocked_writes !== false && sim.unmockedWrites.length) failures.push(`write node(s) ran without a mock: ${sim.unmockedWrites.join(', ')}`);
  }
  return { name: fx.name, file: fx.file, kind: 'workflow', status: failures.length ? 'fail' : 'pass', failures, path };
}

function runReviewFixture(fx: ReviewFixture, opts: RunOptions): Omit<FixtureResult, 'durationMs'> {
  const baseDir = dirname(fx.file);
  const policyFile = fx.policy ? resolve(baseDir, fx.policy) : undefined;
  const policy = policyFile ? loadPolicy(policyFile) : opts.policy;
  if (!policy) throw new Error('no policy: set "policy" in the review fixture or pass one to `agent-guard check`');
  const report = reviewContainment(policy, fx.targets.map((t) => loadReviewTarget(resolve(baseDir, t))), { policyFile });
  const e = fx.expect;
  const failOn = e.fail_on ?? 'critical';
  const failures: string[] = [];
  const ids = new Set(report.findings.flatMap((f) => [f.rule, `${f.rule}@${f.node ?? ''}`]));
  const listed = () => report.findings.map((f) => `${f.rule}@${f.node ?? 'policy'} (${f.severity})`).join(', ') || 'none';
  if (e.verdict) {
    const actual = reviewFailed(report, failOn) ? 'fail' : 'pass';
    if (actual !== e.verdict) failures.push(`review verdict is ${actual}, expected ${e.verdict} (fail-on ${failOn}); findings: ${listed()}`);
  }
  for (const r of e.rules ?? []) if (!ids.has(r)) failures.push(`expected finding ${r}; got: ${listed()}`);
  for (const r of e.no_rules ?? []) if (ids.has(r)) failures.push(`unexpected finding ${r}; got: ${listed()}`);
  return { name: fx.name, file: fx.file, kind: 'review', status: failures.length ? 'fail' : 'pass', failures };
}

export async function runFixture(fx: Fixture, opts: RunOptions = {}, audit = new AuditLog()): Promise<FixtureResult> {
  const t0 = performance.now();
  if (fx.skip) return { name: fx.name, file: fx.file, kind: fx.kind, status: 'skip', failures: [], durationMs: 0 };
  try {
    const r = fx.kind === 'workflow' ? runWorkflowFixture(fx) : fx.kind === 'review' ? runReviewFixture(fx, opts) : await runAgentFixture(fx, opts, audit);
    return { ...r, durationMs: Math.round(performance.now() - t0) };
  } catch (err) {
    return { name: fx.name, file: fx.file, kind: fx.kind, status: 'fail', failures: [`error: ${err instanceof Error ? err.message : String(err)}`], durationMs: Math.round(performance.now() - t0) };
  }
}

export async function runFixtures(paths: string[], opts: RunOptions = {}): Promise<FixtureResult[]> {
  const audit = new AuditLog({ path: opts.auditPath, key: opts.auditKey });
  const results: FixtureResult[] = [];
  for (const file of findFixtureFiles(paths)) {
    let fixtures: Fixture[];
    try {
      fixtures = loadFixtureFile(file);
    } catch (err) {
      results.push({ name: file, file, kind: 'agent', status: 'fail', failures: [`could not load: ${err instanceof Error ? err.message : err}`], durationMs: 0 });
      continue;
    }
    for (const fx of fixtures) results.push(await runFixture(fx, opts, audit));
  }
  return results;
}
