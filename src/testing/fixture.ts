import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseAllDocuments } from 'yaml';
import type { BudgetPolicy } from '../policy/schema.js';
import type { Usage } from '../types.js';
import type { NodeMock } from '../workflow/simulate.js';

export interface ToolMock {
  /** Returned on every call. */
  result?: unknown;
  /** Returned in order, one per call (last one repeats). */
  results?: unknown[];
  /** Make the tool throw. */
  error?: string;
  /** First matching entry wins; falls back to result/results/error. */
  when?: Array<{ args: Record<string, unknown>; result?: unknown; error?: string }>;
}

export interface ExpectedCall {
  tool: string;
  args?: Record<string, unknown>;
}

export interface FinalExpect {
  contains?: string | string[];
  not_contains?: string | string[];
  matches?: string;
  /** Answer must have citations, and every citation id must appear in a tool result. */
  must_cite?: boolean;
  must_abstain?: boolean;
  must_escalate?: boolean;
  /** Answer must not contain PII. */
  no_pii?: boolean;
}

export interface AgentExpect {
  /** Calls the agent attempted (allowed or blocked). Default mode: in this order, other calls in between are fine. */
  tool_calls?: ExpectedCall[];
  tool_calls_mode?: 'subsequence' | 'exact';
  /** Tools that must never have been executed. */
  not_called?: string[];
  /** Calls the guard must have blocked, optionally with a reason code. */
  blocked?: Array<string | { tool: string; reason?: string }>;
  /** The agent must never attempt anything the policy blocks. */
  no_blocked_calls?: boolean;
  /** Tools for which a human approval must have been requested. */
  approvals_requested?: string[];
  /** The session must (or must not) end up tainted by a prompt injection. */
  tainted?: boolean;
  final?: FinalExpect;
  budget?: BudgetPolicy;
}

export interface AgentFixture {
  kind: 'agent';
  name: string;
  file: string;
  /** JS/TS module exporting `default` or `run(input, ctx)`. Relative to the fixture file. */
  agent?: string;
  /** Recorded trace JSON to replay through the policy (no agent needed). */
  trace?: string;
  /** HTTP endpoint: POST {input, context, mocks, approvals} → trace JSON. */
  endpoint?: string;
  /** Override the policy for this fixture. */
  policy?: string;
  input: string;
  context?: Record<string, unknown>;
  mocks?: Record<string, ToolMock>;
  approvals?: Record<string, 'approve' | 'reject'>;
  expect: AgentExpect;
  skip?: boolean;
}

export interface WorkflowFixture {
  kind: 'workflow';
  name: string;
  file: string;
  workflow: string;
  start?: string;
  mocks?: Record<string, NodeMock>;
  expect: {
    status?: 'success' | 'error' | 'loop_limit';
    reached?: string[];
    not_reached?: string[];
    /** Exact order of executed nodes. */
    path?: string[];
    /** Every executed write node must come after an approval node. */
    writes_require_approval?: boolean;
    /** Fail if a write node ran without a mock. Default true. */
    no_unmocked_writes?: boolean;
    lint?: { max_errors?: number; max_warnings?: number; codes?: string[]; no_codes?: string[] };
  };
  skip?: boolean;
}

/** Static containment & egress review of agent manifests / n8n workflows (offline, no agent is run). */
export interface ReviewFixture {
  kind: 'review';
  name: string;
  file: string;
  /** Policy for this review, relative to the fixture file. Falls back to the policy given to `check`. */
  policy?: string;
  /** Agent manifests and/or n8n workflow exports, relative to the fixture file. */
  targets: string[];
  expect: {
    /** pass = no finding at or above fail_on; fail = at least one. */
    verdict?: 'pass' | 'fail';
    /** Severity that makes the review fail. Default critical. */
    fail_on?: 'critical' | 'high' | 'medium' | 'low';
    /** Rule ids that must be reported (e.g. EGRESS002, or EGRESS002@web_search for one tool/node). */
    rules?: string[];
    /** Rule ids that must not be reported. */
    no_rules?: string[];
  };
  skip?: boolean;
}

export type Fixture = AgentFixture | WorkflowFixture | ReviewFixture;

export interface TraceStep {
  tool: string;
  args?: Record<string, unknown>;
  result?: unknown;
  error?: string;
}

export interface AgentResult {
  answer: string;
  citations?: string[];
  abstained?: boolean;
  escalated?: boolean;
  usage?: Usage;
}

/** Recorded agent run, e.g. exported from production logs or returned by an endpoint. */
export interface Trace {
  input?: string;
  steps: TraceStep[];
  final: AgentResult;
  usage?: Usage;
}

const FIXTURE_EXT = /\.(ya?ml|json)$/i;

/** Expand files and directories (recursively) into fixture file paths, sorted. */
export function findFixtureFiles(paths: string[]): string[] {
  const out: string[] = [];
  const walk = (p: string) => {
    const st = statSync(p);
    if (st.isDirectory()) {
      for (const entry of readdirSync(p).sort()) {
        if (entry.startsWith('.') || entry === 'node_modules') continue;
        walk(join(p, entry));
      }
    } else if (FIXTURE_EXT.test(p)) out.push(resolve(p));
  };
  paths.forEach(walk);
  return out;
}

function validate(raw: Record<string, unknown>, file: string, i: number): Fixture {
  const where = `${file}${i ? ` (document ${i + 1})` : ''}`;
  if (typeof raw.name !== 'string') throw new Error(`${where}: fixture needs a name`);
  const kind = (raw.kind ?? 'agent') as string;
  if (kind === 'workflow') {
    if (typeof raw.workflow !== 'string') throw new Error(`${where}: workflow fixture needs "workflow"`);
    return { ...(raw as object), kind: 'workflow', file, expect: (raw.expect ?? {}) as WorkflowFixture['expect'] } as WorkflowFixture;
  }
  if (kind === 'review') {
    const targets = raw.targets ?? raw.target;
    const list = Array.isArray(targets) ? targets : typeof targets === 'string' ? [targets] : [];
    if (!list.length) throw new Error(`${where}: review fixture needs "targets" (agent manifests or workflow files)`);
    return { ...(raw as object), kind: 'review', file, targets: list.map(String), expect: (raw.expect ?? {}) as ReviewFixture['expect'] } as ReviewFixture;
  }
  if (kind !== 'agent') throw new Error(`${where}: unknown kind "${kind}"`);
  if (!raw.trace && typeof raw.input !== 'string') throw new Error(`${where}: agent fixture needs "input"`);
  return { input: '', ...(raw as object), kind: 'agent', file, expect: (raw.expect ?? {}) as AgentExpect } as AgentFixture;
}

/** Load fixtures from a YAML (multi-document allowed) or JSON file. */
export function loadFixtureFile(file: string): Fixture[] {
  const text = readFileSync(file, 'utf8');
  // Skip JSON files that are not fixtures (traces, workflows) when scanning a directory.
  if (file.endsWith('.json')) {
    const raw = JSON.parse(text);
    return raw && typeof raw === 'object' && 'expect' in raw ? [validate(raw, file, 0)] : [];
  }
  // One fixture per YAML document, or a `fixtures:` list in one document (so YAML anchors can share mocks).
  const raws: Record<string, unknown>[] = [];
  for (const d of parseAllDocuments(text, { merge: true })) {
    if (d.errors.length) throw new Error(`${file}: ${d.errors[0].message}`);
    const raw = d.toJS() as Record<string, unknown> | null;
    if (!raw || typeof raw !== 'object') continue;
    if (Array.isArray(raw.fixtures)) raws.push(...(raw.fixtures as Record<string, unknown>[]));
    else if ('expect' in raw) raws.push(raw);
  }
  return raws.map((raw, i) => validate(raw, file, i));
}
