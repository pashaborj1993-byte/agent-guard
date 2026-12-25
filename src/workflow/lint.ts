import { collectStrings } from '../matchers.js';
import { isApproval, isErrorTrigger, isTrigger, isWrite, nodeByName, outgoing, type N8nNode, type N8nWorkflow } from './n8n.js';

export type Severity = 'error' | 'warning' | 'info';

export interface LintFinding {
  code: string;
  severity: Severity;
  node?: string;
  message: string;
}

export const LINT_RULES: Record<string, { severity: Severity; title: string }> = {
  N8N001: { severity: 'error', title: 'Hard-coded secret in node parameters' },
  N8N002: { severity: 'error', title: 'External call without error handling' },
  N8N003: { severity: 'error', title: 'External write reachable without a human approval step' },
  N8N004: { severity: 'warning', title: 'Loop without a bounded iterator (possible infinite loop)' },
  N8N005: { severity: 'warning', title: 'Webhook trigger without authentication' },
  N8N006: { severity: 'info', title: 'Node is not connected to any trigger' },
};

const SECRET_PATTERNS: Array<[string, RegExp]> = [
  ['OpenAI/Anthropic-style key', /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}/],
  ['Stripe key', /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['GitHub token', /\bgh[pousr]_[A-Za-z0-9]{30,}/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Bearer token', /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/],
  ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
];
const SECRET_KEY_NAMES = /^(password|passwd|secret|api[_-]?key|apikey|token|access[_-]?token|client[_-]?secret|authorization|x-api-key)$/i;

function findSecrets(node: N8nNode): string[] {
  const hits: string[] = [];
  const walk = (value: unknown, key?: string) => {
    if (typeof value === 'string') {
      if (value.startsWith('=')) return; // n8n expression, e.g. ={{ $credentials.x }}
      for (const [label, re] of SECRET_PATTERNS) if (re.test(value)) hits.push(label);
      if (key && SECRET_KEY_NAMES.test(key) && value.length >= 8) hits.push(`literal value for "${key}"`);
    } else if (Array.isArray(value)) value.forEach((v) => walk(v, key));
    else if (value && typeof value === 'object') {
      const obj = value as Record<string, unknown>;
      // n8n header/query lists look like { name: 'Authorization', value: '...' }
      if (typeof obj.name === 'string' && typeof obj.value === 'string') walk(obj.value, obj.name);
      for (const [k, v] of Object.entries(obj)) if (k !== 'value' || typeof obj.name !== 'string') walk(v, k);
    }
  };
  walk(node.parameters ?? {});
  return [...new Set(hits)];
}

function hasErrorHandling(node: N8nNode): boolean {
  return node.onError === 'continueErrorOutput' || node.onError === 'continueRegularOutput' || node.continueOnFail === true;
}

const isExternal = (n: N8nNode) => isWrite(n, true) || /httpRequest/.test(n.type);

/** Static checks for an n8n workflow export. */
export function lintWorkflow(wf: N8nWorkflow): LintFinding[] {
  const findings: LintFinding[] = [];
  const byName = nodeByName(wf);
  const push = (code: string, node: string | undefined, message: string) =>
    findings.push({ code, severity: LINT_RULES[code].severity, node, message });

  // N8N001 secrets
  for (const n of wf.nodes) {
    const hits = findSecrets(n);
    if (hits.length) push('N8N001', n.name, `${hits.join(', ')} found in parameters; move it into n8n credentials`);
  }

  // N8N002 error handling
  const workflowHandlesErrors = !!wf.settings?.errorWorkflow || wf.nodes.some(isErrorTrigger);
  if (!workflowHandlesErrors) {
    for (const n of wf.nodes)
      if (!n.disabled && isExternal(n) && !hasErrorHandling(n))
        push('N8N002', n.name, 'external call has no error output / continueOnFail and the workflow has no error workflow or Error Trigger');
  }

  // N8N003 writes reachable from a trigger without passing an approval node
  const triggers = wf.nodes.filter((n) => isTrigger(n) && !isErrorTrigger(n));
  const unapproved = new Set<string>();
  const queue = triggers.map((t) => t.name);
  const seen = new Set(queue);
  while (queue.length) {
    const name = queue.shift()!;
    const node = byName.get(name);
    if (!node) continue;
    if (isApproval(node)) continue; // everything after an approval is gated
    if (isWrite(node)) unapproved.add(name);
    for (const out of outgoing(wf, name))
      for (const c of out)
        if (!seen.has(c.node)) {
          seen.add(c.node);
          queue.push(c.node);
        }
  }
  for (const name of unapproved) push('N8N003', name, 'this node writes to an external system and can run without a human approval step before it');

  // N8N004 cycles without a SplitInBatches / Loop Over Items node
  for (const cycle of findCycles(wf)) {
    const bounded = cycle.some((name) => /splitInBatches|loop/i.test(byName.get(name)?.type ?? ''));
    if (!bounded) push('N8N004', cycle[0], `cycle ${[...cycle, cycle[0]].join(' → ')} has no Loop Over Items node; make sure it terminates`);
  }

  // N8N005 open webhooks
  for (const n of wf.nodes)
    if (/\.webhook$/.test(n.type) && !n.disabled && String(n.parameters?.authentication ?? 'none') === 'none')
      push('N8N005', n.name, 'webhook accepts unauthenticated requests; set header/basic/JWT auth');

  // N8N006 orphans
  const reachable = new Set<string>();
  const stack = wf.nodes.filter(isTrigger).map((n) => n.name);
  while (stack.length) {
    const name = stack.pop()!;
    if (reachable.has(name)) continue;
    reachable.add(name);
    for (const out of outgoing(wf, name)) for (const c of out) stack.push(c.node);
  }
  for (const n of wf.nodes)
    if (!reachable.has(n.name) && !n.type.includes('stickyNote') && !n.disabled)
      push('N8N006', n.name, 'node is not reachable from any trigger');

  // Inline suppressions, like eslint-disable: put "agent-guard-ignore N8N003" in the node's notes.
  return findings.filter((f) => {
    const notes = f.node ? byName.get(f.node)?.notes ?? '' : '';
    return !new RegExp(`agent-guard-ignore\\b[^\\n]*\\b${f.code}\\b`).test(notes);
  });
}

export function findCycles(wf: N8nWorkflow): string[][] {
  const cycles: string[][] = [];
  const keys = new Set<string>();
  const state = new Map<string, 'visiting' | 'done'>();
  const path: string[] = [];
  const visit = (name: string) => {
    state.set(name, 'visiting');
    path.push(name);
    for (const out of outgoing(wf, name))
      for (const c of out) {
        const s = state.get(c.node);
        if (s === 'visiting') {
          const cycle = path.slice(path.indexOf(c.node));
          const key = [...cycle].sort().join('|');
          if (!keys.has(key)) {
            keys.add(key);
            cycles.push(cycle);
          }
        } else if (!s) visit(c.node);
      }
    path.pop();
    state.set(name, 'done');
  };
  for (const n of wf.nodes) if (!state.has(n.name)) visit(n.name);
  return cycles;
}

export function summarizeLint(findings: LintFinding[]) {
  return {
    errors: findings.filter((f) => f.severity === 'error').length,
    warnings: findings.filter((f) => f.severity === 'warning').length,
    infos: findings.filter((f) => f.severity === 'info').length,
  };
}
