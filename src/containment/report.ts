import { relative } from 'node:path';
import { c } from '../testing/report.js';
import { reviewFailed, type ContainmentReport, type ContainmentSeverity } from './review.js';

const SEV_LABEL: Record<ContainmentSeverity, (s: string) => string> = {
  critical: (s) => c.red(c.bold(s)),
  high: c.red,
  medium: c.yellow,
  low: c.dim,
};

const pad = (s: string, n: number) => (s.length >= n ? s : s + ' '.repeat(n - s.length));

/** Human-readable review report with the "Containment & egress" section. */
export function formatContainmentText(r: ContainmentReport, failOn: ContainmentSeverity = 'critical', cwd = process.cwd()): string {
  const rel = (f: string) => (f.startsWith('/') ? relative(cwd, f) : f);
  const where = (file: string, node?: string) => `${rel(file)}${node ? ` › ${node}` : ''}`;
  const L: string[] = [];

  L.push(c.bold('Containment & egress'));
  L.push(`  policy: ${r.policyFile ? rel(r.policyFile) : '(inline)'}   targets: ${r.targets.map(rel).join(', ') || 'none'}`);
  L.push('');
  L.push(c.bold('  Authorized egress'));
  L.push(`    allow_internet: ${r.egress.allowInternet}${r.egress.declared ? '' : c.dim(' (no network.egress block: deny by default)')}`);
  L.push(`    allowed hosts:  ${r.egress.authorized.length ? r.egress.authorized.join(', ') : c.dim('none')}`);
  L.push('');
  L.push(c.bold('  Actually reachable hosts'));
  if (!r.reachable.length) L.push(c.dim('    no tool or node reaches the network'));
  for (const h of r.reachable) {
    const label = h.host === '*' ? 'ANY HOST' : h.host === '?' ? 'undeclared' : h.host;
    const mark = h.authorized ? c.green('✓ authorized  ') : c.red('✗ unauthorized');
    L.push(`    ${mark} ${pad(label, 28)} ${c.dim(where(h.file, h.node))}`);
  }
  for (const b of r.blocked) L.push(`    ${c.dim('– blocked     ')} ${pad('(tool denied by policy)', 28)} ${c.dim(where(b.file, b.node))}`);
  L.push('');
  L.push(c.bold('  Human approval gates'));
  if (!r.approvals.length) L.push(c.dim('    no external writes, payments or e-mail sends found'));
  for (const a of r.approvals) {
    const mark =
      a.gate === 'present' ? c.green('✓ present    ') : a.gate === 'conditional' ? c.yellow('~ conditional') : a.required ? c.red('✗ missing    ') : c.dim('– not required');
    L.push(`    ${mark} ${pad(a.category, 16)} ${c.dim(where(a.file, a.node))}`);
  }
  L.push('');
  L.push(c.bold('  Budget limits'));
  const b = r.budgets;
  const v = (x: number | undefined, pre = '') => (x === undefined ? c.red('not set') : `${pre}${x}`);
  L.push(`    max_steps ${v(b.max_steps)} · max_cost_eur ${v(b.max_cost_eur, '€')} · max_cost_usd ${v(b.max_cost_usd, '$')} · max_tokens ${b.max_tokens ?? c.dim('not set')}`);
  L.push(`    sandbox: ${r.sandbox.required ? 'required' : 'not required'}${r.sandbox.agents.map((a) => `; ${rel(a.file)} ${a.declared ? c.green('declares one') : c.red('declares none')}`).join('')}`);
  L.push('');

  L.push(c.bold('Findings'));
  if (!r.findings.length) L.push(c.green('  ✓ no containment or egress findings'));
  for (const f of r.findings) {
    L.push(`  ${SEV_LABEL[f.severity](pad(f.severity.toUpperCase(), 8))} ${f.rule} ${c.dim(f.title)}`);
    L.push(`           ${c.dim(where(f.file, f.node))}`);
    L.push(`           ${f.message}`);
    L.push(`           ${c.dim('fix:')} ${f.fix}`);
  }
  L.push('');
  const s = r.summary;
  const failed = reviewFailed(r, failOn);
  L.push(
    `${c.bold('agent-guard review')}: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low → ${failed ? c.red(`FAIL (fail-on ${failOn})`) : c.green('PASS')}`,
  );
  return L.join('\n');
}
