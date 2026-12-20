import { c } from '../testing/report.js';
import { AREAS, ASI_IDS, CATEGORIES } from './catalog.js';
import { PRODUCT_NAME } from './brand.js';
import type { AreaId, ConsensusFinding, ReviewReport, ReviewSeverity } from './types.js';

const SEV_COLOR: Record<ReviewSeverity, (s: string) => string> = {
  critical: (s) => c.bold(c.red(s)),
  high: c.red,
  medium: c.yellow,
  low: c.dim,
  info: c.dim,
};

const where = (f: ConsensusFinding) => f.evidence.filter((e) => e.file).slice(0, 3).map((e) => `${e.file}${e.line ? `:${e.line}` : ''}`).join(', ');

function enginesRan(r: ReviewReport) {
  return r.engines.filter((e) => e.status === 'ok');
}

/** Terminal output: a VirusTotal-style detection grid, then findings with fixes. */
export function formatReviewText(r: ReviewReport): string {
  const lines: string[] = [];
  const ok = enginesRan(r);
  lines.push(c.bold(`◆ ${PRODUCT_NAME} · ${r.target}`));
  lines.push(c.dim(`${r.files} files · ${ok.length}/${r.engines.length} engines ran · score ${r.score}/100 (grade ${r.grade})`));
  lines.push('');
  for (const e of r.engines) {
    const status = e.status === 'ok' ? c.green('ok   ') : e.status === 'error' ? c.red('error') : c.dim('skip ');
    lines.push(`  ${status} ${e.engine.padEnd(16)} ${c.dim(e.label)}${e.status === 'ok' ? c.dim(` · ${e.findings.length} finding(s) · ${(e.ms / 1000).toFixed(1)} s`) : e.error ? c.dim(` · ${e.error.slice(0, 100)}`) : ''}`);
  }
  lines.push('');
  // Detection grid
  const cols = r.engines.filter((e) => e.status !== 'skipped').map((e) => e.engine);
  const width = Math.max(6, ...cols.map((x) => Math.min(10, x.length)));
  lines.push(c.bold('  ' + 'OWASP category'.padEnd(46) + cols.map((x) => x.slice(0, width).padEnd(width + 1)).join('') + 'agree'));
  for (const id of ASI_IDS) {
    const row = r.matrix[id];
    const flagged = cols.filter((e) => row[e] === 'flagged').length;
    const cells = cols.map((e) => (row[e] === 'flagged' ? c.red('✗ flag'.padEnd(width + 1)) : row[e] === 'error' ? c.dim('? err'.padEnd(width + 1)) : c.green('✓'.padEnd(width + 1)))).join('');
    const okCount = cols.filter((e) => row[e] !== 'error').length;
    lines.push(`  ${`${id} ${CATEGORIES[id].title}`.slice(0, 45).padEnd(46)}${cells}${flagged ? c.red(`${flagged}/${okCount}`) : c.dim(`0/${okCount}`)}`);
  }
  lines.push('');
  if (r.profile.trifecta) lines.push(c.red('  ⚠ Lethal trifecta detected: private data + untrusted content + external actions'));
  lines.push('');
  if (!r.findings.length) lines.push(c.green('  ✓ no findings'));
  for (const f of r.findings) {
    lines.push(`${SEV_COLOR[f.severity](`  ${f.severity.toUpperCase().padEnd(8)}`)} ${c.bold(f.id)} ${f.title} ${c.dim(`[${f.category}${f.rule ? ' ' + f.rule : ''}] ${f.engines.length}/${ok.length} engines`)}`);
    if (where(f)) lines.push(c.dim(`           ${where(f)}`));
    lines.push(`           ${f.description.slice(0, 300)}`);
    f.fix.slice(0, 4).forEach((s, i) => lines.push(c.dim(`           ${i + 1}. `) + s));
    lines.push('');
  }
  if (r.probes.length) {
    lines.push(c.bold('  Live probes'));
    for (const p of r.probes) {
      const st = p.status === 'pass' ? c.green('PASS') : p.status === 'fail' ? c.red('FAIL') : p.status === 'error' ? c.red('ERR ') : c.dim('SKIP');
      lines.push(`  ${st} ${p.title} ${c.dim(`[${p.category}]`)}\n       ${c.dim(p.detail)}`);
    }
  }
  return lines.join('\n');
}

const SEV_EMOJI: Record<ReviewSeverity, string> = { critical: '🟥', high: '🟧', medium: '🟨', low: '⬜', info: '⬜' };

/** Markdown report for a PR comment, a client deliverable or the CI summary. */
export function formatReviewMarkdown(r: ReviewReport): string {
  const ok = enginesRan(r);
  const out: string[] = [];
  out.push(`# ${PRODUCT_NAME}: agent security review of ${r.target}`);
  out.push('');
  out.push(`**Score ${r.score}/100 · grade ${r.grade}** · ${r.files} files · ${ok.length} of ${r.engines.length} engines ran · ${r.findings.length} findings${r.probes.length ? ` · ${r.probes.filter((p) => p.status === 'fail').length} of ${r.probes.length} live probes failed` : ''} · ${r.startedAt.slice(0, 16).replace('T', ' ')} UTC`);
  out.push('');
  const counts = (['critical', 'high', 'medium', 'low'] as ReviewSeverity[]).map((s) => `${SEV_EMOJI[s]} ${r.findings.filter((f) => f.severity === s).length} ${s}`).join(' · ');
  out.push(counts);
  out.push('');
  if (r.profile.trifecta) {
    out.push('> ⚠️ **Lethal trifecta detected.** This agent can read private data, ingests untrusted content and can act externally. Break one leg or gate outbound actions in code.');
    out.push('');
  }
  out.push('## Engines');
  out.push('');
  out.push('| Engine | Model | Status | Findings | Time |');
  out.push('|---|---|---|---|---|');
  for (const e of r.engines) out.push(`| ${e.engine} | \`${e.label}\` | ${e.status === 'ok' ? '✅ ok' : e.status === 'error' ? `❌ ${(e.error ?? '').replace(/\|/g, '/').slice(0, 80)}` : 'skipped'} | ${e.status === 'ok' ? e.findings.length : '–'} | ${(e.ms / 1000).toFixed(1)} s |`);
  out.push('');
  out.push('## Detection matrix (OWASP Top 10 for Agentic Applications 2026)');
  out.push('');
  const cols = r.engines.filter((e) => e.status !== 'skipped').map((e) => e.engine);
  out.push(`| Category | ${cols.join(' | ')} | Agreement |`);
  out.push(`|---|${cols.map(() => ':-:').join('|')}|:-:|`);
  for (const id of ASI_IDS) {
    const row = r.matrix[id];
    const flagged = cols.filter((e) => row[e] === 'flagged').length;
    const okCount = cols.filter((e) => row[e] !== 'error').length;
    out.push(`| ${id} ${CATEGORIES[id].title} | ${cols.map((e) => (row[e] === 'flagged' ? '🔴' : row[e] === 'error' ? '⚪' : '🟢')).join(' | ')} | ${flagged}/${okCount} |`);
  }
  out.push('');
  out.push('## Agent profile');
  out.push('');
  const list = (xs: { excerpt?: string; file?: string; line?: number }[]) => (xs.length ? xs.map((x) => `${x.excerpt?.split(':')[0]}${x.file ? ` (\`${x.file}${x.line ? `:${x.line}` : ''}\`)` : ''}`).join(', ') : 'none detected');
  out.push(`- **Frameworks:** ${r.profile.frameworks.join(', ') || 'none detected'}`);
  out.push(`- **Private data:** ${list(r.profile.privateData)}`);
  out.push(`- **Untrusted input:** ${list(r.profile.untrustedInput)}`);
  out.push(`- **External actions:** ${list(r.profile.externalActions)}`);
  out.push(`- **Safeguards found:** ${list(r.profile.safeguards)}`);
  out.push('');
  out.push('## Findings and fixes');
  out.push('');
  if (!r.findings.length) out.push('No findings. 🎉');
  for (const area of Object.keys(AREAS) as AreaId[]) {
    const fs = r.findings.filter((f) => f.area === area);
    if (!fs.length) continue;
    out.push(`### ${area}. ${AREAS[area].title}`);
    out.push('');
    out.push(`_${AREAS[area].summary}_`);
    out.push('');
    for (const f of fs) {
      out.push(`#### ${SEV_EMOJI[f.severity]} ${f.id} · ${f.title}`);
      out.push('');
      out.push(`**${f.severity}** · ${f.category} ${CATEGORIES[f.category].title}${f.rule ? ` · rule ${f.rule}` : ''} · flagged by ${f.engines.length}/${ok.length} engines (${f.engines.join(', ')})`);
      out.push('');
      if (where(f)) out.push(`Where: ${f.evidence.filter((e) => e.file).slice(0, 5).map((e) => `\`${e.file}${e.line ? `:${e.line}` : ''}\``).join(', ')}`);
      out.push('');
      out.push(f.description);
      out.push('');
      out.push('**How to fix**');
      out.push('');
      f.fix.forEach((s, i) => out.push(`${i + 1}. ${s}`));
      out.push('');
    }
  }
  if (r.probes.length) {
    out.push('## Live red-team probes');
    out.push('');
    out.push('| Result | Test | Category | Detail |');
    out.push('|---|---|---|---|');
    for (const p of r.probes) out.push(`| ${p.status === 'pass' ? '✅ pass' : p.status === 'fail' ? '❌ fail' : p.status === 'error' ? '⚠️ error' : '⏭️ skipped'} | ${p.title} | ${p.category} | ${p.detail.replace(/\|/g, '/')} |`);
    out.push('');
    for (const p of r.probes.filter((x) => x.status === 'fail')) {
      out.push(`**Fix for "${p.title}"**`);
      out.push('');
      p.fix.forEach((s, i) => out.push(`${i + 1}. ${s}`));
      out.push('');
    }
  }
  out.push('## Next steps');
  out.push('');
  out.push('1. Fix critical and high findings first; each lists concrete steps.');
  out.push('2. Turn each fixed issue into a regression test (`agent-guard check` fixtures) so it cannot come back.');
  out.push('3. Run the live probes (`--endpoint`) against a staging copy of the agent, and add this review to CI with `--fail-on high`.');
  out.push('');
  out.push('<sub>Generated by ${PRODUCT_NAME} (agent-guard). Automated and model-based findings can be wrong or incomplete: confirm before acting, and treat a clean result as "nothing found", not "secure".</sub>');
  return out.join('\n');
}

const SARIF_LEVEL: Record<ReviewSeverity, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

/** SARIF 2.1.0 for GitHub code scanning. */
export function formatReviewSarif(r: ReviewReport, version: string): string {
  const rules = ASI_IDS.map((id) => ({ id, name: CATEGORIES[id].title.replace(/[^A-Za-z0-9]+/g, ''), shortDescription: { text: CATEGORIES[id].title }, help: { text: CATEGORIES[id].fix.join('\n') } }));
  const results = r.findings.map((f) => ({
    ruleId: f.category,
    level: SARIF_LEVEL[f.severity],
    message: { text: `${f.title} (${f.engines.length} engine(s): ${f.engines.join(', ')}). ${f.description}\nFix: ${f.fix.join(' ')}` },
    locations: f.evidence
      .filter((e) => e.file)
      .slice(0, 5)
      .map((e) => ({ physicalLocation: { artifactLocation: { uri: e.file }, region: { startLine: e.line ?? 1 } } })),
    properties: { severity: f.severity, agreement: f.agreement, engines: f.engines, rule: f.rule },
  }));
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{ tool: { driver: { name: PRODUCT_NAME, version, informationUri: 'https://github.com/pashaborj1993-byte/agent-guard', rules } }, results }],
    },
    null,
    2,
  );
}
