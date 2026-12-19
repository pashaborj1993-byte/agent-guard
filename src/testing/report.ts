import { relative } from 'node:path';
import type { FixtureResult } from './runner.js';

const useColor = () => !!process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: number) => (s: string) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : s);
export const c = { red: paint(31), green: paint(32), yellow: paint(33), dim: paint(2), bold: paint(1) };

export function summarize(results: FixtureResult[]) {
  return {
    total: results.length,
    passed: results.filter((r) => r.status === 'pass').length,
    failed: results.filter((r) => r.status === 'fail').length,
    skipped: results.filter((r) => r.status === 'skip').length,
  };
}

export function formatText(results: FixtureResult[], cwd = process.cwd()): string {
  const lines: string[] = [];
  let lastFile = '';
  for (const r of results) {
    const file = relative(cwd, r.file);
    if (file !== lastFile) {
      lines.push(c.dim(file));
      lastFile = file;
    }
    const mark = r.status === 'pass' ? c.green('✓ PASS') : r.status === 'skip' ? c.yellow('○ SKIP') : c.red('✗ FAIL');
    lines.push(`  ${mark} ${r.name} ${c.dim(`[${r.kind}, ${r.durationMs}ms]`)}`);
    if (r.status === 'fail') {
      for (const f of r.failures) lines.push(c.red(`      • ${f}`));
      for (const d of r.diff ?? []) lines.push(`        ${d.startsWith('  +') ? c.yellow(d) : d.startsWith('  -') ? c.red(d) : d}`);
    }
  }
  const s = summarize(results);
  lines.push('');
  lines.push(
    `${c.bold('agent-guard')}: ${s.total} fixture(s), ${c.green(`${s.passed} passed`)}, ${s.failed ? c.red(`${s.failed} failed`) : '0 failed'}${s.skipped ? `, ${s.skipped} skipped` : ''}`,
  );
  return lines.join('\n');
}

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/** JUnit XML so CI systems (GitHub Actions, GitLab, Jenkins) can show per-fixture results. */
export function formatJUnit(results: FixtureResult[]): string {
  const s = summarize(results);
  const cases = results.map((r) => {
    const open = `    <testcase classname="${esc(r.kind)}.${esc(r.file.split('/').slice(-2).join('/'))}" name="${esc(r.name)}" time="${(r.durationMs / 1000).toFixed(3)}"`;
    if (r.status === 'skip') return `${open}><skipped/></testcase>`;
    if (r.status === 'pass') return `${open}/>`;
    return `${open}>\n      <failure message="${esc(r.failures[0] ?? 'failed')}">${esc([...r.failures, ...(r.diff ?? [])].join('\n'))}</failure>\n    </testcase>`;
  });
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites tests="${s.total}" failures="${s.failed}" skipped="${s.skipped}">\n  <testsuite name="agent-guard" tests="${s.total}" failures="${s.failed}" skipped="${s.skipped}">\n${cases.join('\n')}\n  </testsuite>\n</testsuites>\n`;
}

export function formatJson(results: FixtureResult[]): string {
  return JSON.stringify({ summary: summarize(results), results }, null, 2);
}
