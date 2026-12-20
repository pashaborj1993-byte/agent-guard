import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { collectTarget, formatReviewHtml, runReview, runStaticEngine } from '../src/index.js';

/** Realistic agents in the frameworks people use. Each lists rules that must fire and rules that must not. */
const CASES: Array<{ dir: string; must: string[]; mustNot: string[]; maxSeverity?: 'low' | 'medium' }> = [
  {
    dir: 'langgraph-guarded',
    must: [],
    mustNot: ['AGR-B03', 'AGR-B04', 'AGR-B05', 'AGR-B06', 'AGR-C04', 'AGR-E01', 'AGR-F01', 'AGR-F02', 'AGR-F03', 'AGR-F04', 'AGR-F05'],
    maxSeverity: 'low',
  },
  { dir: 'crewai-unbounded', must: ['AGR-B01', 'AGR-F01', 'AGR-F02', 'AGR-F03'], mustNot: ['AGR-B04', 'AGR-C01'] },
  { dir: 'openai-agents-sdk', must: ['AGR-B02', 'AGR-B04', 'AGR-B06', 'AGR-C04', 'AGR-F01'], mustNot: ['AGR-B01', 'AGR-C01'] },
  { dir: 'mcp-server-ts', must: ['AGR-B01', 'AGR-B03', 'AGR-B05'], mustNot: ['AGR-B04', 'AGR-D01'] },
  { dir: 'n8n-ai-inbox', must: ['AGR-A02', 'AGR-N8N003'], mustNot: ['AGR-N8N002'] },
  { dir: 'claude-desktop', must: ['AGR-D01'], mustNot: ['AGR-D02', 'AGR-D03', 'AGR-C01'] },
];

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;

describe.each(CASES)('$dir', ({ dir, must, mustNot, maxSeverity }) => {
  const { findings } = runStaticEngine(collectTarget([`tests/fixtures/agents/${dir}`]));
  const rules = new Set(findings.map((f) => f.rule));
  it('raises the expected findings', () => {
    for (const r of must) expect(rules, `${r} missing; got ${[...rules].join(', ')}`).toContain(r);
  });
  it('raises no false positives', () => {
    for (const r of mustNot) expect(rules, `${r} should not fire`).not.toContain(r);
    if (maxSeverity) for (const f of findings) expect(RANK[f.severity], `${f.rule} ${f.title}`).toBeLessThanOrEqual(RANK[maxSeverity]);
  });
});

describe('specific detections', () => {
  it('only the unpinned docker MCP server is flagged in the Claude Desktop config', () => {
    const { findings } = runStaticEngine(collectTarget(['tests/fixtures/agents/claude-desktop']));
    expect(findings.filter((f) => f.rule === 'AGR-D01').map((f) => f.title)).toEqual([expect.stringContaining('"github"')]);
  });

  it('the guarded LangGraph agent is recognised as gated', () => {
    const { profile, findings } = runStaticEngine(collectTarget(['tests/fixtures/agents/langgraph-guarded']));
    expect(profile.safeguards.map((s) => s.excerpt)).toEqual(expect.arrayContaining([expect.stringContaining('Human approval step')]));
    expect(findings.find((f) => f.rule === 'AGR-A01')?.severity).toBe('low');
  });
});

describe('branded HTML report', () => {
  it('is self-contained, escapes content and carries the brand', async () => {
    const report = await runReview(['examples/vulnerable-research-agent'], { offline: true });
    const html = formatReviewHtml(report, { preparedFor: 'Acme <SAS>' });
    expect(html).toContain('Agentward Scan');
    expect(html).toContain('Prepared for Acme &lt;SAS&gt;');
    expect(html).not.toMatch(/<(script|link|img)\b/i);
    expect(html).not.toMatch(/src="http|href="http/);
    expect(html.match(/class="finding /g)?.length).toBe(report.findings.length);
  });

  it('the brand files exist', () => {
    for (const f of ['agentward-logo.svg', 'agentward-logo-dark.svg', 'agentward-mark.svg', 'agentward-icon.svg']) expect(readFileSync(`docs/brand/${f}`, 'utf8')).toContain('<svg');
  });
});
