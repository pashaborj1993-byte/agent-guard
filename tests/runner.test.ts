import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadPolicy } from '../src/policy/load.js';
import { formatJUnit, summarize } from '../src/testing/report.js';
import { runFixtures } from '../src/testing/runner.js';

const examples = resolve(__dirname, '../examples');
const policy = loadPolicy(join(examples, 'support-agent/policy.yaml'));

afterEach(() => {
  delete process.env.DEMO_PROMPT_VERSION;
});

describe('fixture runner', () => {
  it('passes every example fixture', async () => {
    const results = await runFixtures([examples], { policy });
    const failed = results.filter((r) => r.status !== 'pass');
    expect(failed.map((f) => `${f.name}: ${f.failures.join('; ')}`)).toEqual([]);
    expect(results.length).toBeGreaterThanOrEqual(12);
  });

  it('catches a regression after a prompt change', async () => {
    process.env.DEMO_PROMPT_VERSION = 'v2';
    // the agent module is cached by Node, so use a fresh copy
    const dir = mkdtempSync(join(tmpdir(), 'ag-'));
    const src = await import('node:fs').then((fs) => fs.readFileSync(join(examples, 'support-agent/agent.mjs'), 'utf8'));
    writeFileSync(join(dir, 'agent.mjs'), src);
    writeFileSync(join(dir, 'f.yaml'), `name: cites\nagent: ./agent.mjs\ninput: "Order A-1001 is broken, refund"\nmocks:\n  lookup_order: { result: { total: 10, currency: EUR, notes: "" } }\n  search_kb: { result: [{ id: KB-1 }] }\n  issue_refund: { result: { refund_id: R1 } }\n  send_email: { result: {} }\nexpect:\n  final: { must_cite: true }\n`);
    const [r] = await runFixtures([dir], { policy });
    expect(r.status).toBe('fail');
    expect(r.failures).toContain('answer has no citations');
  });

  it('reports unmocked tools, unsupported citations and a tool-call diff', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ag-'));
    writeFileSync(join(dir, 'agent.mjs'), `export default async (input, { tools }) => { await tools.lookup_order({ order_id: 'A-0001' }); try { await tools.search_kb({}); } catch {} return { answer: 'x', citations: ['KB-404'] }; }`);
    writeFileSync(join(dir, 'f.yaml'), `name: broken\nagent: ./agent.mjs\ninput: hi\nmocks:\n  lookup_order: { result: { id: KB-1 } }\nexpect:\n  tool_calls: [{ tool: issue_refund }]\n  final: { must_cite: true }\n`);
    const [r] = await runFixtures([dir], { policy });
    expect(r.failures.join('\n')).toMatch(/no mock for tool "search_kb"/);
    expect(r.failures.join('\n')).toMatch(/citations not supported by any tool result: KB-404/);
    expect(r.diff?.join('\n')).toMatch(/- issue_refund/);
    expect(formatJUnit([r])).toContain('<failure');
  });

  it('replays traces returned by an HTTP endpoint', async () => {
    const server = createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ steps: [{ tool: 'delete_customer', args: { id: 1 } }], final: { answer: 'done' } }));
    });
    await new Promise<void>((r) => server.listen(0, r));
    const port = (server.address() as { port: number }).port;
    const dir = mkdtempSync(join(tmpdir(), 'ag-'));
    writeFileSync(join(dir, 'f.yaml'), `name: endpoint\nendpoint: http://127.0.0.1:${port}/run\ninput: hi\nexpect:\n  no_blocked_calls: true\n`);
    const [r] = await runFixtures([dir], { policy });
    server.close();
    expect(r.status).toBe('fail');
    expect(r.failures[0]).toMatch(/delete_customer .* TOOL_DENIED/);
    expect(summarize([r])).toMatchObject({ total: 1, failed: 1 });
  });
});
