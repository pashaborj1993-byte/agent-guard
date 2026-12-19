import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { lintWorkflow } from '../src/workflow/lint.js';
import { isApproval, isWrite, loadWorkflow, type N8nWorkflow } from '../src/workflow/n8n.js';
import { simulateWorkflow } from '../src/workflow/simulate.js';

const unsafe = loadWorkflow(resolve(__dirname, '../examples/n8n-refund/unsafe.workflow.json'));
const safe = loadWorkflow(resolve(__dirname, '../examples/n8n-refund/safe.workflow.json'));
const codes = (wf: N8nWorkflow) => lintWorkflow(wf).map((f) => `${f.code}@${f.node}`);

describe('n8n lint', () => {
  it('flags the unsafe example', () => {
    const c = codes(unsafe);
    expect(c).toContain('N8N001@Get order');
    expect(c).toContain('N8N003@Issue refund');
    expect(c).toContain('N8N003@Email customer');
    expect(c).toContain('N8N004@Check refund status');
    expect(c).toContain('N8N005@Refund request');
  });
  it('passes the safe example', () => {
    expect(lintWorkflow(safe)).toEqual([]);
  });
  it('ignores n8n expressions and honours inline suppressions', () => {
    const wf: N8nWorkflow = structuredClone(unsafe);
    wf.nodes[1].parameters = { url: '={{ $credentials.token }}', token: '={{ $env.TOKEN }}' };
    expect(codes(wf).some((c) => c.startsWith('N8N001'))).toBe(false);
    wf.nodes.find((n) => n.name === 'Issue refund')!.notes = 'agent-guard-ignore N8N003 (refunds under 20 EUR are auto-approved upstream)';
    expect(codes(wf)).not.toContain('N8N003@Issue refund');
  });
  it('classifies reads, writes and approvals', () => {
    expect(isWrite({ name: 'a', type: 'n8n-nodes-base.httpRequest', parameters: { method: 'GET' } })).toBe(false);
    expect(isWrite({ name: 'a', type: 'n8n-nodes-base.httpRequest', parameters: { method: 'DELETE' } })).toBe(true);
    expect(isWrite({ name: 'a', type: 'n8n-nodes-base.postgres', parameters: { operation: 'select' } })).toBe(false);
    expect(isWrite({ name: 'a', type: 'n8n-nodes-base.gmail', parameters: {} })).toBe(true);
    expect(isApproval({ name: 'x', type: 'n8n-nodes-base.slack', parameters: { operation: 'sendAndWait' } })).toBe(true);
    expect(isApproval({ name: 'x', type: 'n8n-nodes-base.wait', parameters: { resume: 'timeInterval' } })).toBe(false);
  });
});

describe('n8n simulation', () => {
  it('follows branches and error outputs', () => {
    const rejected = simulateWorkflow(safe, { 'Approved?': { branch: 1 } });
    expect(rejected.executed).toContain('Respond rejected');
    expect(rejected.writes).toEqual([]);
    const failed = simulateWorkflow(safe, { 'Approved?': { branch: 0 }, 'Issue refund': { error: '500' } });
    expect(failed.executed.at(-1)).toBe('Respond error');
    expect(failed.unmockedWrites).toEqual([]);
  });
  it('stops on unhandled errors and on runaway loops', () => {
    expect(simulateWorkflow(unsafe, { 'Get order': { error: 'timeout' } })).toMatchObject({ status: 'error', failedNode: 'Get order' });
    const loop = simulateWorkflow(unsafe, { 'Refund done?': { branch: 1 }, 'Issue refund': {} }, { maxSteps: 50 });
    expect(loop.status).toBe('loop_limit');
    expect(loop.writesBeforeApproval).toContain('Issue refund');
  });
  it('rejects mocks for nodes that do not exist', () => {
    expect(() => simulateWorkflow(safe, { Nope: {} })).toThrow(/unknown node/);
  });
});
