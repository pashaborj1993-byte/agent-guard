import { isApproval, isTrigger, isWrite, nodeByName, outgoing, type N8nWorkflow } from './n8n.js';

export interface NodeMock {
  /** Data the node "returns" (recorded for assertions). */
  output?: unknown;
  /** Make the node fail with this message. */
  error?: string;
  /** Which output to follow (IF: 0 = true, 1 = false; Switch: case index). */
  branch?: number;
}

export interface SimulationResult {
  status: 'success' | 'error' | 'loop_limit';
  executed: string[];
  writes: string[];
  approvals: string[];
  /** Write nodes that ran with no mock (would have hit a real system). */
  unmockedWrites: string[];
  /** Writes that ran before any approval node on the same run. */
  writesBeforeApproval: string[];
  failedNode?: string;
  error?: string;
  outputs: Record<string, unknown>;
}

/**
 * Deterministic dry-run of an n8n workflow. No node is executed for real: every node
 * either returns its mock or passes its input through, and IF/Switch nodes follow the
 * branch given in the mock (default 0). Good for testing routing: happy path,
 * error path and approval-rejected path.
 */
export function simulateWorkflow(wf: N8nWorkflow, mocks: Record<string, NodeMock> = {}, opts: { start?: string; maxSteps?: number } = {}): SimulationResult {
  const byName = nodeByName(wf);
  const unknownMocks = Object.keys(mocks).filter((m) => !byName.has(m));
  if (unknownMocks.length) throw new Error(`mocks reference unknown node(s): ${unknownMocks.join(', ')}`);

  const start = opts.start ?? wf.nodes.find((n) => isTrigger(n) && !/errorTrigger/.test(n.type))?.name;
  if (!start || !byName.has(start)) throw new Error('workflow has no trigger to start from (pass start)');

  const res: SimulationResult = { status: 'success', executed: [], writes: [], approvals: [], unmockedWrites: [], writesBeforeApproval: [], outputs: {} };
  const maxSteps = opts.maxSteps ?? 500;
  const queue = [start];
  let steps = 0;
  while (queue.length) {
    if (++steps > maxSteps) {
      res.status = 'loop_limit';
      break;
    }
    const name = queue.shift()!;
    const node = byName.get(name)!;
    if (node.disabled) {
      for (const c of outgoing(wf, name)[0] ?? []) queue.push(c.node);
      continue;
    }
    res.executed.push(name);
    const mock = mocks[name] ?? {};
    if (isApproval(node)) res.approvals.push(name);
    if (isWrite(node)) {
      res.writes.push(name);
      if (!mocks[name]) res.unmockedWrites.push(name);
      if (res.approvals.length === 0) res.writesBeforeApproval.push(name);
    }
    const outs = outgoing(wf, name);
    let branch = mock.branch ?? 0;
    if (mock.error !== undefined) {
      if (node.onError === 'continueErrorOutput') branch = Math.max(outs.length - 1, 1);
      else if (node.onError === 'continueRegularOutput' || node.continueOnFail) branch = 0;
      else {
        res.status = 'error';
        res.failedNode = name;
        res.error = mock.error;
        break;
      }
      res.outputs[name] = { error: mock.error };
    } else if (mock.output !== undefined) res.outputs[name] = mock.output;
    for (const c of outs[branch] ?? []) queue.push(c.node);
  }
  return res;
}
