#!/usr/bin/env node
// Runs the full agent-guard demo: fixtures, workflow lint, a prompt-change regression and audit verification.
import { spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const cli = join(import.meta.dirname, '..', 'dist', 'cli.js');
const audit = join(mkdtempSync(join(tmpdir(), 'agent-guard-')), 'audit.jsonl');
const steps = [
  ['1. Run agent + workflow fixtures against the policy', ['check', 'examples/support-agent/policy.yaml', 'examples', '--audit', audit], {}],
  ['2. Lint the unsafe n8n workflow', ['lint-workflow', 'examples/n8n-refund/unsafe.workflow.json'], {}],
  ['3. Ship a "prompt change" (v2) and re-run the regression fixtures', ['check', 'examples/support-agent/policy.yaml', 'examples/support-agent/fixtures'], { DEMO_PROMPT_VERSION: 'v2' }],
  ['4. Verify the tamper-evident audit log from step 1', ['verify-audit', audit], {}],
  ['5. Containment & egress review: an agent tool reaches a host outside the allowlist', ['review', 'examples/containment/policy.yaml', 'examples/containment/shop-assistant.agent.yaml', 'examples/containment/unlisted-host.workflow.json'], {}],
];
for (const [title, args, env] of steps) {
  console.log(`\n\x1b[1m\x1b[36m━━ ${title}\x1b[0m\n\x1b[2m$ agent-guard ${args.join(' ').replace(audit, 'audit.jsonl')}\x1b[0m\n`);
  const r = spawnSync(process.execPath, [cli, ...args], { stdio: 'inherit', env: { ...process.env, ...env } });
  console.log(`\x1b[2m(exit code ${r.status})\x1b[0m`);
}
