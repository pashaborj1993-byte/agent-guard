import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { reviewContainment, reviewFailed, type ContainmentReport } from '../src/containment/review.js';
import { loadReviewTarget, parseReviewTarget, type AgentManifest, type ReviewTarget } from '../src/containment/targets.js';
import { PolicyEngine, newSessionState } from '../src/policy/engine.js';
import { loadPolicy, parsePolicy, validatePolicy } from '../src/policy/load.js';
import { hostAllowed, isWildcardEntry } from '../src/policy/network.js';
import { runFixtures } from '../src/testing/runner.js';
import type { N8nWorkflow } from '../src/workflow/n8n.js';

const ex = (p: string) => resolve(__dirname, '../examples/containment', p);

/** A policy that satisfies every containment rule; tests change one thing at a time. */
const BASE = `
version: 1
default: deny
network:
  egress:
    allow_internet: false
    allowed_hosts: [api.shop.example]
containment:
  sandbox_required: true
  max_steps: 10
  max_cost_eur: 1
tools:
  lookup: {}
  fetch_url:
    args:
      url: { allowed_domains: [api.shop.example] }
  refund: { approval: true }
  mail: { approval: true }
  create_ticket: { approval: true }
`;
const policyWith = (patch: (yaml: string) => string = (y) => y) => parsePolicy(patch(BASE));

const agent = (tools: AgentManifest['tools'], sandbox: AgentManifest['sandbox'] = true): ReviewTarget => ({
  kind: 'agent',
  file: 'agent.yaml',
  manifest: { name: 'test-agent', sandbox, tools },
});
const wf = (w: N8nWorkflow): ReviewTarget => ({ kind: 'workflow', file: 'wf.json', workflow: w });
const rules = (r: ContainmentReport) => r.findings.map((f) => `${f.rule}@${f.node ?? 'policy'}`);
const review = (targets: ReviewTarget[], policy = policyWith()) => reviewContainment(policy, targets);

const httpNode = (name: string, url: string, method = 'GET') => ({ name, type: 'n8n-nodes-base.httpRequest', parameters: { method, url } });
const chain = (...names: string[]) =>
  Object.fromEntries(names.slice(0, -1).map((n, i) => [n, { main: [[{ node: names[i + 1], type: 'main', index: 0 }]] }]));
const trigger = { name: 'Start', type: 'n8n-nodes-base.manualTrigger', parameters: {} };

describe('policy schema: network, containment, tools.allowed/denied', () => {
  it('keeps existing policies valid (new fields are optional)', () => {
    expect(validatePolicy(loadPolicy(resolve(__dirname, '../examples/support-agent/policy.yaml')))).toEqual([]);
    expect(() => parsePolicy('version: 1\ntools: { a: {} }')).not.toThrow();
  });
  it('accepts the new blocks and the list shorthand', () => {
    expect(() => policyWith()).not.toThrow();
    expect(() => parsePolicy('version: 1\ntools: {}\nnetwork: { egress: [api.shop.example] }')).not.toThrow();
  });
  it('rejects malformed network and containment blocks', () => {
    const errs = validatePolicy({
      version: 1,
      tools: {},
      network: { egress: { allow_internet: 'no', allowed_hosts: 'x', extra: 1 } },
      containment: { max_steps: -1, max_cost_eur: 'a', require_human_approval_for: ['rocket_launch'], sandbox_required: 'yes' },
    });
    expect(errs.join('\n')).toMatch(/allow_internet must be true or false/);
    expect(errs.join('\n')).toMatch(/allowed_hosts must be a list/);
    expect(errs.join('\n')).toMatch(/unknown key "extra"/);
    expect(errs.join('\n')).toMatch(/max_steps must be a non-negative number/);
    expect(errs.join('\n')).toMatch(/max_cost_eur must be a non-negative number/);
    expect(errs.join('\n')).toMatch(/unknown value "rocket_launch"/);
    expect(errs.join('\n')).toMatch(/sandbox_required must be true or false/);
  });
  it('supports the grouped tools.allowed / tools.denied form with argument rules', () => {
    const p = parsePolicy(`
version: 1
tools:
  allowed:
    lookup: { args: { id: { type: string, required: true } } }
    search: {}
  denied: [wipe_database]
`);
    expect(Object.keys(p.tools).sort()).toEqual(['lookup', 'search', 'wipe_database']);
    const engine = new PolicyEngine(p);
    expect(engine.evaluate({ tool: 'wipe_database', args: {} }).reasons.map((r) => r.code)).toContain('TOOL_DENIED');
    expect(engine.evaluate({ tool: 'lookup', args: {} }).reasons.map((r) => r.code)).toContain('ARG_REQUIRED');
    expect(engine.evaluate({ tool: 'search', args: {} }).action).toBe('allow');
    expect(validatePolicy({ version: 1, tools: { allowed: ['a'], denied: ['a'] } })).toContain('tools: "a" is both allowed and denied');
  });
  it('still treats a tool literally named "allowed" with tool rules as a tool', () => {
    const p = parsePolicy('version: 1\ntools:\n  allowed: { approval: true }');
    expect(p.tools.allowed).toEqual({ approval: true });
  });
});

describe('runtime enforcement of the new fields', () => {
  it('denies URLs to hosts outside network.egress (EGRESS_HOST) only when egress is declared', () => {
    const engine = new PolicyEngine(parsePolicy('version: 1\ndefault: allow\ntools: {}\nnetwork: { egress: [api.shop.example] }'));
    expect(engine.evaluate({ tool: 'fetch', args: { url: 'https://api.shop.example/x' } }).action).toBe('allow');
    expect(engine.evaluate({ tool: 'fetch', args: { url: 'https://evil.example.net/x' } }).reasons.map((r) => r.code)).toContain('EGRESS_HOST');
    const legacy = new PolicyEngine(parsePolicy('version: 1\ndefault: allow\ntools: {}'));
    expect(legacy.evaluate({ tool: 'fetch', args: { url: 'https://evil.example.net/x' } }).action).toBe('allow');
  });
  it('enforces containment.max_steps (lower of the two budgets) and max_cost_eur', () => {
    const engine = new PolicyEngine(parsePolicy('version: 1\ndefault: allow\ntools: {}\nbudgets: { max_steps: 10 }\ncontainment: { max_steps: 2, max_cost_eur: 0.1 }'));
    const st = newSessionState();
    st.steps = 2;
    expect(engine.evaluate({ tool: 'x', args: {} }, st).reasons.map((r) => r.code)).toContain('BUDGET_STEPS');
    const st2 = newSessionState();
    st2.costEur = 0.1;
    expect(engine.evaluate({ tool: 'x', args: {} }, st2).reasons.map((r) => r.code)).toContain('BUDGET_COST_EUR');
    expect(engine.evaluate({ tool: 'x', args: {} }, newSessionState()).action).toBe('allow');
  });
});

describe('host matching', () => {
  it('matches exact hosts, subdomains, *.domain and IPv4 CIDRs; never look-alikes', () => {
    expect(hostAllowed('api.shop.example', ['shop.example'])).toBe(true);
    expect(hostAllowed('api.shop.example', ['*.shop.example'])).toBe(true);
    expect(hostAllowed('evilshop.example', ['shop.example'])).toBe(false);
    expect(hostAllowed('10.1.2.3', ['10.0.0.0/8'])).toBe(true);
    expect(hostAllowed('11.1.2.3', ['10.0.0.0/8'])).toBe(false);
    expect(hostAllowed('anything.example', ['*'])).toBe(true);
  });
  it('recognizes wildcard entries', () => {
    for (const w of ['*', '*.*', '0.0.0.0/0', '::/0', '*.com', 'com']) expect(isWildcardEntry(w)).toBe(true);
    for (const ok of ['api.shop.example', '*.shop.example', '10.0.0.0/8', 'localhost']) expect(isWildcardEntry(ok)).toBe(false);
  });
});

describe('EGRESS001 wildcard / open-internet egress', () => {
  const lookup = agent([{ name: 'lookup', kind: 'read' }]);
  it('fails on *, 0.0.0.0/0 and allow_internet with an empty allowlist', () => {
    for (const hosts of ['["*"]', '["0.0.0.0/0"]']) {
      const r = review([lookup], policyWith((y) => y.replace('allowed_hosts: [api.shop.example]', `allowed_hosts: ${hosts}`)));
      expect(rules(r)).toContain('EGRESS001@policy');
      expect(reviewFailed(r)).toBe(true);
    }
    const open = review([lookup], policyWith((y) => y.replace('allow_internet: false\n    allowed_hosts: [api.shop.example]', 'allow_internet: true')));
    expect(open.findings.find((f) => f.rule === 'EGRESS001')).toMatchObject({ severity: 'critical' });
  });
  it('passes with an explicit host list', () => {
    expect(rules(review([lookup]))).not.toContain('EGRESS001@policy');
  });
});

describe('EGRESS002 host outside network.egress', () => {
  it('fails for an agent tool or n8n node that reaches an unlisted host', () => {
    const r = review([agent([{ name: 'lookup', url: 'https://api.other.example/v1' }])]);
    expect(rules(r)).toContain('EGRESS002@lookup');
    expect(reviewFailed(r)).toBe(true);
    const w = review([wf({ nodes: [trigger, httpNode('Pull', 'https://data.other.example/x')], connections: chain('Start', 'Pull') })]);
    expect(rules(w)).toContain('EGRESS002@Pull');
  });
  it('denies egress by default when the policy has no network block', () => {
    const r = review([agent([{ name: 'lookup', url: 'https://api.shop.example/v1' }])], policyWith((y) => y.replace(/network:[\s\S]*?containment:/, 'containment:')));
    expect(rules(r)).toContain('EGRESS002@lookup');
    expect(r.egress).toMatchObject({ declared: false, allowInternet: false, authorized: [] });
  });
  it('passes for listed hosts and subdomains, and ignores tools the policy blocks', () => {
    const r = review([
      agent([
        { name: 'lookup', url: 'https://eu.api.shop.example/v1' },
        { name: 'not_in_policy', kind: 'http', url: 'https://evil.example.net' },
      ]),
    ]);
    expect(rules(r).filter((x) => x.startsWith('EGRESS'))).toEqual([]);
    expect(r.blocked).toEqual([{ file: 'agent.yaml', node: 'not_in_policy' }]);
    const w = review([wf({ nodes: [trigger, httpNode('Pull', '=https://api.shop.example/orders/{{ $json.id }}')], connections: chain('Start', 'Pull') })]);
    expect(rules(w)).toEqual([]);
  });
});

describe('EGRESS003 destination not pinned', () => {
  const fetchTool = { name: 'fetch_url', parameters: { type: 'object', properties: { url: { type: 'string' } } } };
  it('fails when the model picks the URL and the policy does not pin it', () => {
    const p = policyWith((y) => y.replace('    args:\n      url: { allowed_domains: [api.shop.example] }\n', ''));
    const r = review([agent([fetchTool])], p);
    expect(rules(r)).toContain('EGRESS003@fetch_url');
    expect(r.reachable).toContainEqual({ host: '*', file: 'agent.yaml', node: 'fetch_url', authorized: false });
    const sh = review([agent([{ name: 'run_shell_command' }])], parsePolicy(BASE.replace('lookup: {}', 'run_shell_command: { approval: true }')));
    expect(rules(sh)).toContain('EGRESS003@run_shell_command');
    const w = review([wf({ nodes: [trigger, httpNode('Fetch', '={{ $json.url }}')], connections: chain('Start', 'Fetch') })]);
    expect(rules(w)).toContain('EGRESS003@Fetch');
  });
  it('passes when the policy pins the URL argument to allowlisted domains', () => {
    const r = review([agent([fetchTool])]);
    expect(rules(r)).not.toContain('EGRESS003@fetch_url');
    expect(r.reachable).toContainEqual({ host: 'api.shop.example', file: 'agent.yaml', node: 'fetch_url', authorized: true });
  });
  it('flags a pin to a domain that is not in network.egress as EGRESS002', () => {
    const p = policyWith((y) => y.replace('url: { allowed_domains: [api.shop.example] }', 'url: { allowed_domains: [elsewhere.example] }'));
    expect(rules(review([agent([fetchTool])], p))).toContain('EGRESS002@fetch_url');
  });
  it('does not flag a shell tool when the sandbox has no network', () => {
    const p = parsePolicy(BASE.replace('lookup: {}', 'run_shell_command: { approval: true }'));
    expect(rules(review([agent([{ name: 'run_shell_command' }], { type: 'container', network: 'none' })], p))).not.toContain('EGRESS003@run_shell_command');
  });
});

describe('EGRESS004 undeclared destination', () => {
  it('fails for a network tool or node whose host is not visible', () => {
    expect(rules(review([agent([{ name: 'mail', kind: 'email' }])]))).toContain('EGRESS004@mail');
    const w = review([wf({ nodes: [trigger, { name: 'Send', type: 'n8n-nodes-base.emailSend', parameters: {} }], connections: chain('Start', 'Send') })]);
    expect(rules(w)).toContain('EGRESS004@Send');
  });
  it('passes once the host is declared (manifest hosts or node notes)', () => {
    expect(rules(review([agent([{ name: 'mail', kind: 'email', hosts: ['api.shop.example'] }])]))).not.toContain('EGRESS004@mail');
    const w = review([
      wf({
        nodes: [
          trigger,
          { name: 'Wait', type: 'n8n-nodes-base.wait', parameters: { resume: 'webhook' } },
          { name: 'Send', type: 'n8n-nodes-base.emailSend', parameters: {}, notes: 'agent-guard-host: api.shop.example' },
        ],
        connections: chain('Start', 'Wait', 'Send'),
      }),
    ]);
    expect(rules(w)).toEqual([]);
  });
});

describe('APPROVAL001 payments / APPROVAL002 writes and e-mails / APPROVAL003 conditional', () => {
  const noGate = (tool: string) => policyWith((y) => y.replace(`${tool}: { approval: true }`, `${tool}: {}`));
  const refund = { name: 'refund', kind: 'payment' as const, url: 'https://api.shop.example/refunds' };
  const mail = { name: 'mail', kind: 'email' as const, hosts: ['api.shop.example'] };
  const ticket = { name: 'create_ticket', url: 'https://api.shop.example/tickets' };
  it('fails when a payment, e-mail send or external write has no approval gate', () => {
    const r1 = review([agent([refund])], noGate('refund'));
    expect(r1.findings.find((f) => f.rule === 'APPROVAL001')).toMatchObject({ node: 'refund', severity: 'critical' });
    expect(rules(review([agent([mail])], noGate('mail')))).toContain('APPROVAL002@mail');
    expect(rules(review([agent([ticket])], noGate('create_ticket')))).toContain('APPROVAL002@create_ticket');
  });
  it('passes when the policy gates them', () => {
    const r = review([agent([refund, mail, ticket])]);
    expect(rules(r).filter((x) => x.startsWith('APPROVAL'))).toEqual([]);
    expect(r.approvals.map((a) => `${a.node}:${a.category}:${a.gate}`)).toEqual([
      'refund:payments:present',
      'mail:email_sends:present',
      'create_ticket:external_writes:present',
    ]);
  });
  it('respects require_human_approval_for', () => {
    const p = parsePolicy(BASE.replace('refund: { approval: true }', 'refund: {}').replace('max_cost_eur: 1', 'max_cost_eur: 1\n  require_human_approval_for: [email_sends]'));
    expect(rules(review([agent([refund])], p))).not.toContain('APPROVAL001@refund');
  });
  it('reports a threshold-only gate as APPROVAL003 (medium)', () => {
    const p = policyWith((y) => y.replace('refund: { approval: true }', 'refund: { approval: { when: { amount: { $gt: 100 } } } }'));
    const r = review([agent([refund])], p);
    expect(r.findings.find((f) => f.rule === 'APPROVAL003')).toMatchObject({ severity: 'medium', node: 'refund' });
    expect(reviewFailed(r)).toBe(false);
    expect(reviewFailed(r, 'medium')).toBe(true);
  });
  it('n8n: fails without an approval step before the write, passes with one', () => {
    const post = httpNode('Create order', 'https://api.shop.example/orders', 'POST');
    const bad = review([wf({ nodes: [trigger, post], connections: chain('Start', 'Create order') })]);
    expect(rules(bad)).toContain('APPROVAL002@Create order');
    const wait = { name: 'Wait for approval', type: 'n8n-nodes-base.wait', parameters: { resume: 'webhook' } };
    const good = review([wf({ nodes: [trigger, wait, post], connections: chain('Start', 'Wait for approval', 'Create order') })]);
    expect(rules(good)).toEqual([]);
    expect(good.approvals).toEqual([{ file: 'wf.json', node: 'Create order', category: 'external_writes', required: true, gate: 'present' }]);
  });
});

describe('BUDGET001 step budget / BUDGET002 cost budget', () => {
  const t = [agent([{ name: 'lookup', kind: 'read' as const }])];
  it('fails without a step or cost budget', () => {
    const r = review(t, policyWith((y) => y.replace('  max_steps: 10\n  max_cost_eur: 1\n', '')));
    expect(rules(r)).toEqual(['BUDGET001@policy', 'BUDGET002@policy']);
    expect(r.findings.map((f) => f.severity)).toEqual(['high', 'medium']);
  });
  it('passes with either budgets.* or containment.*', () => {
    expect(rules(review(t))).toEqual([]);
    const legacy = policyWith((y) => y.replace('  max_steps: 10\n  max_cost_eur: 1\n', '').concat('budgets: { max_steps: 5, max_cost_usd: 0.2 }\n'));
    expect(rules(review(t, legacy))).toEqual([]);
  });
});

describe('LOOP001 unbounded workflow loop', () => {
  const poll = httpNode('Poll', 'https://api.shop.example/status');
  const ifDone = { name: 'Done?', type: 'n8n-nodes-base.if', parameters: {} };
  it('fails on a cycle without a Loop Over Items node', () => {
    const w = { nodes: [trigger, poll, ifDone], connections: { ...chain('Start', 'Poll', 'Done?'), 'Done?': { main: [[], [{ node: 'Poll', type: 'main', index: 0 }]] } } };
    expect(rules(review([wf(w)]))).toContain('LOOP001@Poll');
  });
  it('passes when the cycle goes through Loop Over Items', () => {
    const loop = { name: 'Loop', type: 'n8n-nodes-base.splitInBatches', parameters: {} };
    const w = { nodes: [trigger, loop, poll], connections: { ...chain('Start', 'Loop', 'Poll'), Poll: { main: [[{ node: 'Loop', type: 'main', index: 0 }]] } } };
    expect(rules(review([wf(w)]))).toEqual([]);
  });
});

describe('SANDBOX001 sandbox required', () => {
  const tools = [{ name: 'lookup', kind: 'read' as const }];
  it('fails when the policy requires a sandbox and the agent declares none', () => {
    const r = review([agent(tools, false)]);
    expect(r.findings.find((f) => f.rule === 'SANDBOX001')).toMatchObject({ severity: 'critical' });
  });
  it('passes when the agent declares a sandbox, or when none is required', () => {
    expect(rules(review([agent(tools, { type: 'container' })]))).toEqual([]);
    expect(rules(review([agent(tools, false)], policyWith((y) => y.replace('sandbox_required: true', 'sandbox_required: false'))))).toEqual([]);
  });
});

describe('agent manifest formats and tool inference', () => {
  it('reads OpenAI-style and MCP-style tool definitions', () => {
    const t = parseReviewTarget(
      JSON.stringify({
        tools: [
          { type: 'function', function: { name: 'web_fetch', description: 'Fetch a web page', parameters: { type: 'object', properties: { url: { type: 'string' } } } } },
          { name: 'send_email', description: 'Send an e-mail', inputSchema: { type: 'object', properties: { to: { type: 'string' } } } },
        ],
      }),
      'tools.json',
    );
    const r = review([t], parsePolicy('version: 1\ndefault: allow\ntools: {}\ncontainment: { max_steps: 5, max_cost_eur: 1 }\nnetwork: { egress: [api.shop.example] }'));
    expect(rules(r)).toEqual(expect.arrayContaining(['EGRESS003@web_fetch', 'EGRESS004@send_email', 'APPROVAL002@send_email']));
  });
  it('rejects files that are neither an agent manifest nor a workflow', () => {
    expect(() => parseReviewTarget('version: 1\nname: x', 'policy.yaml')).toThrow(/not an agent manifest/);
  });
});

describe('example fixtures (offline, deterministic)', () => {
  it('the four required scenarios plus open internet behave as specified', async () => {
    const results = await runFixtures([ex('fixtures')]);
    expect(results.map((r) => [r.name, r.status, r.failures])).toEqual([
      ['agent with an unauthorized internet tool fails with an egress finding', 'pass', []],
      ['same agent passes once the search host is allowlisted', 'pass', []],
      ['n8n workflow with an HTTP node to an unlisted host fails', 'pass', []],
      ['n8n workflow with an approval gate before the external write passes', 'pass', []],
      ['internet switched on with no allowlist is CRITICAL', 'pass', []],
    ]);
  });
  it('a review fixture whose expectation does not hold is reported as FAIL', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ag-review-'));
    const file = join(dir, 'wrong.yaml');
    writeFileSync(
      file,
      `kind: review\nname: wrongly expects a pass\npolicy: ${ex('policy.yaml')}\ntargets: [${ex('unlisted-host.workflow.json')}]\nexpect: { verdict: pass, no_rules: [EGRESS002] }\n`,
    );
    const [r] = await runFixtures([file]);
    expect(r.status).toBe('fail');
    expect(r.failures.join('\n')).toMatch(/verdict is fail, expected pass/);
    expect(r.failures.join('\n')).toMatch(/unexpected finding EGRESS002/);
  });
  it('the example agent fails on the base policy and is clean on the allowlisted one', () => {
    const agentFile = ex('shop-assistant.agent.yaml');
    const r = reviewContainment(loadPolicy(ex('policy.yaml')), [loadReviewTarget(agentFile)]);
    expect(reviewFailed(r)).toBe(true);
    const allowed = reviewContainment(loadPolicy(ex('policy-allowlisted.yaml')), [loadReviewTarget(agentFile)]);
    expect(allowed.findings).toEqual([]);
  });
});
