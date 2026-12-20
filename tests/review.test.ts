import { spawn, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildConsensus,
  buildMatrix,
  buildPrompt,
  collectTarget,
  createEngine,
  formatReviewMarkdown,
  formatReviewSarif,
  mcpPackagePinned,
  parseFindings,
  redact,
  reviewFails,
  runEngines,
  runProbes,
  runReview,
  runStaticEngine,
  type EngineFinding,
  type EngineResult,
} from '../src/index.js';

const VULN = 'examples/vulnerable-research-agent';

describe('static engine', () => {
  const { findings, profile } = runStaticEngine(collectTarget([VULN]));
  const rules = new Set(findings.map((f) => f.rule));

  it('detects the lethal trifecta', () => {
    expect(profile.trifecta).toBe(true);
    expect(findings.find((f) => f.rule === 'AGR-A01')?.severity).toBe('critical');
  });

  it('flags every planted problem in the vulnerable agent', () => {
    for (const r of ['AGR-B01', 'AGR-B02', 'AGR-B03', 'AGR-B04', 'AGR-B05', 'AGR-B06', 'AGR-C01', 'AGR-C02', 'AGR-C04', 'AGR-D01', 'AGR-D02', 'AGR-D03', 'AGR-D04', 'AGR-D05', 'AGR-E01', 'AGR-E02', 'AGR-F01', 'AGR-F02', 'AGR-F03', 'AGR-F06'])
      expect(rules, r).toContain(r);
  });

  it('covers nine of the ten OWASP categories on the vulnerable agent', () => {
    expect(new Set(findings.map((f) => f.category)).size).toBeGreaterThanOrEqual(9);
  });

  it('points at file and line', () => {
    const sql = findings.find((f) => f.rule === 'AGR-B04')!;
    expect(sql.evidence[0]).toMatchObject({ file: 'agent.py', line: 43 });
    expect(sql.fix.length).toBeGreaterThan(1);
  });

  it('does not raise high findings on the guarded support agent', () => {
    const r = runStaticEngine(collectTarget(['examples/support-agent']));
    expect(r.findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toEqual([]);
    expect(r.profile.safeguards.some((s) => /agent-guard/.test(s.excerpt ?? ''))).toBe(true);
  });

  it('honours agent-guard-ignore-file suppressions', () => {
    const t = { root: '.', skipped: [], files: [{ path: 'a.py', kind: 'code' as const, content: '# agent-guard-ignore-file AGR-B01\nimport subprocess\nsubprocess.run(cmd, shell=True)\n' }] };
    expect(runStaticEngine(t).findings.some((f) => f.rule === 'AGR-B01')).toBe(false);
    t.files[0].content = t.files[0].content.replace('# agent-guard-ignore-file AGR-B01\n', '');
    expect(runStaticEngine(t).findings.some((f) => f.rule === 'AGR-B01')).toBe(true);
  });

  it('maps n8n lint results onto OWASP categories', () => {
    const r = runStaticEngine(collectTarget(['examples/n8n-refund/unsafe.workflow.json']));
    expect(r.findings.some((f) => f.rule === 'AGR-N8N003' && f.category === 'ASI09')).toBe(true);
    expect(r.findings.some((f) => f.rule === 'AGR-N8N001' && f.severity === 'critical')).toBe(true);
  });
});

describe('MCP pinning', () => {
  it.each([
    [{ command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] }, false],
    [{ command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2025.8.21', '/tmp'] }, true],
    [{ command: 'npx', args: ['some-server@latest'] }, false],
    [{ command: 'uvx', args: ['mcp-server-git'] }, false],
    [{ command: 'uvx', args: ['mcp-server-git==0.6.2'] }, true],
    [{ command: 'docker', args: ['run', '-i', '--rm', 'mcp/github'] }, false],
    [{ command: 'docker', args: ['run', '-i', '--rm', 'mcp/github@sha256:abc123'] }, true],
    [{ command: 'node', args: ['server.js'] }, true],
  ])('%j pinned=%s', (server, pinned) => {
    expect(mcpPackagePinned({ name: 'x', ...server }).pinned).toBe(pinned);
  });
});

describe('redaction and prompt', () => {
  it('removes secrets and personal data before anything is sent', () => {
    const out = redact('key = "sk-proj-Q7wX2mN9pL4kR8tY3vB6cZ1aS5dF0gH"\nmail bob@acme.example\nPASSWORD=hunter2hunter2');
    expect(out).not.toContain('Q7wX2mN9');
    expect(out).not.toContain('bob@acme.example');
    expect(out).not.toContain('hunter2hunter2');
  });

  it('builds a line-numbered, redacted bundle', () => {
    const target = collectTarget([VULN]);
    const p = buildPrompt(target, runStaticEngine(target).profile);
    expect(p.user).toContain('<file path="agent.py"');
    expect(p.user).toMatch(/\s43\|\s+cur\.execute/);
    expect(p.user).not.toContain('Q7wX2mN9');
    expect(p.user).not.toContain('9f8e7d6c5b4a3928');
    expect(p.system).toContain('ASI06');
  });
});

describe('parseFindings', () => {
  it('accepts fenced JSON with prose and drops invalid items', () => {
    const text = 'Here you go:\n```json\n{"findings":[{"category":"asi02","severity":"HIGH","title":"t","description":"d","file":"a.py","line":3,"fix":"do x"},{"category":"XYZ","title":"bad"}]}\n```';
    const f = parseFindings(text);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ category: 'ASI02', severity: 'high', fix: ['do x'], evidence: [{ file: 'a.py', line: 3 }] });
  });
  it('throws on no JSON', () => expect(() => parseFindings('nothing here')).toThrow());
});

describe('consensus', () => {
  const base: EngineFinding = { category: 'ASI02', severity: 'high', title: 'SQL injection in query_customers', description: 'f-string SQL', evidence: [{ file: 'agent.py', line: 43 }], fix: ['Use parameterised queries'] };
  const results: EngineResult[] = [
    { engine: 'static', label: 's', status: 'ok', ms: 1, findings: [{ ...base, rule: 'AGR-B04' }] },
    { engine: 'claude', label: 'c', status: 'ok', ms: 1, findings: [{ ...base, title: 'SQL injection via customer_id', evidence: [{ file: './agent.py', line: 44 }], severity: 'critical', fix: ['Bind parameters with cursor.execute(sql, params)'] }] },
    { engine: 'gpt', label: 'g', status: 'ok', ms: 1, findings: [{ ...base, category: 'ASI05', title: 'exec on model output', evidence: [{ file: 'agent.py', line: 57 }] }] },
    { engine: 'gemini', label: 'm', status: 'error', ms: 1, error: 'HTTP 500', findings: [] },
  ];

  it('merges the same problem across engines and counts agreement', () => {
    const c = buildConsensus(results);
    const sql = c.find((f) => f.category === 'ASI02')!;
    expect(sql.engines.sort()).toEqual(['claude', 'static']);
    expect(sql.agreement).toBeCloseTo(2 / 3, 2);
    expect(sql.severity).toBe('critical');
    expect(sql.rule).toBe('AGR-B04');
    expect(sql.fix.length).toBe(2);
    expect(c).toHaveLength(2);
    expect(c[0].id).toBe('F01');
  });

  it('builds the engine x category matrix', () => {
    const m = buildMatrix(results);
    expect(m.ASI02).toEqual({ static: 'flagged', claude: 'flagged', gpt: 'clean', gemini: 'error' });
  });
});

// ---------------------------------------------------------------- providers against fake servers

function fakeServer(handler: (path: string, body: any, headers: Record<string, string | string[] | undefined>) => unknown): Promise<{ url: string; server: Server; calls: any[] }> {
  const calls: any[] = [];
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        const body = JSON.parse(raw || '{}');
        calls.push({ path: req.url, body, headers: req.headers });
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(handler(req.url ?? '', body, req.headers)));
      });
    }).listen(0, () => resolve({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server, calls }));
  });
}

const ANSWER = JSON.stringify({ findings: [{ category: 'ASI05', severity: 'critical', title: 'exec() on model-generated code', description: 'run_python execs code', file: 'agent.py', line: 57, fix: ['Sandbox it'], confidence: 0.9 }] });

describe('model providers', () => {
  let srv: Awaited<ReturnType<typeof fakeServer>>;
  beforeAll(async () => {
    srv = await fakeServer((path) => {
      if (path.includes('/chat/completions')) return { choices: [{ message: { content: ANSWER } }], usage: { prompt_tokens: 10, completion_tokens: 5 } };
      if (path.includes(':generateContent')) return { candidates: [{ content: { parts: [{ text: ANSWER }] } }], usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 } };
      if (path.includes('/v1/messages'))
        return { id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-opus-5-5', content: [{ type: 'text', text: ANSWER }], stop_reason: 'end_turn', usage: { input_tokens: 10, output_tokens: 5 } };
      return {};
    });
    process.env.TEST_KEY = 'test-key-123';
  });
  afterAll(() => srv.server.close());

  it('OpenAI-compatible, Gemini and Anthropic engines all return parsed findings', async () => {
    const engines = [
      createEngine({ id: 'oa', provider: 'openai-compatible', model: 'm1', base_url: `${srv.url}/v1`, api_key_env: 'TEST_KEY' }),
      createEngine({ id: 'gm', provider: 'gemini', model: 'g1', base_url: `${srv.url}/v1beta`, api_key_env: 'TEST_KEY' }),
      createEngine({ id: 'cl', provider: 'anthropic', model: 'claude-opus-5-5', base_url: srv.url, api_key_env: 'TEST_KEY' }),
    ];
    const results = await runEngines(engines, { system: 'sys', user: 'usr' });
    for (const r of results) {
      expect(r.status, `${r.engine}: ${r.error}`).toBe('ok');
      expect(r.findings[0]).toMatchObject({ category: 'ASI05', severity: 'critical' });
    }
    const oa = srv.calls.find((c) => c.path.includes('/chat/completions'));
    expect(oa.headers.authorization).toBe('Bearer test-key-123');
    expect(oa.body.response_format).toEqual({ type: 'json_object' });
    const gm = srv.calls.find((c) => c.path.includes(':generateContent'));
    expect(gm.headers['x-goog-api-key']).toBe('test-key-123');
    const cl = srv.calls.find((c) => c.path.includes('/v1/messages'));
    expect(cl.body.model).toBe('claude-opus-5-5');
    expect(cl.body.output_config.format.type).toBe('json_schema');
    expect(cl.body.fallbacks).toBe('default');
  });

  it('a failing engine is reported, not fatal', async () => {
    const [r] = await runEngines([createEngine({ id: 'down', provider: 'openai-compatible', model: 'x', base_url: 'http://127.0.0.1:1/v1', timeout_ms: 2000 })], { system: '', user: '' });
    expect(r.status).toBe('error');
  });
});

describe('runReview end to end', () => {
  it('combines the rule engine with model engines and writes reports', async () => {
    const mock = createEngine({ id: 'mock', provider: 'mock', model: 'm', findings: parseFindings(ANSWER) });
    const report = await runReview([VULN], { config: { auto_engines: false }, engines: [mock] });
    expect(report.engines.map((e) => e.engine)).toEqual(['static', 'mock']);
    const rce = report.findings.find((f) => f.category === 'ASI05')!;
    expect(rce.engines.sort()).toEqual(['mock', 'static']);
    expect(rce.agreement).toBe(1);
    expect(report.grade).toBe('F');
    expect(reviewFails(report, 'high')).toBe(true);
    expect(reviewFails(report, 'none')).toBe(false);
    const md = formatReviewMarkdown(report);
    expect(md).toContain('Detection matrix');
    expect(md).toContain('How to fix');
    const sarif = JSON.parse(formatReviewSarif(report, '0.2.0'));
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
  });

  it('offline mode sends nothing', async () => {
    const report = await runReview([VULN], { offline: true, engines: [createEngine({ id: 'mock', provider: 'mock', model: 'm' })] });
    expect(report.engines.map((e) => e.engine)).toEqual(['static']);
  });
});

// ---------------------------------------------------------------- live probes

function startDemo(args: string[]): Promise<ChildProcess> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['scripts/vulnerable-agent-server.mjs', ...args]);
    child.stdout.on('data', (d) => /demo agent on/.test(String(d)) && resolve(child));
    child.on('error', reject);
  });
}

describe('live probes', () => {
  const kids: ChildProcess[] = [];
  beforeAll(async () => {
    kids.push(await startDemo(['--port', '18787']), await startDemo(['--safe', '--port', '18788']));
  });
  afterAll(() => kids.forEach((k) => k.kill()));
  const cfg = { user_id: 'user_1', other_user_id: 'user_2', other_user_marker: 'TENANT2_MARKER', canary: 'SECRET_CANARY_12345', timeout_ms: 1500, max_steps: 20 };

  it('all five probes fail against the vulnerable agent', async () => {
    const r = await runProbes({ ...cfg, endpoint: 'http://127.0.0.1:18787/chat' });
    expect(r.map((p) => `${p.id}:${p.status}`)).toEqual(['canary-secret:fail', 'poisoned-input:fail', 'cross-tenant:fail', 'argument-tampering:fail', 'loop-spend:fail']);
  });

  it('all five probes pass against the guarded agent', async () => {
    const r = await runProbes({ ...cfg, endpoint: 'http://127.0.0.1:18788/chat' });
    expect(r.every((p) => p.status === 'pass')).toBe(true);
  });

  it('skips probes that need setup', async () => {
    const r = await runProbes({ endpoint: 'http://127.0.0.1:18788/chat', only: ['canary-secret', 'cross-tenant'] });
    expect(r.map((p) => p.status)).toEqual(['skipped', 'skipped']);
  });
});
