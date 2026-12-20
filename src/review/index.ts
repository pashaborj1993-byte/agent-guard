import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { collectTarget } from './collect.js';
import { buildConsensus, buildMatrix, score } from './consensus.js';
import { buildPrompt, createEngine, enginesFromEnv, runEngines, type Engine, type EngineConfig } from './engines.js';
import { runProbes, type ProbeConfig } from './probes.js';
import { runStaticEngine } from './static.js';
import { SEVERITY_RANK, type EngineResult, type ReviewReport, type ReviewSeverity } from './types.js';

export * from './types.js';
export * from './catalog.js';
export { collectTarget } from './collect.js';
export { runStaticEngine, buildProfile, mcpPackagePinned } from './static.js';
export { buildPrompt, buildBundle, createEngine, enginesFromEnv, parseFindings, redact, runEngines, FINDINGS_SCHEMA, type Engine, type EngineConfig } from './engines.js';
export { buildConsensus, buildMatrix, sameProblem, score } from './consensus.js';
export { runProbes, callAgent, PROBES, type ProbeConfig } from './probes.js';
export { formatReviewMarkdown, formatReviewSarif, formatReviewText } from './report.js';
export { formatReviewHtml, type HtmlOptions } from './html.js';
export { PRODUCT_NAME, BRAND, markSvg } from './brand.js';

export const REVIEW_VERSION = '0.2.0';

export interface ReviewConfig {
  engines?: EngineConfig[];
  /** Include engines detected from env vars in addition to `engines` (default true when `engines` is empty). */
  auto_engines?: boolean;
  max_chars?: number;
  probes?: ProbeConfig;
}

export function loadReviewConfig(path: string): ReviewConfig {
  const cfg = parse(readFileSync(path, 'utf8')) ?? {};
  if (cfg.engines && !Array.isArray(cfg.engines)) throw new Error(`${path}: engines must be a list`);
  for (const [i, e] of (cfg.engines ?? []).entries()) {
    if (!e.provider || !e.model) throw new Error(`${path}: engines[${i}] needs provider and model`);
    if ('api_key' in e) throw new Error(`${path}: engines[${i}] has api_key; use api_key_env with the name of an environment variable instead`);
    e.id ??= `${e.provider}:${e.model}`;
  }
  return cfg as ReviewConfig;
}

export interface ReviewOptions {
  config?: ReviewConfig;
  /** Pre-built engines (tests, custom providers). Added to the configured ones. */
  engines?: Engine[];
  /** Only run the deterministic engine; send nothing to any model. */
  offline?: boolean;
  /** Restrict engines by id. */
  only?: string[];
  probes?: ProbeConfig;
  onProgress?: (msg: string) => void;
}

/** Review an agent or workflow: deterministic rules + every configured model + optional live probes. */
export async function runReview(paths: string[], opts: ReviewOptions = {}): Promise<ReviewReport> {
  const startedAt = new Date().toISOString();
  const log = opts.onProgress ?? (() => {});
  const target = collectTarget(paths);
  if (!target.files.length) throw new Error(`no reviewable files found in ${paths.join(', ')}`);
  log(`collected ${target.files.length} file(s)`);

  const t0 = Date.now();
  const { findings: staticFindings, profile } = runStaticEngine(target);
  const results: EngineResult[] = [{ engine: 'static', label: 'agent-guard/rules', status: 'ok', findings: staticFindings, ms: Date.now() - t0 }];

  if (!opts.offline) {
    const cfg = opts.config ?? {};
    const configs = [...(cfg.engines ?? [])];
    if (cfg.auto_engines ?? !configs.length) for (const e of enginesFromEnv()) if (!configs.some((x) => x.id === e.id)) configs.push(e);
    let engines = [...configs.map(createEngine), ...(opts.engines ?? [])];
    if (opts.only?.length) engines = engines.filter((e) => opts.only!.includes(e.id));
    if (engines.length) {
      const prompt = buildPrompt(target, profile, { maxChars: cfg.max_chars });
      log(`asking ${engines.length} model engine(s): ${engines.map((e) => e.id).join(', ')} (${prompt.included.length} files, ${Math.round(prompt.user.length / 4 / 1000)}k tokens est.)`);
      results.push(...(await runEngines(engines, prompt)));
    } else log('no model engines configured (set ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, LLM_GATEWAY_URL or OLLAMA_MODEL, or pass --config)');
  }

  const probeCfg = opts.probes ?? opts.config?.probes;
  const probes = probeCfg?.endpoint ? (log(`probing ${probeCfg.endpoint}`), await runProbes(probeCfg)) : [];
  const findings = buildConsensus(results);
  const { score: s, grade } = score(findings, probes);
  return {
    tool: 'Agentward Scan (agent-guard review)',
    version: REVIEW_VERSION,
    target: paths.join(' '),
    startedAt,
    files: target.files.length,
    engines: results,
    findings,
    probes,
    profile,
    matrix: buildMatrix(results),
    score: s,
    grade,
  };
}

/** True when a live probe failed, or a finding is at or above `level` ('none' ignores findings). */
export function reviewFails(r: ReviewReport, level: ReviewSeverity | 'none'): boolean {
  if (r.probes.some((p) => p.status === 'fail')) return true;
  if (level === 'none') return false;
  return r.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[level]);
}
