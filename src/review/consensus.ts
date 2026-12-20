import { ASI_IDS, CATEGORIES, areaOf } from './catalog.js';
import { SEVERITY_RANK, type AsiId, type ConsensusFinding, type EngineFinding, type EngineResult, type ProbeResult, type ReviewReport } from './types.js';

const STOP = new Set(['the', 'a', 'an', 'in', 'of', 'to', 'and', 'or', 'for', 'is', 'on', 'with', 'without', 'no', 'not', 'via', 'from', 'by', 'be', 'can', 'may', 'are']);

function tokens(s: string): Set<string> {
  return new Set(
    s
      .toLowerCase()
      .replace(/[^a-z0-9_ ]+/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 2 && !STOP.has(w)),
  );
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

const normFile = (f?: string) => (f ?? '').replace(/^\.?\//, '').toLowerCase();

/** Do two engines describe the same problem? */
export function sameProblem(a: EngineFinding, b: EngineFinding): boolean {
  if (a.category !== b.category) return false;
  const titleSim = jaccard(tokens(`${a.title} ${a.description}`), tokens(`${b.title} ${b.description}`));
  const aFiles = a.evidence;
  const bFiles = b.evidence;
  for (const ea of aFiles)
    for (const eb of bFiles) {
      if (!ea.file || normFile(ea.file) !== normFile(eb.file)) continue;
      if (ea.line === undefined || eb.line === undefined) return true;
      if (Math.abs(ea.line - eb.line) <= 15) return true;
    }
  // Project-level findings (no evidence) or different lines: fall back to wording.
  if (!aFiles.length || !bFiles.length) return titleSim >= 0.2;
  return titleSim >= 0.45;
}

interface Cluster {
  members: Array<{ engine: string; finding: EngineFinding }>;
}

function pickSeverity(c: Cluster) {
  return c.members.reduce((acc, m) => (SEVERITY_RANK[m.finding.severity] > SEVERITY_RANK[acc] ? m.finding.severity : acc), c.members[0].finding.severity);
}

/** Merge per-engine findings into consensus findings, ranked by severity then agreement. */
export function buildConsensus(results: EngineResult[]): ConsensusFinding[] {
  const ran = results.filter((r) => r.status === 'ok');
  const clusters: Cluster[] = [];
  for (const r of ran)
    for (const finding of r.findings) {
      const hit = clusters.find((c) => !c.members.some((m) => m.engine === r.engine) && c.members.some((m) => sameProblem(m.finding, finding)));
      if (hit) hit.members.push({ engine: r.engine, finding });
      else clusters.push({ members: [{ engine: r.engine, finding }] });
    }

  const total = Math.max(1, ran.length);
  const out: ConsensusFinding[] = clusters.map((c, i) => {
    // Prefer the deterministic engine's wording (it has exact evidence), else the most confident model.
    const lead =
      c.members.find((m) => m.engine === 'static') ??
      [...c.members].sort((a, b) => (b.finding.confidence ?? 0.5) - (a.finding.confidence ?? 0.5))[0];
    const engines = [...new Set(c.members.map((m) => m.engine))];
    const fix: string[] = [];
    for (const m of [lead, ...c.members.filter((x) => x !== lead)])
      for (const step of m.finding.fix) if (!fix.some((s) => jaccard(tokens(s), tokens(step)) > 0.5)) fix.push(step);
    const evidence = c.members.flatMap((m) => m.finding.evidence).filter((e, idx, arr) => arr.findIndex((x) => x.file === e.file && x.line === e.line) === idx);
    return {
      ...lead.finding,
      id: '',
      area: areaOf(lead.finding.category),
      severity: pickSeverity(c),
      evidence: evidence.slice(0, 10),
      fix: (fix.length ? fix : CATEGORIES[lead.finding.category].fix).slice(0, 6),
      engines,
      agreement: Number((engines.length / total).toFixed(2)),
      rule: c.members.find((m) => m.finding.rule)?.finding.rule ?? lead.finding.rule,
      confidence: lead.finding.confidence,
      _order: i,
    } as ConsensusFinding & { _order: number };
  });
  out.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.agreement - a.agreement || a.category.localeCompare(b.category));
  out.forEach((f, i) => {
    f.id = `F${String(i + 1).padStart(2, '0')}`;
    delete (f as { _order?: number })._order;
  });
  return out;
}

export function buildMatrix(results: EngineResult[]): ReviewReport['matrix'] {
  const m = {} as ReviewReport['matrix'];
  for (const id of ASI_IDS) {
    m[id] = {};
    for (const r of results) {
      if (r.status === 'skipped') continue;
      m[id][r.engine] = r.status === 'error' ? 'error' : r.findings.some((f) => f.category === id && f.severity !== 'info') ? 'flagged' : 'clean';
    }
  }
  return m;
}

const PENALTY: Record<string, number> = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };

export function score(findings: ConsensusFinding[], probes: ProbeResult[]): { score: number; grade: ReviewReport['grade'] } {
  let s = 100;
  for (const f of findings) s -= PENALTY[f.severity] * (0.5 + 0.5 * f.agreement);
  for (const p of probes) if (p.status === 'fail') s -= 15;
  if (findings.some((f) => f.severity === 'critical') || probes.some((p) => p.status === 'fail')) s = Math.min(s, 59);
  s = Math.max(0, Math.round(s));
  const grade = s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F';
  return { score: s, grade };
}

export function categoriesFlagged(findings: ConsensusFinding[]): AsiId[] {
  return ASI_IDS.filter((id) => findings.some((f) => f.category === id));
}
