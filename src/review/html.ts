import { AREAS, ASI_IDS, CATEGORIES } from './catalog.js';
import { BRAND, PRODUCT_NAME, markSvg } from './brand.js';
import type { AreaId, ReviewReport, ReviewSeverity } from './types.js';

const esc = (s: unknown) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

/** Inline `code` spans from fix text, after escaping. */
const rich = (s: string) => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');

const SEV_LABEL: Record<ReviewSeverity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

export interface HtmlOptions {
  /** Shown under the title, e.g. the client's name. */
  preparedFor?: string;
}

/** A self-contained, branded HTML report (no external requests), suitable to send to a client or print to PDF. */
export function formatReviewHtml(r: ReviewReport, opts: HtmlOptions = {}): string {
  const ok = r.engines.filter((e) => e.status === 'ok');
  const cols = r.engines.filter((e) => e.status !== 'skipped');
  const count = (s: ReviewSeverity) => r.findings.filter((f) => f.severity === s).length;
  const gradeColor = r.grade === 'A' || r.grade === 'B' ? 'var(--ok)' : r.grade === 'C' ? 'var(--warn)' : 'var(--crit)';
  const failedProbes = r.probes.filter((p) => p.status === 'fail').length;

  const matrix = ASI_IDS.map((id) => {
    const row = r.matrix[id];
    const flagged = cols.filter((e) => row[e.engine] === 'flagged').length;
    const okCount = cols.filter((e) => row[e.engine] !== 'error').length;
    return `<tr><th scope="row"><span class="asi">${id}</span> ${esc(CATEGORIES[id].title)}</th>${cols
      .map((e) => `<td class="cell ${row[e.engine]}" title="${esc(e.label)}">${row[e.engine] === 'flagged' ? '●' : row[e.engine] === 'error' ? '?' : '✓'}</td>`)
      .join('')}<td class="agree ${flagged ? 'hot' : ''}">${flagged}/${okCount}</td></tr>`;
  }).join('');

  const profileRow = (label: string, xs: { excerpt?: string; file?: string; line?: number }[]) =>
    `<div class="prof"><dt>${label}</dt><dd>${xs.length ? xs.map((x) => `<span class="chip">${esc(x.excerpt?.split(':')[0])}${x.file ? ` <small>${esc(x.file)}${x.line ? `:${x.line}` : ''}</small>` : ''}</span>`).join(' ') : '<span class="none">none detected</span>'}</dd></div>`;

  const findings = (Object.keys(AREAS) as AreaId[])
    .map((area) => {
      const fs = r.findings.filter((f) => f.area === area);
      if (!fs.length) return '';
      return `<section class="area"><h3><span class="area-id">${area}</span> ${esc(AREAS[area].title)}</h3><p class="area-sum">${esc(AREAS[area].summary)}</p>${fs
        .map(
          (f) => `<article class="finding sev-${f.severity}">
  <header><span class="sev">${SEV_LABEL[f.severity]}</span><h4>${esc(f.id)} · ${esc(f.title)}</h4></header>
  <p class="meta">${f.category} ${esc(CATEGORIES[f.category].title)}${f.rule ? ` · rule ${esc(f.rule)}` : ''} · <b>${f.engines.length}/${ok.length}</b> engines (${esc(f.engines.join(', '))})</p>
  ${f.evidence.some((e) => e.file) ? `<p class="where">${f.evidence.filter((e) => e.file).slice(0, 5).map((e) => `<code>${esc(e.file)}${e.line ? `:${e.line}` : ''}</code>`).join(' ')}</p>` : ''}
  <p>${rich(f.description)}</p>
  <h5>How to fix</h5><ol>${f.fix.map((s) => `<li>${rich(s)}</li>`).join('')}</ol>
</article>`,
        )
        .join('')}</section>`;
    })
    .join('');

  const probes = r.probes.length
    ? `<h2>Live red-team probes</h2><table class="probes"><thead><tr><th>Result</th><th>Test</th><th>Category</th><th>Detail</th></tr></thead><tbody>${r.probes
        .map((p) => `<tr><td><span class="pill ${p.status}">${p.status}</span></td><td>${esc(p.title)}</td><td>${p.category}</td><td>${esc(p.detail)}${p.status === 'fail' ? `<ol>${p.fix.map((s) => `<li>${rich(s)}</li>`).join('')}</ol>` : ''}</td></tr>`)
        .join('')}</tbody></table>`
    : '';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${PRODUCT_NAME} report · ${esc(r.target)}</title>
<style>
:root{--ink:${BRAND.ink};--indigo:${BRAND.indigo};--teal:${BRAND.teal};--mint:${BRAND.mint};--muted:#64748B;--line:#E2E8F0;--soft:#F8FAFC;--crit:#DC2626;--high:#EA580C;--warn:#CA8A04;--low:#64748B;--ok:#059669}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
.wrap{max-width:980px;margin:0 auto;padding:0 28px 60px}
.top{background:var(--ink);color:#fff}.top .wrap{display:flex;align-items:center;gap:14px;padding-top:18px;padding-bottom:18px}
.brand{font-weight:700;font-size:20px;letter-spacing:-.01em}.brand span{color:var(--mint)}.top .prod{margin-left:auto;font-size:13px;color:#CBD5E1}
h1{font-size:28px;letter-spacing:-.02em;margin:34px 0 4px}h2{font-size:20px;margin:38px 0 12px;letter-spacing:-.01em}
.sub{color:var(--muted);margin:0 0 22px}
.summary{display:grid;grid-template-columns:150px 1fr;gap:22px;align-items:center;border:1px solid var(--line);border-radius:14px;padding:20px}
.grade{width:130px;height:130px;border-radius:50%;display:grid;place-items:center;border:10px solid var(--line);text-align:center}
.grade b{font-size:44px;line-height:1;display:block}.grade small{color:var(--muted)}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 10px}.count{border-radius:10px;padding:8px 14px;background:var(--soft);font-weight:600}
.count.critical{color:var(--crit)}.count.high{color:var(--high)}.count.medium{color:var(--warn)}.count.low{color:var(--low)}
.alert{background:#FEF2F2;border:1px solid #FECACA;color:#991B1B;border-radius:10px;padding:10px 14px;margin-top:10px}
table{border-collapse:collapse;width:100%}th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
thead th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.matrix td.cell,.matrix thead th.eng{text-align:center;width:72px}.cell.flagged{color:var(--crit);font-weight:700}.cell.clean{color:var(--ok)}.cell.error{color:var(--muted)}
.agree{text-align:center;font-weight:600;color:var(--muted)}.agree.hot{color:var(--crit)}.asi{font-family:ui-monospace,monospace;font-size:12px;color:var(--indigo);font-weight:700}
.prof{display:grid;grid-template-columns:170px 1fr;gap:10px;padding:6px 0;border-bottom:1px solid var(--line)}dt{font-weight:600}dd{margin:0}
.chip{display:inline-block;background:var(--soft);border:1px solid var(--line);border-radius:999px;padding:2px 10px;margin:2px 4px 2px 0;font-size:13px}.chip small{color:var(--muted)}.none{color:var(--muted)}
.area h3{font-size:18px;margin:30px 0 2px}.area-id{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,var(--indigo),var(--teal));color:#fff;font-size:14px;margin-right:6px}
.area-sum{color:var(--muted);margin:0 0 12px}
.finding{border:1px solid var(--line);border-left:5px solid var(--low);border-radius:12px;padding:14px 18px;margin:12px 0;break-inside:avoid}
.finding.sev-critical{border-left-color:var(--crit)}.finding.sev-high{border-left-color:var(--high)}.finding.sev-medium{border-left-color:var(--warn)}
.finding header{display:flex;gap:10px;align-items:baseline}.finding h4{margin:0;font-size:16px}.finding h5{margin:12px 0 4px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--teal)}
.sev{font-size:12px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:6px;background:var(--soft)}
.sev-critical .sev{background:#FEE2E2;color:var(--crit)}.sev-high .sev{background:#FFEDD5;color:var(--high)}.sev-medium .sev{background:#FEF9C3;color:#854D0E}
.meta{color:var(--muted);font-size:13px;margin:6px 0}.where code,li code,p code{background:var(--soft);border:1px solid var(--line);border-radius:5px;padding:0 5px;font-size:12.5px}
ol{margin:4px 0 0 0;padding-left:20px}
.pill{font-size:12px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:6px}.pill.pass{background:#D1FAE5;color:var(--ok)}.pill.fail{background:#FEE2E2;color:var(--crit)}.pill.error,.pill.skipped{background:var(--soft);color:var(--muted)}
footer{margin-top:44px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12.5px;display:flex;gap:10px;align-items:center}
@media print{.top{-webkit-print-color-adjust:exact;print-color-adjust:exact}h2{break-after:avoid}}
</style></head><body>
<div class="top"><div class="wrap">${markSvg(34)}<div class="brand">agent<span>ward</span></div><div class="prod">${PRODUCT_NAME} · Agent security review</div></div></div>
<main class="wrap">
<h1>Security review: ${esc(r.target)}</h1>
<p class="sub">${opts.preparedFor ? `Prepared for ${esc(opts.preparedFor)} · ` : ''}${esc(r.startedAt.slice(0, 16).replace('T', ' '))} UTC · ${r.files} files · ${ok.length} of ${r.engines.length} engines ran${r.probes.length ? ` · ${failedProbes} of ${r.probes.length} live probes failed` : ''}</p>
<section class="summary">
  <div class="grade" style="border-color:${gradeColor}"><div><b style="color:${gradeColor}">${r.grade}</b><small>${r.score}/100</small></div></div>
  <div><div class="counts">${(['critical', 'high', 'medium', 'low'] as ReviewSeverity[]).map((s) => `<span class="count ${s}">${count(s)} ${s}</span>`).join('')}</div>
  <div>Reviewed against the OWASP Top 10 for Agentic Applications (2026) by ${cols.length} independent engine(s). Each finding shows how many engines agree, where it is, and how to fix it.</div>
  ${r.profile.trifecta ? '<div class="alert"><b>Lethal trifecta detected.</b> This agent can read private data, takes in untrusted content and can act externally. Break one leg or put a deterministic gate in front of outbound actions.</div>' : ''}</div>
</section>
<h2>Detection matrix</h2>
<table class="matrix"><thead><tr><th>OWASP category</th>${cols.map((e) => `<th class="eng" title="${esc(e.label)}">${esc(e.engine)}</th>`).join('')}<th class="eng">Agree</th></tr></thead><tbody>${matrix}</tbody></table>
<h2>Agent profile</h2>
<dl>${profileRow('Frameworks', r.profile.frameworks.map((f) => ({ excerpt: f })))}${profileRow('Private data', r.profile.privateData)}${profileRow('Untrusted input', r.profile.untrustedInput)}${profileRow('External actions', r.profile.externalActions)}${profileRow('Safeguards found', r.profile.safeguards)}</dl>
<h2>Findings and fixes</h2>
${findings || '<p>No findings.</p>'}
${probes}
<h2>Engines</h2>
<table><thead><tr><th>Engine</th><th>Model</th><th>Status</th><th>Findings</th><th>Time</th></tr></thead><tbody>${r.engines
    .map((e) => `<tr><td>${esc(e.engine)}</td><td><code>${esc(e.label)}</code></td><td>${e.status === 'ok' ? 'ok' : esc(`${e.status} ${e.error ?? ''}`.slice(0, 120))}</td><td>${e.status === 'ok' ? e.findings.length : '–'}</td><td>${(e.ms / 1000).toFixed(1)} s</td></tr>`)
    .join('')}</tbody></table>
<footer>${markSvg(20, 'aw-f')}<span>${PRODUCT_NAME} ${esc(r.version)} · Automated and model-based findings can be wrong or incomplete; confirm before acting. A clean result means nothing was found, not that the agent is secure. Agentward and the Agentward logo are trademarks of Agentward.</span></footer>
</main></body></html>`;
}
