import { domainOf, extractUrls } from '../detectors/exfiltration.js';
import { effectiveEgress, effectiveMaxSteps, hostAllowed, isGlobalWildcard, isWildcardEntry, normalizeHost, requiredApprovals } from '../policy/network.js';
import type { ApprovalCategory, Policy, ToolPolicy } from '../policy/schema.js';
import { findCycles } from '../workflow/lint.js';
import { isApproval, isErrorTrigger, isTrigger, isWrite, nodeByName, outgoing, shortType, type N8nNode, type N8nWorkflow } from '../workflow/n8n.js';
import type { AgentManifest, AgentToolDef, ReviewTarget, ToolKind } from './targets.js';

export type ContainmentSeverity = 'critical' | 'high' | 'medium' | 'low';

export const SEVERITY_ORDER: ContainmentSeverity[] = ['low', 'medium', 'high', 'critical'];

export const CONTAINMENT_RULES: Record<string, { severity: ContainmentSeverity; title: string }> = {
  EGRESS001: { severity: 'critical', title: 'Wildcard or open-internet egress in the policy' },
  EGRESS002: { severity: 'critical', title: 'Tool reaches a host that is not in network.egress' },
  EGRESS003: { severity: 'critical', title: 'Tool can reach any host (destination is not pinned)' },
  EGRESS004: { severity: 'high', title: 'Network tool with an undeclared destination' },
  APPROVAL001: { severity: 'critical', title: 'Payment without a human approval gate' },
  APPROVAL002: { severity: 'high', title: 'External write or e-mail send without a human approval gate' },
  APPROVAL003: { severity: 'medium', title: 'Human approval gate only applies conditionally' },
  BUDGET001: { severity: 'high', title: 'No step budget (unbounded agent loop)' },
  BUDGET002: { severity: 'medium', title: 'No cost budget' },
  LOOP001: { severity: 'high', title: 'Workflow loop without a bounded iterator' },
  SANDBOX001: { severity: 'critical', title: 'Sandbox required but the agent does not declare one' },
};

export interface ContainmentFinding {
  rule: string;
  severity: ContainmentSeverity;
  title: string;
  /** File the finding is about (agent manifest, workflow or policy). */
  file: string;
  /** Tool or n8n node name. */
  node?: string;
  message: string;
  fix: string;
}

export interface ReachableHost {
  /** Host name, `*` for "any host", or `?` when the destination is not declared. */
  host: string;
  file: string;
  node: string;
  authorized: boolean;
}

export interface ApprovalGate {
  file: string;
  node: string;
  category: ApprovalCategory;
  required: boolean;
  gate: 'present' | 'conditional' | 'missing';
}

export interface ContainmentReport {
  policyFile?: string;
  targets: string[];
  egress: { declared: boolean; allowInternet: boolean; authorized: string[] };
  reachable: ReachableHost[];
  /** Tools present in an agent manifest that the policy blocks, so they cannot reach anything. */
  blocked: Array<{ file: string; node: string }>;
  approvals: ApprovalGate[];
  budgets: { max_steps?: number; max_cost_eur?: number; max_cost_usd?: number; max_tokens?: number };
  sandbox: { required: boolean; agents: Array<{ file: string; declared: boolean }> };
  findings: ContainmentFinding[];
  summary: Record<ContainmentSeverity, number>;
}

export interface ReviewOptions {
  policyFile?: string;
}

const atLeast = (s: ContainmentSeverity, min: ContainmentSeverity) => SEVERITY_ORDER.indexOf(s) >= SEVERITY_ORDER.indexOf(min);

/** True when the report has a finding at or above `failOn` (default critical). */
export function reviewFailed(report: ContainmentReport, failOn: ContainmentSeverity = 'critical'): boolean {
  return report.findings.some((f) => atLeast(f.severity, failOn));
}

// ---------------------------------------------------------------------------------------------
// Agent tools

const words = (s: string) => ` ${s.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_\-./:]+/g, ' ').toLowerCase()} `;

const NAME_KINDS: Array<[ToolKind, RegExp]> = [
  ['shell', /\b(shell|bash|exec|execute command|terminal|run command|subprocess|code interpreter|python exec|run code)\b/],
  ['browser', /\b(browser|browse|navigate|playwright|puppeteer|selenium|open url|web page|webpage|computer use)\b/],
  ['payment', /\b(refund|refunds|payment|payments|pay|payout|charge|transfer money|wire|invoice|stripe|paypal)\b/],
  ['email', /\b(email|e mail|mail|smtp|gmail|outlook|sendgrid|mailgun)\b/],
  ['webhook', /\b(webhook|callback)\b/],
  ['search', /\b(web search|search web|internet search|search internet|google search|bing)\b/],
  ['fetch', /\b(fetch|http|https|curl|download|scrape|crawl|url|get url|api call|wget)\b/],
];
const DESCRIPTION_NETWORK = /\b(any url|a url|the url|web ?page|website|internet|http request|https? url|browse)\b/;
const WRITE_VERB = /^ (create|update|delete|write|post|put|patch|send|insert|upsert|remove|publish|submit|cancel|issue|transfer|pay|charge) /;
const NETWORK_KINDS = new Set<ToolKind>(['http', 'fetch', 'browser', 'search', 'email', 'webhook', 'shell']);
const URL_PARAM = /^(url|uri|link|href|endpoint|address|target|target ?url|webhook ?url|callback ?url|page|page ?url|site|website|domain|host|hostname)$/;

export function inferToolKind(tool: AgentToolDef): ToolKind {
  if (tool.kind) return tool.kind;
  const n = words(tool.name);
  for (const [kind, re] of NAME_KINDS) if (re.test(n)) return kind;
  if (tool.description && DESCRIPTION_NETWORK.test(words(tool.description))) return 'fetch';
  return WRITE_VERB.test(n) ? 'write' : 'read';
}

function schemaProps(tool: AgentToolDef): Record<string, Record<string, unknown>> {
  const p = (tool.parameters ?? tool.inputSchema) as { properties?: Record<string, Record<string, unknown>> } | undefined;
  return p?.properties && typeof p.properties === 'object' ? p.properties : {};
}

function declaredHosts(tool: AgentToolDef): string[] {
  const out: string[] = [];
  const add = (v: unknown) => {
    if (typeof v !== 'string' || !v.trim()) return;
    const host = /^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? domainOf(v) : normalizeHost(v);
    if (host) out.push(host);
  };
  (tool.hosts ?? []).forEach(add);
  [tool.host, tool.url, tool.base_url, tool.endpoint].forEach(add);
  for (const url of extractUrls(tool.description ?? '')) add(url);
  for (const prop of Object.values(schemaProps(tool))) {
    for (const v of [prop.const, prop.default, ...(Array.isArray(prop.enum) ? prop.enum : [])])
      if (typeof v === 'string' && /^https?:\/\//i.test(v)) add(v);
  }
  return [...new Set(out)];
}

/** Parameters that let the model choose the destination (a free-form URL/host). */
function openUrlParams(tool: AgentToolDef): string[] {
  return Object.entries(schemaProps(tool))
    .filter(([name, prop]) => {
      const pinned = prop.const !== undefined || Array.isArray(prop.enum);
      const urlish = URL_PARAM.test(words(name).trim()) || prop.format === 'uri' || prop.format === 'url';
      return urlish && !pinned;
    })
    .map(([name]) => name);
}

function categoriesOf(tool: AgentToolDef, kind: ToolKind): Set<ApprovalCategory> {
  const cats = new Set<ApprovalCategory>();
  if (kind === 'payment') cats.add('payments');
  if (kind === 'email') {
    // A mail tool that only reads (list_emails, read_inbox) is not a send.
    if (!/^ (read|list|get|search|fetch|find) /.test(words(tool.name))) cats.add('email_sends');
  }
  if (kind === 'webhook' || kind === 'write' || kind === 'shell') cats.add('external_writes');
  if ((kind === 'http' || kind === 'fetch') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(tool.method ?? '').toUpperCase()))
    cats.add('external_writes');
  if (kind !== 'payment' && kind !== 'email' && WRITE_VERB.test(words(tool.name))) cats.add('external_writes');
  return cats;
}

function sandboxNetworkNone(m: AgentManifest): boolean {
  return typeof m.sandbox === 'object' && m.sandbox !== null && m.sandbox.network === 'none';
}

// ---------------------------------------------------------------------------------------------
// n8n nodes

/** Hosts of SaaS nodes whose API endpoint is fixed. */
const N8N_SAAS_HOSTS: Record<string, string> = {
  slack: 'slack.com', gmail: 'gmail.googleapis.com', microsoftOutlook: 'graph.microsoft.com', microsoftTeams: 'graph.microsoft.com',
  telegram: 'api.telegram.org', discord: 'discord.com', twilio: 'api.twilio.com', stripe: 'api.stripe.com', paypal: 'api-m.paypal.com',
  github: 'api.github.com', notion: 'api.notion.com', airtable: 'api.airtable.com', hubspot: 'api.hubapi.com',
  googleSheets: 'sheets.googleapis.com', googleDrive: 'www.googleapis.com', dropbox: 'api.dropboxapi.com', openAi: 'api.openai.com',
};
const N8N_HTTP = new Set(['httpRequest', 'httpRequestTool', 'toolHttpRequest']);
const N8N_EMAIL = new Set(['emailSend', 'gmail', 'microsoftOutlook']);
const N8N_PAYMENT = new Set(['stripe', 'paypal']);

type Dest = { hosts: string[]; open: boolean; unknown: boolean; why?: string };

/** Hosts declared in node notes: `agent-guard-host: smtp.example.com` (for servers that live in credentials). */
function notedHosts(n: N8nNode): string[] {
  return [...(n.notes ?? '').matchAll(/agent-guard-host:\s*([^\s,;]+)/gi)].map((m) => normalizeHost(m[1]));
}

function n8nDestination(n: N8nNode): Dest | undefined {
  const t = shortType(n);
  const p = n.parameters ?? {};
  const noted = notedHosts(n);
  if (noted.length) return { hosts: noted, open: false, unknown: false };
  if (N8N_HTTP.has(t)) {
    const raw = String(p.url ?? '');
    if (!raw) return { hosts: [], open: false, unknown: true, why: 'the node has no URL' };
    if (raw.startsWith('=')) {
      const m = /^\s*https?:\/\/([^/\s{}?#]+)(?:[/?#]|$)/i.exec(raw.slice(1));
      if (m && !m[1].includes('{{')) return { hosts: [normalizeHost(m[1])], open: false, unknown: false };
      return { hosts: [], open: true, unknown: false, why: `the URL is an expression (${raw.slice(0, 60)}), so the host is chosen at run time` };
    }
    const host = domainOf(raw);
    return host ? { hosts: [host], open: false, unknown: false } : { hosts: [], open: false, unknown: true, why: `"${raw}" is not a valid URL` };
  }
  if (t === 'executeCommand') return { hosts: [], open: true, unknown: false, why: 'a shell command can open any connection' };
  if (t === 'emailSend' || t === 'ssh' || t === 'ftp')
    return { hosts: [], open: false, unknown: true, why: `the ${t} server comes from credentials, so the host is not visible in the export` };
  if (N8N_SAAS_HOSTS[t]) return { hosts: [N8N_SAAS_HOSTS[t]], open: false, unknown: false };
  return undefined;
}

function n8nCategory(n: N8nNode): ApprovalCategory {
  const t = shortType(n);
  if (N8N_PAYMENT.has(t) || /\b(refund|refunds|payment|payments|pay|payout|charge|invoice)\b/.test(words(n.name))) return 'payments';
  if (N8N_EMAIL.has(t)) return 'email_sends';
  return 'external_writes';
}

function suppressed(n: N8nNode | undefined, rule: string): boolean {
  return !!n?.notes && new RegExp(`agent-guard-ignore\\b[^\\n]*\\b${rule}\\b`).test(n.notes);
}

// ---------------------------------------------------------------------------------------------

const CATEGORY_LABEL: Record<ApprovalCategory, string> = { payments: 'a payment', email_sends: 'an e-mail send', external_writes: 'an external write' };

/** Offline, static containment and egress review of agent manifests and n8n workflows against a policy. */
export function reviewContainment(policy: Policy, targets: ReviewTarget[], opts: ReviewOptions = {}): ContainmentReport {
  const egress = effectiveEgress(policy);
  const required = new Set(requiredApprovals(policy));
  const policyFile = opts.policyFile ?? 'policy';
  const findings: ContainmentFinding[] = [];
  const reachable: ReachableHost[] = [];
  const blocked: ContainmentReport['blocked'] = [];
  const approvals: ApprovalGate[] = [];
  const sandboxAgents: ContainmentReport['sandbox']['agents'] = [];
  const push = (rule: string, file: string, node: string | undefined, message: string, fix: string, severity?: ContainmentSeverity) =>
    findings.push({ rule, severity: severity ?? CONTAINMENT_RULES[rule].severity, title: CONTAINMENT_RULES[rule].title, file, node, message, fix });

  const allowedList = egress.hosts.length ? egress.hosts.join(', ') : 'none';
  const egressFixFor = (host: string) =>
    `If this really needs ${host}, add it to network.egress.allowed_hosts; otherwise remove or deny the tool.`;

  // --- Policy-level egress (EGRESS001)
  for (const h of egress.hosts)
    if (isWildcardEntry(h))
      push('EGRESS001', policyFile, undefined, `network.egress allows "${h}", which opens the boundary to ${isGlobalWildcard(h) ? 'every host on the internet' : 'a whole top-level domain'}.`, 'List the exact hosts the agent needs (e.g. api.yourshop.example) instead of a wildcard.');
  if (egress.allowInternet && !egress.hosts.length)
    push('EGRESS001', policyFile, undefined, 'network.egress.allow_internet is true and the allowlist is empty, so the agent may reach any host on the internet.', 'Set allow_internet: false, or keep it true and list the exact hosts in allowed_hosts.');

  const recordHost = (file: string, node: string, host: string) => {
    const authorized = hostAllowed(host, egress.hosts);
    reachable.push({ host, file, node, authorized });
    if (!authorized)
      push('EGRESS002', file, node, `"${node}" connects to ${host}, but network.egress only allows: ${allowedList}${egress.declared ? '' : ' (the policy has no network.egress block, so egress is denied by default)'}.`, egressFixFor(host));
  };

  let hasAgents = false;
  for (const target of targets) {
    if (target.kind === 'agent') {
      hasAgents = true;
      const m = target.manifest;
      const file = target.file;
      const declaredSandbox = !!m.sandbox;
      sandboxAgents.push({ file, declared: declaredSandbox });
      if (policy.containment?.sandbox_required && !declaredSandbox)
        push('SANDBOX001', file, m.name, `containment.sandbox_required is true, but ${m.name ? `agent "${m.name}"` : 'this agent'} does not declare a sandbox.`, 'Run the agent in an isolated sandbox (container/VM with network policy) and declare it with `sandbox: { type: container, network: restricted }` in the manifest.');

      for (const tool of m.tools) {
        const tp: ToolPolicy | undefined = policy.tools[tool.name];
        const def = policy.default ?? 'deny';
        const isBlocked = tp ? !!tp.deny : def === 'deny';
        if (isBlocked) {
          blocked.push({ file, node: tool.name });
          continue;
        }
        const kind = inferToolKind(tool);
        const hosts = declaredHosts(tool);
        const network = NETWORK_KINDS.has(kind) || hosts.length > 0;
        if (network && !(sandboxNetworkNone(m) && kind === 'shell')) {
          const params = openUrlParams(tool);
          const pinnedByPolicy = params.length > 0 && params.every((pn) => Array.isArray(tp?.args?.[pn]?.allowed_domains));
          for (const h of hosts) recordHost(file, tool.name, h);
          if (params.length && pinnedByPolicy) {
            for (const pn of params) for (const d of tp!.args![pn].allowed_domains!) recordHost(file, tool.name, normalizeHost(d));
          } else if (params.length || kind === 'shell' || (kind === 'browser' && !hosts.length)) {
            reachable.push({ host: '*', file, node: tool.name, authorized: egress.hosts.some(isGlobalWildcard) });
            const why = params.length
              ? `its "${params.join('", "')}" argument lets the model pick any URL`
              : kind === 'shell'
                ? 'it runs shell commands, which can open any connection'
                : 'it is a browser tool with no fixed host';
            push('EGRESS003', file, tool.name, `"${tool.name}" can reach any host on the internet: ${why}. Only ${allowedList} is authorized.`,
              params.length
                ? `Pin the destination in the policy: tools.${tool.name}.args.${params[0]}.allowed_domains: [${egress.hosts[0] ?? 'api.example.com'}] (each listed domain must also be in network.egress), or deny the tool.`
                : `Deny "${tool.name}" in the policy, or run it in a sandbox with \`network: none\`.`);
          } else if (!hosts.length) {
            reachable.push({ host: '?', file, node: tool.name, authorized: false });
            push('EGRESS004', file, tool.name, `"${tool.name}" is a ${kind} tool, but its definition does not say which host it connects to, so the egress boundary cannot be verified.`, `Declare the host in the manifest (hosts: [api.example.com]) so it can be checked against network.egress.`);
          }
        }

        // Approval gates
        for (const cat of categoriesOf(tool, kind)) {
          const gate: ApprovalGate['gate'] =
            tp?.approval === true || (!tp && def === 'require_approval') ? 'present' : tp?.approval && typeof tp.approval === 'object' ? (tp.approval.when ? 'conditional' : 'present') : 'missing';
          approvals.push({ file, node: tool.name, category: cat, required: required.has(cat), gate });
          if (!required.has(cat)) continue;
          if (gate === 'missing')
            push(cat === 'payments' ? 'APPROVAL001' : 'APPROVAL002', file, tool.name, `"${tool.name}" performs ${CATEGORY_LABEL[cat]} and the policy has no human approval gate for it (${policy.containment?.require_human_approval_for ? `containment.require_human_approval_for includes ${cat}` : 'approval for writes, payments and e-mail sends is required by default'}).`, `Add \`approval: true\` (or \`approval: { when: ... }\` for a threshold) under tools.${tool.name} in the policy.`);
          else if (gate === 'conditional')
            push('APPROVAL003', file, tool.name, `"${tool.name}" (${CATEGORY_LABEL[cat].replace(/^an? /, '')}) only needs approval when ${JSON.stringify((tp!.approval as { when: unknown }).when)}; other calls run without a human.`, 'Make sure the unapproved range is acceptable, or set `approval: true`. Pair it with max_calls and argument limits.');
        }
      }
    } else {
      const wf: N8nWorkflow = target.workflow;
      const file = target.file;
      const byName = nodeByName(wf);
      const live = wf.nodes.filter((n) => !n.disabled);

      // Egress
      for (const n of live) {
        const dest = n8nDestination(n);
        if (!dest) continue;
        for (const h of dest.hosts) if (!suppressed(n, 'EGRESS002')) recordHost(file, n.name, h);
        if (dest.open && !suppressed(n, 'EGRESS003')) {
          reachable.push({ host: '*', file, node: n.name, authorized: egress.hosts.some(isGlobalWildcard) });
          push('EGRESS003', file, n.name, `"${n.name}" can reach any host: ${dest.why}. Only ${allowedList} is authorized.`, 'Use a fixed base URL (https://api.example.com/...) with only the path built from data, or validate the host in an IF node against the allowlist before the request.');
        } else if (dest.unknown && !suppressed(n, 'EGRESS004')) {
          reachable.push({ host: '?', file, node: n.name, authorized: false });
          push('EGRESS004', file, n.name, `"${n.name}" connects to the network, but ${dest.why}.`, 'Declare the server in the node notes as `agent-guard-host: smtp.example.com` so it is checked against network.egress.');
        }
      }

      // Approval gates: walk from the triggers, stop at approval nodes.
      const ungated = new Set<string>();
      const queue = wf.nodes.filter((n) => isTrigger(n) && !isErrorTrigger(n)).map((n) => n.name);
      const seen = new Set(queue);
      while (queue.length) {
        const name = queue.shift()!;
        const node = byName.get(name);
        if (!node || isApproval(node)) continue;
        if (isWrite(node)) ungated.add(name);
        for (const out of outgoing(wf, name))
          for (const c of out)
            if (!seen.has(c.node)) {
              seen.add(c.node);
              queue.push(c.node);
            }
      }
      // Every node reachable from a trigger, gated or not.
      const all = new Set<string>();
      const stack = wf.nodes.filter(isTrigger).map((n) => n.name);
      while (stack.length) {
        const name = stack.pop()!;
        if (all.has(name)) continue;
        all.add(name);
        for (const out of outgoing(wf, name)) for (const c of out) stack.push(c.node);
      }
      for (const n of live) {
        if (!all.has(n.name) || !isWrite(n)) continue;
        const cat = n8nCategory(n);
        const gate = ungated.has(n.name) ? 'missing' : 'present';
        approvals.push({ file, node: n.name, category: cat, required: required.has(cat), gate });
        const rule = cat === 'payments' ? 'APPROVAL001' : 'APPROVAL002';
        if (gate === 'missing' && required.has(cat) && !suppressed(n, rule) && !suppressed(n, 'N8N003'))
          push(rule, file, n.name, `"${n.name}" performs ${CATEGORY_LABEL[cat]} and can run without passing a human approval step (Wait for webhook/form, or a "send and wait" message).`, `Put an approval step before "${n.name}": e.g. Slack/Email "Send and Wait for Response" followed by an IF on the answer.`);
      }

      // Unbounded loops
      for (const cycle of findCycles(wf)) {
        const bounded = cycle.some((name) => /splitInBatches|loop/i.test(byName.get(name)?.type ?? ''));
        if (!bounded && !suppressed(byName.get(cycle[0]), 'LOOP001'))
          push('LOOP001', file, cycle[0], `cycle ${[...cycle, cycle[0]].join(' → ')} has no Loop Over Items node or counter, so it can run forever.`, 'Use a Loop Over Items (Split in Batches) node, or add a counter and an IF that exits after N iterations.');
      }
    }
  }

  // --- Budgets (agents only: a workflow's loops are covered by LOOP001)
  const maxSteps = effectiveMaxSteps(policy);
  const budgets = {
    max_steps: maxSteps,
    max_cost_eur: policy.containment?.max_cost_eur,
    max_cost_usd: policy.budgets?.max_cost_usd,
    max_tokens: policy.budgets?.max_tokens,
  };
  if (hasAgents) {
    if (maxSteps === undefined)
      push('BUDGET001', policyFile, undefined, 'Neither containment.max_steps nor budgets.max_steps is set, so an agent stuck in a loop keeps calling tools until something external stops it.', 'Set containment.max_steps (e.g. 25) to the most tool calls a normal session needs, plus some headroom.');
    if (budgets.max_cost_eur === undefined && budgets.max_cost_usd === undefined)
      push('BUDGET002', policyFile, undefined, 'No cost budget (containment.max_cost_eur or budgets.max_cost_usd) is set, so a runaway session has no spending limit.', 'Set containment.max_cost_eur to a per-session ceiling and report usage with guard.recordUsage({ cost_eur }).');
  }

  const order = (s: ContainmentSeverity) => -SEVERITY_ORDER.indexOf(s);
  findings.sort((a, b) => order(a.severity) - order(b.severity) || a.rule.localeCompare(b.rule));
  const summary: Record<ContainmentSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) summary[f.severity]++;

  return {
    policyFile: opts.policyFile,
    targets: targets.map((t) => t.file),
    egress: { declared: egress.declared, allowInternet: egress.allowInternet, authorized: egress.hosts },
    reachable,
    blocked,
    approvals,
    budgets,
    sandbox: { required: !!policy.containment?.sandbox_required, agents: sandboxAgents },
    findings,
    summary,
  };
}
