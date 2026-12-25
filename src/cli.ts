#!/usr/bin/env node
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parse } from 'yaml';
import { AuditLog } from './audit/log.js';
import { detectExfiltration } from './detectors/exfiltration.js';
import { detectInjection, type InjectionJudge } from './detectors/injection.js';
import { detectPii } from './detectors/pii.js';
import { PolicyEngine } from './policy/engine.js';
import { loadPolicy, validatePolicy } from './policy/load.js';
import { c, formatJson, formatJUnit, formatText, summarize } from './testing/report.js';
import { runFixtures } from './testing/runner.js';
import { LINT_RULES, lintWorkflow, summarizeLint } from './workflow/lint.js';
import { loadWorkflow } from './workflow/n8n.js';
import { formatContainmentText } from './containment/report.js';
import { reviewContainment, reviewFailed, SEVERITY_ORDER, type ContainmentSeverity } from './containment/review.js';
import { loadReviewTarget, type ReviewTarget } from './containment/targets.js';
import { findFixtureFiles } from './testing/fixture.js';

const VERSION = '0.1.0';

const HELP = `agent-guard ${VERSION} — safeguards and regression tests for AI agents and n8n workflows

Usage:
  agent-guard check <policy.yaml> <fixtures...>   Validate the policy and run agent + workflow fixtures
      --agent <module>     agent module for fixtures that do not name one
      --audit <file.jsonl> append every decision to a hash-chained audit log
      --junit <file.xml>   write a JUnit report      --report-json <file>  write a JSON report
      --judge <module>     extra injection judge (module exporting default async (text) => {flagged})
  agent-guard validate <policy.yaml>               Check a policy file for mistakes
  agent-guard decide <policy.yaml> <tool> [json]   Evaluate one tool call against a policy
  agent-guard review <policy.yaml> <targets...>    Offline containment & egress review of agent manifests and n8n workflows
      --fail-on <severity> critical (default), high, medium or low
      --json               machine-readable report
  agent-guard lint-workflow <workflow.json...>     Static safety checks for n8n workflow exports
      --json               machine-readable output
  agent-guard scan [file]                          Scan text (or stdin) for injection, PII and exfiltration
  agent-guard verify-audit <file.jsonl>            Verify an audit log's hash chain
      --expect <checkpoint> also fail if entries before this saved checkpoint were cut or rewritten

Set AGENT_GUARD_AUDIT_KEY to write and verify audit logs with keyed (HMAC) hashes.

Exit codes: 0 ok, 1 failures/findings (review: a finding at or above --fail-on), 2 usage or config error.`;

function parseArgs(argv: string[]) {
  const pos: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (['json', 'help', 'version'].includes(key)) flags[key] = true;
      else {
        flags[key] = next ?? '';
        i++;
      }
    } else pos.push(a);
  }
  return { pos, flags };
}

function write(path: string, content: string) {
  mkdirSync(dirname(resolve(path)), { recursive: true });
  writeFileSync(path, content);
}

async function loadJudge(spec: string): Promise<InjectionJudge> {
  const mod = await import(pathToFileURL(resolve(spec)).href);
  if (typeof mod.default !== 'function') throw new Error(`${spec} must export a default async function`);
  return mod.default;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  const { pos, flags } = parseArgs(rest);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    console.log(HELP);
    return cmd ? 0 : 2;
  }
  if (cmd === '--version' || cmd === '-v') {
    console.log(VERSION);
    return 0;
  }

  switch (cmd) {
    case 'check': {
      if (pos.length < 2) return usage('check needs <policy.yaml> and at least one fixture file or directory');
      const policy = loadPolicy(pos[0]);
      const results = await runFixtures(pos.slice(1), {
        policy,
        agent: typeof flags.agent === 'string' ? flags.agent : undefined,
        auditPath: typeof flags.audit === 'string' ? flags.audit : undefined,
        auditKey: process.env.AGENT_GUARD_AUDIT_KEY || undefined,
        judge: typeof flags.judge === 'string' ? await loadJudge(flags.judge) : undefined,
      });
      console.log(c.dim(`policy ${pos[0]}${policy.name ? ` (${policy.name})` : ''}: valid, ${Object.keys(policy.tools).length} tool rule(s)\n`));
      console.log(formatText(results));
      if (typeof flags.junit === 'string') write(flags.junit, formatJUnit(results));
      if (typeof flags['report-json'] === 'string') write(flags['report-json'], formatJson(results));
      if (typeof flags.audit === 'string') console.log(c.dim(`audit log: ${flags.audit}`));
      const s = summarize(results);
      if (!s.total) {
        console.error('no fixtures found');
        return 2;
      }
      return s.failed ? 1 : 0;
    }
    case 'validate': {
      if (!pos[0]) return usage('validate needs <policy.yaml>');
      const errors = validatePolicy(parse(readFileSync(pos[0], 'utf8')));
      if (errors.length) {
        console.error(c.red(`✗ ${pos[0]} is invalid:`));
        errors.forEach((e) => console.error(`  - ${e}`));
        return 1;
      }
      console.log(c.green(`✓ ${pos[0]} is valid`));
      return 0;
    }
    case 'decide': {
      if (pos.length < 2) return usage('decide needs <policy.yaml> <tool> [args-json]');
      const engine = new PolicyEngine(loadPolicy(pos[0]));
      const decision = engine.evaluate({ tool: pos[1], args: pos[2] ? JSON.parse(pos[2]) : {} });
      console.log(JSON.stringify(decision, null, 2));
      return decision.action === 'allow' ? 0 : 1;
    }
    case 'review': {
      if (pos.length < 2) return usage('review needs <policy.yaml> and at least one agent manifest, workflow or directory');
      const failOn = (typeof flags['fail-on'] === 'string' ? flags['fail-on'] : 'critical') as ContainmentSeverity;
      if (!SEVERITY_ORDER.includes(failOn)) return usage(`--fail-on must be one of ${SEVERITY_ORDER.join(', ')}`);
      const policy = loadPolicy(pos[0]);
      const targets: ReviewTarget[] = [];
      for (const p of pos.slice(1)) {
        const explicit = !statSync(p).isDirectory();
        for (const file of explicit ? [resolve(p)] : findFixtureFiles([p])) {
          try {
            targets.push(loadReviewTarget(file));
          } catch (err) {
            if (explicit) throw err; // inside a directory, skip files that are not agents or workflows (fixtures, policies)
          }
        }
      }
      if (!targets.length) return usage('no agent manifests or n8n workflows found');
      const report = reviewContainment(policy, targets, { policyFile: pos[0] });
      console.log(flags.json ? JSON.stringify({ ...report, failed: reviewFailed(report, failOn), fail_on: failOn }, null, 2) : formatContainmentText(report, failOn));
      return reviewFailed(report, failOn) ? 1 : 0;
    }
    case 'lint-workflow': {
      if (!pos.length) return usage('lint-workflow needs at least one workflow JSON');
      let errors = 0;
      const all: Record<string, unknown> = {};
      for (const file of pos) {
        const findings = lintWorkflow(loadWorkflow(file));
        all[file] = findings;
        errors += summarizeLint(findings).errors;
        if (flags.json) continue;
        console.log(c.bold(file));
        if (!findings.length) console.log(c.green('  ✓ no findings'));
        for (const f of findings) {
          const sev = f.severity === 'error' ? c.red('error  ') : f.severity === 'warning' ? c.yellow('warning') : c.dim('info   ');
          console.log(`  ${sev} ${f.code} ${c.dim(LINT_RULES[f.code].title)}\n          ${f.node ? `"${f.node}": ` : ''}${f.message}`);
        }
        const s = summarizeLint(findings);
        console.log(c.dim(`  ${s.errors} error(s), ${s.warnings} warning(s), ${s.infos} info\n`));
      }
      if (flags.json) console.log(JSON.stringify(all, null, 2));
      return errors ? 1 : 0;
    }
    case 'scan': {
      const text = pos[0] ? readFileSync(pos[0], 'utf8') : readFileSync(0, 'utf8');
      const injection = detectInjection(text);
      const pii = detectPii(text);
      const exfil = detectExfiltration(text, { blockMarkdownImages: true });
      console.log(JSON.stringify({ injection, pii, exfiltration: exfil }, null, 2));
      return injection.flagged || pii.length || exfil.length ? 1 : 0;
    }
    case 'verify-audit': {
      if (!pos[0]) return usage('verify-audit needs <file.jsonl>');
      if (flags.expect === '') return usage('--expect needs a checkpoint, for example from an earlier verify-audit');
      const r = AuditLog.verifyFile(pos[0], {
        key: process.env.AGENT_GUARD_AUDIT_KEY || undefined,
        expect: typeof flags.expect === 'string' ? flags.expect : undefined,
      });
      if (r.ok) {
        console.log(c.green(`✓ audit log intact: ${r.count} entries${flags.expect ? ', checkpoint matches' : ''}`));
        console.log(c.dim(`checkpoint ${r.checkpoint}`));
        return 0;
      }
      console.error(c.red(`✗ audit log broken at entry ${r.brokenAt}: ${r.reason}`));
      return 1;
    }
    default:
      return usage(`unknown command "${cmd}"`);
  }
}

function usage(msg: string): number {
  console.error(`${msg}\n\n${HELP}`);
  return 2;
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error(c.red(err instanceof Error ? err.message : String(err)));
    process.exit(2);
  },
);
