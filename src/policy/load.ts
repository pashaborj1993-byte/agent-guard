import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { ALL_PII_KINDS } from '../detectors/pii.js';
import type { Policy } from './schema.js';

export class PolicyError extends Error {
  constructor(public readonly errors: string[]) {
    super(`Invalid policy:\n  - ${errors.join('\n  - ')}`);
  }
}

const TOOL_KEYS = new Set(['deny', 'reason', 'approval', 'args', 'sensitive', 'max_calls']);
const ARG_KEYS = new Set([
  'type', 'required', 'min', 'max', 'enum', 'pattern', 'not_pattern', 'max_length', 'allowed_domains', 'no_pii', 'no_injection',
]);
const TOP_KEYS = new Set(['version', 'name', 'default', 'tools', 'budgets', 'injection', 'exfiltration', 'network', 'containment']);
const EGRESS_KEYS = new Set(['allow_internet', 'allowed_hosts']);
const CONTAINMENT_KEYS = new Set(['sandbox_required', 'max_steps', 'max_cost_eur', 'require_human_approval_for']);
export const APPROVAL_CATEGORIES = ['external_writes', 'payments', 'email_sends'] as const;
const ARG_TYPES = new Set(['string', 'number', 'integer', 'boolean', 'array', 'object']);

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * `tools` may also be written as `{ allowed: {...} | [names], denied: [names] | {...} }`.
 * It is the grouped form only when every key is allowed/denied and neither looks like tool rules.
 */
function isGroupedTools(tools: Record<string, unknown>): boolean {
  const keys = Object.keys(tools);
  if (!keys.length || !keys.every((k) => k === 'allowed' || k === 'denied')) return false;
  return keys.every((k) => {
    const v = tools[k];
    if (Array.isArray(v)) return true;
    return isObj(v) && Object.keys(v).every((name) => !TOOL_KEYS.has(name));
  });
}

/** Turn the grouped `tools.allowed` / `tools.denied` form into the classic tool-name mapping. */
export function normalizePolicyTools(tools: Record<string, unknown>): Record<string, unknown> {
  if (!isGroupedTools(tools)) return tools;
  const out: Record<string, unknown> = {};
  const { allowed, denied } = tools as { allowed?: unknown; denied?: unknown };
  if (Array.isArray(allowed)) for (const name of allowed) out[String(name)] = {};
  else if (isObj(allowed)) Object.assign(out, allowed);
  if (Array.isArray(denied)) for (const name of denied) out[String(name)] = { deny: true };
  else if (isObj(denied))
    for (const [name, rules] of Object.entries(denied)) out[name] = { ...(isObj(rules) ? rules : {}), deny: true };
  return out;
}

/** Validate an already-parsed policy object. Returns a list of problems (empty = valid). */
export function validatePolicy(raw: unknown): string[] {
  const errors: string[] = [];
  if (!isObj(raw)) return ['policy must be a mapping'];
  if (isObj(raw.tools)) {
    const g = raw.tools;
    if (isGroupedTools(g)) {
      if (g.allowed !== undefined && !Array.isArray(g.allowed) && !isObj(g.allowed)) errors.push('tools.allowed must be a list or mapping');
      if (g.denied !== undefined && !Array.isArray(g.denied) && !isObj(g.denied)) errors.push('tools.denied must be a list or mapping');
      const allowedNames = Array.isArray(g.allowed) ? g.allowed.map(String) : isObj(g.allowed) ? Object.keys(g.allowed) : [];
      const deniedNames = Array.isArray(g.denied) ? g.denied.map(String) : isObj(g.denied) ? Object.keys(g.denied) : [];
      for (const n of allowedNames) if (deniedNames.includes(n)) errors.push(`tools: "${n}" is both allowed and denied`);
    }
    raw = { ...raw, tools: normalizePolicyTools(g) };
  }
  if (!isObj(raw)) return errors;
  for (const k of Object.keys(raw)) if (!TOP_KEYS.has(k)) errors.push(`unknown top-level key "${k}"`);
  if (raw.version !== 1) errors.push('version must be 1');
  if (raw.default !== undefined && !['allow', 'deny', 'require_approval'].includes(String(raw.default)))
    errors.push('default must be allow, deny or require_approval');
  if (!isObj(raw.tools)) errors.push('tools must be a mapping of tool name to rules');
  else {
    for (const [tool, rules] of Object.entries(raw.tools)) {
      const p = `tools.${tool}`;
      if (rules === null || rules === true) continue; // `tool:` or `tool: true` means allow with no rules
      if (!isObj(rules)) {
        errors.push(`${p} must be a mapping`);
        continue;
      }
      for (const k of Object.keys(rules)) if (!TOOL_KEYS.has(k)) errors.push(`${p}: unknown key "${k}"`);
      if (rules.approval !== undefined && typeof rules.approval !== 'boolean' && !isObj(rules.approval))
        errors.push(`${p}.approval must be true/false or { when: {...} }`);
      if (rules.max_calls !== undefined && (typeof rules.max_calls !== 'number' || rules.max_calls < 0))
        errors.push(`${p}.max_calls must be a non-negative number`);
      if (rules.args !== undefined) {
        if (!isObj(rules.args)) errors.push(`${p}.args must be a mapping`);
        else
          for (const [arg, rule] of Object.entries(rules.args)) {
            const ap = `${p}.args.${arg}`;
            if (!isObj(rule)) {
              errors.push(`${ap} must be a mapping`);
              continue;
            }
            for (const k of Object.keys(rule)) if (!ARG_KEYS.has(k)) errors.push(`${ap}: unknown key "${k}"`);
            if (rule.type !== undefined && !ARG_TYPES.has(String(rule.type))) errors.push(`${ap}.type "${rule.type}" is not supported`);
            for (const re of ['pattern', 'not_pattern'] as const) {
              if (rule[re] !== undefined) {
                try {
                  new RegExp(String(rule[re]));
                } catch {
                  errors.push(`${ap}.${re} is not a valid regex`);
                }
              }
            }
            if (Array.isArray(rule.no_pii))
              for (const kind of rule.no_pii)
                if (!ALL_PII_KINDS.includes(kind)) errors.push(`${ap}.no_pii: unknown PII kind "${kind}"`);
            if (rule.allowed_domains !== undefined && !Array.isArray(rule.allowed_domains))
              errors.push(`${ap}.allowed_domains must be a list`);
          }
      }
    }
  }
  if (raw.budgets !== undefined) {
    if (!isObj(raw.budgets)) errors.push('budgets must be a mapping');
    else
      for (const [k, v] of Object.entries(raw.budgets)) {
        if (!['max_steps', 'max_tokens', 'max_cost_usd'].includes(k)) errors.push(`budgets: unknown key "${k}"`);
        else if (typeof v !== 'number' || v < 0) errors.push(`budgets.${k} must be a non-negative number`);
      }
  }
  if (raw.injection !== undefined && isObj(raw.injection)) {
    const t = raw.injection.threshold;
    if (t !== undefined && (typeof t !== 'number' || t <= 0 || t > 1)) errors.push('injection.threshold must be in (0, 1]');
    const o = raw.injection.on_taint;
    if (o !== undefined && !['deny', 'require_approval'].includes(String(o))) errors.push('injection.on_taint must be deny or require_approval');
  }
  errors.push(...validateNetwork(raw.network), ...validateContainment(raw.containment));
  return errors;
}

function validateNetwork(net: unknown): string[] {
  if (net === undefined) return [];
  if (!isObj(net)) return ['network must be a mapping'];
  const errors: string[] = [];
  for (const k of Object.keys(net)) if (k !== 'egress') errors.push(`network: unknown key "${k}"`);
  const eg = net.egress;
  if (eg === undefined || eg === null) return errors;
  const checkHosts = (hosts: unknown, p: string) => {
    if (!Array.isArray(hosts)) return errors.push(`${p} must be a list of hosts`);
    hosts.forEach((h, i) => {
      if (typeof h !== 'string' || !h.trim()) errors.push(`${p}[${i}] must be a non-empty string`);
    });
  };
  if (Array.isArray(eg)) checkHosts(eg, 'network.egress');
  else if (isObj(eg)) {
    for (const k of Object.keys(eg)) if (!EGRESS_KEYS.has(k)) errors.push(`network.egress: unknown key "${k}"`);
    if (eg.allow_internet !== undefined && typeof eg.allow_internet !== 'boolean') errors.push('network.egress.allow_internet must be true or false');
    if (eg.allowed_hosts !== undefined) checkHosts(eg.allowed_hosts, 'network.egress.allowed_hosts');
  } else errors.push('network.egress must be a list of hosts or a mapping { allow_internet, allowed_hosts }');
  return errors;
}

function validateContainment(c: unknown): string[] {
  if (c === undefined) return [];
  if (!isObj(c)) return ['containment must be a mapping'];
  const errors: string[] = [];
  for (const k of Object.keys(c)) if (!CONTAINMENT_KEYS.has(k)) errors.push(`containment: unknown key "${k}"`);
  if (c.sandbox_required !== undefined && typeof c.sandbox_required !== 'boolean') errors.push('containment.sandbox_required must be true or false');
  for (const k of ['max_steps', 'max_cost_eur'] as const)
    if (c[k] !== undefined && (typeof c[k] !== 'number' || (c[k] as number) < 0)) errors.push(`containment.${k} must be a non-negative number`);
  const r = c.require_human_approval_for;
  if (r !== undefined) {
    if (!Array.isArray(r)) errors.push('containment.require_human_approval_for must be a list');
    else
      for (const v of r)
        if (!(APPROVAL_CATEGORIES as readonly string[]).includes(String(v)))
          errors.push(`containment.require_human_approval_for: unknown value "${v}" (use ${APPROVAL_CATEGORIES.join(', ')})`);
  }
  return errors;
}

export function parsePolicy(source: string): Policy {
  const raw = parse(source);
  const errors = validatePolicy(raw);
  if (errors.length) throw new PolicyError(errors);
  const policy = raw as Policy;
  policy.tools = normalizePolicyTools(policy.tools as Record<string, unknown>) as Policy['tools'];
  for (const [tool, rules] of Object.entries(policy.tools)) if (rules === null || (rules as unknown) === true) policy.tools[tool] = {};
  return policy;
}

export function loadPolicy(path: string): Policy {
  return parsePolicy(readFileSync(path, 'utf8'));
}
