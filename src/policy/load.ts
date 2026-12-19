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
const TOP_KEYS = new Set(['version', 'name', 'default', 'tools', 'budgets', 'injection', 'exfiltration']);
const ARG_TYPES = new Set(['string', 'number', 'integer', 'boolean', 'array', 'object']);

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/** Validate an already-parsed policy object. Returns a list of problems (empty = valid). */
export function validatePolicy(raw: unknown): string[] {
  const errors: string[] = [];
  if (!isObj(raw)) return ['policy must be a mapping'];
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
  return errors;
}

export function parsePolicy(source: string): Policy {
  const raw = parse(source);
  const errors = validatePolicy(raw);
  if (errors.length) throw new PolicyError(errors);
  const policy = raw as Policy;
  for (const [tool, rules] of Object.entries(policy.tools)) if (rules === null || (rules as unknown) === true) policy.tools[tool] = {};
  return policy;
}

export function loadPolicy(path: string): Policy {
  return parsePolicy(readFileSync(path, 'utf8'));
}
