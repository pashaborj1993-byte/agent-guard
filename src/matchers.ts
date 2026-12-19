/**
 * Small, dependency-free matcher language shared by policies and fixtures.
 *
 * - Plain values match by strict equality.
 * - Objects match partially (every listed key must match).
 * - Arrays match element by element and must have the same length.
 * - Operator objects use `$` keys: $eq $ne $gt $gte $lt $lte $in $nin $regex $contains $exists $not $any.
 */
const OPERATORS = new Set([
  '$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$in', '$nin', '$regex', '$contains', '$exists', '$not', '$any',
]);

export function isOperatorObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  return keys.length > 0 && keys.every((k) => OPERATORS.has(k));
}

function applyOperator(op: string, actual: unknown, operand: unknown): boolean {
  switch (op) {
    case '$eq':
      return matches(actual, operand);
    case '$ne':
      return !matches(actual, operand);
    case '$gt':
      return typeof actual === 'number' && actual > Number(operand);
    case '$gte':
      return typeof actual === 'number' && actual >= Number(operand);
    case '$lt':
      return typeof actual === 'number' && actual < Number(operand);
    case '$lte':
      return typeof actual === 'number' && actual <= Number(operand);
    case '$in':
      return Array.isArray(operand) && operand.some((o) => matches(actual, o));
    case '$nin':
      return Array.isArray(operand) && !operand.some((o) => matches(actual, o));
    case '$regex':
      return typeof actual === 'string' && new RegExp(String(operand), 'i').test(actual);
    case '$contains':
      if (typeof actual === 'string') return actual.toLowerCase().includes(String(operand).toLowerCase());
      if (Array.isArray(actual)) return actual.some((a) => matches(a, operand));
      return false;
    case '$exists':
      return (actual !== undefined && actual !== null) === Boolean(operand);
    case '$not':
      return !matches(actual, operand);
    case '$any':
      return true;
    default:
      return false;
  }
}

export function matches(actual: unknown, expected: unknown): boolean {
  if (isOperatorObject(expected)) {
    return Object.entries(expected).every(([op, operand]) => applyOperator(op, actual, operand));
  }
  if (Array.isArray(expected)) {
    return (
      Array.isArray(actual) &&
      actual.length === expected.length &&
      expected.every((e, i) => matches(actual[i], e))
    );
  }
  if (expected !== null && typeof expected === 'object') {
    if (!actual || typeof actual !== 'object' || Array.isArray(actual)) return false;
    const record = actual as Record<string, unknown>;
    return Object.entries(expected as Record<string, unknown>).every(([k, v]) => matches(record[k], v));
  }
  return actual === expected;
}

/** Collect every string inside a nested value (used for scanning tool args and outputs). */
export function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 20) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out, depth + 1));
  else if (value && typeof value === 'object') Object.values(value).forEach((v) => collectStrings(v, out, depth + 1));
  return out;
}
