/** Regex + checksum based PII detection. Tuned for low false positives on EU/US formats. */
export type PiiKind = 'email' | 'phone' | 'iban' | 'credit_card' | 'ipv4' | 'us_ssn';

export const ALL_PII_KINDS: PiiKind[] = ['email', 'phone', 'iban', 'credit_card', 'ipv4', 'us_ssn'];

export interface PiiFinding {
  kind: PiiKind;
  match: string;
  index: number;
}

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const IBAN = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g;
const CARD = /\b\d(?:[ -]?\d){12,18}\b/g;
const PHONE = /(?<![\w.])(?:\+|00)[1-9]\d{0,2}[ .\-/]?(?:\(?\d{1,5}\)?[ .\-/]?){1,5}\d{2,6}(?![\w.])/g;
const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const SSN = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;

export function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

export function ibanValid(raw: string): boolean {
  const iban = raw.replace(/\s+/g, '').toUpperCase();
  if (iban.length < 15 || iban.length > 34) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const value = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of value) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

function scan(text: string, re: RegExp, kind: PiiKind, accept: (m: string) => boolean, out: PiiFinding[]) {
  for (const m of text.matchAll(re)) {
    if (accept(m[0])) out.push({ kind, match: m[0], index: m.index ?? 0 });
  }
}

export function detectPii(text: string, kinds: PiiKind[] = ALL_PII_KINDS): PiiFinding[] {
  const out: PiiFinding[] = [];
  const want = new Set(kinds);
  if (want.has('email')) scan(text, EMAIL, 'email', () => true, out);
  if (want.has('iban')) scan(text, IBAN, 'iban', ibanValid, out);
  if (want.has('credit_card'))
    scan(text, CARD, 'credit_card', (m) => {
      const d = m.replace(/\D/g, '');
      return d.length >= 13 && d.length <= 19 && luhnValid(d);
    }, out);
  if (want.has('phone'))
    scan(text, PHONE, 'phone', (m) => {
      const n = m.replace(/\D/g, '').length;
      return n >= 9 && n <= 15;
    }, out);
  if (want.has('ipv4')) scan(text, IPV4, 'ipv4', () => true, out);
  if (want.has('us_ssn')) scan(text, SSN, 'us_ssn', () => true, out);
  // A card number can look like a phone number; keep the more specific finding.
  return out.filter(
    (f) =>
      !(f.kind === 'phone' && out.some((o) => o !== f && (o.kind === 'credit_card' || o.kind === 'iban') && overlaps(o, f))),
  );
}

function overlaps(a: PiiFinding, b: PiiFinding): boolean {
  return a.index < b.index + b.match.length && b.index < a.index + a.match.length;
}

/** Replace PII with `[REDACTED:<kind>]` markers. */
export function redactPii(text: string, kinds: PiiKind[] = ALL_PII_KINDS): string {
  const findings = detectPii(text, kinds).sort((a, b) => b.index - a.index);
  let result = text;
  let lastStart = Infinity;
  for (const f of findings) {
    if (f.index + f.match.length > lastStart) continue; // skip overlaps
    result = result.slice(0, f.index) + `[REDACTED:${f.kind}]` + result.slice(f.index + f.match.length);
    lastStart = f.index;
  }
  return result;
}
