import type { ApprovalCategory, Policy } from './schema.js';

export interface EgressAllowlist {
  /** Explicit `allow_internet` value, false when not set. */
  allowInternet: boolean;
  hosts: string[];
}

/** The policy's egress allowlist, or undefined when the policy declares no `network.egress` block. */
export function egressAllowlist(policy: Policy): EgressAllowlist | undefined {
  const eg = policy.network?.egress;
  if (eg === undefined || eg === null) return undefined;
  if (Array.isArray(eg)) return { allowInternet: false, hosts: eg.map(normalizeHost) };
  return { allowInternet: eg.allow_internet === true, hosts: (eg.allowed_hosts ?? []).map(normalizeHost) };
}

/**
 * Same as egressAllowlist, but a policy without `network.egress` gets the safe default:
 * no internet and an empty allowlist (every outbound host is unauthorized).
 */
export function effectiveEgress(policy: Policy): EgressAllowlist & { declared: boolean } {
  const e = egressAllowlist(policy);
  return e ? { ...e, declared: true } : { allowInternet: false, hosts: [], declared: false };
}

export function normalizeHost(h: string): string {
  let s = h.trim().toLowerCase();
  // Accept URLs in the allowlist ("https://api.example.com/v1" → "api.example.com").
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/.exec(s);
  if (m) s = m[1];
  s = s.replace(/^[^@]*@/, ''); // user@host
  if (!s.startsWith('[') && (s.match(/:/g) ?? []).length === 1) s = s.replace(/:\d+$/, ''); // drop port
  return s.replace(/\.$/, '');
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function ipv4ToInt(ip: string): number | undefined {
  const m = IPV4.exec(ip);
  if (!m) return undefined;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return undefined;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

const GLOBAL = new Set(['*', '*.*', '**', '0.0.0.0', '0.0.0.0/0', '::/0', '::', 'any', 'all']);

/** Entries that match every host. */
export function isGlobalWildcard(entry: string): boolean {
  const e = normalizeHost(entry);
  return GLOBAL.has(e) || /^[\d.]+\/0$/.test(e);
}

/**
 * Entries that open the boundary to everything (or to a whole TLD):
 * `*`, `*.*`, `0.0.0.0/0`, `::/0`, `0.0.0.0`, `*.com`, `com`.
 */
export function isWildcardEntry(entry: string): boolean {
  const e = normalizeHost(entry);
  if (isGlobalWildcard(e)) return true;
  const base = e.replace(/^\*\./, '');
  // A bare TLD ("com", "*.com") covers the whole TLD.
  if (!base.includes('.') && !base.includes(':') && base !== 'localhost') return true;
  return false;
}

/** `api.example.com` is allowed by `example.com` or `*.example.com`; IPs match exactly or by IPv4 CIDR. */
export function hostAllowed(host: string, allowed: string[]): boolean {
  const h = normalizeHost(host);
  const ip = ipv4ToInt(h);
  return allowed.some((raw) => {
    const a = normalizeHost(raw);
    if (isGlobalWildcard(a)) return true;
    const cidr = /^([\d.]+)\/(\d{1,2})$/.exec(a);
    if (cidr) {
      const base = ipv4ToInt(cidr[1]);
      if (base === undefined || ip === undefined) return false;
      const bits = Number(cidr[2]);
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (ip & mask) === (base & mask);
    }
    const base = a.replace(/^\*\./, '');
    return h === base || h.endsWith('.' + base);
  });
}

/** The lower of budgets.max_steps and containment.max_steps. */
export function effectiveMaxSteps(policy: Policy): number | undefined {
  const vals = [policy.budgets?.max_steps, policy.containment?.max_steps].filter((v): v is number => typeof v === 'number');
  return vals.length ? Math.min(...vals) : undefined;
}

export const DEFAULT_APPROVAL_CATEGORIES: ApprovalCategory[] = ['external_writes', 'payments', 'email_sends'];

export function requiredApprovals(policy: Policy): ApprovalCategory[] {
  return policy.containment?.require_human_approval_for ?? DEFAULT_APPROVAL_CATEGORIES;
}
