import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';

export const GENESIS_HASH = '0'.repeat(64);

export interface AuditEntry {
  seq: number;
  ts: string;
  type: string;
  data: unknown;
  prev_hash: string;
  hash: string;
}

/** JSON with sorted keys, so the hash does not depend on property order. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(',')}}`;
}

export function hashEntry(e: Omit<AuditEntry, 'hash'>): string {
  return createHash('sha256').update(canonicalJson({ seq: e.seq, ts: e.ts, type: e.type, data: e.data, prev_hash: e.prev_hash })).digest('hex');
}

export interface AuditLogOptions {
  /** Append-only JSONL file. Existing entries are loaded and the chain continues. */
  path?: string;
  clock?: () => string;
}

/**
 * Tamper-evident, append-only log. Every entry stores the hash of the previous one,
 * so editing, deleting or reordering any line breaks verification from that point on.
 */
export class AuditLog {
  readonly entries: AuditEntry[] = [];
  private readonly path?: string;
  private readonly clock: () => string;

  constructor(opts: AuditLogOptions = {}) {
    this.path = opts.path;
    this.clock = opts.clock ?? (() => new Date().toISOString());
    if (this.path) mkdirSync(dirname(this.path), { recursive: true });
    if (this.path && existsSync(this.path)) {
      const existing = AuditLog.parse(readFileSync(this.path, 'utf8'));
      const check = AuditLog.verify(existing);
      if (!check.ok) throw new Error(`refusing to append to a broken audit log: ${check.reason}`);
      this.entries.push(...existing);
    }
  }

  get head(): string {
    return this.entries.at(-1)?.hash ?? GENESIS_HASH;
  }

  append(type: string, data: unknown): AuditEntry {
    const base = { seq: this.entries.length, ts: this.clock(), type, data: JSON.parse(JSON.stringify(data ?? null)), prev_hash: this.head };
    const entry: AuditEntry = { ...base, hash: hashEntry(base) };
    this.entries.push(entry);
    if (this.path) appendFileSync(this.path, JSON.stringify(entry) + '\n');
    return entry;
  }

  static parse(jsonl: string): AuditEntry[] {
    return jsonl
      .split('\n')
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l) as AuditEntry);
  }

  static verify(entries: AuditEntry[]): { ok: true; count: number; head: string } | { ok: false; brokenAt: number; reason: string } {
    let prev = GENESIS_HASH;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      if (e.seq !== i) return { ok: false, brokenAt: i, reason: `entry ${i} has seq ${e.seq}` };
      if (e.prev_hash !== prev) return { ok: false, brokenAt: i, reason: `entry ${i} does not point to the previous hash` };
      const expected = hashEntry(e);
      if (e.hash !== expected) return { ok: false, brokenAt: i, reason: `entry ${i} content does not match its hash` };
      prev = e.hash;
    }
    return { ok: true, count: entries.length, head: prev };
  }

  static verifyFile(path: string) {
    return AuditLog.verify(AuditLog.parse(readFileSync(path, 'utf8')));
  }
}
