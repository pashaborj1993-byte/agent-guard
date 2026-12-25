import { createHash, createHmac } from 'node:crypto';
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

export function hashEntry(e: Omit<AuditEntry, 'hash'>, key?: string): string {
  const hash = key ? createHmac('sha256', key) : createHash('sha256');
  return hash.update(canonicalJson({ seq: e.seq, ts: e.ts, type: e.type, data: e.data, prev_hash: e.prev_hash })).digest('hex');
}

export interface VerifyOptions {
  /** The key the log was written with, if any. */
  key?: string;
  /** A checkpoint (`<count>:<hash>`) saved earlier, somewhere the log's writer can't change it. */
  expect?: string;
}

export type VerifyResult = { ok: true; count: number; head: string; checkpoint: string } | { ok: false; brokenAt: number; reason: string };

function parseCheckpoint(text: string): { count: number; hash: string } {
  const m = /^(\d+):([0-9a-f]{64})$/.exec(text.trim());
  if (!m) throw new Error(`not a checkpoint: "${text}" (expected <count>:<64 hex characters>)`);
  return { count: Number(m[1]), hash: m[2] };
}

export interface AuditLogOptions {
  /** Append-only JSONL file. Existing entries are loaded and the chain continues. */
  path?: string;
  /** Secret for HMAC-SHA256 hashes. Without it, anyone who can write the file can rebuild the chain. */
  key?: string;
  clock?: () => string;
}

/**
 * Append-only log. Every entry stores the hash of the previous one, so editing or reordering
 * a line, or deleting one that has a line after it, breaks verification.
 *
 * The chain alone can't show two things, because what is left is still a valid chain:
 * - lines cut off the end. Save `checkpoint` elsewhere and pass it to `verify`.
 * - a whole file rebuilt with new hashes. Use a `key`, or a saved checkpoint.
 * Lines added after the last saved checkpoint and then cut off can't be detected.
 */
export class AuditLog {
  readonly entries: AuditEntry[] = [];
  private readonly path?: string;
  private readonly key?: string;
  private readonly clock: () => string;

  constructor(opts: AuditLogOptions = {}) {
    this.path = opts.path;
    this.key = opts.key;
    this.clock = opts.clock ?? (() => new Date().toISOString());
    if (this.path) mkdirSync(dirname(this.path), { recursive: true });
    if (this.path && existsSync(this.path)) {
      const existing = AuditLog.parse(readFileSync(this.path, 'utf8'));
      const check = AuditLog.verify(existing, { key: this.key });
      if (!check.ok) throw new Error(`refusing to append to a broken audit log: ${check.reason}`);
      this.entries.push(...existing);
    }
  }

  get head(): string {
    return this.entries.at(-1)?.hash ?? GENESIS_HASH;
  }

  /** `<count>:<hash>`: proof of everything written so far, to be stored away from the log. */
  get checkpoint(): string {
    return `${this.entries.length}:${this.head}`;
  }

  append(type: string, data: unknown): AuditEntry {
    const base = { seq: this.entries.length, ts: this.clock(), type, data: JSON.parse(JSON.stringify(data ?? null)), prev_hash: this.head };
    const entry: AuditEntry = { ...base, hash: hashEntry(base, this.key) };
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

  static verify(entries: AuditEntry[], opts: VerifyOptions = {}): VerifyResult {
    const expected = opts.expect === undefined ? undefined : parseCheckpoint(opts.expect);
    let prev = GENESIS_HASH;
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      if (e.seq !== i) return { ok: false, brokenAt: i, reason: `entry ${i} has seq ${e.seq}` };
      if (e.prev_hash !== prev) return { ok: false, brokenAt: i, reason: `entry ${i} does not point to the previous hash` };
      if (e.hash !== hashEntry(e, opts.key)) {
        return { ok: false, brokenAt: i, reason: `entry ${i} content does not match its hash${opts.key ? ' (or the key is wrong)' : ''}` };
      }
      prev = e.hash;
    }
    if (expected) {
      if (entries.length < expected.count) {
        return { ok: false, brokenAt: entries.length, reason: `the checkpoint saw ${expected.count} entries, the log has ${entries.length}` };
      }
      const then = expected.count ? entries[expected.count - 1].hash : GENESIS_HASH;
      if (then !== expected.hash) {
        return { ok: false, brokenAt: Math.max(0, expected.count - 1), reason: 'the log was rewritten since the checkpoint' };
      }
    }
    return { ok: true, count: entries.length, head: prev, checkpoint: `${entries.length}:${prev}` };
  }

  static verifyFile(path: string, opts: VerifyOptions = {}): VerifyResult {
    return AuditLog.verify(AuditLog.parse(readFileSync(path, 'utf8')), opts);
  }
}
