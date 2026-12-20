import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve, sep } from 'node:path';
import type { ReviewTarget, SourceFile } from './types.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.venv', 'venv', 'env', '__pycache__', '.mypy_cache',
  '.pytest_cache', '.tox', 'coverage', '.turbo', '.cache', 'target', 'vendor', '.idea', '.vscode',
]);
const CODE_EXT = new Set(['.py', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.go', '.rb', '.java', '.kt', '.cs', '.php', '.rs']);
const TEXT_EXT = new Set(['.json', '.yaml', '.yml', '.toml', '.md', '.txt', '.prompt', '.j2', '.jinja', '.env', '.ini', '.cfg']);
const MAX_FILE_BYTES = 256 * 1024;

export interface CollectOptions {
  maxFiles?: number;
}

export function classify(path: string, content: string): SourceFile['kind'] {
  const name = basename(path).toLowerCase();
  const ext = extname(name);
  if (CODE_EXT.has(ext)) return 'code';
  if (/(^|[._-])mcp([._-]|$)|claude_desktop_config|mcp_servers|\.mcp\.json$/.test(name)) return 'mcp';
  if (ext === '.json' && /"nodes"\s*:/.test(content) && /"connections"\s*:/.test(content)) return 'n8n';
  if ((ext === '.json' || ext === '.yaml' || ext === '.yml') && /"?mcpServers"?\s*:/.test(content)) return 'mcp';
  if ((ext === '.yaml' || ext === '.yml') && /^\s*tools\s*:/m.test(content) && /^\s*(default|budgets)\s*:/m.test(content)) return 'policy';
  if (/prompt|system|instructions|agents?\.md|claude\.md|\.prompt$/.test(name)) return 'prompt';
  if (ext === '.md' || ext === '.txt') return 'other';
  return 'config';
}

function isLikelyBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Gather the source files of an agent or workflow: code, prompts, MCP configs, n8n exports, policies. */
export function collectTarget(paths: string[], opts: CollectOptions = {}): ReviewTarget {
  const maxFiles = opts.maxFiles ?? 1500;
  const roots = paths.map((p) => resolve(p));
  const root = roots.length === 1 && statSync(roots[0]).isDirectory() ? roots[0] : process.cwd();
  const files: SourceFile[] = [];
  const skipped: string[] = [];

  const add = (abs: string) => {
    const rel = relative(root, abs).split(sep).join('/') || basename(abs);
    const ext = extname(abs).toLowerCase();
    const name = basename(abs).toLowerCase();
    if (!CODE_EXT.has(ext) && !TEXT_EXT.has(ext) && !name.startsWith('.env') && name !== 'dockerfile') return;
    if (/package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$|poetry\.lock$/.test(name)) return;
    const size = statSync(abs).size;
    if (size > MAX_FILE_BYTES) return void skipped.push(`${rel} (larger than ${MAX_FILE_BYTES / 1024} KB)`);
    if (files.length >= maxFiles) return void skipped.push(`${rel} (file limit ${maxFiles})`);
    const buf = readFileSync(abs);
    if (isLikelyBinary(buf)) return;
    const content = buf.toString('utf8');
    files.push({ path: rel, content, kind: classify(rel, content) });
  };

  const walk = (abs: string) => {
    const st = statSync(abs);
    if (st.isFile()) return add(abs);
    if (!st.isDirectory()) return;
    for (const entry of readdirSync(abs).sort()) {
      if (SKIP_DIRS.has(entry)) continue;
      walk(join(abs, entry));
    }
  };
  for (const r of roots) walk(r);
  return { root, files, skipped };
}

/** 1-based line number of a character offset. */
export function lineAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

export function lineText(content: string, line: number): string {
  return (content.split('\n')[line - 1] ?? '').trim().slice(0, 160);
}
