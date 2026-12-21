import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import type { N8nWorkflow } from '../workflow/n8n.js';

/**
 * Static description of an agent: the tools it is given and where it runs.
 * Accepts agent-guard's own format plus OpenAI-style (`{type: function, function: {...}}`)
 * and MCP-style (`{name, description, inputSchema}`) tool definitions.
 */
export interface AgentManifest {
  name?: string;
  /** `true`, or details. `network: none` means tools cannot open connections even if they try. */
  sandbox?: boolean | { type?: string; network?: 'none' | 'restricted' | 'open' };
  tools: AgentToolDef[];
}

export type ToolKind = 'http' | 'fetch' | 'browser' | 'search' | 'email' | 'webhook' | 'payment' | 'write' | 'read' | 'shell';

export interface AgentToolDef {
  name: string;
  description?: string;
  /** What the tool does. Inferred from the name/description when missing. */
  kind?: ToolKind;
  /** Hosts the tool connects to. */
  hosts?: string[];
  host?: string;
  url?: string;
  base_url?: string;
  endpoint?: string;
  /** HTTP method for http/webhook tools; POST/PUT/PATCH/DELETE count as an external write. */
  method?: string;
  /** JSON schema of the tool's input. */
  parameters?: Record<string, unknown>;
  inputSchema?: Record<string, unknown>;
}

export type ReviewTarget =
  | { kind: 'agent'; file: string; manifest: AgentManifest }
  | { kind: 'workflow'; file: string; workflow: N8nWorkflow };

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/** Normalize OpenAI / MCP / mapping-style tool lists into AgentToolDef[]. */
export function normalizeAgentTools(raw: unknown): AgentToolDef[] {
  const list: unknown[] = Array.isArray(raw)
    ? raw
    : isObj(raw)
      ? Object.entries(raw).map(([name, def]) => ({ name, ...(isObj(def) ? def : {}) }))
      : [];
  return list.map((t, i) => {
    if (!isObj(t)) throw new Error(`tools[${i}] must be a mapping`);
    const fn = isObj(t.function) ? t.function : undefined; // OpenAI style
    const merged: Record<string, unknown> = { ...t, ...(fn ?? {}) };
    delete merged.function;
    if (merged.type === 'function') delete merged.type;
    if (typeof merged.name !== 'string' || !merged.name) throw new Error(`tools[${i}] needs a name`);
    if (!merged.parameters && isObj(merged.inputSchema)) merged.parameters = merged.inputSchema;
    if (!merged.parameters && isObj(merged.input_schema)) merged.parameters = merged.input_schema;
    return merged as unknown as AgentToolDef;
  });
}

/** Read an agent manifest or an n8n workflow export (decided by its content). */
export function parseReviewTarget(text: string, file: string): ReviewTarget {
  const raw = file.endsWith('.json') ? JSON.parse(text) : parse(text);
  if (!isObj(raw)) throw new Error(`${file}: expected a mapping`);
  if (Array.isArray(raw.nodes) && isObj(raw.connections)) return { kind: 'workflow', file, workflow: raw as unknown as N8nWorkflow };
  const body = isObj(raw.agent) ? raw.agent : raw;
  if (body.tools === undefined) throw new Error(`${file}: not an agent manifest (no "tools") or n8n workflow (no "nodes"/"connections")`);
  return {
    kind: 'agent',
    file,
    manifest: { name: body.name as string | undefined, sandbox: body.sandbox as AgentManifest['sandbox'], tools: normalizeAgentTools(body.tools) },
  };
}

export function loadReviewTarget(file: string): ReviewTarget {
  return parseReviewTarget(readFileSync(file, 'utf8'), file);
}
