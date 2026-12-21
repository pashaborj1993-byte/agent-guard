import { readFileSync } from 'node:fs';

export interface N8nNode {
  id?: string;
  name: string;
  type: string;
  typeVersion?: number;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
  disabled?: boolean;
  onError?: 'stopWorkflow' | 'continueRegularOutput' | 'continueErrorOutput';
  continueOnFail?: boolean;
  /** Free-text node notes. `agent-guard-ignore N8N003` suppresses that rule for this node. */
  notes?: string;
}

export interface N8nConnection {
  node: string;
  type: string;
  index: number;
}

export interface N8nWorkflow {
  name?: string;
  nodes: N8nNode[];
  /** connections[sourceName].main[outputIndex] = targets */
  connections: Record<string, { main?: (N8nConnection[] | null)[] }>;
  settings?: { errorWorkflow?: string; [k: string]: unknown };
}

export function loadWorkflow(path: string): N8nWorkflow {
  const wf = JSON.parse(readFileSync(path, 'utf8')) as N8nWorkflow;
  if (!Array.isArray(wf.nodes) || typeof wf.connections !== 'object') throw new Error(`${path} is not an n8n workflow export (nodes/connections missing)`);
  return wf;
}

export const shortType = (n: N8nNode) => n.type.replace(/^@?[\w-]+\/[\w-]+\./, '').replace(/^n8n-nodes-base\./, '');

export function isTrigger(n: N8nNode): boolean {
  const t = shortType(n);
  return /trigger$/i.test(t) || t === 'webhook' || t === 'start';
}

export function isErrorTrigger(n: N8nNode): boolean {
  return shortType(n) === 'errorTrigger';
}

/** Nodes that pause for a human: Wait-for-webhook/form, "send and wait" operations, or nodes named like an approval. */
export function isApproval(n: N8nNode): boolean {
  const t = shortType(n);
  const p = n.parameters ?? {};
  if (t === 'wait' && ['webhook', 'form'].includes(String(p.resume ?? ''))) return true;
  if (p.operation === 'sendAndWait') return true;
  if (/approval/i.test(t)) return true;
  return /\bapprov/i.test(n.name) && !isWrite(n, true);
}

const WRITE_TYPES = new Set([
  'emailSend', 'gmail', 'microsoftOutlook', 'slack', 'telegram', 'discord', 'mattermost', 'twilio', 'whatsApp',
  'stripe', 'paypal', 'postgres', 'mySql', 'microsoftSql', 'mongoDb', 'redis', 'googleSheets', 'airtable', 'notion',
  'hubspot', 'salesforce', 'pipedrive', 'zendesk', 'jira', 'github', 'gitlab', 'shopify', 'wooCommerce', 'ftp', 'awsS3',
  'googleDrive', 'dropbox', 'executeCommand', 'ssh', 'baserow', 'supabase', 'nocoDb',
]);
const READ_OPERATIONS = /^(get|getAll|search|read|list|lookup|find|select|download|executeQuery_read)$/i;

/** True when the node changes something outside n8n (sends, pays, writes, deletes). */
export function isWrite(n: N8nNode, ignoreApproval = false): boolean {
  if (n.disabled) return false;
  const t = shortType(n);
  const p = n.parameters ?? {};
  if (!ignoreApproval && p.operation === 'sendAndWait') return false;
  if (t === 'httpRequest' || t === 'httpRequestTool') {
    const method = String(p.method ?? p.requestMethod ?? 'GET').toUpperCase();
    return ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  }
  if (t === 'executeCommand' || t === 'ssh') return true;
  if (WRITE_TYPES.has(t)) {
    const op = String(p.operation ?? '');
    return !op || !READ_OPERATIONS.test(op);
  }
  return false;
}

export function outgoing(wf: N8nWorkflow, name: string): N8nConnection[][] {
  return (wf.connections[name]?.main ?? []).map((targets) => targets ?? []);
}

export function nodeByName(wf: N8nWorkflow): Map<string, N8nNode> {
  return new Map(wf.nodes.map((n) => [n.name, n]));
}
