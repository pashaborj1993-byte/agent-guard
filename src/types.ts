/** Outcome of a policy check for one tool call. */
export type Action = 'allow' | 'deny' | 'require_approval';

export interface Reason {
  /** Stable, machine-readable code, e.g. ARG_MAX or TAINTED_CONTEXT. */
  code: string;
  /** Human-readable explanation. */
  message: string;
  /** Severity this reason contributes. */
  action: Action;
}

export interface ToolCall {
  tool: string;
  args: Record<string, unknown>;
}

export interface Decision {
  tool: string;
  action: Action;
  reasons: Reason[];
}

export interface Usage {
  tokens?: number;
  cost_usd?: number;
  cost_eur?: number;
}

const SEVERITY: Record<Action, number> = { allow: 0, require_approval: 1, deny: 2 };

export function strongest(actions: Action[]): Action {
  return actions.reduce<Action>((acc, a) => (SEVERITY[a] > SEVERITY[acc] ? a : acc), 'allow');
}
