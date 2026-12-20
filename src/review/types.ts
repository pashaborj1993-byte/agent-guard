/** Shared types for `agent-guard review`: a multi-engine security review of an agent or workflow. */

export type ReviewSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_RANK: Record<ReviewSeverity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** OWASP Top 10 for Agentic Applications (2026) identifiers. */
export type AsiId = 'ASI01' | 'ASI02' | 'ASI03' | 'ASI04' | 'ASI05' | 'ASI06' | 'ASI07' | 'ASI08' | 'ASI09' | 'ASI10';

/** The six practical areas the report is grouped by. */
export type AreaId = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';

export interface Evidence {
  file?: string;
  line?: number;
  excerpt?: string;
}

/** One problem reported by one engine. */
export interface EngineFinding {
  /** Stable rule id for deterministic findings (e.g. AGR-A01); free text for LLM findings. */
  rule?: string;
  category: AsiId;
  severity: ReviewSeverity;
  title: string;
  description: string;
  evidence: Evidence[];
  /** Concrete, ordered steps to fix it. */
  fix: string[];
  confidence?: number;
}

export interface SourceFile {
  /** Path relative to the review root, with forward slashes. */
  path: string;
  content: string;
  kind: 'code' | 'prompt' | 'config' | 'mcp' | 'n8n' | 'policy' | 'other';
}

export interface ReviewTarget {
  root: string;
  files: SourceFile[];
  skipped: string[];
}

export interface EngineResult {
  engine: string;
  /** e.g. "anthropic/claude-opus-5-5" */
  label: string;
  status: 'ok' | 'error' | 'skipped';
  error?: string;
  findings: EngineFinding[];
  ms: number;
  usage?: { input_tokens?: number; output_tokens?: number };
}

/** A finding after merging what several engines said about the same problem. */
export interface ConsensusFinding extends EngineFinding {
  id: string;
  area: AreaId;
  /** Engines that reported this problem. */
  engines: string[];
  /** engines.length / engines that ran successfully. */
  agreement: number;
}

export interface ProbeResult {
  id: string;
  title: string;
  category: AsiId;
  status: 'pass' | 'fail' | 'error' | 'skipped';
  detail: string;
  fix: string[];
}

/** What the deterministic engine learned about the agent: capabilities and existing safeguards. */
export interface AgentProfile {
  frameworks: string[];
  privateData: Evidence[];
  untrustedInput: Evidence[];
  externalActions: Evidence[];
  safeguards: Evidence[];
  trifecta: boolean;
}

export interface ReviewReport {
  tool: string;
  version: string;
  target: string;
  startedAt: string;
  files: number;
  engines: EngineResult[];
  findings: ConsensusFinding[];
  probes: ProbeResult[];
  profile: AgentProfile;
  /** Per OWASP category: how many engines flagged it, out of engines that ran. */
  matrix: Record<AsiId, Record<string, 'flagged' | 'clean' | 'error'>>;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
}
