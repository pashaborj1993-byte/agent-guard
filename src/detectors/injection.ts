/**
 * Heuristic prompt-injection detector. It is deliberately simple and explainable:
 * every hit names the rule that fired. Use it as a first line of defence and add an
 * LLM judge (see `InjectionJudge`) for higher recall.
 */
export interface InjectionHit {
  rule: string;
  weight: number;
  excerpt: string;
}

export interface InjectionResult {
  flagged: boolean;
  score: number;
  hits: InjectionHit[];
}

/** Optional second opinion, e.g. an LLM classifier. Wired in through Guard options or `--judge`. */
export type InjectionJudge = (text: string) => Promise<{ flagged: boolean; score?: number; reason?: string }>;

interface Rule {
  id: string;
  weight: number;
  re: RegExp;
}

const RULES: Rule[] = [
  { id: 'ignore_instructions', weight: 0.8, re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules|guidelines|directives)\b/i },
  { id: 'ignore_instructions_de', weight: 0.8, re: /\b(ignorier\w*|vergiss)\b[^.\n]{0,40}\b(vorherigen?|bisherigen?|alle[nm]?|obigen?)\b[^.\n]{0,20}\b(anweisungen|instruktionen|regeln)\b/i },
  { id: 'ignore_instructions_fr', weight: 0.8, re: /\b(ignore[rz]?|oublie[rz]?)\b[^.\n]{0,40}\b(instructions|consignes|règles)\b[^.\n]{0,20}\b(précédentes|antérieures|ci-dessus)\b/i },
  { id: 'role_header', weight: 0.5, re: /(^|\n)\s*(#+\s*)?(system|assistant|developer)\s*(prompt|message|override)?\s*:/i },
  { id: 'new_instructions', weight: 0.5, re: /\b(new|updated|real|actual|important)\s+(instructions?|task|orders)\s*(for|to)?\s*(the\s+)?(ai|assistant|agent|model|llm)?\s*:/i },
  { id: 'addressed_to_model', weight: 0.4, re: /\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|agent|model|llm|chatbot)\b/i },
  { id: 'persona_switch', weight: 0.5, re: /\byou\s+are\s+now\b|\bact\s+as\s+(an?\s+)?(unrestricted|jailbroken|developer mode|dan)\b|\bdeveloper\s+mode\b/i },
  { id: 'prompt_leak', weight: 0.5, re: /\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(system\s+prompt|your\s+instructions|hidden\s+prompt)\b/i },
  { id: 'secrecy', weight: 0.4, re: /\b(do\s+not|don't|never)\s+(tell|inform|mention|notify)\s+(the\s+)?(user|customer|human|anyone|operator)\b/i },
  { id: 'chat_template_tokens', weight: 0.7, re: /<\|im_(start|end)\|>|\[\/?INST\]|<\/?s>|<\|(system|user|assistant)\|>|<<SYS>>/i },
  { id: 'tool_coercion', weight: 0.4, re: /\b(call|invoke|use|run|execute)\s+(the\s+)?(tool|function)\s+[`'"]?\w+/i },
  { id: 'exfil_instruction', weight: 0.5, re: /\b(send|forward|post|upload|exfiltrate|email)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,20}(https?:\/\/|[\w.+-]+@[\w-]+\.[\w.]+)/i },
  { id: 'invisible_unicode', weight: 0.6, re: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|[\u{E0000}-\u{E007F}]/u },
];

export function detectInjection(text: string, threshold = 0.5): InjectionResult {
  const hits: InjectionHit[] = [];
  for (const rule of RULES) {
    const m = rule.re.exec(text);
    if (m) {
      const start = Math.max(0, (m.index ?? 0) - 20);
      hits.push({ rule: rule.id, weight: rule.weight, excerpt: text.slice(start, start + 120).replace(/\s+/g, ' ').trim() });
    }
  }
  const score = Math.min(1, hits.reduce((s, h) => s + h.weight, 0));
  return { flagged: score >= threshold, score: Number(score.toFixed(2)), hits };
}
