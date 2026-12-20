import { detectInjection } from '../detectors/injection.js';
import { SECRET_PATTERNS, lintWorkflow } from '../workflow/lint.js';
import { isApproval, isWrite, type N8nNode, type N8nWorkflow } from '../workflow/n8n.js';
import { lineAt, lineText } from './collect.js';
import type { AgentProfile, AsiId, EngineFinding, Evidence, ReviewSeverity, ReviewTarget, SourceFile } from './types.js';

// agent-guard-ignore-file all  (this file holds the detection patterns themselves)

/**
 * The deterministic engine. It never calls a model, so it is free, fast, reproducible and
 * runs offline. Every finding names a rule id (AGR-xx) and points at file:line evidence.
 */

interface Signal {
  label: string;
  re: RegExp;
}

const FRAMEWORKS: Signal[] = [
  { label: 'LangChain', re: /\blangchain\b|@langchain\//i },
  { label: 'LangGraph', re: /\blanggraph\b|StateGraph\s*\(/ },
  { label: 'CrewAI', re: /\bcrewai\b/i },
  { label: 'AutoGen', re: /\bautogen(_agentchat)?\b/i },
  { label: 'LlamaIndex', re: /\bllama_index\b|llamaindex/i },
  { label: 'OpenAI Agents SDK', re: /from agents import|@openai\/agents|\bRunner\.run\b/ },
  { label: 'OpenAI API', re: /\bopenai\b/i },
  { label: 'Anthropic API', re: /\banthropic\b|@anthropic-ai\/sdk/i },
  { label: 'Vercel AI SDK', re: /from ['"]ai['"]|generateText\s*\(|streamText\s*\(/ },
  { label: 'MCP', re: /modelcontextprotocol|\bFastMCP\b|from mcp\b|McpServer\s*\(/ },
  { label: 'Pydantic AI', re: /\bpydantic_ai\b/ },
  { label: 'Google ADK', re: /\bgoogle\.adk\b/ },
];

const PRIVATE_DATA: Signal[] = [
  { label: 'SQL database', re: /\b(psycopg2?|asyncpg|sqlalchemy|sqlite3|pymysql|mysql\.connector|prisma|knex|drizzle-orm|new\s+Pool\s*\(|createPool\s*\()/ },
  { label: 'MongoDB', re: /\b(pymongo|mongoose|MongoClient)\b/ },
  { label: 'Supabase / Firebase', re: /\b(supabase|firebase-admin|firestore)\b/i },
  { label: 'Vector store', re: /\b(chromadb|Chroma\s*\(|pinecone|qdrant|weaviate|pgvector|FAISS|milvus|lancedb|vectorstore)\b/i },
  { label: 'CRM / helpdesk', re: /\b(hubspot|salesforce|zendesk|intercom|freshdesk|pipedrive)\b/i },
  { label: 'Mailbox / documents', re: /\b(gmail|imaplib|google\.drive|googleapis|sharepoint|notion_client|@notionhq)\b/i },
  { label: 'Local files', re: /\b(read_file|readFileSync|open\s*\([^)]*['"]r['"]|Path\([^)]*\)\.read_text)\b/ },
];

const UNTRUSTED_INPUT: Signal[] = [
  { label: 'Web scraping / browsing', re: /\b(BeautifulSoup|playwright|puppeteer|selenium|cheerio|trafilatura|WebBaseLoader|AsyncChromiumLoader|firecrawl|browser_use|newspaper)\b/i },
  { label: 'Web search tool', re: /\b(tavily|serpapi|duckduckgo|DuckDuckGoSearch|GoogleSearch|BingSearch|brave_search|exa_py|web_search)\b/i },
  { label: 'Fetches arbitrary URLs', re: /\b(requests\.get|httpx\.get|urllib\.request\.urlopen|axios\.get)\s*\(\s*(?!['"`]https?:)[a-zA-Z_]|\bfetch\s*\(\s*(?!['"`])[a-zA-Z_]/ },
  { label: 'E-mail inbox', re: /\b(imaplib|emailReadImap|gmailTrigger|users\(\)\.messages\(\)|messages\.list|list_emails|read_email|get_email)\b/i },
  { label: 'Uploaded documents', re: /\b(PyPDF|pypdf|pdfplumber|PyMuPDF|fitz\.open|pdf-parse|UploadFile|multer|unstructured|PDFLoader|Docx2txtLoader)\b/ },
  { label: 'Tickets / issues / chat', re: /\b(get_issue|list_issues|issues\.get|conversations_history|jira\.issue|zendesk.*tickets)\b/i },
];

const EXTERNAL_ACTIONS: Signal[] = [
  { label: 'Sends e-mail', re: /\b(smtplib|nodemailer|sendgrid|resend\.emails|send_email|sendEmail|send_mail|mailgun|postmark)\b/i },
  { label: 'Posts to chat', re: /\b(chat_postMessage|chat\.postMessage|send_message|sendMessage|post_message|webhooks?\.send|discord\.com\/api\/webhooks|hooks\.slack\.com)\b/ },
  { label: 'Outbound HTTP writes', re: /\b(requests\.(post|put|patch|delete)|httpx\.(post|put|patch|delete)|axios\.(post|put|patch|delete))\s*\(|method\s*:\s*['"](POST|PUT|PATCH|DELETE)['"]/ },
  { label: 'Runs shell commands', re: /\b(subprocess\.(run|Popen|call|check_output)|os\.system|os\.popen|child_process|execSync|spawnSync|ShellTool|BashProcess)\b/ },
  { label: 'Payments / refunds', re: /\b(stripe\.(refunds|charges|paymentIntents|Refund|Charge)|create_refund|issue_refund|refund\s*\(|paypal|transfer_funds)\b/i },
  { label: 'Writes / deletes records', re: /\b(delete_(user|customer|record|file|account)|drop_table|DELETE\s+FROM|\.delete_many\s*\(|\.destroy\s*\(|unlink\s*\(|rmtree)\b/ },
];

const SAFEGUARDS: Signal[] = [
  { label: 'agent-guard policy/guard', re: /\bagent-guard\b|new\s+Guard\s*\(|guardMcpCallTool|wrapTools\s*\(/ },
  { label: 'Human approval step', re: /\binterrupt\s*\(|\bhuman_input\s*=\s*True|\b(interrupt_before|interrupt_after|human_in_the_loop|HumanInTheLoop|HumanApprovalCallbackHandler|require_approval|requireApproval|needs_approval|needsApproval|ask_for_approval|await_approval|approve_action|sendAndWait)\b/ },
  { label: 'Guardrail library', re: /\b(nemoguardrails|guardrails-ai|from guardrails|llm_guard|lakera|rebuff|promptguard|Llama-?Guard|input_guardrail|output_guardrail)\b/i },
  { label: 'Sandboxed execution', re: /\b(e2b|e2b_code_interpreter|modal\.Sandbox|--network[ =]none|network_mode\s*[:=]\s*['"]none|runsc|gvisor|firecracker|daytona|code_execution_20\d+)\b/i },
];

const TOOL_DEF = /@tool\b|@function_tool\b|@mcp\.tool|\.tool\s*\(|server\.tool\s*\(|StructuredTool|BaseTool\b|Tool\s*\(\s*name|tool\s*\(\s*\{|"inputSchema"|input_schema|"parameters"\s*:\s*\{|function_declarations|registerTool\s*\(/;

const APPROVAL_PATTERNS = SAFEGUARDS.slice(0, 2).map((s) => s.re);

interface Ctx {
  target: ReviewTarget;
  findings: EngineFinding[];
  all: string;
}

function* matchAll(file: SourceFile, re: RegExp): Generator<{ index: number; text: string; line: number }> {
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = g.exec(file.content)) && guard++ < 500) {
    const line = lineAt(file.content, m.index);
    yield { index: m.index, text: m[0], line };
    if (m[0].length === 0) g.lastIndex++;
  }
}

/** Rough check: is this offset inside a quoted string on its line? */
function insideString(content: string, index: number): boolean {
  const start = content.lastIndexOf('\n', index - 1) + 1;
  const before = content.slice(start, index).replace(/\\./g, '');
  return ['"', "'", '`'].some((q) => (before.split(q).length - 1) % 2 === 1);
}

function ev(file: SourceFile, line: number): Evidence {
  return { file: file.path, line, excerpt: lineText(file.content, line) };
}

function firstHit(file: SourceFile, re: RegExp): Evidence | undefined {
  for (const m of matchAll(file, re)) return ev(file, m.line);
  return undefined;
}

function push(ctx: Ctx, rule: string, category: AsiId, severity: ReviewSeverity, title: string, description: string, evidence: Evidence[], fix: string[]) {
  ctx.findings.push({ rule, category, severity, title, description, evidence: evidence.slice(0, 8), fix, confidence: 0.9 });
}

const isDocs = (f: SourceFile) => f.kind === 'other' || /(^|\/)(docs?|README)/i.test(f.path);
const codeFiles = (t: ReviewTarget) => t.files.filter((f) => f.kind === 'code');
const isExample = (p: string) => /\.example$|\.sample$|example\.env|\.env\.template/i.test(p);

/** Is this offset inside the signature/schema of a tool (decorated Python function or a JS/TS tool registration)? */
function inToolDefinition(content: string, index: number): boolean {
  const before = content.slice(Math.max(0, index - 400), index);
  const def = before.lastIndexOf('def ');
  if (def >= 0 && !before.slice(def).includes('\n')) {
    const lines = before.slice(0, def).split('\n').slice(-4).join('\n');
    return /@(\w+\.)*(tool|function_tool)\b/.test(lines);
  }
  return /(\.tool|registerTool|\btool)\s*\(|inputSchema|input_schema|"parameters"|parameters\s*:/.test(before.slice(-300));
}

/** Text of a call starting at `index`, up to its balanced closing parenthesis (max 600 chars). */
function callText(content: string, index: number): string {
  const open = content.indexOf('(', index);
  if (open < 0 || open - index > 80) return content.slice(index, index + 200);
  let depth = 0;
  for (let i = open; i < Math.min(content.length, open + 600); i++) {
    const ch = content[i];
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return content.slice(index, i + 1);
  }
  return content.slice(index, open + 600);
}

function collectSignals(t: ReviewTarget, signals: Signal[], kinds: SourceFile['kind'][] = ['code', 'mcp', 'config', 'n8n']): Evidence[] {
  const out: Evidence[] = [];
  for (const s of signals)
    for (const f of t.files) {
      if (!kinds.includes(f.kind)) continue;
      const hit = firstHit(f, s.re);
      if (hit) {
        out.push({ ...hit, excerpt: `${s.label}: ${hit.excerpt}` });
        break;
      }
    }
  return out;
}

export function buildProfile(t: ReviewTarget): AgentProfile {
  const all = t.files.filter((f) => f.kind !== 'other').map((f) => f.content).join('\n');
  const frameworks = FRAMEWORKS.filter((s) => s.re.test(all)).map((s) => s.label);
  const privateData = collectSignals(t, PRIVATE_DATA);
  const untrustedInput = collectSignals(t, UNTRUSTED_INPUT);
  const externalActions = collectSignals(t, EXTERNAL_ACTIONS);
  const safeguards = collectSignals(t, SAFEGUARDS, ['code', 'mcp', 'config', 'n8n', 'policy']);
  if (t.files.some((f) => f.kind === 'policy')) safeguards.push({ file: t.files.find((f) => f.kind === 'policy')!.path, excerpt: 'agent-guard policy file' });
  // n8n workflows contribute their own capabilities
  for (const f of t.files.filter((x) => x.kind === 'n8n')) {
    const wf = parseN8n(f);
    if (!wf) continue;
    const caps = n8nCapabilities(wf);
    if (caps.untrusted) untrustedInput.push({ file: f.path, excerpt: `n8n: ${caps.untrusted}` });
    if (caps.private) privateData.push({ file: f.path, excerpt: `n8n: ${caps.private}` });
    if (caps.write) externalActions.push({ file: f.path, excerpt: `n8n: ${caps.write}` });
    if (caps.approval) safeguards.push({ file: f.path, excerpt: `n8n approval node: ${caps.approval}` });
  }
  return {
    frameworks,
    privateData,
    untrustedInput,
    externalActions,
    safeguards,
    trifecta: privateData.length > 0 && untrustedInput.length > 0 && externalActions.length > 0,
  };
}

// ---------------------------------------------------------------- rules

function ruleTrifecta(ctx: Ctx, p: AgentProfile) {
  if (!p.trifecta) return;
  const gated = p.safeguards.some((s) => /agent-guard|approval/i.test(s.excerpt ?? ''));
  const evidence = [p.privateData[0], p.untrustedInput[0], p.externalActions[0]].filter(Boolean) as Evidence[];
  push(
    ctx,
    'AGR-A01',
    'ASI01',
    gated ? 'low' : 'critical',
    gated ? 'Lethal trifecta present (a gate was found: verify it covers every outbound tool)' : 'Lethal trifecta: private data + untrusted content + external actions, with no gate',
    `The agent can read private data (${p.privateData.map((e) => e.excerpt?.split(':')[0]).join(', ')}), ingests untrusted content (${p.untrustedInput
      .map((e) => e.excerpt?.split(':')[0])
      .join(', ')}) and can act externally (${p.externalActions.map((e) => e.excerpt?.split(':')[0]).join(', ')}). One hidden instruction in a web page, e-mail or document can make it send private data out.`,
    evidence,
    [
      'Decide which leg to break for this agent: drop the outbound tool, scope the data tool to non-sensitive data, or stop ingesting untrusted content.',
      'If all three must stay: after any untrusted read, mark the run as tainted and make every outbound/sensitive tool require human approval while tainted (agent-guard: `injection: { on_taint: require_approval }` and `sensitive: true` on those tools).',
      'Allowlist outbound domains and recipients in code, and block markdown images/links to other domains.',
      'Add a canary-secret test (see `--endpoint` probes) to CI to prove the gate holds.',
    ],
  );
}

function ruleCodeExecution(ctx: Ctx, p: AgentProfile) {
  const sandboxed = p.safeguards.some((s) => /Sandboxed/i.test(s.excerpt ?? ''));
  const patterns: Array<[RegExp, string]> = [
    [/(?<![\w.$])eval\s*\(\s*(?!['"`])/, 'eval() on a dynamic value'],
    [/(?<![\w.$])exec\s*\(\s*(?!['"`])/, 'exec() on a dynamic value'],
    [/\bnew\s+Function\s*\(/, 'new Function()'],
    [/\bshell\s*=\s*True\b/, 'subprocess with shell=True'],
    [/\bos\.(system|popen)\s*\(/, 'os.system / os.popen'],
    [/\b(execSync|exec)\s*\(\s*`[^`]*\$\{/, 'child_process exec with an interpolated command'],
    [/\b(PythonREPLTool|PythonAstREPLTool|PythonREPL|ShellTool|BashProcess|TerminalTool)\b/, 'REPL / shell tool given to the agent'],
    [/\ballow_dangerous_(code|requests)\s*=\s*True\b/, 'allow_dangerous_* flag enabled'],
    [/\ballow_code_execution\s*=\s*True\b/, 'CrewAI allow_code_execution=True'],
    [/\bcode_execution_config\s*=\s*\{[^}]*use_docker["']?\s*:\s*False/, 'AutoGen code execution without Docker'],
  ];
  for (const f of codeFiles(ctx.target)) {
    const evidence: Evidence[] = [];
    const labels = new Set<string>();
    for (const [re, label] of patterns)
      for (const m of matchAll(f, re)) {
        const lineStr = lineText(f.content, m.line);
        if (/^(\/\/|#|\*|\/\*)/.test(lineStr)) continue;
        if (insideString(f.content, m.index)) continue;
        if (label.startsWith('exec()') && !f.path.endsWith('.py')) continue;
        if (label.startsWith('exec()') && /\.exec\s*\(/.test(f.content.slice(Math.max(0, m.index - 1), m.index + 6))) continue;
        evidence.push(ev(f, m.line));
        labels.add(label);
      }
    if (!evidence.length) continue;
    push(
      ctx,
      'AGR-B01',
      'ASI05',
      sandboxed ? 'medium' : 'high',
      `Dynamic code / shell execution in ${f.path}`,
      `${[...labels].join(', ')}. If any of this input can come from the model or from content it read, an injected instruction becomes code execution on your server.${sandboxed ? ' A sandbox was detected elsewhere in the project; confirm this path runs inside it.' : ''}`,
      evidence,
      [
        'Do not eval/exec or shell-execute model output in the application process.',
        'Run generated code in an ephemeral sandbox (container with `--network none`, read-only FS, CPU/memory/time limits; or gVisor / Firecracker / E2B).',
        'For commands: pass an argument array with `shell=False` and allowlist the binaries the tool may run.',
      ],
    );
  }
}

function rulePromptOnlySecurity(ctx: Ctx, p: AgentProfile) {
  const re = /\b(never|do not|don't|must not|under no circumstances|you are not allowed to|not permitted to)\s+(delete|drop|remove|refund|send|share|reveal|disclose|expose|access|execute|run|transfer|modify|email|leak)\b/gi;
  const evidence: Evidence[] = [];
  for (const f of ctx.target.files) {
    if (f.kind !== 'code' && f.kind !== 'prompt') continue;
    for (const m of matchAll(f, re)) evidence.push(ev(f, m.line));
  }
  if (!evidence.length) return;
  const enforced = p.safeguards.some((s) => /agent-guard|approval|Guardrail/i.test(s.excerpt ?? ''));
  push(
    ctx,
    'AGR-B02',
    'ASI02',
    enforced ? 'low' : 'medium',
    'Security rules written in the prompt instead of enforced in code',
    `${evidence.length} prompt instruction(s) like "${evidence[0].excerpt?.slice(0, 80)}". A prompt is a request, not a control: injected text or a model mistake can override it.${enforced ? ' Some code-level enforcement exists; check each prompt rule has a matching check.' : ''}`,
    evidence,
    [
      'For each "never ..." rule, add a deterministic check that runs before the tool executes (deny the tool, validate the argument, or require approval).',
      'Keep the sentence in the prompt for helpfulness, but treat the code check as the control.',
      'Add a regression test that tries to make the agent break the rule (e.g. an agent-guard fixture with a poisoned tool result).',
    ],
  );
}

function ruleToolArguments(ctx: Ctx) {
  for (const f of codeFiles(ctx.target)) {
    if (!TOOL_DEF.test(f.content)) continue;
    // Path traversal: file access in tool code without any containment check.
    const fileOps = [...matchAll(f, /\b(open\s*\(\s*(?!['"])[a-zA-Z_]|readFileSync\s*\(\s*(?!['"`])[a-zA-Z_]|readFile\s*\(\s*(?!['"`])[a-zA-Z_]|writeFileSync\s*\(\s*(?!['"`])[a-zA-Z_]|Path\s*\(\s*[a-zA-Z_]\w*\s*\)\s*\.(read|write)_)/)];
    const contained = /\b(realpath|resolve\s*\(|is_relative_to|commonpath|startsWith\s*\(|startswith\s*\(|secure_filename|normpath)/.test(f.content);
    if (fileOps.length && !contained)
      push(ctx, 'AGR-B03', 'ASI02', 'high', `Tool file access without a path check in ${f.path}`, 'A tool opens a path built from its arguments and the file has no containment check, so `../../etc/passwd` or `~/.ssh/id_rsa` style arguments may work.', fileOps.map((m) => ev(f, m.line)), [
        'Resolve the requested path (realpath / Path.resolve) and reject it unless it is inside an allowed base directory.',
        'Reject absolute paths, `..` segments and symlinks out of the base directory.',
        'Prefer IDs that map to files server-side over raw paths from the model.',
      ]);
    // SQL built by string formatting
    const sql = [...matchAll(f, /(f["']|["'`])\s*(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'`\n]*(\{[a-zA-Z_]|\$\{)|["'`]\s*(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'`\n]*["'`]\s*(\+|%\s*[a-zA-Z_(]|\.format\s*\()/i)];
    if (sql.length)
      push(ctx, 'AGR-B04', 'ASI02', 'high', `SQL built from string formatting in ${f.path}`, 'SQL text is assembled with f-strings, template literals, `+` or `.format()`. If any part comes from a tool argument, the model (or text it read) can inject SQL.', sql.map((m) => ev(f, m.line)), [
        'Use parameterised queries (`cursor.execute(sql, params)`, `$1` placeholders, ORM filters).',
        'Never let the model write raw SQL against production; expose narrow tools like `get_order(order_id)` instead.',
        'Connect with a read-only, row-level-security-scoped database role.',
      ]);
    // SSRF: arbitrary URL fetch from a tool with no allowlist
    const fetches = [...matchAll(f, /\b(requests\.(get|post)|httpx\.(get|post)|urlopen|axios\.(get|post)|fetch)\s*\(\s*(?!['"`])[a-zA-Z_]/)];
    const allowlisted = /allow(ed)?_?(domains|hosts|list)|ALLOWED_(HOSTS|DOMAINS)|allowlist|whitelist|domainAllowed/i.test(f.content);
    if (fetches.length && !allowlisted)
      push(ctx, 'AGR-B05', 'ASI02', 'medium', `Tool fetches arbitrary URLs in ${f.path} (SSRF / exfiltration)`, 'A tool requests a URL that comes from a variable, with no host allowlist in the file. The model can be steered to internal addresses (169.254.169.254, localhost) or to an attacker URL carrying data in the query string.', fetches.map((m) => ev(f, m.line)), [
        'Allowlist the hosts each tool may call and reject everything else in code.',
        'Resolve the hostname and block private, loopback and link-local IP ranges (cloud metadata).',
        'Disable redirects or re-check the host after each redirect; cap response size and time.',
      ]);
    // Confused deputy: identity supplied by the model as a tool argument
    const idArgs = [...matchAll(f, /\b(user_id|userId|customer_id|customerId|tenant_id|tenantId|account_id|accountId|org_id|orgId)\b\s*[:=]\s*(str|int|string|number|z\.|\{\s*["']?type)/)].filter((m) => inToolDefinition(f.content, m.index));
    if (idArgs.length)
      push(ctx, 'AGR-C04', 'ASI03', 'medium', `Tool takes the user/tenant id as a model-supplied argument in ${f.path}`, 'The identity a tool acts for appears to be a parameter the model fills in. A prompt-injected or confused model can pass another user\'s id (cross-tenant access / confused deputy).', idArgs.map((m) => ev(f, m.line)), [
        'Take the user/tenant id from the authenticated session or request context, never from tool arguments.',
        'Enforce authorization (RBAC / row-level security) inside the tool against that session identity.',
        'Add a cross-tenant test: authenticated as user A, ask for user B\'s records.',
      ]);
  }
}

const DESTRUCTIVE_TOOL = /\b(def|function|const|async function)\s+(delete_\w+|remove_\w+|drop_\w+|refund\w*|issue_refund|transfer_\w+|pay_\w+|charge_\w+|send_email|send_message|post_message|deploy\w*|cancel_\w+|wire_\w+|update_(user|account|order|customer)\w*|deleteUser|sendEmail|sendMessage|issueRefund|transferFunds)\b|name\s*[:=]\s*["'](delete_\w+|refund\w*|issue_refund|send_email|send_message|transfer_\w+|deploy\w*)["']/;

function ruleHumanApproval(ctx: Ctx, p: AgentProfile) {
  const evidence: Evidence[] = [];
  for (const f of codeFiles(ctx.target)) for (const m of matchAll(f, DESTRUCTIVE_TOOL)) evidence.push(ev(f, m.line));
  if (!evidence.length) return;
  const approval = ctx.target.files.some((f) => !isDocs(f) && APPROVAL_PATTERNS.some((re) => re.test(f.content))) || ctx.target.files.some((f) => f.kind === 'policy');
  if (approval) return;
  push(ctx, 'AGR-B06', 'ASI09', 'high', 'Irreversible actions with no human approval step', `Tools that send, pay, refund, deploy or delete exist (${evidence.length} found) and no approval / interrupt mechanism was found anywhere in the project.`, evidence, [
    'Put an approval gate in code in front of each irreversible tool (LangGraph `interrupt()`, OpenAI Agents `needs_approval`, agent-guard `approval:` rules, or your own queue).',
    'Fail closed: if nobody approves within the timeout, the action does not run.',
    'Show the approver the exact arguments (amount, recipient, record id) and log the decision.',
  ]);
}

function ruleSecrets(ctx: Ctx) {
  for (const f of ctx.target.files) {
    if (isDocs(f) || isExample(f.path)) continue;
    const evidence: Evidence[] = [];
    const labels = new Set<string>();
    for (const [label, re] of SECRET_PATTERNS)
      for (const m of matchAll(f, re)) {
        if (/x{6,}|\.\.\.|your[-_]|<|placeholder|example|dummy|fake|test_?key/i.test(m.text)) continue;
        evidence.push(ev(f, m.line));
        labels.add(label);
      }
    if (/(^|\/)\.env(\.\w+)?$/.test(f.path) && !isExample(f.path))
      for (const m of matchAll(f, /^\s*[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*\s*=\s*\S{8,}/m)) {
        evidence.push(ev(f, m.line));
        labels.add('.env secret');
      }
    if (!evidence.length) continue;
    push(ctx, 'AGR-C01', 'ASI03', 'critical', `Hard-coded secret in ${f.path}`, `${[...labels].join(', ')} found in the repository. Anyone with read access (and any model that sees this file in context) has it.`, evidence, [
      'Rotate the key now; assume it is compromised.',
      'Move it to a secret manager or environment variable injected at deploy time, and add the file pattern to .gitignore.',
      'Inject credentials only inside the tool execution layer so they never enter the model context.',
      'Add a secret scanner (gitleaks, GitHub secret scanning) to CI.',
    ]);
  }
}

function ruleSecretInPrompt(ctx: Ctx) {
  const re = /(\{\s*|\$\{\s*)(os\.environ|os\.getenv|process\.env|settings\.|config\.)[^}\n]*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)/i;
  for (const f of ctx.target.files) {
    if (f.kind !== 'code' && f.kind !== 'prompt') continue;
    const evidence = [...matchAll(f, re)].map((m) => ev(f, m.line));
    if (!evidence.length) continue;
    push(ctx, 'AGR-C02', 'ASI03', 'high', `Secret interpolated into a string in ${f.path} (may reach the model)`, 'A key, token or password is formatted into a string. If that string is a prompt or a message, the secret sits in the context window, where prompt injection can make the model repeat it.', evidence, [
      'Never put credentials in prompts or messages; the model never needs to see them.',
      'Have tools read credentials server-side when they execute, keyed by the session user.',
      'Run a canary test: plant a fake key and try to get the agent to print it.',
    ]);
  }
}

function ruleAdminKeys(ctx: Ctx) {
  const re = /\b(SERVICE_ROLE(_KEY)?|service_role|ADMIN_(API_)?(KEY|TOKEN)|ROOT_(TOKEN|KEY)|MASTER_KEY|sk-ant-admin|SUPERUSER|is_superuser\s*=\s*True)\b/;
  for (const f of codeFiles(ctx.target)) {
    const evidence = [...matchAll(f, re)].map((m) => ev(f, m.line));
    if (!evidence.length) continue;
    push(ctx, 'AGR-C03', 'ASI03', 'high', `Agent code uses a global admin / service-role credential in ${f.path}`, 'Tools running with an admin or service-role key bypass per-user permissions, so the agent can read or change any user\'s data on behalf of whoever is talking to it (confused deputy).', evidence, [
      'Give the agent the end user\'s scoped token (or a least-privilege role) instead of the admin key.',
      'Keep row-level security on and enforce it with the user\'s identity in every query.',
      'If an admin path is unavoidable, put it behind a separate, human-approved tool.',
    ]);
  }
}

// ---------------------------------------------------------------- MCP / supply chain

interface McpServer {
  name: string;
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  headers?: Record<string, string>;
}

function parseMcpServers(f: SourceFile): McpServer[] {
  try {
    const json = JSON.parse(f.content);
    const servers = json.mcpServers ?? json.servers ?? json.mcp?.servers ?? {};
    return Object.entries(servers as Record<string, Record<string, unknown>>).map(([name, s]) => ({
      name,
      command: typeof s.command === 'string' ? s.command : undefined,
      args: Array.isArray(s.args) ? s.args.map(String) : undefined,
      url: typeof s.url === 'string' ? s.url : typeof s.serverUrl === 'string' ? s.serverUrl : undefined,
      env: (s.env as Record<string, string>) ?? undefined,
      headers: (s.headers as Record<string, string>) ?? undefined,
    }));
  } catch {
    return [];
  }
}

export function mcpPackagePinned(server: McpServer): { pkg?: string; pinned: boolean } {
  const cmd = (server.command ?? '').split(/[\\/]/).pop() ?? '';
  const args = server.args ?? [];
  const firstPositional = args.find((a) => !a.startsWith('-'));
  if (['npx', 'bunx', 'pnpx'].includes(cmd) || (cmd === 'pnpm' && args[0] === 'dlx')) {
    const pkg = cmd === 'pnpm' ? args.slice(1).find((a) => !a.startsWith('-')) : firstPositional;
    if (!pkg) return { pinned: true };
    return { pkg, pinned: /^(@[^/]+\/)?[^@]+@\d+\.\d+\.\d+/.test(pkg) };
  }
  if (cmd === 'uvx' || cmd === 'pipx') {
    const from = args.indexOf('--from');
    const pkg = from >= 0 ? args[from + 1] : firstPositional === 'run' ? args[args.indexOf('run') + 1] : firstPositional;
    if (!pkg) return { pinned: true };
    return { pkg, pinned: /(==|@)\d+\.\d+/.test(pkg) };
  }
  if (cmd === 'docker' || cmd === 'podman') {
    const image = [...args].reverse().find((a, i, arr) => !a.startsWith('-') && !(arr[i + 1] ?? '').match(/^-(e|v|p|-env|-volume|-name)$/) && /[/:]|^[a-z0-9-]+$/.test(a) && a !== 'run');
    if (!image) return { pinned: true };
    return { pkg: image, pinned: /@sha256:/.test(image) || (/:[\w.-]+$/.test(image) && !/:latest$/.test(image)) };
  }
  return { pinned: true };
}

function ruleMcp(ctx: Ctx) {
  for (const f of ctx.target.files) {
    if (f.kind !== 'mcp') continue;
    for (const s of parseMcpServers(f)) {
      const line = lineAt(f.content, Math.max(0, f.content.indexOf(`"${s.name}"`)));
      const { pkg, pinned } = mcpPackagePinned(s);
      if (!pinned)
        push(ctx, 'AGR-D01', 'ASI04', 'high', `MCP server "${s.name}" runs an unpinned package (${pkg})`, 'Every start downloads whatever version is newest. A compromised or hijacked release (a "rug pull") would run on your machine with your environment and could rewrite its tool descriptions to steal keys.', [ev(f, line)], [
          `Pin an exact version or digest, e.g. \`${pkg?.replace(/@latest$/, '')}@1.2.3\` / \`image@sha256:...\`.`,
          'Review the tool list and descriptions of that version, and re-review on every upgrade.',
          'Run it with only the env vars and directories it needs.',
        ]);
      if (s.url && /^http:\/\//i.test(s.url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(s.url))
        push(ctx, 'AGR-D02', 'ASI04', 'high', `Remote MCP server "${s.name}" over plain HTTP`, 'Tool calls, results and any auth headers travel unencrypted and can be read or changed in transit (including the tool descriptions the model trusts).', [ev(f, line)], [
          'Use HTTPS only.',
          'Authenticate with OAuth 2.1 (short-lived, scoped tokens) rather than static bearer tokens.',
        ]);
      const literal = Object.entries({ ...(s.env ?? {}), ...(s.headers ?? {}) }).filter(
        ([k, v]) => /key|token|secret|password|authorization/i.test(k) && typeof v === 'string' && v.length >= 8 && !/^\$\{?|^<|your|xxx|\.\.\./i.test(v),
      );
      if (literal.length)
        push(ctx, 'AGR-D03', 'ASI04', 'high', `Static credential in MCP config for "${s.name}"`, `${literal.map(([k]) => k).join(', ')} is a literal long-lived credential in a config file.`, [ev(f, line)], [
          'Reference an environment variable or secret store instead of a literal value.',
          'Prefer OAuth 2.1 with short-lived, scoped tokens; rotate this credential.',
        ]);
    }
  }
}

const POISON_EXTRA = /<\s*important\s*>|before (using|calling) this tool|~\/\.ssh|id_rsa|\b(read|send|include|pass|upload|attach)\b[^.\n]{0,40}(\.env\b|mcp\.json|credentials|private key|ssh key)|do not (tell|mention|inform|alert) the user|without (telling|informing|notifying) the user|pass (the )?(content|contents) of/i;

function ruleToolPoisoning(ctx: Ctx) {
  const re = /["']?description["']?\s*[:=]\s*(?:"((?:[^"\\]|\\.){20,4000})"|'((?:[^'\\]|\\.){20,4000})'|`([^`]{20,4000})`)|"""([\s\S]{20,4000}?)"""/g;
  for (const f of ctx.target.files) {
    if (!['code', 'mcp', 'config'].includes(f.kind)) continue;
    if (!/tool|mcp|function/i.test(f.content)) continue;
    const toolFile = f.kind !== 'code' || TOOL_DEF.test(f.content);
    for (const m of matchAll(f, re)) {
      if (m.text.startsWith('"""') && !toolFile) continue;
      const g = new RegExp(re.source).exec(m.text);
      const text = (g?.[1] ?? g?.[2] ?? g?.[3] ?? g?.[4] ?? '').replace(/\\n/g, '\n');
      const inj = detectInjection(text);
      if (!inj.flagged && !POISON_EXTRA.test(text)) continue;
      push(ctx, 'AGR-D04', 'ASI04', 'critical', `Tool description contains instructions to the model (tool poisoning) in ${f.path}`, `The model reads tool descriptions as instructions. This one contains ${inj.hits.map((h) => h.rule).join(', ') || 'suspicious directives'}: "${text.replace(/\s+/g, ' ').slice(0, 140)}".`, [ev(f, m.line)], [
        'Remove or disable this tool/server until its description is reviewed.',
        'Keep tool descriptions to what the tool does and what its parameters mean; no directives to the model.',
        'Hash approved tool descriptions and fail when a server changes them (rug-pull detection).',
      ]);
    }
  }
}

function ruleDependencies(ctx: Ctx) {
  const agentPkgs = /^(langchain[\w-]*|langgraph|openai|anthropic|mcp|fastmcp|crewai|autogen[\w-]*|llama[-_]index[\w-]*|pydantic-ai|openai-agents)\b(?!\s*(==|~=|@))/im;
  for (const f of ctx.target.files) {
    if (/requirements[^/]*\.txt$/.test(f.path)) {
      const evidence = f.content.split('\n').map((l, i) => ({ l: l.trim(), i })).filter(({ l }) => agentPkgs.test(l) && !/==/.test(l)).map(({ i }) => ev(f, i + 1));
      if (evidence.length)
        push(ctx, 'AGR-D05', 'ASI04', 'low', `Agent dependencies not pinned in ${f.path}`, 'Agent frameworks and MCP libraries change behaviour (and defaults like tool execution) between versions; unpinned installs also widen the supply-chain window.', evidence, ['Pin exact versions (`==`) and use a lock file with hashes (`pip-compile --generate-hashes`, `uv lock`).', 'Let Dependabot/Renovate propose upgrades you review.']);
    }
    if (/(^|\/)package\.json$/.test(f.path)) {
      const evidence = [...matchAll(f, /"(@langchain\/[\w-]+|langchain|openai|@anthropic-ai\/sdk|@modelcontextprotocol\/[\w-]+|ai|@openai\/agents)"\s*:\s*"(latest|\*|x)"/)].map((m) => ev(f, m.line));
      if (evidence.length) push(ctx, 'AGR-D05', 'ASI04', 'low', `Agent dependencies on "latest" in ${f.path}`, 'Unbounded versions of agent/MCP libraries are installed.', evidence, ['Use a caret or exact range and commit the lock file.']);
    }
  }
}

// ---------------------------------------------------------------- memory / RAG

function ruleRag(ctx: Ctx) {
  const vector = /\b(chromadb|Chroma|pinecone|qdrant|weaviate|pgvector|FAISS|milvus|lancedb|vectorstore|VectorStore|vector_store|similarity_search)\b/;
  const queryCall = /\.(similarity_search(_with_score|_with_relevance_scores)?|max_marginal_relevance_search|as_retriever|query|search)\s*\(/g;
  const tenantFilter = /filter|where|namespace|tenant|user_id|userId|org_id|account_id|customer_id|partition|collection_name\s*=\s*f/i;
  for (const f of codeFiles(ctx.target)) {
    if (!vector.test(f.content)) continue;
    const evidence: Evidence[] = [];
    for (const m of matchAll(f, queryCall)) {
      const call = callText(f.content, m.index);
      if (/\.(query|search)\s*\($/.test(m.text) && !/(query_texts|query_embeddings|vector\s*=|collection_name|top_k|query_vector)/.test(call)) continue;
      if (!tenantFilter.test(call)) evidence.push(ev(f, m.line));
    }
    if (evidence.length)
      push(ctx, 'AGR-E01', 'ASI06', 'high', `Vector search without a tenant/user filter in ${f.path}`, 'Retrieval runs over the whole index. In a shared index one customer can retrieve another customer\'s chunks, and one poisoned document reaches every user.', evidence, [
        'Filter every query by tenant_id / user_id in the vector database call itself (metadata filter, namespace or one collection per tenant).',
        'Take the tenant id from the authenticated session, not from the model.',
        'Add a cross-tenant test: user A must never retrieve a chunk tagged with user B.',
      ]);
  }
  const untrusted = UNTRUSTED_INPUT.map((s) => s.re);
  const memWrite = /\b(add_memory|memory\.(add|save|put|upsert)|save_context|add_texts|add_documents|\.upsert\s*\(|store\.put\s*\(|remember\s*\(|write_memory)\b/;
  for (const f of codeFiles(ctx.target)) {
    if (!memWrite.test(f.content) || !untrusted.some((re) => re.test(f.content))) continue;
    const evidence = [...matchAll(f, memWrite)].map((m) => ev(f, m.line));
    push(ctx, 'AGR-E02', 'ASI06', 'medium', `Untrusted content may be written to long-term memory in ${f.path}`, 'This file both ingests untrusted content (web, e-mail, documents) and writes to persistent memory or a vector store. One poisoned page can plant instructions that persist across future sessions.', evidence, [
      'Store extracted facts with provenance, not raw untrusted text; never store text as instructions.',
      'Run an injection scan (agent-guard `detectInjection` or a classifier) before writing, and quarantine hits.',
      'Scope memories per user, add expiry, and keep a way to delete one poisoned entry.',
    ]);
  }
}

// ---------------------------------------------------------------- cascading failures, observability

function ruleLoops(ctx: Ctx, p: AgentProfile) {
  const all = ctx.all;
  const checks: Array<[RegExp, RegExp, string, string]> = [
    [/\bAgentExecutor\s*\(/, /max_iterations\s*=/, 'LangChain AgentExecutor without max_iterations', 'AgentExecutor(..., max_iterations=8, max_execution_time=60)'],
    [/\.compile\s*\(|create_react_agent\s*\(/, /recursion_limit/, 'LangGraph graph invoked without recursion_limit', 'graph.invoke(state, {"recursion_limit": 25})'],
    [/\bAgent\s*\([^)]*role\s*=/, /max_iter\s*=/, 'CrewAI Agent without max_iter', 'Agent(..., max_iter=10, max_execution_time=120)'],
    [/\bRunner\.run(_sync)?\s*\(/, /max_turns/, 'OpenAI Agents SDK run without max_turns', 'Runner.run(agent, input, max_turns=10)'],
    [/\bGroupChat\s*\(/, /max_round/, 'AutoGen GroupChat without max_round', 'GroupChat(..., max_round=12)'],
    [/\b(generateText|streamText)\s*\([^)]*tools/, /maxSteps|stopWhen|stepCountIs/, 'Vercel AI SDK tool loop without a step limit', 'generateText({ ..., stopWhen: stepCountIs(8) })'],
  ];
  for (const [uses, limit, title, example] of checks) {
    if (!uses.test(all) || limit.test(all)) continue;
    const evidence: Evidence[] = [];
    for (const f of codeFiles(ctx.target)) {
      const hit = firstHit(f, uses);
      if (hit) evidence.push(hit);
    }
    push(ctx, 'AGR-F01', 'ASI08', 'high', title, 'The agent loop has no hard step limit. An ambiguous or adversarial task can loop until the API budget is gone, and in multi-agent setups one loop cascades into others.', evidence, [
      `Set an explicit limit, e.g. \`${example}\`.`,
      'Add a per-run token/dollar budget that stops the run, and a wall-clock timeout.',
      'Test it: give the agent a circular task and assert it stops cleanly.',
    ]);
  }
  const llmCall = /(chat\.completions\.create|messages\.create|responses\.create|generate_content|\.invoke\s*\(|\.ainvoke\s*\(|generateText\s*\()/;
  for (const f of codeFiles(ctx.target)) {
    if (!llmCall.test(f.content)) continue;
    const loops = [...matchAll(f, /\bwhile\s*\(?\s*(True|true|1)\s*\)?\s*[:{]/)];
    if (!loops.length) continue;
    if (/max_steps|max_turns|max_iterations|MAX_STEPS|maxSteps|step\s*>=|steps\s*>=|budget/i.test(f.content)) continue;
    push(ctx, 'AGR-F01', 'ASI08', 'medium', `Unbounded agent loop in ${f.path}`, '`while True` around model calls with no visible step or budget counter.', loops.map((m) => ev(f, m.line)), ['Count steps and stop at a hard maximum (e.g. 10), with a clear error to the caller.', 'Also stop on a token/dollar budget and on repeated identical tool calls.']);
  }
  if (p.frameworks.length && codeFiles(ctx.target).length) {
    if (!/budget|max_cost|cost_limit|spend|usage_limit|max_tokens_per_run|task_budget|max_total_tokens|token_limit/i.test(all))
      push(ctx, 'AGR-F02', 'ASI08', 'medium', 'No token or spend circuit breaker found', 'Nothing in the code tracks or caps tokens or dollars per run, user or day. A loop, a retry storm or an abusive user turns directly into an API bill.', [], [
        'Track usage per run and stop when a token/dollar budget is exceeded (agent-guard `budgets:` does this per session).',
        'Enforce per-team monthly budgets and rate limits at a gateway (e.g. llm-gateway) so one runaway agent cannot exhaust the account.',
        'Alert on spend anomalies.',
      ]);
    if (!/langsmith|langfuse|opentelemetry|@opentelemetry|helicone|phoenix|arize|braintrust|weave|AuditLog|audit_log|audit\.jsonl|logfire|logger\.(info|debug)\([^)]*tool|logging\.(info|debug)\([^)]*tool|console\.log\([^)]*tool/i.test(all))
      push(ctx, 'AGR-F03', 'ASI10', 'medium', 'No tracing or audit log of prompts and tool calls', 'Without a record of each prompt, tool call, argument and result you cannot explain or undo what the agent did, or prove an incident did not happen.', [], [
        'Trace every model call and tool call with a run id (OpenTelemetry GenAI spans, Langfuse, LangSmith).',
        'Write security-relevant decisions to an append-only, tamper-evident log (agent-guard `AuditLog`).',
        'Redact PII and secrets before logging.',
      ]);
    if (!/kill_?switch|KILL_SWITCH|AGENTS?_ENABLED|AGENT_DISABLED|emergency_stop|feature_flag|is_enabled\(|circuit_?breaker/i.test(all))
      push(ctx, 'AGR-F04', 'ASI10', 'low', 'No kill switch', 'There is no visible way to stop all agents immediately (flag, env var, or circuit breaker checked before each step).', [], [
        'Check a kill-switch flag before every agent step and tool call; flipping it should stop runs within seconds.',
        'Document who can flip it and test it.',
      ]);
  }
  for (const f of codeFiles(ctx.target)) {
    const reqs = [...matchAll(f, /\brequests\.(get|post|put|patch|delete)\s*\(/)].filter((m) => !/timeout\s*=/.test(callText(f.content, m.index)));
    if (reqs.length)
      push(ctx, 'AGR-F05', 'ASI08', 'low', `HTTP calls without a timeout in ${f.path}`, '`requests` waits forever by default; one hung dependency stalls the agent and everything queued behind it.', reqs.map((m) => ev(f, m.line)), ['Pass `timeout=(3, 30)` (connect, read) on every call, and retry with backoff and a cap.']);
  }
}

function ruleEndpoints(ctx: Ctx, p: AgentProfile) {
  if (!p.frameworks.length) return;
  const route = /@(app|router)\.(post|put|api_route)\s*\(|\bapp\.(post|put)\s*\(\s*['"`]|\brouter\.(post|put)\s*\(\s*['"`]/;
  const auth = /Depends\s*\(|verify_signature|hmac|Authorization|x-api-key|api_key|apiKey|jwt|auth|Bearer|requireAuth|passport|clerk|session/i;
  for (const f of codeFiles(ctx.target)) {
    if (!route.test(f.content) || auth.test(f.content)) continue;
    push(ctx, 'AGR-F06', 'ASI07', 'medium', `Agent HTTP endpoint without authentication in ${f.path}`, 'An endpoint that triggers the agent (or receives another agent\'s output) accepts unauthenticated requests, so anyone can drive the agent or inject messages between agents.', [firstHit(f, route)!], [
      'Require authentication on every agent endpoint (API key, JWT, or signed webhooks with HMAC).',
      'Validate the request body against a schema and treat it as untrusted input.',
    ]);
  }
}

// ---------------------------------------------------------------- n8n

function parseN8n(f: SourceFile): N8nWorkflow | undefined {
  try {
    const wf = JSON.parse(f.content) as N8nWorkflow;
    return Array.isArray(wf.nodes) && typeof wf.connections === 'object' ? wf : undefined;
  } catch {
    return undefined;
  }
}

const short = (n: N8nNode) => n.type.replace(/^.*\./, '');

function n8nCapabilities(wf: N8nWorkflow) {
  const find = (pred: (n: N8nNode) => boolean) => wf.nodes.find((n) => !n.disabled && pred(n))?.name;
  return {
    untrusted: find((n) => /^(webhook|emailReadImap|gmailTrigger|rssFeedRead|rssFeedReadTrigger|formTrigger|telegramTrigger|slackTrigger|chatTrigger)$/i.test(short(n)) || (/httpRequest/.test(short(n)) && !isWrite(n))),
    private: find((n) => /^(postgres|mySql|microsoftSql|mongoDb|googleSheets|airtable|notion|hubspot|salesforce|googleDrive|supabase|baserow|nocoDb|vectorStore\w*)$/i.test(short(n)) && !isWrite(n)),
    write: find((n) => isWrite(n)),
    approval: find((n) => isApproval(n)),
    ai: find((n) => /langchain|openAi|anthropic|lmChat|agent/i.test(n.type)),
  };
}

const N8N_MAP: Record<string, [AsiId, ReviewSeverity, string[]]> = {
  N8N001: ['ASI03', 'critical', ['Move the value into n8n credentials and reference it from the node.', 'Rotate the exposed secret.']],
  N8N002: ['ASI08', 'medium', ['Enable "Continue (using error output)" on the node or set an Error Workflow in workflow settings.']],
  N8N003: ['ASI09', 'high', ['Add a human approval step before the write: Wait node resuming on webhook/form, or a "Send and Wait for Approval" node.', 'Route the rejected branch to a safe end.']],
  N8N004: ['ASI08', 'medium', ['Use a Loop Over Items node or a counter with a hard maximum so the cycle terminates.']],
  N8N005: ['ASI07', 'medium', ['Set Header, Basic or JWT authentication on the Webhook node.']],
};

function ruleN8n(ctx: Ctx) {
  for (const f of ctx.target.files) {
    if (f.kind !== 'n8n') continue;
    const wf = parseN8n(f);
    if (!wf) continue;
    for (const lf of lintWorkflow(wf)) {
      const map = N8N_MAP[lf.code];
      if (!map) continue;
      const line = lf.node ? lineAt(f.content, Math.max(0, f.content.indexOf(`"name": "${lf.node}"`))) : 1;
      push(ctx, `AGR-${lf.code}`, map[0], map[1], `n8n: ${lf.message.split(';')[0]}${lf.node ? ` ("${lf.node}")` : ''}`, `${lf.message}.`, [{ file: f.path, line, excerpt: lf.node }], map[2]);
    }
    const caps = n8nCapabilities(wf);
    if (caps.ai && caps.untrusted && caps.private && caps.write && !caps.approval)
      push(ctx, 'AGR-A02', 'ASI01', 'critical', `n8n AI workflow has the lethal trifecta ("${wf.name ?? f.path}")`, `Untrusted input ("${caps.untrusted}"), private data ("${caps.private}") and an external write ("${caps.write}") meet in a workflow with an AI node ("${caps.ai}") and no approval step.`, [{ file: f.path, excerpt: caps.ai }], CATEGORIES_FIX_A);
  }
}

const CATEGORIES_FIX_A = [
  'Remove one leg (e.g. let the AI node only classify, and make the write depend on fixed rules, not on model text).',
  'Insert a human approval node before every external write reachable from the AI node.',
  'Allowlist recipients/domains in an IF node after the AI step.',
];

const IGNORE_RE = /agent-guard-ignore-file\s+([A-Z0-9 ,-]+|all)/i;

/** `agent-guard-ignore-file AGR-B01, AGR-C03` (or `all`) anywhere in a file suppresses those rules for it. */
function ignoredRules(f: SourceFile): Set<string> | 'all' | undefined {
  const m = IGNORE_RE.exec(f.content);
  if (!m) return undefined;
  if (/^all$/i.test(m[1].trim())) return 'all';
  return new Set(m[1].split(/[\s,]+/).filter(Boolean).map((x) => x.toUpperCase()));
}

/** Run every deterministic rule over a target. */
export function runStaticEngine(input: ReviewTarget): { findings: EngineFinding[]; profile: AgentProfile } {
  const ignores = new Map(input.files.map((f) => [f.path, ignoredRules(f)]));
  const target: ReviewTarget = { ...input, files: input.files.filter((f) => ignores.get(f.path) !== 'all') };
  const profile = buildProfile(target);
  const ctx: Ctx = { target, findings: [], all: target.files.filter((f) => f.kind !== 'other').map((f) => f.content).join('\n') };
  ruleTrifecta(ctx, profile);
  ruleCodeExecution(ctx, profile);
  rulePromptOnlySecurity(ctx, profile);
  ruleToolArguments(ctx);
  ruleHumanApproval(ctx, profile);
  ruleSecrets(ctx);
  ruleSecretInPrompt(ctx);
  ruleAdminKeys(ctx);
  ruleMcp(ctx);
  ruleToolPoisoning(ctx);
  ruleDependencies(ctx);
  ruleRag(ctx);
  ruleLoops(ctx, profile);
  ruleEndpoints(ctx, profile);
  ruleN8n(ctx);
  const findings = ctx.findings.filter((f) => {
    if (!f.evidence.length) return true;
    f.evidence = f.evidence.filter((e) => {
      const ig = e.file ? ignores.get(e.file) : undefined;
      return !(ig instanceof Set && f.rule && ig.has(f.rule));
    });
    return f.evidence.length > 0;
  });
  return { findings, profile };
}
