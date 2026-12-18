import type { ConfigFile, InstructionDoc } from './types';

const norm = (p: string): string => p.replace(/\\/g, '/').toLowerCase();

/** Rules folders that agents read, with any markdown file inside. */
const RULE_FOLDER =
  /(^|\/)\.(cursor\/rules|windsurf\/rules|clinerules|roo\/rules[^/]*|kiro\/steering|amazonq\/rules|continue\/rules)\/.+\.(md|mdc|txt)$/;

/** Work out what kind of instruction file a path is, or undefined when it is not one. */
/** With `strict`, only the file names and folders agents are known to read; otherwise any markdown file counts. */
export function instructionKind(path: string, strict = false): InstructionDoc['kind'] | undefined {
  const p = norm(path);
  if (/(^|\/)skill\.md$/.test(p)) return 'skill';
  if (/(^|\/)\.(claude|codex|gemini|opencode)\/(commands|prompts)\/.+\.md$/.test(p)) return 'command';
  if (/(^|\/)\.github\/prompts\/.+\.prompt\.md$/.test(p)) return 'command';
  if (/(^|\/)\.(claude|github|opencode)\/agents\/.+\.md$/.test(p)) return 'agent';
  if (/(^|\/)(agents|claude|claude\.local|gemini|copilot-instructions)\.md$/.test(p)) return 'instructions';
  if (/(^|\/)\.github\/instructions\/.+\.md$/.test(p)) return 'instructions';
  if (/(^|\/)\.(cursorrules|windsurfrules|clinerules)$/.test(p)) return 'instructions';
  if (RULE_FOLDER.test(p)) return 'instructions';
  if (!strict && /\.(md|mdc|markdown)$/.test(p)) return 'instructions';
  return undefined;
}

const LABEL: Record<InstructionDoc['kind'], string> = {
  skill: 'Agent skill',
  instructions: 'Agent instructions',
  command: 'Agent command',
  agent: 'Subagent',
};

export function instructionLabel(path: string, kind: InstructionDoc['kind']): string {
  const name = norm(path).split('/').pop() ?? '';
  if (kind === 'instructions') {
    if (name === 'agents.md') return 'AGENTS.md';
    if (name === 'claude.md' || name === 'claude.local.md') return 'CLAUDE.md';
    if (name === 'gemini.md') return 'GEMINI.md';
    if (name === 'copilot-instructions.md') return 'Copilot instructions';
    if (name.endsWith('.mdc') || norm(path).includes('.cursor/')) return 'Cursor rules';
  }
  return LABEL[kind];
}

/** Split a comma list, leaving commas inside brackets alone. */
function splitTools(value: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of value) {
    if (ch === '(' || ch === '[') depth++;
    if (ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out.map((s) => s.trim().replace(/^["']|["']$/g, '')).filter((s) => s.length > 0);
}

/** Read `allowed-tools` from YAML front matter. Handles a comma list, an inline list and a block list. */
export function frontMatterTools(text: string): { tools: string[]; line?: number } {
  const lines = text.split(/\r?\n/);
  if ((lines[0] ?? '').trim() !== '---') return { tools: [] };
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (line.trim() === '---' || line.trim() === '...') break;
    const m = /^allowed[-_]tools\s*:\s*(.*)$/i.exec(line);
    if (!m) continue;
    const rest = (m[1] ?? '').trim();
    if (rest.startsWith('[') && rest.endsWith(']')) return { tools: splitTools(rest.slice(1, -1)), line: i + 1 };
    if (rest.length > 0) return { tools: splitTools(rest), line: i + 1 };
    const tools: string[] = [];
    for (let j = i + 1; j < lines.length; j++) {
      const item = /^\s*-\s+(.+?)\s*$/.exec(lines[j] ?? '');
      if (!item) break;
      tools.push((item[1] ?? '').replace(/^["']|["']$/g, ''));
    }
    return { tools, line: i + 1 };
  }
  return { tools: [] };
}

export function parseInstructionFile(path: string, text: string, opts: { user?: boolean } = {}): ConfigFile {
  const kind = instructionKind(path) ?? 'instructions';
  const { tools, line } = frontMatterTools(text);
  const doc: InstructionDoc = {
    kind,
    scope: opts.user ? 'user' : 'project',
    text,
    allowedTools: tools,
    ...(line !== undefined ? { allowedToolsLine: line } : {}),
  };
  return { path, client: instructionLabel(path, kind), servers: [], warnings: [], instructions: doc };
}
