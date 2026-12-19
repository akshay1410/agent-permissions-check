import { existsSync, readdirSync, statSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { instructionKind } from './core/instructions';

export const PROJECT_FILES = [
  '.mcp.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.vscode/settings.json',
  '.gemini/settings.json',
  '.kiro/settings/mcp.json',
  '.amazonq/mcp.json',
  '.roo/mcp.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.codex/config.toml',
  '.zed/settings.json',
  'opencode.json',
  'opencode.jsonc',
];

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', 'target', '.venv', 'venv', '__pycache__', '.next']);
const MAX_INSTRUCTION_FILES = 200;
const MAX_INSTRUCTION_BYTES = 256 * 1024;
const MAX_DEPTH = 6;
const MAX_DIRS = 4000;

/** Instruction and skill files under a folder: AGENTS.md, CLAUDE.md, SKILL.md, rules, prompts and commands. */
export function findInstructionFiles(
  root: string,
  opts: { depth?: number; anyMarkdown?: boolean } = {},
): { files: string[]; truncated: boolean } {
  const depth = opts.depth ?? MAX_DEPTH;
  const files: string[] = [];
  let dirs = 0;
  let truncated = false;
  const walk = (dir: string, level: number): void => {
    if (truncated) return;
    if (++dirs > MAX_DIRS) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && level < depth) walk(full, level + 1);
      } else if (
        e.isFile() &&
        (opts.anyMarkdown ? /\.(md|mdc)$/i.test(e.name) : instructionKind(relative(root, full), true) !== undefined)
      ) {
        try {
          if (statSync(full).size > MAX_INSTRUCTION_BYTES) continue;
        } catch {
          continue;
        }
        if (files.length >= MAX_INSTRUCTION_FILES) {
          truncated = true;
          return;
        }
        files.push(full);
      }
    }
  };
  walk(root, 0);
  return { files, truncated };
}

/** Per-user skills, commands and instruction files, for `--user`. */
export function userInstructionFiles(): string[] {
  const home = homedir();
  const out: string[] = [];
  const fixed = [
    join(home, '.claude', 'CLAUDE.md'),
    join(home, '.codex', 'AGENTS.md'),
    join(home, '.gemini', 'GEMINI.md'),
    join(home, '.config', 'opencode', 'AGENTS.md'),
    join(home, '.copilot', 'copilot-instructions.md'),
  ];
  for (const f of fixed) if (existsSync(f)) out.push(f);
  const folders = [
    join(home, '.claude', 'skills'),
    join(home, '.claude', 'commands'),
    join(home, '.claude', 'agents'),
    join(home, '.agents', 'skills'),
    join(home, '.codex', 'skills'),
    join(home, '.codex', 'prompts'),
  ];
  for (const folder of folders) {
    if (!existsSync(folder)) continue;
    out.push(...findInstructionFiles(folder, { depth: 4, anyMarkdown: true }).files);
  }
  return [...new Set(out)].slice(0, MAX_INSTRUCTION_FILES);
}

/** True for files under the per-user config folders, which settings rules treat as the user's own. */
export function isUserScopePath(abs: string): boolean {
  const home = homedir();
  return ['.claude', '.codex', '.agents', '.gemini', '.copilot'].some((d) => abs.startsWith(join(home, d)));
}

/** Every per-user config location for this system, whether or not the file exists. */
export function userFileCandidates(): string[] {
  const home = homedir();
  const files = [
    join(home, '.cursor', 'mcp.json'),
    join(home, '.claude.json'),
    join(home, '.claude', 'settings.json'),
    join(home, '.codeium', 'windsurf', 'mcp_config.json'),
    join(home, '.gemini', 'settings.json'),
    join(home, '.kiro', 'settings', 'mcp.json'),
    join(home, '.aws', 'amazonq', 'mcp.json'),
    join(home, '.codex', 'config.toml'),
    join(home, '.copilot', 'mcp-config.json'),
    join(home, '.gemini', 'antigravity', 'mcp_config.json'),
    join(home, '.config', 'opencode', 'opencode.json'),
    join(home, '.config', 'amp', 'settings.json'),
  ];
  const os = platform();
  // The per-user app data folder differs by system. VS Code and Claude Desktop both live there.
  const appData =
    os === 'darwin'
      ? join(home, 'Library', 'Application Support')
      : os === 'win32'
        ? (process.env.APPDATA ?? join(home, 'AppData', 'Roaming'))
        : join(home, '.config');
  files.push(
    join(appData, 'Claude', 'claude_desktop_config.json'),
    join(appData, 'Zed', 'settings.json'),
    join(appData, 'Code', 'User', 'mcp.json'),
    join(appData, 'Code', 'User', 'settings.json'),
    join(appData, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
  );
  return files;
}

export function userFiles(): string[] {
  return userFileCandidates().filter((f) => existsSync(f));
}

export interface Targets {
  files: string[];
  missing: string[];
  /** Set when a folder held more instruction files than the scan reads. */
  truncated: boolean;
}

/** Turn command-line paths into config files. A directory means its well-known MCP config files. */
export function resolveTargets(paths: string[], opts: { user: boolean; cwd: string }): Targets {
  const files: string[] = [];
  const missing: string[] = [];
  let truncated = false;
  const inputs = paths.length > 0 ? paths : [opts.cwd];

  for (const input of inputs) {
    const abs = resolve(opts.cwd, input);
    if (!existsSync(abs)) {
      missing.push(input);
    } else if (statSync(abs).isDirectory()) {
      for (const rel of PROJECT_FILES) {
        const candidate = join(abs, rel);
        if (existsSync(candidate)) files.push(candidate);
      }
      const found = findInstructionFiles(abs);
      files.push(...found.files);
      truncated ||= found.truncated;
    } else {
      files.push(abs);
    }
  }
  if (opts.user) files.push(...userFiles(), ...userInstructionFiles());
  return { files: [...new Set(files)], missing, truncated };
}
