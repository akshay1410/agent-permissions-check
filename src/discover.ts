import { existsSync, statSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { join, resolve } from 'node:path';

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
];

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
}

/** Turn command-line paths into config files. A directory means its well-known MCP config files. */
export function resolveTargets(paths: string[], opts: { user: boolean; cwd: string }): Targets {
  const files: string[] = [];
  const missing: string[] = [];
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
    } else {
      files.push(abs);
    }
  }
  if (opts.user) files.push(...userFiles());
  return { files: [...new Set(files)], missing };
}
