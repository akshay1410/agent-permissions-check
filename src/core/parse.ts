import { parseJsonc } from './jsonc';
import type { AgentSettings, ConfigFile, ServerEntry, VsCodeSettings } from './types';

type Rec = Record<string, unknown>;

const isRec = (v: unknown): v is Rec =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v.length > 0 ? v : undefined;

const strArray = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => String(x)) : [];

const strMap = (v: unknown): Record<string, string> =>
  isRec(v)
    ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, String(x)]))
    : {};

const CLAUDE_SETTINGS = /(^|\/)\.claude\/settings(\.local)?\.json$/;
const VSCODE_WORKSPACE_SETTINGS = /(^|\/)\.vscode\/settings\.json$/;
const VSCODE_USER_SETTINGS = /(^|\/)code( - insiders)?\/user\/settings\.json$/;

export function detectClient(path: string): string {
  const p = path.replace(/\\/g, '/').toLowerCase();
  if (CLAUDE_SETTINGS.test(p)) return 'Claude Code (settings)';
  if (VSCODE_WORKSPACE_SETTINGS.test(p) || VSCODE_USER_SETTINGS.test(p)) return 'VS Code (settings)';
  if (p.includes('claude_desktop_config')) return 'Claude Desktop';
  if (p.endsWith('/.claude.json') || p === '.claude.json') return 'Claude Code (user)';
  if (p.endsWith('.mcp.json')) return 'Claude Code (project)';
  if (p.includes('.cursor/')) return 'Cursor';
  if (p.includes('.vscode/')) return 'VS Code';
  if (p.includes('code/user/mcp.json')) return 'VS Code (user)';
  if (p.includes('.kiro/')) return 'Kiro';
  if (p.includes('.amazonq/')) return 'Amazon Q';
  if (p.includes('.roo/')) return 'Roo Code';
  if (p.includes('windsurf')) return 'Windsurf';
  if (p.includes('.gemini/')) return 'Gemini CLI';
  if (p.includes('cline_mcp_settings')) return 'Cline';
  return 'MCP config';
}

function normaliseApproval(raw: Rec): string[] | '*' | null {
  const v = raw.autoApprove ?? raw.alwaysAllow;
  if (v === '*') return '*';
  if (!Array.isArray(v) || v.length === 0) return null;
  const list = v.map((x) => String(x));
  return list.includes('*') ? '*' : list;
}

function normaliseServer(name: string, pointer: string, raw: Rec): ServerEntry {
  let command = str(raw.command);
  let args = strArray(raw.args);
  // Some configs put the whole command line in `command`.
  if (
    command &&
    args.length === 0 &&
    /^\S+\s+\S/.test(command) &&
    !/^["']|^[A-Za-z]:\\/.test(command)
  ) {
    const parts = command.split(/\s+/);
    command = parts[0];
    args = parts.slice(1);
  }
  const url = str(raw.url) ?? str(raw.serverUrl) ?? str(raw.httpUrl);
  const type = str(raw.type)?.toLowerCase();
  let transport: ServerEntry['transport'] = 'unknown';
  if (url || type === 'http' || type === 'sse' || type === 'streamable-http') transport = 'http';
  else if (command || type === 'stdio') transport = 'stdio';

  const entry: ServerEntry = {
    name,
    pointer,
    transport,
    args,
    env: strMap(raw.env),
    headers: strMap(raw.headers),
    autoApprove: normaliseApproval(raw),
    trusted: raw.trust === true,
    disabled: raw.disabled === true || raw.enabled === false,
  };
  if (command !== undefined) entry.command = command;
  if (url !== undefined) entry.url = url;
  return entry;
}

function serverGroups(root: Rec): Array<[string, Rec]> {
  const groups: Array<[string, Rec]> = [];
  if (isRec(root.mcpServers)) groups.push(['mcpServers', root.mcpServers]);
  if (isRec(root.servers)) groups.push(['servers', root.servers]);
  if (isRec(root.mcp) && isRec(root.mcp.servers)) groups.push(['mcp.servers', root.mcp.servers]);
  if (isRec(root.projects)) {
    for (const [project, value] of Object.entries(root.projects)) {
      if (isRec(value) && isRec(value.mcpServers) && Object.keys(value.mcpServers).length > 0) {
        groups.push([`projects.${project}.mcpServers`, value.mcpServers]);
      }
    }
  }
  return groups;
}

/** A pasted settings file has no file name to go by, so recognise it by its keys. */
function looksLikeClaudeSettings(root: Rec): boolean {
  if (serverGroups(root).length > 0) return false;
  const perms = root.permissions;
  return (
    (isRec(perms) && ['allow', 'ask', 'deny', 'defaultMode', 'additionalDirectories'].some((k) => k in perms)) ||
    root.enableAllProjectMcpServers === true
  );
}

/** A pasted settings.json has no file name to go by, so recognise it by the chat approval keys. */
function looksLikeVsCodeSettings(root: Rec): boolean {
  return Object.keys(root).some((k) => k.startsWith('chat.tools.'));
}

function parseVsCodeSettings(root: Rec, workspace: boolean): VsCodeSettings {
  return {
    scope: workspace ? 'workspace' : 'user',
    globalAutoApprove: root['chat.tools.global.autoApprove'] === true,
    terminalAutoApprove: isRec(root['chat.tools.terminal.autoApprove']) ? root['chat.tools.terminal.autoApprove'] : {},
    ignoreDefaultTerminalRules: root['chat.tools.terminal.ignoreDefaultAutoApproveRules'] === true,
    urlAutoApprove: isRec(root['chat.tools.urls.autoApprove']) ? root['chat.tools.urls.autoApprove'] : {},
  };
}

function parseClaudeSettings(path: string, root: Rec, user: boolean): AgentSettings {
  const perms = isRec(root.permissions) ? root.permissions : {};
  const p = path.replace(/\\/g, '/').toLowerCase();
  const settings: AgentSettings = {
    kind: 'claude-code',
    scope: user ? 'user' : p.endsWith('.local.json') ? 'local' : 'project',
    allow: strArray(perms.allow),
    ask: strArray(perms.ask),
    deny: strArray(perms.deny),
    additionalDirectories: strArray(perms.additionalDirectories),
    enableAllProjectMcpServers: root.enableAllProjectMcpServers === true,
  };
  const mode = str(perms.defaultMode);
  if (mode) settings.defaultMode = mode;
  return settings;
}

/**
 * Parse the text of one MCP client config file, or a Claude Code settings file. Throws on invalid JSON.
 * `user` says the file is in the home folder, which matters for settings files.
 */
export function parseConfig(path: string, text: string, opts: { user?: boolean } = {}): ConfigFile {
  const root = parseJsonc(text);
  const file: ConfigFile = { path, client: detectClient(path), servers: [], warnings: [] };
  if (!isRec(root)) {
    file.warnings.push('The file is not a JSON object.');
    return file;
  }
  if (CLAUDE_SETTINGS.test(path.replace(/\\/g, '/').toLowerCase()) || looksLikeClaudeSettings(root)) {
    file.agent = parseClaudeSettings(path, root, opts.user === true);
    if (file.client !== 'Claude Code (settings)') file.client = 'Claude Code (settings)';
    return file;
  }
  const norm = path.replace(/\\/g, '/').toLowerCase();
  if (VSCODE_WORKSPACE_SETTINGS.test(norm) || VSCODE_USER_SETTINGS.test(norm) || looksLikeVsCodeSettings(root)) {
    file.vscode = parseVsCodeSettings(root, VSCODE_WORKSPACE_SETTINGS.test(norm));
    file.client = 'VS Code (settings)';
  }
  for (const [prefix, group] of serverGroups(root)) {
    for (const [name, raw] of Object.entries(group)) {
      if (!isRec(raw)) {
        file.warnings.push(`Skipped "${name}": the entry is not an object.`);
        continue;
      }
      file.servers.push(normaliseServer(name, `${prefix}.${name}`, raw));
    }
  }
  if (file.servers.length === 0 && !file.vscode) file.warnings.push('No MCP servers found in this file.');
  return file;
}
