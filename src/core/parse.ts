import { parseJsonc } from './jsonc';
import { instructionKind, parseInstructionFile } from './instructions';
import { parseToml } from './toml';
import type { AgentSettings, CodexSettings, ConfigFile, HookCommand, ServerEntry, VsCodeSettings } from './types';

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
  if (/(^|\/)\.codex\/config\.toml$/.test(p) || p.endsWith('.toml')) return 'Codex';
  if (/(^|\/)opencode\.jsonc?$/.test(p) || p.includes('/opencode/opencode.json')) return 'OpenCode';
  if (p.includes('antigravity')) return 'Antigravity';
  if (p.includes('.copilot/')) return 'GitHub Copilot CLI';
  if (/(^|\/)(\.zed|zed)\/settings\.json$/.test(p)) return 'Zed';
  if (/(^|\/)amp\/settings\.json$/.test(p)) return 'Amp';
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

function normaliseServer(name: string, pointer: string, input: Rec): ServerEntry {
  let raw = input;
  // OpenCode writes the command as one list and calls `env` "environment".
  if (Array.isArray(raw.command)) {
    const list = raw.command.map((x) => String(x));
    raw = { ...raw, command: list[0], args: list.slice(1) };
  }
  if (isRec(raw.environment) && !isRec(raw.env)) raw = { ...raw, env: raw.environment };
  // Codex names these keys differently.
  if (isRec(raw.http_headers) && !isRec(raw.headers)) raw = { ...raw, headers: raw.http_headers };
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
  // OpenCode: `mcp` maps names straight to entries that carry a `type` of local or remote.
  if (isRec(root.mcp) && !isRec(root.mcp.servers)) {
    const entries = Object.values(root.mcp);
    if (entries.length > 0 && entries.every((e) => isRec(e) && (e.type === 'local' || e.type === 'remote'))) {
      groups.push(['mcp', root.mcp]);
    }
  }
  if (isRec(root.context_servers)) groups.push(['context_servers', root.context_servers]);
  if (isRec(root['amp.mcpServers'])) groups.push(['amp.mcpServers', root['amp.mcpServers']]);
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

/** Commands a settings file makes Claude Code run on its own: hooks, the status line and credential helpers. */
function parseHooks(root: Rec): HookCommand[] {
  const out: HookCommand[] = [];
  if (isRec(root.hooks)) {
    for (const [event, groups] of Object.entries(root.hooks)) {
      if (!Array.isArray(groups)) continue;
      groups.forEach((group, gi) => {
        if (!isRec(group) || !Array.isArray(group.hooks)) return;
        group.hooks.forEach((hook, hi) => {
          const command = isRec(hook) ? str(hook.command) : undefined;
          if (command) out.push({ event, command, pointer: `hooks.${event}[${gi}].hooks[${hi}]` });
        });
      });
    }
  }
  if (isRec(root.statusLine) && str(root.statusLine.command)) {
    out.push({ event: 'statusLine', command: root.statusLine.command as string, pointer: 'statusLine' });
  }
  for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) {
    const command = str(root[key]);
    if (command) out.push({ event: key, command, pointer: key });
  }
  return out;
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
    hooks: parseHooks(root),
  };
  const mode = str(perms.defaultMode);
  if (mode) settings.defaultMode = mode;
  return settings;
}

/**
 * Parse the text of one MCP client config file, or a Claude Code settings file. Throws on invalid JSON.
 * `user` says the file is in the home folder, which matters for settings files.
 */
export type TextKind = 'json' | 'toml' | 'markdown';

/** Decide how to read a file: by its name when the name says, otherwise by looking at the text (a paste has no name). */
export function sniffKind(path: string, text: string): TextKind {
  const p = path.replace(/\\/g, '/').toLowerCase();
  if (/\.(jsonc?)$/.test(p) || /(^|\/)\.mcp\.json$/.test(p)) return 'json';
  if (p.endsWith('.toml')) return 'toml';
  if (instructionKind(p) !== undefined && !/^(pasted|stdin|-)/.test(p)) return 'markdown';
  const t = text.replace(/^\uFEFF/, '').trimStart();
  if (t.startsWith('{') || t.startsWith('//') || t.startsWith('/*')) return 'json';
  if (t.startsWith('---') || t.startsWith('#') || t.startsWith('<!--')) return 'markdown';
  if (/^\s*\[\[?[A-Za-z_"'][^\]\n]*\]\]?\s*(#.*)?$/m.test(t) && /^\s*[\w."-]+\s*=\s*\S/m.test(t)) return 'toml';
  if (/^\s*[\w-]+\s*=\s*["'\d\[tf{]/m.test(t) && !/^\s*\{/.test(t)) return 'toml';
  if (/^\s*\[/.test(t)) return 'json';
  // Short single-line text is more likely a mistake than a skill, so let the JSON error explain it.
  return t.includes('\n') || t.length >= 60 ? 'markdown' : 'json';
}

function parseCodex(path: string, text: string, user: boolean): ConfigFile {
  const root = parseToml(text);
  const file: ConfigFile = { path, client: 'Codex', servers: [], warnings: [] };
  const servers = isRec(root.mcp_servers) ? root.mcp_servers : {};
  for (const [name, raw] of Object.entries(servers)) {
    if (!isRec(raw)) {
      file.warnings.push(`Skipped "${name}": the entry is not a table.`);
      continue;
    }
    const entry = { ...raw };
    // A bearer token read from a named variable is still one fixed token for every call.
    const bearer = str(raw.bearer_token_env_var);
    if (bearer && !isRec(raw.http_headers)) entry.http_headers = { Authorization: `Bearer \${${bearer}}` };
    file.servers.push(normaliseServer(name, `mcp_servers.${name}`, entry));
  }
  const sandbox = isRec(root.sandbox_workspace_write) ? root.sandbox_workspace_write : {};
  const settings: CodexSettings = {
    scope: user ? 'user' : 'project',
    networkAccess: sandbox.network_access === true,
  };
  const approval = str(root.approval_policy);
  const mode = str(root.sandbox_mode);
  if (approval) settings.approvalPolicy = approval;
  if (mode) settings.sandboxMode = mode;
  file.codex = settings;
  if (file.servers.length === 0 && !approval && !mode) file.warnings.push('No MCP servers found in this file.');
  return file;
}

export function parseConfig(path: string, text: string, opts: { user?: boolean } = {}): ConfigFile {
  const kind = sniffKind(path, text);
  if (kind === 'markdown') return parseInstructionFile(path, text, opts);
  if (kind === 'toml') return parseCodex(path, text, opts.user === true);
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
  if (file.servers.length === 0 && !file.vscode && file.client !== 'Zed') {
    const wrong = ['mcpServers', 'servers', 'mcp'].find((k) => k in root && !isRec(root[k]));
    file.warnings.push(
      wrong
        ? `No MCP servers were read: "${wrong}" is not an object, so this file was not checked. A server list looks like {"${wrong}": {"name": {"command": "..."}}}.`
        : 'No MCP servers found in this file.',
    );
  }
  return file;
}
