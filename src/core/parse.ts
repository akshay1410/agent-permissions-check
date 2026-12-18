import { parseJsonc } from './jsonc';
import type { ConfigFile, ServerEntry } from './types';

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

export function detectClient(path: string): string {
  const p = path.replace(/\\/g, '/').toLowerCase();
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

/** Parse the text of one MCP client config file. Throws on invalid JSON. */
export function parseConfig(path: string, text: string): ConfigFile {
  const root = parseJsonc(text);
  const file: ConfigFile = { path, client: detectClient(path), servers: [], warnings: [] };
  if (!isRec(root)) {
    file.warnings.push('The file is not a JSON object.');
    return file;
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
  if (file.servers.length === 0) file.warnings.push('No MCP servers found in this file.');
  return file;
}
