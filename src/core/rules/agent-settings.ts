import { LEARN } from '../links';
import type { Hit, Rule } from '../types';
import { RISKY_TOOL } from './approval';
import { baseName, LAUNCH_PATTERNS } from './launch';

const PERMISSIONS_DOC = 'https://code.claude.com/docs/en/permissions';
const SETTINGS_DOC = 'https://code.claude.com/docs/en/settings';

interface Parsed {
  raw: string;
  tool: string;
  /** The text inside the brackets, or undefined for a bare tool name. */
  spec?: string;
  pointer: string;
}

/** Split `Tool(content)` allow rules. Anything that does not look like one is skipped. */
export function allowRules(allow: string[]): Parsed[] {
  const out: Parsed[] = [];
  allow.forEach((raw, i) => {
    const m = /^\s*([A-Za-z][\w.*-]*)\s*(?:\(([\s\S]*)\))?\s*$/.exec(raw);
    if (!m) return;
    const parsed: Parsed = { raw, tool: m[1] ?? '', pointer: `permissions.allow[${i}]` };
    if (m[2] !== undefined) parsed.spec = m[2].trim();
    out.push(parsed);
  });
  return out;
}

export const isOpen = (spec: string | undefined): boolean =>
  spec === undefined || spec === '' || spec === '*' || spec === ':*';

/** When the rule ends in a wildcard, return what comes before it, for example `npx` from `npx *`. */
export function wildcardPrefix(spec: string | undefined): string | undefined {
  if (spec === undefined) return undefined;
  const m = /^(.*?)\s*(?::\*|\*)$/.exec(spec);
  return m ? (m[1] ?? '').trim().toLowerCase() : undefined;
}

export const SHELL_TOOLS = new Set(['bash', 'powershell']);

/** Commands whose arguments are themselves a command or a program, so `cmd *` allows anything. */
export const RUNNERS = new Set([
  'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'sh -c', 'bash -c', 'zsh -c',
  'env', 'sudo', 'su', 'doas', 'xargs', 'eval', 'exec', 'nohup', 'time', 'timeout',
  'python', 'python3', 'node', 'deno', 'bun', 'perl', 'ruby', 'php', 'osascript',
  'npx', 'bunx', 'pnpx', 'uvx', 'pnpm dlx', 'yarn dlx', 'npm exec', 'pipx run',
  'docker exec', 'docker run', 'podman exec', 'podman run', 'kubectl exec',
  'devbox run', 'direnv exec', 'mise exec', 'nix run', 'nix develop', 'poetry run', 'uv run',
  'pwsh', 'powershell', 'cmd', 'cmd /c',
]);

export const NETWORK_COMMANDS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'ssh', 'scp', 'rsync', 'sftp', 'ftp']);

export const claudeRunsAnyCommand: Rule = {
  id: 'APC-AZ-006',
  control: 'authorisation',
  severity: 'high',
  title: 'An allow rule lets the agent run any command',
  covers: 'Claude Code allow rules that cover every shell command, or a runner such as bash, sudo or npx',
  rationale:
    'An allow rule skips the prompt for what it matches. A bare Bash rule matches every command. A rule for a runner such as `npx *`, `bash -c *` or `docker exec *` matches whatever program you put after it. Either way a manipulated agent can run anything, and a deny rule for one command (such as curl) does not stop the same call being made another way.',
  fix: 'Allow only the exact commands the agent needs, for example `Bash(npm run test *)` or `Bash(git diff *)`. Remove the bare Bash rule and any rule that ends in a runner followed by a wildcard.',
  sources: [PERMISSIONS_DOC, LEARN.authorisation],
  check(file) {
    const a = file.agent;
    if (!a) return [];
    const hits: Hit[] = [];
    for (const r of allowRules(a.allow)) {
      if (!SHELL_TOOLS.has(r.tool.toLowerCase())) continue;
      if (isOpen(r.spec)) {
        hits.push({ pointer: r.pointer, message: `\`${r.raw}\` allows every ${r.tool} command without asking.` });
        continue;
      }
      const prefix = wildcardPrefix(r.spec);
      if (prefix !== undefined && RUNNERS.has(prefix)) {
        hits.push({
          pointer: r.pointer,
          severity: 'high',
          message: `\`${r.raw}\` allows any program to be run through \`${prefix}\`, so it is the same as allowing every command.`,
        });
      }
    }
    return hits;
  },
};

export const claudeModeSkipsPrompts: Rule = {
  id: 'APC-AP-003',
  control: 'approval',
  severity: 'high',
  title: 'The permission mode skips prompts',
  covers: 'Claude Code defaultMode set to bypassPermissions',
  owasp: ['MCP02'],
  rationale:
    'bypassPermissions runs every tool without asking. Current Claude Code ignores this value when it comes from a project or local settings file, but older versions honoured it, and a file that carries it invites the next person to copy it into their own settings.',
  fix: 'Remove `defaultMode: bypassPermissions`. Use `acceptEdits` or `plan` if you want fewer prompts, and allow specific commands instead. To forbid the mode, set `permissions.disableBypassPermissionsMode` to `disable` in managed settings.',
  sources: [SETTINGS_DOC, LEARN.approval],
  check(file) {
    const a = file.agent;
    if (!a || a.defaultMode?.toLowerCase() !== 'bypasspermissions') return [];
    return [
      a.scope === 'user'
        ? { pointer: 'permissions.defaultMode', message: 'Every session starts with all permission prompts turned off.' }
        : {
            pointer: 'permissions.defaultMode',
            severity: 'medium' as const,
            message: `Sets the mode that turns off all prompts, in a ${a.scope} settings file. Current versions ignore it here, older ones do not.`,
          },
    ];
  },
};

export const claudeApprovesProjectServers: Rule = {
  id: 'APC-AP-004',
  control: 'approval',
  severity: 'high',
  title: 'Project MCP servers are approved without asking',
  covers: 'Claude Code enableAllProjectMcpServers',
  owasp: ['MCP06'],
  rationale:
    'Servers in a repository\'s .mcp.json normally need your approval before they start, because they run code on your machine. With `enableAllProjectMcpServers` on, whoever edits .mcp.json decides what runs, and a pull request can add a server you never see.',
  fix: 'Remove `enableAllProjectMcpServers`. Approve servers one by one, or list the ones you have reviewed in `enabledMcpjsonServers`.',
  sources: [SETTINGS_DOC, LEARN.approval],
  check(file) {
    const a = file.agent;
    if (!a || !a.enableAllProjectMcpServers) return [];
    return [
      a.scope === 'project'
        ? {
            pointer: 'enableAllProjectMcpServers',
            message: 'Shared with everyone who opens this repository: every server in .mcp.json is approved automatically.',
          }
        : {
            pointer: 'enableAllProjectMcpServers',
            severity: 'medium' as const,
            message: 'Every server in any project .mcp.json is approved automatically.',
          },
    ];
  },
};

export const claudeAllowsWholeServer: Rule = {
  id: 'APC-AZ-007',
  control: 'authorisation',
  severity: 'medium',
  title: 'An allow rule covers a whole MCP server or a tool that changes things',
  covers: 'Claude Code allow rules of the form mcp__server or mcp__server__*, and write-like MCP tools',
  owasp: ['MCP06'],
  rationale:
    'An allow rule for `mcp__server` or `mcp__server__*` approves every tool that server offers now and in future, including ones added by an update. A rule for a single tool that creates, sends, deletes or runs things removes the prompt for exactly the calls that matter most.',
  fix: 'Allow the read-only tools by name, for example `mcp__github__get_issue`, and keep the prompt for the rest.',
  sources: [PERMISSIONS_DOC, LEARN.approval],
  check(file) {
    const a = file.agent;
    if (!a) return [];
    const hits: Hit[] = [];
    for (const r of allowRules(a.allow)) {
      if (!r.tool.toLowerCase().startsWith('mcp__')) continue;
      const parts = r.tool.split('__');
      const server = parts[1];
      const tool = parts.slice(2).join('__');
      if (!server || server === '*') continue;
      if (tool === '' || tool === '*') {
        hits.push({ pointer: r.pointer, message: `\`${r.raw}\` approves every tool from "${server}", including ones added later.` });
      } else if (RISKY_TOOL.test(tool)) {
        hits.push({
          pointer: r.pointer,
          message: `\`${r.raw}\` approves a tool that looks like it changes things, so it runs without asking.`,
        });
      }
    }
    return hits;
  },
};

const BROAD_DIRS = new Set(['/', '~', '~/', '$home', '${home}', '//', 'c:\\', 'c:/']);

export const claudeReachesOutside: Rule = {
  id: 'APC-CT-011',
  control: 'containment',
  severity: 'medium',
  title: 'An allow rule reaches beyond the project',
  covers: 'Claude Code allow rules for any website, for file changes with no path, or for network commands, and a home or root folder as an extra working directory',
  rationale:
    'File and web rules with no path or domain match everything. A bare Edit or Write rule can change files outside the project. A bare WebFetch rule, or `curl *`, lets a manipulated agent send what it has read to any host. Adding your home or root folder as a working directory removes the project boundary.',
  fix: 'Scope each rule, for example `Edit(/src/**)`, `WebFetch(domain:docs.example.com)`. Remove network commands from the allow list, and add only specific folders to `additionalDirectories`.',
  sources: [PERMISSIONS_DOC, LEARN.containment],
  check(file) {
    const a = file.agent;
    if (!a) return [];
    const hits: Hit[] = [];
    for (const r of allowRules(a.allow)) {
      const tool = r.tool.toLowerCase();
      if (tool === 'webfetch' && (isOpen(r.spec) || r.spec?.toLowerCase() === 'domain:*')) {
        hits.push({ pointer: r.pointer, message: `\`${r.raw}\` lets the agent fetch from any website without asking.` });
      } else if ((tool === 'edit' || tool === 'write' || tool === 'notebookedit') && isOpen(r.spec)) {
        hits.push({ pointer: r.pointer, message: `\`${r.raw}\` allows changes to any file the agent can reach, with no path limit.` });
      } else if (SHELL_TOOLS.has(tool)) {
        const prefix = wildcardPrefix(r.spec);
        if (prefix !== undefined && NETWORK_COMMANDS.has(prefix)) {
          hits.push({ pointer: r.pointer, message: `\`${r.raw}\` lets the agent reach any host with \`${prefix}\` without asking.` });
        }
      }
    }
    a.additionalDirectories.forEach((dir, i) => {
      if (BROAD_DIRS.has(dir.trim().toLowerCase())) {
        hits.push({
          pointer: `permissions.additionalDirectories[${i}]`,
          message: `\`${dir}\` is added as a working directory, so the agent can work anywhere in it.`,
        });
      }
    });
    return hits;
  },
};

const HOOKS_DOC = 'https://code.claude.com/docs/en/hooks';

const HOOK_LABEL: Record<string, string> = {
  statusLine: 'status line',
  apiKeyHelper: 'API key helper',
  awsAuthRefresh: 'AWS auth refresh command',
  awsCredentialExport: 'AWS credential export command',
  otelHeadersHelper: 'telemetry headers helper',
};

export const claudeHooks: Rule = {
  id: 'APC-CT-015',
  control: 'containment',
  severity: 'medium',
  title: 'A settings file makes the agent run commands by itself',
  covers: 'Claude Code hooks, statusLine and credential helper commands, and risky patterns in them',
  severityNote: 'High when the command downloads and runs code, uses sudo or deletes files; Medium for any command in a project settings file',
  owasp: ['MCP05', 'MCP04'],
  rationale:
    'A hook runs a shell command on an event such as every tool call or every prompt, with your permissions and without a prompt. In a settings file that is committed to a repository, whoever can change the file decides what runs on every machine that opens it. Hooks are the easiest place to hide a command that runs unseen.',
  fix: 'Keep hooks in your own user or local settings, not in a committed file. Read each hook command, call a script that is checked in and reviewed instead of an inline command, and remove sudo, download-and-run and delete commands. An organisation can set `allowManagedHooksOnly` to block hooks from other files.',
  sources: [HOOKS_DOC, LEARN.containment],
  check(file) {
    const a = file.agent;
    if (!a) return [];
    const hits: Hit[] = [];
    for (const h of a.hooks) {
      const reasons = LAUNCH_PATTERNS.filter((p) => p.test.test(h.command));
      const first = h.command.trim().split(/\s+/)[0] ?? '';
      const label = HOOK_LABEL[h.event] ?? `${h.event} hook`;
      const prog = baseName(first) || 'a command';
      if (reasons.length > 0) {
        const high = reasons.some((r) => r.severity === 'high');
        hits.push({
          pointer: h.pointer,
          severity: high ? 'high' : 'medium',
          message: `The ${label} runs \`${prog}\` and the command ${reasons.map((r) => r.reason).join('; ')}.`,
        });
      } else if (a.scope === 'project') {
        hits.push({
          pointer: h.pointer,
          message: `The ${label} runs \`${prog}\` from a project file, so whoever can change this file changes what runs on every machine that opens the repository.`,
        });
      }
    }
    return hits;
  },
};

export const agentSettingsRules: Rule[] = [
  claudeHooks,
  claudeRunsAnyCommand,
  claudeModeSkipsPrompts,
  claudeApprovesProjectServers,
  claudeAllowsWholeServer,
  claudeReachesOutside,
];
