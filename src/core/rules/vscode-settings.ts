import { LEARN } from '../links';
import type { Hit, Rule } from '../types';
import { RUNNERS } from './agent-settings';

const SECURITY_DOC = 'https://code.visualstudio.com/docs/copilot/security';

const isRec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** An entry approves when it is `true` or `{ "approve": true }`. */
function approves(value: unknown, field = 'approve'): boolean {
  return value === true || (isRec(value) && value[field] === true);
}

const quote = (key: string): string => JSON.stringify(key);

export const vscodeGlobalAutoApprove: Rule = {
  id: 'APC-AP-005',
  control: 'approval',
  severity: 'high',
  title: 'Every tool call is approved without asking',
  covers: 'VS Code chat.tools.global.autoApprove',
  owasp: ['MCP02'],
  rationale:
    'With chat.tools.global.autoApprove on, VS Code runs every tool the agent picks without a prompt: terminal commands, file edits outside the workspace, and any MCP tool. A prompt injected through a file, a web page or a tool result then acts with your full permissions. VS Code documents this as a setting for your user settings, not for a repository.',
  fix: 'Set `chat.tools.global.autoApprove` to false. Approve single tools or commands instead, with `chat.tools.terminal.autoApprove` rules that name exact commands. An organisation can disable the setting for everyone with a policy.',
  sources: [SECURITY_DOC, LEARN.approval],
  check(file) {
    const v = file.vscode;
    if (!v?.globalAutoApprove) return [];
    return [
      v.scope === 'user'
        ? { pointer: 'chat.tools.global.autoApprove', message: 'Every tool call runs without a prompt, in every workspace.' }
        : {
            pointer: 'chat.tools.global.autoApprove',
            severity: 'medium' as const,
            message: 'A workspace file turns off all tool prompts. VS Code may ignore it here, but a file that carries it invites a copy into user settings.',
          },
    ];
  },
};

/** Regexes that match any command line, written the usual few ways. */
const MATCH_ALL = new Set(['', '^', '.', '.*', '.+', '^.*', '^.+', '^.*$', '^.+$', '(.*)', '[\\s\\S]*', '^[\\s\\S]*$', '\\S+', '.*$']);

function terminalKeyIsOpen(key: string): string | undefined {
  const re = /^\/([\s\S]*)\/([a-z]*)$/.exec(key);
  if (re) return MATCH_ALL.has(re[1] ?? '') ? 'matches every command' : undefined;
  const k = key.trim().toLowerCase();
  return RUNNERS.has(k) ? `runs any program through \`${k}\`` : undefined;
}

export const vscodeTerminalApproval: Rule = {
  id: 'APC-AZ-008',
  control: 'authorisation',
  severity: 'high',
  title: 'The terminal auto-approve list lets the agent run any command',
  covers: 'VS Code chat.tools.terminal.autoApprove rules for every command or a runner, and ignoreDefaultAutoApproveRules',
  rationale:
    'A chat.tools.terminal.autoApprove rule skips the prompt for what it matches. A catch-all regex, or a runner such as `bash`, `sudo`, `npx` or `python`, matches whatever program follows, so it is the same as approving every command. Turning on ignoreDefaultAutoApproveRules also removes the built-in rules that block commands such as rm, curl and wget.',
  fix: 'Approve only exact commands, for example `"git diff": true` or `"npm run test": true`. Remove catch-all and runner entries, and leave `chat.tools.terminal.ignoreDefaultAutoApproveRules` off.',
  sources: [SECURITY_DOC, LEARN.authorisation],
  check(file) {
    const v = file.vscode;
    if (!v) return [];
    const hits: Hit[] = [];
    for (const [key, value] of Object.entries(v.terminalAutoApprove)) {
      if (!approves(value)) continue;
      const why = terminalKeyIsOpen(key);
      if (why) {
        hits.push({
          pointer: `chat.tools.terminal.autoApprove[${quote(key)}]`,
          message: `\`${key}\` is approved without asking and ${why}.`,
        });
      }
    }
    if (v.ignoreDefaultTerminalRules) {
      hits.push({
        pointer: 'chat.tools.terminal.ignoreDefaultAutoApproveRules',
        severity: 'medium',
        message: 'The built-in rules that block risky commands are turned off.',
      });
    }
    return hits;
  },
};

/** URL patterns that match any address. */
const ANY_URL = new Set(['*', '**', '*://*', '*://**', 'http://*', 'https://*', 'http://**', 'https://**', 'https://*/*', 'http://*/*', 'https://**/*']);

export const vscodeUrlApproval: Rule = {
  id: 'APC-CT-012',
  control: 'containment',
  severity: 'medium',
  title: 'Fetching any URL is approved without asking',
  covers: 'VS Code chat.tools.urls.autoApprove patterns that match every address',
  rationale:
    'When any URL is approved, the agent can fetch a page without a prompt, and the address itself can carry data out. A page it fetches can also carry instructions for the agent. Approving single trusted sites keeps both in check.',
  fix: 'Replace the catch-all pattern with the sites you trust, for example `https://docs.example.com/**`.',
  sources: [SECURITY_DOC, LEARN.containment],
  check(file) {
    const v = file.vscode;
    if (!v) return [];
    const hits: Hit[] = [];
    for (const [key, value] of Object.entries(v.urlAutoApprove)) {
      if (!ANY_URL.has(key.trim()) || !(approves(value, 'approveRequest') || approves(value, 'approveResponse'))) continue;
      hits.push({
        pointer: `chat.tools.urls.autoApprove[${quote(key)}]`,
        message: `\`${key}\` approves fetching any address without asking.`,
      });
    }
    return hits;
  },
};

export const vscodeSettingsRules: Rule[] = [vscodeGlobalAutoApprove, vscodeTerminalApproval, vscodeUrlApproval];
