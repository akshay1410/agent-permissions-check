import { LEARN } from '../links';
import type { Hit, Rule } from '../types';

const CODEX_DOC = 'https://developers.openai.com/codex/security';

export const codexNeverAsks: Rule = {
  id: 'APC-AP-007',
  control: 'approval',
  severity: 'medium',
  title: 'Codex runs commands without asking',
  covers: 'Codex config.toml with approval_policy set to never',
  severityNote: 'High when the sandbox is also off (danger-full-access); Medium otherwise',
  owasp: ['MCP02'],
  rationale:
    'With approval_policy set to "never", Codex runs every command it chooses without a prompt. The sandbox then is the only limit, and with sandbox_mode set to danger-full-access there is none, so a manipulated agent can change any file and reach any network your account can.',
  fix: 'Set approval_policy to "on-request" or "untrusted" so Codex asks before commands that leave the sandbox. Keep sandbox_mode at "workspace-write" or "read-only".',
  sources: [CODEX_DOC, LEARN.approval],
  check(file) {
    const c = file.codex;
    if (!c || c.approvalPolicy?.toLowerCase() !== 'never') return [];
    const open = c.sandboxMode?.toLowerCase() === 'danger-full-access';
    const hit: Hit = {
      pointer: 'approval_policy',
      message: open
        ? 'approval_policy is "never" and sandbox_mode is "danger-full-access", so Codex runs any command with your full permissions and never asks.'
        : 'approval_policy is "never", so Codex runs commands without asking. Only the sandbox limits it.',
    };
    if (open) hit.severity = 'high';
    if (c.scope === 'project') hit.message += ' This file is part of the project, so it applies to everyone who uses it.';
    return [hit];
  },
};

export const codexSandboxOff: Rule = {
  id: 'APC-CT-016',
  control: 'containment',
  severity: 'high',
  title: 'The Codex sandbox is off or open to the network',
  covers: 'Codex config.toml with sandbox_mode danger-full-access, or network access turned on in workspace-write',
  severityNote: 'High for danger-full-access; Medium for network access in workspace-write',
  owasp: ['MCP05', 'MCP02'],
  rationale:
    'The sandbox keeps Codex to the project folder and blocks network access by default. danger-full-access removes both limits. Network access inside workspace-write lets a prompt-injected command send files out.',
  fix: 'Use sandbox_mode = "workspace-write" (or "read-only") and keep sandbox_workspace_write.network_access false. For a task that needs a network, allow that one command through the approval prompt.',
  sources: [CODEX_DOC, LEARN.containment],
  check(file) {
    const c = file.codex;
    if (!c) return [];
    const hits: Hit[] = [];
    if (c.sandboxMode?.toLowerCase() === 'danger-full-access') {
      hits.push({ pointer: 'sandbox_mode', message: 'sandbox_mode is "danger-full-access", so Codex has no file or network sandbox.' });
    } else if (c.networkAccess) {
      hits.push({
        pointer: 'sandbox_workspace_write.network_access',
        severity: 'medium',
        message: 'network_access is on inside the workspace-write sandbox, so a command can send project files to any server.',
      });
    }
    return hits;
  },
};

export const codexRules: Rule[] = [codexNeverAsks, codexSandboxOff];
