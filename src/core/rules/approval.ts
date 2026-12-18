import { LEARN } from '../links';
import type { Rule } from '../types';

export const RISKY_TOOL =
  /(write|delete|remove|create|update|send|post|exec|run|shell|push|drop|move|rename|commit|deploy|merge|publish|transfer|pay)/i;

export const autoApproval: Rule = {
  id: 'APC-AP-001',
  control: 'approval',
  severity: 'high',
  title: 'Tools run without asking',
  rationale:
    'Auto-approval removes the point where a person sees the tool and its arguments. If the agent is manipulated, nothing stops the call. Keep approval for actions that change things, send data out or cannot be undone.',
  fix: 'Remove the auto-approve entry, or limit it to read-only tools. Keep the prompt for anything that writes, sends or deletes.',
  sources: [LEARN.approval],
  covers: 'Tools that run without asking',
  owasp: ['MCP06'],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      if (server.trusted) {
        hits.push({
          server,
          message: 'Marked as trusted, so every tool from this server runs without confirmation.',
        });
      } else if (server.autoApprove === '*') {
        hits.push({ server, message: 'Every tool from this server is auto-approved.' });
      } else if (server.autoApprove) {
        const risky = server.autoApprove.filter((t) => RISKY_TOOL.test(t));
        if (risky.length > 0) {
          hits.push({
            server,
            message: `Auto-approves tools that look like they change things: ${risky.join(', ')}.`,
          });
        } else {
          hits.push({
            server,
            severity: 'low' as const,
            message: `Auto-approves ${server.autoApprove.length} tool(s): ${server.autoApprove.join(', ')}. They look read-only.`,
          });
        }
      }
    }
    return hits;
  },
};

export const SKIP_FLAG =
  /^--?(dangerously-[\w-]+|yolo|auto-?approve(-all)?|no-?confirm(ation)?|skip-?confirm(ation)?|skip-?permissions?|allow-all(-tools)?|allow-dangerous[\w-]*|unsafe(-[\w-]+)?|no-?sandbox|disable-?sandbox|trust-all[\w-]*|no-?prompt|always-?allow)(=.*)?$/i;

export const skipSwitch: Rule = {
  id: 'APC-AP-002',
  control: 'approval',
  severity: 'high',
  title: 'Started with a switch that turns off confirmation or safety checks',
  covers: 'Switches such as --yolo or --dangerously-skip-permissions',
  owasp: ['MCP02'],
  rationale:
    'A switch that skips confirmation or the sandbox removes the person from the loop or the boundary around the server. It is meant for throwaway test setups, not for a config that stays in use.',
  fix: 'Remove the switch. If the server needs it to work, run that server in a disposable container or profile and keep it out of the config you use every day.',
  sources: [LEARN.approval],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      const found = server.args.filter((a) => SKIP_FLAG.test(a)).map((a) => a.split('=')[0] as string);
      if (found.length > 0) {
        hits.push({ server, message: `Started with ${[...new Set(found)].join(', ')}, which turns off a confirmation or safety check.` });
      }
    }
    return hits;
  },
};

export const approvalRules: Rule[] = [autoApproval, skipSwitch];
