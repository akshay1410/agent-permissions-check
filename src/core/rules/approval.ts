import { LEARN } from '../links';
import type { Rule } from '../types';

const RISKY_TOOL =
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

export const approvalRules: Rule[] = [autoApproval];
