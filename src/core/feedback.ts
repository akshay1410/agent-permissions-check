import pkg from '../../package.json';

export const REPO_URL = 'https://github.com/akshay1410/agent-permissions-check';

export type IssueKind = 'wrong-result' | 'missed-risk' | 'rule-idea';

/**
 * A link that opens a pre-filled GitHub issue form. Only the rule id and the tool version are put in the
 * link. Nothing from the user's config (server names, commands, values) ever goes into it.
 */
export function issueUrl(kind: IssueKind, ruleId?: string): string {
  const params = new URLSearchParams({ template: `${kind}.yml`, version: pkg.version });
  if (ruleId) {
    params.set('rule', ruleId);
    params.set('title', `[${ruleId}] `);
  }
  return `${REPO_URL}/issues/new?${params.toString()}`;
}
