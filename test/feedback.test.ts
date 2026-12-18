import { describe, expect, it } from 'vitest';
import pkg from '../package.json';
import { issueUrl, REPO_URL } from '../src/core/feedback';

describe('issueUrl', () => {
  it('opens the right form with only the rule id and the version', () => {
    const url = new URL(issueUrl('wrong-result', 'APC-CT-004'));
    expect(`${url.origin}${url.pathname}`).toBe(`${REPO_URL}/issues/new`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      template: 'wrong-result.yml',
      version: pkg.version,
      rule: 'APC-CT-004',
      title: '[APC-CT-004] ',
    });
  });

  it('leaves out the rule when there is none', () => {
    const url = new URL(issueUrl('missed-risk'));
    expect(url.searchParams.has('rule')).toBe(false);
    expect(url.searchParams.get('template')).toBe('missed-risk.yml');
  });
});
