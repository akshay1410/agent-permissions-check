import { describe, expect, it } from 'vitest';
import { formatSurvey, surveyTexts } from '../scripts/survey-lib';

const risky = JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['-y', 'pkg'], env: { API_TOKEN: 'sk-abcdefghijklmnop1234' } } } });
const empty = JSON.stringify({ mcpServers: {} });

describe('survey', () => {
  it('counts files, skips empty and broken ones, and reports shares', () => {
    const stats = surveyTexts([
      { path: 'a/.mcp.json', text: risky },
      { path: 'b/.mcp.json', text: empty },
      { path: 'c/.mcp.json', text: '{nope' },
    ]);
    expect(stats.files).toBe(1);
    expect(stats.skipped).toBe(2);
    expect(stats.rules['APC-CT-001']).toEqual({ findings: 1, files: 1 });
    expect(formatSurvey(stats)).toContain('100%');
    expect(JSON.stringify(stats)).not.toContain('sk-abcdefghijklmnop1234');
  });
});
