import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { CAREFUL, RISKY, SETTINGS, SKILL } from '../src/web/samples';

describe('web samples', () => {
  it('match the example files', () => {
    expect(RISKY.trim()).toBe(readFileSync('examples/risky/.mcp.json', 'utf8').trim());
    expect(CAREFUL.trim()).toBe(readFileSync('examples/careful/.mcp.json', 'utf8').trim());
    expect(SETTINGS.trim()).toBe(readFileSync('examples/claude-settings/.claude/settings.json', 'utf8').trim());
  });

  it('recognises pasted Claude Code settings by their keys', () => {
    const file = parseConfig('pasted', SETTINGS);
    expect(file.agent?.scope).toBe('project');
    const ids = scan([file]).findings.map((f) => f.ruleId);
    expect(ids).toEqual(expect.arrayContaining(['APC-AZ-006', 'APC-AZ-007', 'APC-AP-003', 'APC-AP-004', 'APC-CT-011']));
    expect(parseConfig('x', '{"mcpServers":{}}').agent).toBeUndefined();
  });

  it('reads the skill sample as an instruction file and finds each kind of problem', () => {
    const file = parseConfig('pasted config', SKILL);
    expect(file.instructions?.kind).toBe('instructions');
    const ids = scan([file]).findings.map((f) => f.ruleId);
    expect(ids).toEqual(expect.arrayContaining(['APC-AZ-009', 'APC-CT-013', 'APC-CT-014', 'APC-ID-004', 'APC-AP-006']));
  });

  it('give the results the examples page describes', () => {
    const risky = scan([parseConfig('risky', RISKY)]).findings;
    expect(risky).toHaveLength(10);
    expect(risky.filter((f) => f.severity === 'high')).toHaveLength(5);
    const careful = scan([parseConfig('careful', CAREFUL)]).findings;
    expect(careful.map((f) => f.ruleId)).toEqual(['APC-CT-004']);
  });
});
