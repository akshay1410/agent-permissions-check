import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { CAREFUL, RISKY } from '../src/web/samples';

describe('web samples', () => {
  it('match the example files', () => {
    expect(RISKY.trim()).toBe(readFileSync('examples/risky/.mcp.json', 'utf8').trim());
    expect(CAREFUL.trim()).toBe(readFileSync('examples/careful/.mcp.json', 'utf8').trim());
  });

  it('give the results the examples page describes', () => {
    const risky = scan([parseConfig('risky', RISKY)]).findings;
    expect(risky).toHaveLength(10);
    expect(risky.filter((f) => f.severity === 'high')).toHaveLength(5);
    const careful = scan([parseConfig('careful', CAREFUL)]).findings;
    expect(careful.map((f) => f.ruleId)).toEqual(['APC-CT-004']);
  });
});
