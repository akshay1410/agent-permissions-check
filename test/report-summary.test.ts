import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { addSuppression, applyConfig, parseApcConfig } from '../src/core/config';
import { scan } from '../src/core/engine';
import { groupFindings, runSummary, summaryLine, withLocations } from '../src/core/group';
import { parseConfig } from '../src/core/parse';
import { formatJson, formatText } from '../src/core/report';

const text = JSON.stringify(
  { mcpServers: { a: { command: 'npx', args: ['-y', 'pkg'] }, b: { command: 'npx', args: ['-y', 'other'] } } },
  null,
  2,
);
const result = () => withLocations(scan([parseConfig('.mcp.json', text)]), new Map([['.mcp.json', text]]));

describe('grouped report', () => {
  it('groups repeated rules and gives each place a file and line', () => {
    const r = result();
    const g = groupFindings(r.findings).find((x) => x.ruleId === 'APC-CT-001');
    expect(g?.items.length).toBe(2);
    expect(g?.items.every((i) => typeof i.line === 'number')).toBe(true);
    const out = formatText(r, { color: false });
    expect(out).toContain('(2 places)');
    expect(out).toMatch(/\.mcp\.json:\d+, server a/);
  });

  it('starts with a summary line and adds a run block to the JSON', () => {
    const r = result();
    const s = runSummary(r, 39);
    expect(summaryLine(s)).toMatch(/^\d+ findings? \(.*\) in 1 file\. 39 rules checked\.$/);
    expect(formatText(r, { color: false }).split('\n')[0]).toContain('rules checked');
    const json = JSON.parse(formatJson(r, '0.0.0'));
    expect(json.run.findings).toBe(r.findings.length);
    expect(json.findings[0].line).toBeGreaterThan(0);
  });
});

describe('addSuppression', () => {
  it('writes a valid suppression with a reason and keeps existing keys', () => {
    const out = addSuppression('{"failOn":"high"}', { rule: 'APC-CT-001', server: 'a', reason: 'pinned upstream' });
    const cfg = parseApcConfig(out);
    expect(cfg.failOn).toBe('high');
    const applied = applyConfig(scan([parseConfig('.mcp.json', text)]), cfg);
    expect(applied.suppressed?.length).toBe(1);
  });

  it('refuses a missing reason, an unknown rule and a bad date', () => {
    expect(() => addSuppression(undefined, { rule: 'APC-CT-001', reason: '' })).toThrow(/reason/);
    expect(() => addSuppression(undefined, { rule: 'APC-NOPE', reason: 'because' })).toThrow(/rule id/);
    expect(() => addSuppression(undefined, { rule: 'APC-CT-001', reason: 'because', until: 'soon' })).toThrow(/until/);
  });

  it('works through the CLI and --output', () => {
    const dir = mkdtempSync(join(tmpdir(), 'apc-'));
    const cwd = process.cwd();
    const run = (...args: string[]) =>
      spawnSync(process.execPath, ['--import', pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href, join(cwd, 'src/cli.ts'), ...args], { cwd: dir, encoding: 'utf8', input: '' });
    writeFileSync(join(dir, '.mcp.json'), text);
    const ig = run('ignore', 'APC-CT-001', '--reason', 'reviewed');
    expect(ig.status).toBe(0);
    expect(readFileSync(join(dir, '.apc.json'), 'utf8')).toContain('reviewed');
    const out = run('.mcp.json', '--output', 'report.txt');
    expect(out.stdout).toBe('');
    expect(readFileSync(join(dir, 'report.txt'), 'utf8')).toContain('rules checked');
    expect(run('ignore', 'APC-CT-001').status).not.toBe(0);
  });
});
