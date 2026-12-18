import { describe, expect, it } from 'vitest';
import { applyBaseline, fingerprint, formatGitlab, formatJunit, makeBaseline, parseBaseline } from '../src/core/ci-formats';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';

const text = JSON.stringify(
  {
    mcpServers: {
      a: { command: 'npx', args: ['-y', 'pkg', '--yolo'] },
      b: { url: 'http://tools.example.com/mcp' },
    },
  },
  null,
  2,
);
const run = (t = text, path = '.mcp.json') => scan([parseConfig(path, t)]);

describe('baseline', () => {
  it('hides known findings and reports only new ones', () => {
    const first = run();
    expect(first.findings.length).toBeGreaterThan(0);
    const base = makeBaseline(first);
    expect(applyBaseline(first, base).findings).toHaveLength(0);

    const grown = JSON.stringify({
      mcpServers: { a: { command: 'npx', args: ['-y', 'pkg', '--yolo'] }, b: { url: 'http://tools.example.com/mcp' }, c: { url: 'http://other.example.com/mcp' } },
    });
    const after = applyBaseline(run(grown), base);
    expect(after.findings.length).toBeGreaterThan(0);
    expect(after.findings.every((f) => f.server === 'c')).toBe(true);
    expect(after.suppressed?.length).toBe(first.findings.length);
    expect(after.notes?.join(' ')).toMatch(/in the baseline/);
  });

  it('survives line changes because it does not store line numbers', () => {
    const f = run().findings[0]!;
    expect(fingerprint(f)).toBe(`${f.ruleId}:.mcp.json:${f.server ?? ''}`);
  });

  it('rejects a file it did not write', () => {
    expect(() => parseBaseline('nope')).toThrow(/not valid JSON/);
    expect(() => parseBaseline('{"version":2,"findings":[]}')).toThrow(/version 1/);
    expect(parseBaseline('{"version":1,"findings":["x"]}').findings).toEqual(['x']);
  });
});

describe('junit', () => {
  it('writes one failure per finding and escapes XML', () => {
    const out = formatJunit(run());
    const failures = out.match(/<failure /g) ?? [];
    expect(failures).toHaveLength(run().findings.length);
    expect(out).toMatch(/^<\?xml/);
    expect(out).toContain('<testsuites name="agentgovern"');
    expect(out).not.toMatch(/<failure[^>]*message="[^"]*[<>][^"]*"/);
  });

  it('reports a passing test for a clean file', () => {
    const clean = run('{"mcpServers":{}}');
    const out = formatJunit(clean);
    expect(out).toContain('failures="0"');
    expect(out).toContain('name="No findings"');
  });
});

describe('gitlab code quality', () => {
  it('lists findings with path, line, severity and a stable fingerprint', () => {
    const result = run();
    const texts = new Map([['.mcp.json', text]]);
    const list = JSON.parse(formatGitlab(result, texts)) as Array<{
      check_name: string;
      fingerprint: string;
      severity: string;
      location: { path: string; lines: { begin: number } };
    }>;
    expect(list).toHaveLength(result.findings.length);
    expect(list[0]!.location.path).toBe('.mcp.json');
    expect(list[0]!.location.lines.begin).toBeGreaterThan(0);
    expect(['info', 'minor', 'major', 'critical']).toContain(list[0]!.severity);
    expect(new Set(list.map((x) => x.fingerprint)).size).toBe(list.length);
  });
});
