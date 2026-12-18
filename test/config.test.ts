import { describe, expect, it } from 'vitest';
import { applyConfig, parseApcConfig } from '../src/core/config';
import { scan } from '../src/core/engine';
import { formatRuleExplain, findRule } from '../src/core/explain';
import { parseConfig } from '../src/core/parse';
import { formatSarif } from '../src/core/sarif';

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
const base = () => scan([parseConfig('.mcp.json', text)]);
const ids = (r: ReturnType<typeof base>) => r.findings.map((f) => f.ruleId);

describe('.apc.json', () => {
  it('rejects unknown rule ids, a missing reason and bad dates', () => {
    expect(() => parseApcConfig('{"ignore":["APC-NOPE"]}')).toThrow(/not a rule id/);
    expect(() => parseApcConfig('{"suppress":[{"rule":"APC-CT-001"}]}')).toThrow(/reason/);
    expect(() => parseApcConfig('{"suppress":[{"rule":"APC-CT-001","reason":"temporary","until":"soon"}]}')).toThrow(/until/);
    expect(() => parseApcConfig('{"failOn":"loud"}')).toThrow(/failOn/);
  });

  it('accepts comments and applies ignore, severity and suppress', () => {
    const cfg = parseApcConfig(`{
      // comment
      "ignore": ["APC-CT-001"],
      "severity": { "APC-CT-002": "low" },
      "suppress": [{ "rule": "APC-AP-002", "server": "a", "reason": "sandbox only" }]
    }`);
    const r = applyConfig(base(), cfg);
    expect(ids(r)).not.toContain('APC-CT-001');
    expect(ids(r)).not.toContain('APC-AP-002');
    expect(r.findings.find((f) => f.ruleId === 'APC-CT-002')?.severity).toBe('low');
    expect(r.suppressed?.map((s) => s.ruleId)).toEqual(expect.arrayContaining(['APC-CT-001', 'APC-AP-002']));
    expect(r.suppressed?.find((s) => s.ruleId === 'APC-AP-002')?.suppression.reason).toBe('sandbox only');
  });

  it('stops applying an expired suppression and says so', () => {
    const cfg = parseApcConfig('{"suppress":[{"rule":"APC-AP-002","reason":"temporary","until":"2020-01-01"}]}');
    const r = applyConfig(base(), cfg, [], new Date('2026-01-01'));
    expect(ids(r)).toContain('APC-AP-002');
    expect(r.notes?.[0]).toMatch(/expired/);
  });

  it('keeps the control summary in step with what is left', () => {
    const r = applyConfig(base(), parseApcConfig('{"ignore":["APC-AP-002"]}'));
    expect(r.controls.find((c) => c.control === 'approval')?.status).toBe('no-findings');
  });

  it('takes extra ids from --ignore', () => {
    expect(ids(applyConfig(base(), parseApcConfig('{}'), ['APC-AP-002']))).not.toContain('APC-AP-002');
  });
});

describe('SARIF', () => {
  it('produces SARIF 2.1.0 with rules, levels and line numbers', () => {
    const sarif = JSON.parse(formatSarif(base(), '0.0.0', new Map([['.mcp.json', text]])));
    expect(sarif.version).toBe('2.1.0');
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('apc');
    const result = run.results.find((r: { ruleId: string }) => r.ruleId === 'APC-AP-002');
    expect(result.level).toBe('error');
    expect(result.locations[0].physicalLocation.artifactLocation.uri).toBe('.mcp.json');
    expect(result.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
    const rule = run.tool.driver.rules[result.ruleIndex];
    expect(rule.id).toBe('APC-AP-002');
    expect(rule.properties.tags).toContain('OWASP-MCP02');
    expect(rule.properties['security-severity']).toBe('8.0');
  });

  it('never includes secret values', () => {
    const secret = `ghp_${'a1B2'.repeat(9)}`;
    const t = JSON.stringify({ mcpServers: { g: { command: 'x', env: { GITHUB_TOKEN: secret } } } });
    const out = formatSarif(scan([parseConfig('.mcp.json', t)]), '0.0.0', new Map([['.mcp.json', t]]));
    expect(out).not.toContain(secret);
  });
});

describe('explain', () => {
  it('finds a rule by id in any case and shows OWASP links', () => {
    const rule = findRule('apc-id-001');
    expect(rule).toBeDefined();
    expect(formatRuleExplain(rule!, false)).toMatch(/MCP01: Token mismanagement/);
    expect(findRule('nope')).toBeUndefined();
  });
});
