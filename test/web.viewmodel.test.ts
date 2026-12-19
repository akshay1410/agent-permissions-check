import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { locateServer } from '../src/core/locate';
import { parseConfig } from '../src/core/parse';
import { formatMarkdown, formatText } from '../src/core/report';
import {
  annotate,
  capabilityMatrix,
  controlTiles,
  countBySeverity,
  groupByControl,
  headline,
} from '../src/web/viewmodel';

const CONFIG = `{
  // comment with "files": { inside
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/jane"],
      "alwaysAllow": ["write_file"]
    },
    "web": { "command": "uvx", "args": ["mcp-server-fetch==1.0.0"] },
    "gh": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v0.5.0"]
    }
  }
}`;

function load(text = CONFIG) {
  const file = parseConfig('.mcp.json', text);
  return { file, result: scan([file]) };
}

describe('locateServer', () => {
  it('finds the line range of a server block, skipping comments and strings', () => {
    expect(locateServer(CONFIG, 'files')).toEqual({ start: 4, end: 8 });
    expect(locateServer(CONFIG, 'web')).toEqual({ start: 9, end: 9 });
    expect(locateServer(CONFIG, 'gh')).toEqual({ start: 10, end: 13 });
  });

  it('returns null when the key is absent', () => {
    expect(locateServer(CONFIG, 'missing')).toBeNull();
  });
});

describe('view model', () => {
  it('counts and words the headline', () => {
    const { result } = load();
    const counts = countBySeverity(result.findings);
    expect(counts.total).toBe(result.findings.length);
    expect(headline(counts).title).toMatch(/finding/);
    expect(headline(countBySeverity([])).title).toBe('No findings');
  });

  it('builds the capability matrix and detects the combination', () => {
    const { file } = load();
    const m = capabilityMatrix(file);
    expect(m.rows.map((r) => r.name)).toEqual(['files', 'web', 'gh']);
    expect(m.rows[0]?.classes['private-data']).toBe(true);
    expect(m.rows[1]?.classes['untrusted-content']).toBe(true);
    expect(m.allThree).toBe(true);
    expect(m.anyUnattended).toBe(true);
    expect(m.rows[0]?.unattended).toBe('write_file');
  });

  it('marks unrecognised servers as unknown', () => {
    const { file } = load('{"mcpServers":{"mine":{"command":"node","args":["a.js"]}}}');
    const m = capabilityMatrix(file);
    expect(m.rows[0]?.known).toBe(false);
    expect(m.allThree).toBe(false);
  });

  it('gives one tile per control with evidence not assessable', () => {
    const { result } = load();
    const tiles = controlTiles(result);
    expect(tiles.map((t) => t.control)).toEqual([
      'identity',
      'authorisation',
      'approval',
      'containment',
      'evidence',
    ]);
    expect(tiles.find((t) => t.control === 'evidence')?.status).toBe('not-assessable');
    expect(tiles.find((t) => t.control === 'approval')?.worst).toBe('high');
  });

  it('groups findings by control and keeps their original index', () => {
    const { result } = load();
    const groups = groupByControl(result.findings);
    const total = groups.reduce((n, g) => n + g.items.length, 0);
    expect(total).toBe(result.findings.length);
    for (const g of groups) for (const item of g.items) expect(result.findings[item.index]).toBe(item.finding);
  });

  it('annotates lines with the worst severity', () => {
    const { result } = load();
    const a = annotate(CONFIG, result.findings);
    expect(a.lineSeverity.get(5)).toBe('high'); // inside "files" block: broad path + auto-approve
    expect(a.lineSeverity.get(1)).toBeUndefined();
    const withoutServer = result.findings.findIndex((f) => !f.server);
    if (withoutServer >= 0) expect(a.ranges[withoutServer]).toBeNull();
  });
});

describe('report formats', () => {
  it('wraps long lines only when a width is given', () => {
    const { result } = load();
    const plain = formatText(result, { color: false });
    const wrapped = formatText(result, { color: false, width: 60 });
    const longest = (s: string) => Math.max(...s.split('\n').map((l) => l.length));
    expect(longest(wrapped)).toBeLessThan(longest(plain));
  });

  it('shows reasoning only in verbose mode', () => {
    const { result } = load();
    expect(formatText(result, { color: false })).not.toContain('Why:');
    expect(formatText(result, { color: false, verbose: true })).toContain('Why:');
  });

  it('produces Markdown with a controls table', () => {
    const { result } = load();
    const md = formatMarkdown(result);
    expect(md).toContain('# AgentGovern');
    expect(md).toContain('| evidence | not assessable from a config file |');
  });
});

describe('groupByRule', () => {
  it('merges the same rule in the same file and keeps the first index', async () => {
    const { groupByRule } = await import('../src/web/viewmodel');
    const mk = (ruleId: string, server: string) =>
      ({ ruleId, control: 'containment', severity: 'medium', title: 't', message: 'm', rationale: 'r', fix: 'f', file: 'a.json', server }) as never;
    const items = [mk('APC-CT-001', 'a'), mk('APC-ID-001', 'b'), mk('APC-CT-001', 'c')].map((finding, index) => ({ finding, index }));
    const groups = groupByRule(items);
    expect(groups.map((g) => g.map((x) => x.index))).toEqual([[0, 2], [1]]);
  });
});
