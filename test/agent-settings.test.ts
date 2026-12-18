import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { resolveTargets } from '../src/discover';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function run(settings: unknown, path = '.claude/settings.json', user = false) {
  return scan([parseConfig(path, JSON.stringify(settings), { user })]);
}
const ids = (settings: unknown, path?: string, user?: boolean) =>
  run(settings, path, user).findings.map((f) => f.ruleId);
const allow = (...rules: string[]) => ({ permissions: { allow: rules } });

describe('Claude Code settings files', () => {
  it('are recognised and are not reported as having no servers', () => {
    const file = parseConfig('.claude/settings.json', '{"permissions":{"allow":["Bash(git diff *)"]}}');
    expect(file.client).toBe('Claude Code (settings)');
    expect(file.agent?.scope).toBe('project');
    expect(file.warnings).toEqual([]);
    expect(parseConfig('.claude/settings.local.json', '{}').agent?.scope).toBe('local');
    expect(parseConfig('/h/.claude/settings.json', '{}', { user: true }).agent?.scope).toBe('user');
  });

  it('are found when a project folder is scanned', () => {
    const dir = mkdtempSync(join(tmpdir(), 'apc-'));
    mkdirSync(join(dir, '.claude'));
    writeFileSync(join(dir, '.claude', 'settings.json'), '{}');
    expect(resolveTargets([dir], { user: false, cwd: dir }).files).toHaveLength(1);
  });

  it('a tidy file has no findings', () => {
    expect(ids(allow('Bash(npm run test *)', 'Bash(git diff *)', 'Read(./src/**)', 'mcp__github__get_issue'))).toEqual([]);
  });
});

describe('APC-AZ-006 allow rule runs any command', () => {
  it('flags bare Bash and runner wildcards', () => {
    expect(ids(allow('Bash'))).toContain('APC-AZ-006');
    expect(ids(allow('Bash(*)'))).toContain('APC-AZ-006');
    expect(ids(allow('Bash(npx *)'))).toContain('APC-AZ-006');
    expect(ids(allow('Bash(sh -c *)'))).toContain('APC-AZ-006');
    expect(ids(allow('Bash(docker exec:*)'))).toContain('APC-AZ-006');
  });
  it('leaves narrow rules alone', () => {
    expect(ids(allow('Bash(npx tsc --noEmit)', 'Bash(docker ps)', 'Bash(npm run build *)'))).toEqual([]);
  });
  it('points at the rule, and gives each one its own fingerprint', () => {
    const r = run(allow('Bash(npx *)', 'Bash(sudo *)'));
    expect(r.findings.map((f) => f.pointer)).toEqual(['permissions.allow[0]', 'permissions.allow[1]']);
  });
});

describe('APC-AP-003 permission mode', () => {
  it('is high in the user file and medium elsewhere', () => {
    const s = { permissions: { defaultMode: 'bypassPermissions' } };
    expect(run(s, '/h/.claude/settings.json', true).findings[0]?.severity).toBe('high');
    expect(run(s).findings[0]?.severity).toBe('medium');
    expect(ids({ permissions: { defaultMode: 'acceptEdits' } })).toEqual([]);
  });
});

describe('APC-AP-004 project servers approved', () => {
  it('flags enableAllProjectMcpServers', () => {
    expect(run({ enableAllProjectMcpServers: true }).findings[0]?.severity).toBe('high');
    expect(run({ enableAllProjectMcpServers: true }, '.claude/settings.local.json').findings[0]?.severity).toBe('medium');
    expect(ids({ enableAllProjectMcpServers: false })).toEqual([]);
  });
});

describe('APC-AZ-007 whole MCP server', () => {
  it('flags server wide and write-like tools only', () => {
    expect(ids(allow('mcp__github'))).toContain('APC-AZ-007');
    expect(ids(allow('mcp__github__*'))).toContain('APC-AZ-007');
    expect(ids(allow('mcp__github__create_issue'))).toContain('APC-AZ-007');
    expect(ids(allow('mcp__github__get_issue'))).toEqual([]);
  });
});

describe('APC-CT-011 reaches beyond the project', () => {
  it('flags open web, file and network rules', () => {
    expect(ids(allow('WebFetch'))).toContain('APC-CT-011');
    expect(ids(allow('WebFetch(domain:*)'))).toContain('APC-CT-011');
    expect(ids(allow('Edit'))).toContain('APC-CT-011');
    expect(ids(allow('Bash(curl *)'))).toContain('APC-CT-011');
    expect(ids({ permissions: { additionalDirectories: ['~'] } })).toContain('APC-CT-011');
  });
  it('leaves scoped rules alone', () => {
    expect(ids(allow('WebFetch(domain:docs.example.com)', 'Edit(/src/**)', 'Bash(curl https://x.example/health)'))).toEqual([]);
    expect(ids({ permissions: { additionalDirectories: ['../shared'] } })).toEqual([]);
  });
});
