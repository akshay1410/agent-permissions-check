import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { suggestFixes } from '../src/core/fixes';
import { parseConfig } from '../src/core/parse';
import { PROJECT_FILES, userFileCandidates } from '../src/discover';

const run = (path: string, config: unknown) => scan([parseConfig(path, JSON.stringify(config))]);
const ids = (path: string, config: unknown) => run(path, config).findings.map((f) => f.ruleId);

describe('VS Code settings', () => {
  it('is recognised by path, and by its chat keys when pasted', () => {
    expect(parseConfig('.vscode/settings.json', '{"chat.tools.global.autoApprove":true}').client).toBe('VS Code (settings)');
    expect(parseConfig('/u/Library/Application Support/Code/User/settings.json', '{}').client).toBe('VS Code (settings)');
    expect(parseConfig('pasted.json', '{"chat.tools.global.autoApprove":true}').vscode?.scope).toBe('user');
  });

  it('does not warn about missing MCP servers', () => {
    const f = parseConfig('.vscode/settings.json', '{"editor.fontSize":12}');
    expect(f.warnings).toEqual([]);
  });

  it('flags global auto-approve as high for user settings and medium for a workspace file', () => {
    const user = run('/u/Code/User/settings.json', { 'chat.tools.global.autoApprove': true }).findings.find((f) => f.ruleId === 'APC-AP-005');
    const ws = run('.vscode/settings.json', { 'chat.tools.global.autoApprove': true }).findings.find((f) => f.ruleId === 'APC-AP-005');
    expect(user?.severity).toBe('high');
    expect(ws?.severity).toBe('medium');
  });

  it('flags catch-all and runner entries in the terminal list, not exact commands or denials', () => {
    const findings = run('.vscode/settings.json', {
      'chat.tools.terminal.autoApprove': { 'git diff': true, '/.*/': true, sudo: { approve: true }, rm: false, bash: false },
    }).findings.filter((f) => f.ruleId === 'APC-AZ-008');
    expect(findings.map((f) => f.pointer).sort()).toEqual(['chat.tools.terminal.autoApprove["/.*/"]', 'chat.tools.terminal.autoApprove["sudo"]']);
  });

  it('flags turning off the default terminal rules', () => {
    expect(ids('.vscode/settings.json', { 'chat.tools.terminal.ignoreDefaultAutoApproveRules': true })).toContain('APC-AZ-008');
  });

  it('flags a catch-all URL and leaves a specific site alone', () => {
    const f = run('.vscode/settings.json', {
      'chat.tools.urls.autoApprove': { 'https://docs.github.com/**': true, 'https://*': { approveRequest: true } },
    }).findings.filter((x) => x.ruleId === 'APC-CT-012');
    expect(f).toHaveLength(1);
    expect(f[0]?.pointer).toBe('chat.tools.urls.autoApprove["https://*"]');
  });

  it('reports nothing for a settings file without chat approvals', () => {
    expect(run('.vscode/settings.json', { 'editor.formatOnSave': true, 'chat.tools.global.autoApprove': false }).findings).toEqual([]);
  });

  it('still reads MCP servers kept in the same file', () => {
    const f = parseConfig('.vscode/settings.json', JSON.stringify({ mcp: { servers: { s: { command: 'node', args: ['a.js'] } } } }));
    expect(f.servers).toHaveLength(1);
  });

  it('suggests a change for each finding', () => {
    const fixes = suggestFixes(
      run('.vscode/settings.json', {
        'chat.tools.global.autoApprove': true,
        'chat.tools.terminal.autoApprove': { '/.*/': true },
        'chat.tools.terminal.ignoreDefaultAutoApproveRules': true,
        'chat.tools.urls.autoApprove': { '*': true },
      }),
    );
    expect(fixes.map((x) => x.ruleId).sort()).toEqual(['APC-AP-005', 'APC-AZ-008', 'APC-AZ-008', 'APC-CT-012']);
    expect(fixes.find((x) => x.ruleId === 'APC-AP-005')?.after).toBe('"chat.tools.global.autoApprove": false');
    expect(fixes.find((x) => x.before === '"/.*/": true')?.after).toBe('(removed)');
  });

  it('is looked for in a project and in the user settings folder', () => {
    expect(PROJECT_FILES).toContain('.vscode/settings.json');
    expect(userFileCandidates().some((p) => /Code[\\/]User[\\/]settings\.json$/.test(p))).toBe(true);
  });
});

describe('controls for a settings file', () => {
  it('does not call identity clean when the file has no servers to look at', () => {
    const r = run('.vscode/settings.json', { 'chat.tools.global.autoApprove': true });
    expect(r.controls.find((c) => c.control === 'identity')?.status).toBe('not-assessable');
    expect(r.controls.find((c) => c.control === 'approval')?.status).toBe('findings');
  });

  it('still reports identity as clean when servers were checked', () => {
    const r = run('.mcp.json', { mcpServers: { s: { command: 'node', args: ['a.js'] } } });
    expect(r.controls.find((c) => c.control === 'identity')?.status).toBe('no-findings');
  });
});
