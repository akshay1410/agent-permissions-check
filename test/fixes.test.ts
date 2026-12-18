import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { formatFixes, suggestFixes } from '../src/core/fixes';
import { parseConfig } from '../src/core/parse';

const fixesFor = (path: string, config: unknown) => suggestFixes(scan([parseConfig(path, JSON.stringify(config))]));
const mcp = (server: Record<string, unknown>) => ({ mcpServers: { s: server } });

describe('suggested fixes', () => {
  it('drops risky tools from an auto-approve list and keeps the read-only ones', () => {
    const fix = fixesFor('.mcp.json', mcp({ command: 'node', args: ['./a.js'], autoApprove: ['list_issues', 'create_issue'] })).find((f) => f.ruleId === 'APC-AP-001');
    expect(fix?.before).toBe('["list_issues","create_issue"]');
    expect(fix?.after).toBe('["list_issues"]');
  });

  it('removes a switch that turns off confirmation and keeps the other arguments', () => {
    const fix = fixesFor('.mcp.json', mcp({ command: 'node', args: ['./a.js', '--yolo', '--port', '1'] })).find((f) => f.ruleId === 'APC-AP-002');
    expect(fix?.after).toBe('["./a.js","--port","1"]');
  });

  it('turns an http address into https', () => {
    const fix = fixesFor('.mcp.json', mcp({ url: 'http://tools.example.com/mcp' })).find((f) => f.ruleId === 'APC-CT-002');
    expect(fix?.before).toBe('"http://tools.example.com/mcp"');
    expect(fix?.after).toBe('"https://tools.example.com/mcp"');
  });

  it('asks for a version rather than inventing one', () => {
    const fix = fixesFor('.mcp.json', mcp({ command: 'npx', args: ['-y', '@scope/server'] })).find((f) => f.ruleId === 'APC-CT-001');
    expect(fix?.after).toBe('"@scope/server@<version>"');
    expect(fix?.decision).toBe(true);
  });

  it('moves a broad Claude Code allow rule to the ask list', () => {
    const fixes = fixesFor('.claude/settings.json', { permissions: { allow: ['Read(./src/**)', 'Bash'] } });
    const fix = fixes.find((f) => f.ruleId === 'APC-AZ-006');
    expect(fix?.where).toBe('permissions.allow[1]');
    expect(fix?.before).toBe('"permissions": { "allow": ["Bash"] }');
    expect(fix?.after).toBe('"permissions": { "ask": ["Bash"] }');
  });

  it('handles the permission mode and project server switches', () => {
    const fixes = fixesFor('.claude/settings.json', { permissions: { defaultMode: 'bypassPermissions' }, enableAllProjectMcpServers: true });
    expect(fixes.find((f) => f.ruleId === 'APC-AP-003')?.after).toBe('"defaultMode": "default"');
    expect(fixes.find((f) => f.ruleId === 'APC-AP-004')?.after).toBe('"enableAllProjectMcpServers": false');
  });

  it('falls back to the rule text when no mechanical change exists', () => {
    const fix = fixesFor('.mcp.json', mcp({ command: 'node', args: ['./a.js'], env: { API_KEY: 'sk-abcdefghijklmnopqrstuvwxyz123456' } })).find((f) => f.ruleId === 'APC-ID-001');
    expect(fix?.before).toBeUndefined();
    expect(fix?.decision).toBe(true);
    expect(fix?.change.length).toBeGreaterThan(10);
  });

  it('says so when there is nothing to fix, and never claims to have edited a file', () => {
    expect(formatFixes([], false)).toContain('Nothing to fix');
    const text = formatFixes(fixesFor('.mcp.json', mcp({ url: 'http://tools.example.com/mcp' })), false);
    expect(text).toContain('Nothing was changed');
  });
});
