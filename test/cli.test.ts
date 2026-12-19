import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const run = (...args: string[]) =>
  spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { encoding: 'utf8', input: '' });

describe('cli options', () => {
  it.each(['probe', 'packages', 'token', 'fix', 'rules'])('%s --help prints the help', (sub) => {
    const r = run(sub, '--help');
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Usage');
  });

  it('accepts --no-color on token, probe and packages', () => {
    for (const sub of ['probe', 'packages']) {
      const r = run(sub, '--no-color', '--help');
      expect(r.status).toBe(0);
    }
    const t = run('token', '--no-color', '-');
    expect(t.stderr).not.toContain('Unknown option');
  });

  it('rejects a bad --judge-timeout', () => {
    const dir = mkdtempSync(join(tmpdir(), 'apc-cli-'));
    const file = join(dir, '.mcp.json');
    writeFileSync(file, '{"mcpServers":{}}');
    const r = run('--judge', '--judge-timeout', '1', '--judge-model', 'x', file);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain('--judge-timeout');
  });
});
