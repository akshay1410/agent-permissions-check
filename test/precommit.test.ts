import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const yaml = readFileSync('.pre-commit-hooks.yaml', 'utf8');
const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as { version: string };
const filesLine = /^ {2}files: '(.*)'$/m.exec(yaml)?.[1] ?? '';
// pre-commit uses Python re; a leading (?i) means case-insensitive.
const matches = new RegExp(filesLine.replace(/^\(\?i\)/, ''), 'i');

describe('pre-commit hook', () => {
  it('pins the published package to the version of this repository', () => {
    expect(yaml).toContain(`npx --yes agentgovern@${pkg.version} `);
    expect(yaml).toContain(`rev: v${pkg.version}`);
  });

  it('keeps the pattern case-insensitive for Python', () => {
    expect(filesLine.startsWith('(?i)')).toBe(true);
  });

  it('selects agent config, skill and instruction files', () => {
    for (const p of [
      '.mcp.json',
      'app/.cursor/mcp.json',
      '.vscode/settings.json',
      '.claude/settings.local.json',
      '.codex/config.toml',
      'opencode.jsonc',
      'skills/review/SKILL.md',
      'AGENTS.md',
      'docs/CLAUDE.md',
      '.cursor/rules/style.mdc',
      '.claude/commands/deploy.md',
      '.github/instructions/ts.md',
      '.github/copilot-instructions.md',
    ]) {
      expect(matches.test(p), p).toBe(true);
    }
  });

  it('ignores everything else', () => {
    for (const p of ['package.json', 'README.md', 'src/settings.json', 'docs/agents.txt', '.claude/notes.md']) {
      expect(matches.test(p), p).toBe(false);
    }
  });
});
