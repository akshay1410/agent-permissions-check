import { readFileSync } from 'node:fs';
import { relative } from 'node:path';
import { parseArgs } from 'node:util';
import pkg from '../package.json';
import { meetsThreshold, scan } from './core/engine';
import { parseConfig } from './core/parse';
import { formatJson, formatMarkdown, formatText } from './core/report';
import { formatTokenJson, formatTokenText, inspectToken, tokenMeetsThreshold } from './core/token';
import type { ConfigFile, Severity } from './core/types';
import { resolveTargets } from './discover';

const HELP = `apc ${pkg.version}
Check MCP and agent config files against five governance controls.
Everything runs on your machine. Nothing is sent anywhere.

Usage
  apc [paths...] [options]
  apc token [-|file] [options]

  With no path, checks the current directory for .mcp.json, .cursor/mcp.json,
  .vscode/mcp.json and .gemini/settings.json. A path can be a file or a directory.

Options
  --user              Also check config files in your home folder (Claude Desktop,
                      Cursor, Claude Code, Windsurf, Gemini CLI)
  --format <text|json|markdown>
                      Output format (default: text)
  --verbose           Include the reasoning and a reference link for each finding
  --fail-on <high|medium|low|none>
                      Exit with code 1 if a finding is at least this severe (default: none)
  --no-color          Turn off colors
  -h, --help          Show this help
  -v, --version       Show the version

Token check
  apc token -         Read a JWT access token from standard input and report who it is
                      for, who is acting, audience, scopes and lifetime. Reads the claims
                      only: no signature check, no network, the token is never printed.
  apc token <file>    Read the token from a file
  Pipe or redirect the token. Do not paste it as an argument, because shell history keeps it.
  Options: --format <text|json>, --fail-on <high|medium|low|none>

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or file error`;

function fail(message: string): never {
  process.stderr.write(`apc: ${message}\n`);
  process.exit(2);
}

function runToken(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'none' },
      },
    });
  } catch (err) {
    fail(`${(err as Error).message}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;
  if (values.format !== 'text' && values.format !== 'json') fail('--format must be "text" or "json".');
  const failOn = values['fail-on'];
  if (!['high', 'medium', 'low', 'none'].includes(failOn as string)) {
    fail('--fail-on must be high, medium, low or none.');
  }
  if (positionals.length !== 1) {
    fail('give "-" to read the token from standard input, or a file name. Do not pass the token itself.');
  }
  const source = positionals[0] as string;
  if (source.split('.').length === 3 && source.length > 40) {
    fail('that looks like a token on the command line, which shell history would keep. Use: pbpaste | apc token -');
  }
  let text: string;
  try {
    text = readFileSync(source === '-' ? 0 : source, 'utf8');
  } catch (err) {
    fail(`could not read ${source === '-' ? 'standard input' : source}: ${(err as Error).message}`);
  }
  const report = inspectToken(text);
  process.stdout.write(`${values.format === 'json' ? formatTokenJson(report) : formatTokenText(report)}\n`);
  if (tokenMeetsThreshold(report, failOn as Severity | 'none')) process.exit(1);
}

function main(): void {
  if (process.argv[2] === 'token') {
    runToken(process.argv.slice(3));
    return;
  }
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'none' },
        'no-color': { type: 'boolean', default: false },
        verbose: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    fail(`${(err as Error).message}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;

  if (values.help) {
    process.stdout.write(`${HELP}\n`);
    return;
  }
  if (values.version) {
    process.stdout.write(`${pkg.version}\n`);
    return;
  }

  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown') {
    fail('--format must be "text", "json" or "markdown".');
  }
  const failOn = values['fail-on'];
  if (!['high', 'medium', 'low', 'none'].includes(failOn as string)) {
    fail('--fail-on must be high, medium, low or none.');
  }

  const cwd = process.cwd();
  const targets = resolveTargets(positionals, { user: values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) {
    fail('no MCP config files found. Pass a path, or use --user to check your home folder.');
  }

  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = relative(cwd, abs) || abs;
    try {
      files.push(parseConfig(shown.startsWith('..') ? abs : shown, readFileSync(abs, 'utf8')));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }

  const result = scan(files);
  const tty = Boolean(process.stdout.isTTY);
  const color = !values['no-color'] && !process.env.NO_COLOR && tty;
  let output: string;
  if (format === 'json') output = formatJson(result);
  else if (format === 'markdown') output = formatMarkdown(result);
  else {
    output = formatText(result, {
      color,
      verbose: values.verbose,
      ...(tty && process.stdout.columns ? { width: Math.min(process.stdout.columns, 110) } : {}),
    });
  }
  process.stdout.write(`${output}\n`);

  if (meetsThreshold(result.findings, failOn as Severity | 'none')) process.exit(1);
}

main();
