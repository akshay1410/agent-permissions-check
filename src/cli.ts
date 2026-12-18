import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { compareLock, makeLock, parseLock } from './core/lock';
import pkg from '../package.json';
import { applyConfig, EMPTY_CONFIG, parseApcConfig, type ApcConfig } from './core/config';
import { meetsThreshold, scan } from './core/engine';
import { findRule, formatRuleExplain, formatRuleList } from './core/explain';
import { formatFixes, formatFixesJson, suggestFixes } from './core/fixes';
import { parseConfig } from './core/parse';
import { formatJson, formatMarkdown, formatText } from './core/report';
import { applyBaseline, formatGitlab, formatJunit, makeBaseline, parseBaseline } from './core/ci-formats';
import { redactConfig } from './core/redact';
import { formatSarif } from './core/sarif';
import { formatTokenJson, formatTokenText, inspectToken, tokenMeetsThreshold } from './core/token';
import type { ConfigFile, Severity } from './core/types';
import { isUserScopePath, resolveTargets, userFiles } from './discover';
import { runMcp } from './mcp';
import { createLocalServer, listenLocal } from './serve';
import { cannotProbe, describeAction, formatProbe, probeServer, type ProbeResult } from './probe';
import { createInterface } from 'node:readline/promises';

const HELP = `AgentGovern ${pkg.version} (short command: apc)
Check MCP and agent config files against five governance controls.
Everything runs on your machine. Nothing is sent anywhere, except by apc probe,
which you must ask for and which asks before it contacts each server.

Usage
  apc [paths...] [options]
  apc token [-|file] [options]
  apc rules                 List every rule
  apc explain <rule-id>     Why a rule exists and how to fix it
  apc init [--ci]           Create a starter .apc.json (and a GitHub workflow with --ci)
  apc redact [-|file]       Print a config with credentials replaced; review before sharing
  apc serve [--port N] [--no-open]
                            Open the web check on this machine (127.0.0.1 only)
  apc fix [paths] [--user] [--format text|json]
                            Print the exact change for each finding, as before and after lines.
                            Never edits a file.
  apc probe [paths] [--user] [--server name] [--yes] [--timeout seconds] [--format text|json]
                            Opt in: start or contact each MCP server (after you confirm it) and
                            list its tools and their size in tokens. Never calls a tool or a model.
  apc lock [paths] [--user]   Save a hash of every server's launch command and every
                            permission list to apc.lock.json
  apc verify [paths] [--user] Exit 1 if any of them changed, was added or was removed
                            since the lock was written (reads files only, runs nothing)
  apc mcp                   Serve the checks to an AI client (VS Code, Claude, Cursor) over MCP.
                            Read-only, no network, never calls a model. See the Use with AI page.

  With no path, checks the current directory for MCP configs (.mcp.json,
  .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json, .codex/config.toml,
  opencode.json, .kiro, .amazonq and .roo), agent settings, and the skills and
  instruction files agents read (SKILL.md, AGENTS.md, CLAUDE.md, rules, prompts
  and commands). A path can be a file or a directory.

Options
  --user              Also check config files, skills and commands in your home
                      folder (Claude Desktop, Claude Code, Codex, Cursor, Windsurf,
                      Gemini CLI, OpenCode, Copilot CLI, Zed, VS Code, Cline, Kiro,
                      Amazon Q)
  --format <text|json|markdown|sarif|junit|gitlab>
                      Output format (default: text). sarif is for GitHub code
                      scanning, junit for Jenkins, Azure Pipelines and CircleCI,
                      gitlab for the GitLab Code Quality report.
  --write-baseline <file>
                      Save the current findings as a baseline and exit 0.
  --baseline <file>   Report only findings that are not in the baseline.
  --ignore <ids>      Hide these rules, comma separated (for example APC-CT-001)
  --config <file>     Read settings from this file (default: .apc.json if present)
  --no-config         Do not read .apc.json
  --verbose           Include the reasoning and a reference link for each finding
  --fail-on <high|medium|low|none>
                      Exit with code 1 if a finding is at least this severe
                      (default: the file's failOn, else none)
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

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or file error

A finding that looks wrong, or a risk that was missed: https://github.com/akshay1410/agent-permissions-check/issues/new/choose`;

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

const STARTER_CONFIG = `{
  // Settings for apc. Delete what you do not need.
  // "failOn": "high",
  "ignore": [],
  "severity": {},
  "suppress": [
    // Hide one finding on purpose, and say why. "until" makes it expire.
    // { "rule": "APC-CT-004", "server": "github", "reason": "Read-only token, reviewed", "until": "2027-06-30" }
  ]
}
`;

const STARTER_WORKFLOW = `name: MCP config check
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  apc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: akshay1410/agent-permissions-check@v0.6.1
        with:
          path: .
          fail-on: high
`;

function writeIfAbsent(path: string, content: string): void {
  const abs = resolve(process.cwd(), path);
  if (existsSync(abs)) {
    process.stdout.write(`kept     ${path} (already exists)\n`);
    return;
  }
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
  process.stdout.write(`created  ${path}\n`);
}

function findSiteDir(): string | undefined {
  const here = dirname(fileURLToPath(import.meta.url));
  return [join(here, 'site'), join(here, '..', 'site')].find((dir) => existsSync(join(dir, 'check', 'index.html')) && existsSync(join(dir, 'app.js')));
}

function openBrowser(url: string): void {
  const [cmd, args]: [string, string[]] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    // The address is printed, so opening is a convenience only.
  }
}

async function runServe(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      options: { port: { type: 'string', default: '8080' }, 'no-open': { type: 'boolean', default: false } },
    });
  } catch (err) {
    return fail(`${(err as Error).message}\n\nUsage: apc serve [--port N] [--no-open]`);
  }
  const port = Number(parsed.values.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) return fail('--port must be a number from 0 to 65535.');
  const root = findSiteDir();
  if (!root) return fail('the web page is not part of this install. Reinstall: npm install -g agentgovern');
  const server = createLocalServer(root);
  let bound: number;
  try {
    bound = await listenLocal(server, port);
  } catch (err) {
    return fail(`could not start the server: ${(err as Error).message}`);
  }
  const url = `http://localhost:${bound}/check/`;
  process.stdout.write(`Web check running at ${url}\nIt listens on this machine only and sends nothing anywhere. Press Ctrl+C to stop.\n`);
  if (!parsed.values['no-open']) openBrowser(url);
}

function useColor(noColorFlag: boolean): boolean {
  return !noColorFlag && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);
}

function loadConfig(explicit: string | undefined, disabled: boolean): ApcConfig {
  if (disabled) return EMPTY_CONFIG;
  const path = resolve(process.cwd(), explicit ?? '.apc.json');
  if (!existsSync(path)) {
    if (explicit) fail(`config file not found: ${explicit}`);
    return EMPTY_CONFIG;
  }
  try {
    return parseApcConfig(readFileSync(path, 'utf8'));
  } catch (err) {
    return fail(`${relative(process.cwd(), path) || path}: ${(err as Error).message}`);
  }
}

function runLock(mode: 'lock' | 'verify', args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: { user: { type: 'boolean', default: false }, file: { type: 'string', default: 'apc.lock.json' } },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail('no config files found. Pass a path, or use --user.');
  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = relative(cwd, abs) || abs;
    const path = shown.startsWith('..') ? abs : shown;
    try {
      files.push(parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) }));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }
  const current = makeLock(files);
  const lockPath = resolve(cwd, parsed.values.file as string);
  if (mode === 'lock') {
    writeFileSync(lockPath, `${JSON.stringify(current, null, 2)}\n`);
    process.stderr.write(`apc: locked ${Object.keys(current.entries).length} entries in ${relative(cwd, lockPath) || lockPath}\n`);
    return;
  }
  let lock;
  try {
    lock = parseLock(readFileSync(lockPath, 'utf8'));
  } catch (err) {
    return fail(`could not read the lock file ${parsed.values.file}: ${(err as Error).message}. Run "apc lock" first.`);
  }
  const diff = compareLock(lock, current);
  const total = diff.changed.length + diff.added.length + diff.removed.length;
  if (total === 0) {
    process.stdout.write(`apc: ${Object.keys(current.entries).length} entries match the lock.\n`);
    return;
  }
  for (const k of diff.changed) process.stdout.write(`changed  ${k}\n`);
  for (const k of diff.added) process.stdout.write(`added    ${k}\n`);
  for (const k of diff.removed) process.stdout.write(`removed  ${k}\n`);
  process.stdout.write('\nReview the change, then run "apc lock" to accept it.\n');
  process.exitCode = 1;
}

function runFix(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        config: { type: 'string' },
        'no-config': { type: 'boolean', default: false },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail('no config files found. Pass a path, or use --user.');
  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = relative(cwd, abs) || abs;
    const path = shown.startsWith('..') ? abs : shown;
    try {
      files.push(parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) }));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }
  const result = applyConfig(scan(files), loadConfig(parsed.values.config, parsed.values['no-config']), []);
  const fixes = suggestFixes(result);
  process.stdout.write(`${parsed.values.format === 'json' ? formatFixesJson(fixes) : formatFixes(fixes, useColor(parsed.values['no-color']))}\n`);
}

async function runProbe(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        yes: { type: 'boolean', default: false },
        server: { type: 'string', multiple: true },
        timeout: { type: 'string', default: '20' },
        format: { type: 'string', default: 'text' },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const seconds = Number(parsed.values.timeout);
  if (!Number.isFinite(seconds) || seconds < 1 || seconds > 300) return fail('--timeout must be between 1 and 300 seconds.');
  const interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  if (!parsed.values.yes && !interactive) return fail('probe starts servers, so it asks first. Run it in a terminal, or pass --yes to approve every server.');
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail('no config files found. Pass a path, or use --user.');
  const only = parsed.values.server ?? [];
  const results: ProbeResult[] = [];
  const skipped: { file: string; server: string; reason: string }[] = [];
  const rl = parsed.values.yes ? undefined : createInterface({ input: process.stdin, output: process.stderr });
  try {
    for (const abs of targets.files) {
      const shown = relative(cwd, abs) || abs;
      const path = shown.startsWith('..') ? abs : shown;
      let file: ConfigFile;
      try {
        file = parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) });
      } catch (err) {
        fail(`could not read ${shown}: ${(err as Error).message}`);
      }
      for (const server of file.servers) {
        if (only.length > 0 && !only.includes(server.name)) continue;
        const reason = cannotProbe(server);
        if (reason) {
          skipped.push({ file: path, server: server.name, reason });
          continue;
        }
        if (rl) {
          const answer = (await rl.question(`${path}: ${server.name}\n  This will ${describeAction(server)}.\n  Run it? [y/N] `)).trim().toLowerCase();
          if (answer !== 'y' && answer !== 'yes') {
            skipped.push({ file: path, server: server.name, reason: 'not approved' });
            continue;
          }
        }
        results.push(await probeServer(path, server, { cwd, timeoutMs: seconds * 1000, version: pkg.version }));
      }
    }
  } finally {
    rl?.close();
  }
  if (parsed.values.format === 'json') {
    process.stdout.write(`${JSON.stringify({ results, skipped }, null, 2)}\n`);
    return;
  }
  process.stdout.write(`${results.length + skipped.length === 0 ? 'No servers to probe.' : formatProbe(results, skipped)}\n`);
}

function main(): void {
  const sub = process.argv[2];
  if (sub === 'probe') {
    void runProbe(process.argv.slice(3)).catch((err: Error) => fail(err.message));
    return;
  }
  if (sub === 'fix') {
    runFix(process.argv.slice(3));
    return;
  }
  if (sub === 'lock' || sub === 'verify') {
    runLock(sub, process.argv.slice(3));
    return;
  }
  if (sub === 'token') {
    runToken(process.argv.slice(3));
    return;
  }
  if (sub === 'serve') {
    void runServe(process.argv.slice(3));
    return;
  }
  if (sub === 'mcp') {
    if (process.stdin.isTTY) {
      process.stderr.write('apc mcp speaks MCP over standard input and output. Add it to an AI client instead of running it by hand: npx agentgovern mcp\n');
    }
    void runMcp(process.stdin, process.stdout, { cwd: process.cwd(), userFiles });
    return;
  }
  if (sub === 'rules') {
    process.stdout.write(`${formatRuleList(useColor(process.argv.includes('--no-color')))}\n`);
    return;
  }
  if (sub === 'explain') {
    const id = process.argv[3];
    if (!id) fail('give a rule id, for example: apc explain APC-CT-004. Run "apc rules" to list them.');
    const rule = findRule(id);
    if (!rule) fail(`no rule named ${id}. Run "apc rules" to list them.`);
    process.stdout.write(`${formatRuleExplain(rule, useColor(process.argv.includes('--no-color')))}\n`);
    return;
  }
  if (sub === 'redact') {
    const source = process.argv[3] ?? '-';
    let text: string;
    try {
      text = readFileSync(source === '-' ? 0 : source, 'utf8');
    } catch (err) {
      return fail(`could not read ${source === '-' ? 'standard input' : source}: ${(err as Error).message}`);
    }
    try {
      const out = redactConfig(text);
      process.stdout.write(`${out.text}\n`);
      process.stderr.write(`apc: ${out.count} value${out.count === 1 ? '' : 's'} replaced. Comments are not kept.\n`);
    } catch (err) {
      fail(`not a config the tool can read: ${(err as Error).message}`);
    }
    return;
  }
  if (sub === 'init') {
    writeIfAbsent('.apc.json', STARTER_CONFIG);
    if (process.argv.includes('--ci')) writeIfAbsent('.github/workflows/apc.yml', STARTER_WORKFLOW);
    return;
  }

  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string' },
        baseline: { type: 'string' },
        'write-baseline': { type: 'string' },
        ignore: { type: 'string', multiple: true },
        config: { type: 'string' },
        'no-config': { type: 'boolean', default: false },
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
  if (format !== 'text' && format !== 'json' && format !== 'markdown' && format !== 'sarif' && format !== 'junit' && format !== 'gitlab') {
    fail('--format must be "text", "json", "markdown", "sarif", "junit" or "gitlab".');
  }
  const config = loadConfig(values.config, values['no-config']);
  const failOn = values['fail-on'] ?? config.failOn ?? 'none';
  if (!['high', 'medium', 'low', 'none'].includes(failOn)) {
    fail('--fail-on must be high, medium, low or none.');
  }
  const extraIgnore = (values.ignore ?? []).flatMap((v) => v.split(',')).map((v) => v.trim().toUpperCase()).filter(Boolean);
  for (const id of extraIgnore) if (!findRule(id)) fail(`--ignore: no rule named ${id}. Run "apc rules" to list them.`);

  const cwd = process.cwd();
  const targets = resolveTargets(positionals, { user: values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) {
    fail('no config files found. Pass a path, or use --user to check your home folder.');
  }
  if (targets.truncated) {
    process.stderr.write('Note: this folder holds more than 200 skill and instruction files, so only the first 200 were read.\n');
  }

  const files: ConfigFile[] = [];
  const texts = new Map<string, string>();
  for (const abs of targets.files) {
    const shown = relative(cwd, abs) || abs;
    const path = shown.startsWith('..') ? abs : shown;
    try {
      const text = readFileSync(abs, 'utf8');
      files.push(parseConfig(path, text, { user: isUserScopePath(abs) }));
      texts.set(path, text);
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }

  let result = applyConfig(scan(files), config, extraIgnore);
  const writeBaseline = values['write-baseline'];
  if (writeBaseline) {
    const base = makeBaseline(result);
    try {
      mkdirSync(dirname(resolve(writeBaseline)), { recursive: true });
      writeFileSync(writeBaseline, `${JSON.stringify(base, null, 2)}\n`);
    } catch (err) {
      fail(`could not write ${writeBaseline}: ${(err as Error).message}`);
    }
    process.stderr.write(`apc: baseline saved to ${writeBaseline} (${base.findings.length} finding${base.findings.length === 1 ? '' : 's'}).\n`);
    return;
  }
  if (values.baseline) {
    try {
      result = applyBaseline(result, parseBaseline(readFileSync(values.baseline, 'utf8')));
    } catch (err) {
      fail(`--baseline ${values.baseline}: ${(err as Error).message}`);
    }
  }
  const tty = Boolean(process.stdout.isTTY);
  const color = useColor(values['no-color']);
  let output: string;
  if (format === 'json') output = formatJson(result, pkg.version);
  else if (format === 'markdown') output = formatMarkdown(result);
  else if (format === 'sarif') output = formatSarif(result, pkg.version, texts);
  else if (format === 'junit') output = formatJunit(result);
  else if (format === 'gitlab') output = formatGitlab(result, texts);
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
