import { createHash } from 'node:crypto';
import { summariseControls } from './engine';
import { locateServer } from './locate';
import type { Finding, ScanResult, Severity } from './types';

const norm = (path: string): string => path.replace(/\\/g, '/');

/** Identifies one finding across runs: rule, file and server (or the place in the file). Line numbers are left out on purpose. */
export function fingerprint(f: Pick<Finding, 'ruleId' | 'file' | 'server' | 'pointer'>): string {
  return `${f.ruleId}:${norm(f.file)}:${f.server ?? f.pointer ?? ''}`;
}

export interface Baseline {
  version: 1;
  findings: string[];
}

export function makeBaseline(result: ScanResult): Baseline {
  return { version: 1, findings: [...new Set(result.findings.map(fingerprint))].sort() };
}

export function parseBaseline(text: string): Baseline {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error('the baseline file is not valid JSON.');
  }
  const obj = raw as { version?: unknown; findings?: unknown };
  if (obj?.version !== 1 || !Array.isArray(obj.findings) || !obj.findings.every((x) => typeof x === 'string')) {
    throw new Error('the baseline file is not one this tool wrote (expected version 1 and a list of findings).');
  }
  return { version: 1, findings: obj.findings as string[] };
}

/** Hide findings that are already in the baseline, so a run reports only what is new. */
export function applyBaseline(result: ScanResult, baseline: Baseline): ScanResult {
  const known = new Set(baseline.findings);
  const kept: Finding[] = [];
  const hidden: ScanResult['suppressed'] = [];
  for (const f of result.findings) {
    if (known.has(fingerprint(f))) hidden.push({ ...f, suppression: { reason: 'in the baseline' } });
    else kept.push(f);
  }
  if (hidden.length === 0) return result;
  return {
    ...result,
    findings: kept,
    controls: summariseControls(kept, result.files),
    suppressed: [...(result.suppressed ?? []), ...hidden],
    notes: [...(result.notes ?? []), `${hidden.length} finding${hidden.length === 1 ? ' is' : 's are'} in the baseline and hidden. Only new findings are reported.`],
  };
}

const xml = (s: string): string =>
  s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    // control characters are not allowed in XML 1.0
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');

/** JUnit XML: one test suite per config file, one failing test per finding. Read by Jenkins, GitLab, Azure, CircleCI. */
export function formatJunit(result: ScanResult): string {
  const suites = result.files.map((file) => {
    const mine = result.findings.filter((f) => f.file === file.path);
    const cases =
      mine.length === 0
        ? `    <testcase classname="${xml(norm(file.path))}" name="No findings" time="0"/>\n`
        : mine
            .map(
              (f) =>
                `    <testcase classname="${xml(norm(file.path))}" name="${xml(`${f.ruleId} ${f.title}${f.server ? ` (${f.server})` : ''}`)}" time="0">\n` +
                `      <failure message="${xml(f.message)}" type="${xml(f.severity)}">${xml(`${f.message}\nFix: ${f.fix}`)}</failure>\n` +
                `    </testcase>\n`,
            )
            .join('');
    const count = Math.max(1, mine.length);
    return `  <testsuite name="${xml(norm(file.path))}" tests="${count}" failures="${mine.length}" errors="0" skipped="0">\n${cases}  </testsuite>\n`;
  });
  const failures = result.findings.length;
  const tests = result.files.reduce((n, file) => n + Math.max(1, result.findings.filter((f) => f.file === file.path).length), 0);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="agentgovern" tests="${tests}" failures="${failures}">\n${suites.join('')}</testsuites>`;
}

const GITLAB_SEVERITY: Record<Severity, string> = { high: 'critical', medium: 'major', low: 'minor', info: 'info' };

/** GitLab Code Quality report (a JSON list, shown in merge requests). */
export function formatGitlab(result: ScanResult, texts: Map<string, string> = new Map()): string {
  const out = result.findings.map((f) => {
    const text = texts.get(f.file);
    const range = text && f.server ? locateServer(text, f.server) : null;
    return {
      description: `${f.ruleId}: ${f.message} Fix: ${f.fix}`,
      check_name: f.ruleId,
      fingerprint: createHash('sha256').update(fingerprint(f)).digest('hex'),
      severity: GITLAB_SEVERITY[f.severity],
      location: { path: norm(f.file), lines: { begin: range?.start ?? 1 } },
    };
  });
  return JSON.stringify(out, null, 2);
}
