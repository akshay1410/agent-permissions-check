import { SEVERITY_RANK } from './engine';
import { locateFinding } from './locate';
import type { Finding, ScanResult, Severity } from './types';

/** One rule that fired in one file, with every place it fired. */
export interface FindingGroup {
  ruleId: string;
  file: string;
  /** The first finding: its title, rationale and fix describe the whole group. */
  first: Finding;
  items: Finding[];
}

/** Group findings by file and rule, keeping the order of first appearance. */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  for (const f of findings) {
    const key = `${f.file}\u0000${f.ruleId}\u0000${f.severity}`;
    const group = groups.get(key);
    if (group) group.items.push(f);
    else groups.set(key, { ruleId: f.ruleId, file: f.file, first: f, items: [f] });
  }
  return [...groups.values()];
}

/** Add `line` and `endLine` to every finding that can be placed in its file's text. */
export function withLocations(result: ScanResult, texts: Map<string, string>): ScanResult {
  const place = (f: Finding): Finding => {
    const text = texts.get(f.file);
    if (text === undefined) return f;
    const range = locateFinding(text, f);
    if (!range) return f;
    return { ...f, line: range.start, ...(range.end > range.start ? { endLine: range.end } : {}) };
  };
  return {
    ...result,
    findings: result.findings.map(place),
    ...(result.suppressed ? { suppressed: result.suppressed.map((s) => ({ ...s, ...place(s) })) } : {}),
  };
}

export interface RunSummary {
  files: number;
  servers: number;
  findings: number;
  bySeverity: Record<Severity, number>;
  byControl: Record<string, number>;
  byRule: Record<string, number>;
  suppressed: number;
  rulesChecked: number;
}

export function runSummary(result: ScanResult, rulesChecked: number): RunSummary {
  const bySeverity: Record<Severity, number> = { high: 0, medium: 0, low: 0, info: 0 };
  const byControl: Record<string, number> = {};
  const byRule: Record<string, number> = {};
  for (const f of result.findings) {
    bySeverity[f.severity]++;
    byControl[f.control] = (byControl[f.control] ?? 0) + 1;
    byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
  }
  return {
    files: result.files.length,
    servers: result.files.reduce((n, f) => n + f.servers.filter((s) => !s.disabled).length, 0),
    findings: result.findings.length,
    bySeverity,
    byControl,
    byRule: Object.fromEntries(Object.entries(byRule).sort(([a], [b]) => a.localeCompare(b))),
    suppressed: result.suppressed?.length ?? 0,
    rulesChecked,
  };
}

/** "10 findings (5 high, 4 medium, 1 low) in 2 files. 39 rules checked." */
export function summaryLine(s: RunSummary): string {
  const parts = (['high', 'medium', 'low', 'info'] as Severity[])
    .filter((sev) => s.bySeverity[sev] > 0)
    .sort((a, b) => SEVERITY_RANK[a] - SEVERITY_RANK[b])
    .map((sev) => `${s.bySeverity[sev]} ${sev}`);
  const what = s.findings === 0 ? 'No findings' : `${s.findings} finding${s.findings === 1 ? '' : 's'} (${parts.join(', ')})`;
  return `${what} in ${s.files} file${s.files === 1 ? '' : 's'}. ${s.rulesChecked} rules checked.`;
}
