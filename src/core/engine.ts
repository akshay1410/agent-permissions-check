import { rules as allRules } from './rules';
import { CONTROLS } from './types';
import type { ConfigFile, ControlSummary, Finding, ScanResult, Severity } from './types';

export const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

export function summariseControls(findings: Finding[], files: ConfigFile[] = []): ControlSummary[] {
  // Identity rules look at servers and their credentials. A settings file has none, so a green
  // "no findings" for identity would claim more than was checked.
  const noServers = files.length > 0 && files.every((f) => f.servers.length === 0 && !f.instructions);
  return CONTROLS.map((control) => {
    // A config file cannot show whether actions are recorded, so "evidence" is never assessed here.
    if (control === 'evidence') return { control, status: 'not-assessable', count: 0 };
    if (control === 'identity' && noServers && !findings.some((f) => f.control === control)) {
      return { control, status: 'not-assessable', count: 0 };
    }
    const count = findings.filter((f) => f.control === control).length;
    return { control, status: count > 0 ? 'findings' : 'no-findings', count };
  });
}

export function scan(files: ConfigFile[]): ScanResult {
  const findings: Finding[] = [];

  for (const file of files) {
    const active: ConfigFile = { ...file, servers: file.servers.filter((s) => !s.disabled) };
    for (const rule of allRules) {
      for (const hit of rule.check(active)) {
        const finding: Finding = {
          ruleId: rule.id,
          control: rule.control,
          severity: hit.severity ?? rule.severity,
          title: rule.title,
          message: hit.message,
          rationale: rule.rationale,
          fix: rule.fix,
          file: file.path,
        };
        if (hit.server) {
          finding.server = hit.server.name;
          finding.pointer = hit.server.pointer;
        } else if (hit.pointer) {
          finding.pointer = hit.pointer;
        }
        if (hit.line !== undefined) finding.line = hit.line;
        if (rule.sources[0]) finding.learnMore = rule.sources[0];
        if (rule.owasp?.length) finding.owasp = rule.owasp;
        findings.push(finding);
      }
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.ruleId.localeCompare(b.ruleId),
  );

  const controls = summariseControls(findings, files);

  return { files, findings, controls };
}

export function meetsThreshold(findings: Finding[], threshold: Severity | 'none'): boolean {
  if (threshold === 'none') return false;
  return findings.some((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[threshold]);
}
