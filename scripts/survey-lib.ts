import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';

export interface SurveyStats {
  /** Files that parsed and declare at least one server. */
  files: number;
  /** Files skipped: unparsable or no servers. */
  skipped: number;
  withHigh: number;
  /** Per rule: findings and number of files it fired in. */
  rules: Record<string, { findings: number; files: number }>;
}

/** Scan config texts and count how often each rule fires. Keeps no file contents or values. */
export function surveyTexts(items: Iterable<{ path: string; text: string }>): SurveyStats {
  const stats: SurveyStats = { files: 0, skipped: 0, withHigh: 0, rules: {} };
  for (const { path, text } of items) {
    try {
      const file = parseConfig(path, text);
      if (file.servers.length === 0) {
        stats.skipped++;
        continue;
      }
      stats.files++;
      const result = scan([file]);
      const seen = new Set<string>();
      for (const f of result.findings) {
        const row = (stats.rules[f.ruleId] ??= { findings: 0, files: 0 });
        row.findings++;
        seen.add(f.ruleId);
      }
      for (const id of seen) (stats.rules[id] as { files: number }).files++;
      if (result.findings.some((f) => f.severity === 'high')) stats.withHigh++;
    } catch {
      stats.skipped++;
    }
  }
  return stats;
}

const pct = (n: number, d: number) => (d === 0 ? '0%' : `${Math.round((n / d) * 100)}%`);

export function formatSurvey(stats: SurveyStats): string {
  const out = [
    `Files with MCP servers: ${stats.files}  (skipped or unparsable: ${stats.skipped})`,
    `Files with at least one high finding: ${stats.withHigh} (${pct(stats.withHigh, stats.files)})`,
    '',
    'rule         findings  files  share of files',
  ];
  for (const id of Object.keys(stats.rules).sort()) {
    const r = stats.rules[id] as { findings: number; files: number };
    out.push(`${id.padEnd(12)} ${String(r.findings).padStart(8)}  ${String(r.files).padStart(5)}  ${pct(r.files, stats.files).padStart(6)}`);
  }
  return out.join('\n');
}
