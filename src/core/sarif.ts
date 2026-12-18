import { locateServer } from './locate';
import { rules } from './rules';
import type { ConfigFile, Finding, ScanResult, Severity } from './types';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/** GitHub code scanning groups alerts by this number: 7.0 and up is high, 4.0 to 6.9 medium. */
const SECURITY_SEVERITY: Record<Severity, string> = { high: '8.0', medium: '5.0', low: '3.0', info: '1.0' };

function uriFor(path: string): string {
  return path.replace(/\\/g, '/');
}

/**
 * Format a scan as SARIF 2.1.0, the format GitHub code scanning and most CI tools read.
 * `texts` maps a file path to its text so findings can point at lines. It is optional.
 */
export function formatSarif(result: ScanResult, version: string, texts: Map<string, string> = new Map()): string {
  const used = new Set(result.findings.map((f) => f.ruleId));
  const driverRules = rules
    .filter((r) => used.has(r.id))
    .map((r) => ({
      id: r.id,
      name: r.title.replace(/[^A-Za-z0-9]+(\w)/g, (_, c: string) => c.toUpperCase()).replace(/^\w/, (c) => c.toUpperCase()),
      shortDescription: { text: r.title },
      fullDescription: { text: r.rationale },
      help: { text: `${r.rationale}\n\nFix: ${r.fix}`, markdown: `${r.rationale}\n\n**Fix.** ${r.fix}` },
      helpUri: r.sources[0],
      defaultConfiguration: { level: LEVEL[r.severity] },
      properties: {
        tags: ['security', r.control, ...(r.owasp ?? []).map((o) => `OWASP-${o}`)],
        'security-severity': SECURITY_SEVERITY[r.severity],
      },
    }));
  const index = new Map(driverRules.map((r, i) => [r.id, i]));

  const fileByPath = new Map<string, ConfigFile>(result.files.map((f) => [f.path, f]));

  const results = result.findings.map((f: Finding) => {
    const text = texts.get(f.file);
    const range = text && f.server ? locateServer(text, f.server) : null;
    const location: Record<string, unknown> = {
      physicalLocation: {
        artifactLocation: { uri: uriFor(f.file) },
        ...(range ? { region: { startLine: range.start, endLine: range.end } } : {}),
      },
    };
    if (f.server) location.logicalLocations = [{ name: f.server, kind: 'member' }];
    return {
      ruleId: f.ruleId,
      ruleIndex: index.get(f.ruleId) ?? 0,
      level: LEVEL[f.severity],
      message: { text: `${f.message} Fix: ${f.fix}` },
      locations: [location],
      partialFingerprints: { 'apc/v1': `${f.ruleId}:${uriFor(f.file)}:${f.server ?? ''}` },
      properties: { control: f.control, severity: f.severity, client: fileByPath.get(f.file)?.client ?? '' },
    };
  });

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'apc',
              fullName: 'agent-permissions-check',
              version,
              informationUri: 'https://github.com/akshay1410/agent-permissions-check',
              rules: driverRules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}
