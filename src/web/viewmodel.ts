import { SEVERITY_RANK } from '../core/engine';
import { locateFinding, type LineRange } from '../core/locate';
import { identify, type CapabilityClass } from '../core/profiles';
import type {
  ConfigFile,
  Control,
  ControlStatus,
  Finding,
  ScanResult,
  Severity,
} from '../core/types';
import { CONTROLS } from '../core/types';

export type Counts = Record<Severity, number> & { total: number };

export function countBySeverity(findings: Array<{ severity: Severity }>): Counts {
  const counts: Counts = { high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

export function headline(counts: Counts): { title: string; detail: string } {
  if (counts.total === 0) {
    return {
      title: 'No findings',
      detail: 'Nothing in this config matched a rule. That only covers what a config file can show.',
    };
  }
  const parts = (['high', 'medium', 'low', 'info'] as Severity[])
    .filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`);
  const title = `${counts.total} finding${counts.total === 1 ? '' : 's'}: ${parts.join(', ')}`;
  const detail =
    counts.high > 0
      ? 'Start with the high findings. Each one has a specific fix.'
      : counts.medium > 0
        ? 'No high findings. Review the medium ones.'
        : 'Only low-severity findings.';
  return { title, detail };
}

// ---------------------------------------------------------------- capability matrix

export const CLASS_LABELS: Record<CapabilityClass, string> = {
  'private-data': 'Reads private data',
  'untrusted-content': 'Reads content others write',
  outbound: 'Can send out or act',
};

export const CLASS_ORDER: CapabilityClass[] = ['private-data', 'untrusted-content', 'outbound'];

export interface MatrixRow {
  name: string;
  label: string | null;
  known: boolean;
  classes: Record<CapabilityClass, boolean>;
  unattended: string | null;
}

export interface Matrix {
  rows: MatrixRow[];
  combined: Record<CapabilityClass, boolean>;
  anyUnattended: boolean;
  allThree: boolean;
}

export function capabilityMatrix(file: ConfigFile): Matrix {
  const rows: MatrixRow[] = [];
  for (const server of file.servers) {
    if (server.disabled) continue;
    const profile = identify(server);
    let unattended: string | null = null;
    if (server.trusted || server.autoApprove === '*') unattended = 'every tool';
    else if (server.autoApprove) unattended = server.autoApprove.join(', ');
    rows.push({
      name: server.name,
      label: profile?.label ?? null,
      known: profile !== null,
      classes: {
        'private-data': profile?.classes.includes('private-data') ?? false,
        'untrusted-content': profile?.classes.includes('untrusted-content') ?? false,
        outbound: profile?.classes.includes('outbound') ?? false,
      },
      unattended,
    });
  }
  const combined = {
    'private-data': rows.some((r) => r.classes['private-data']),
    'untrusted-content': rows.some((r) => r.classes['untrusted-content']),
    outbound: rows.some((r) => r.classes.outbound),
  };
  return {
    rows,
    combined,
    anyUnattended: rows.some((r) => r.unattended !== null),
    allThree: CLASS_ORDER.every((c) => combined[c]),
  };
}

// ---------------------------------------------------------------- control strip

export const CONTROL_QUESTIONS: Record<Control, string> = {
  identity: 'Who is acting?',
  authorisation: 'May this run?',
  approval: 'Does a person confirm?',
  containment: 'What can it reach?',
  evidence: 'What happened?',
};

export interface ControlTile {
  control: Control;
  question: string;
  status: ControlStatus;
  count: number;
  worst: Severity | null;
}

export function controlTiles(result: ScanResult): ControlTile[] {
  return CONTROLS.map((control) => {
    const summary = result.controls.find((c) => c.control === control);
    const related = result.findings.filter((f) => f.control === control);
    const worst =
      related.length === 0
        ? null
        : related.reduce((a, b) => (SEVERITY_RANK[b.severity] < SEVERITY_RANK[a.severity] ? b : a)).severity;
    return {
      control,
      question: CONTROL_QUESTIONS[control],
      status: summary?.status ?? 'no-findings',
      count: summary?.count ?? 0,
      worst,
    };
  });
}

export function groupByControl(findings: Finding[]): Array<{ control: Control; items: Array<{ finding: Finding; index: number }> }> {
  return CONTROLS.map((control) => ({
    control,
    items: findings
      .map((finding, index) => ({ finding, index }))
      .filter((x) => x.finding.control === control),
  })).filter((g) => g.items.length > 0);
}

export interface IndexedFinding {
  finding: Finding;
  index: number;
}

/** Findings of the same rule, file and severity, so a rule that fires in several places shows as one card. */
export function groupByRule(items: IndexedFinding[]): IndexedFinding[][] {
  const groups = new Map<string, IndexedFinding[]>();
  for (const item of items) {
    const f = item.finding;
    const key = `${f.file}\u0000${f.ruleId}\u0000${f.severity}`;
    const group = groups.get(key);
    if (group) group.push(item);
    else groups.set(key, [item]);
  }
  return [...groups.values()];
}

// ---------------------------------------------------------------- annotated config

export interface Annotations {
  /** Line range per finding (same order as the findings), or null when it has no single location. */
  ranges: Array<LineRange | null>;
  /** Worst severity covering each 1-based line. */
  lineSeverity: Map<number, Severity>;
}

export function annotate(text: string, findings: Finding[]): Annotations {
  const ranges = findings.map((f) => locateFinding(text, f));
  const lineSeverity = new Map<number, Severity>();
  ranges.forEach((range, i) => {
    const finding = findings[i];
    if (!range || !finding) return;
    for (let line = range.start; line <= range.end; line++) {
      const current = lineSeverity.get(line);
      if (!current || SEVERITY_RANK[finding.severity] < SEVERITY_RANK[current]) {
        lineSeverity.set(line, finding.severity);
      }
    }
  });
  return { ranges, lineSeverity };
}
