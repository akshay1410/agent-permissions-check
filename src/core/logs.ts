import { secretKindsInText } from './secrets';
import type { Severity } from './types';

/**
 * Check how complete an agent or gateway log is, from JSON lines.
 *
 * For each record it asks: does it say who acted, which agent, which tool, with what
 * arguments, what was decided, and what came back? It matches on key names only and
 * never copies a value into the report. A log that passes is not proof that the
 * records are true, only that the fields are there.
 */

export type LogField = 'who' | 'agent' | 'tool' | 'arguments' | 'decision' | 'result' | 'time';

export const LOG_FIELDS: Array<{ field: LogField; label: string; question: string; aliases: string[] }> = [
  {
    field: 'who',
    label: 'Who',
    question: 'which person or account the agent acted for',
    aliases: ['user', 'user_id', 'userid', 'user_name', 'username', 'sub', 'subject', 'principal', 'actor', 'end_user', 'enduser', 'email', 'on_behalf_of', 'obo'],
  },
  {
    field: 'agent',
    label: 'Agent',
    question: 'which agent or client made the call',
    aliases: ['agent', 'agent_id', 'agentid', 'agent_name', 'client', 'client_id', 'clientid', 'azp', 'app', 'app_id', 'caller'],
  },
  {
    field: 'tool',
    label: 'Tool',
    question: 'which tool or method was called',
    aliases: ['tool', 'tool_name', 'toolname', 'function', 'function_name', 'method', 'operation', 'action_name'],
  },
  {
    field: 'arguments',
    label: 'Arguments',
    question: 'what the call was given',
    aliases: ['arguments', 'args', 'params', 'parameters', 'input', 'payload', 'request'],
  },
  {
    field: 'decision',
    label: 'Decision',
    question: 'whether it was allowed, denied or approved, and by what',
    aliases: ['decision', 'allowed', 'approved', 'authorized', 'authorised', 'verdict', 'policy_decision', 'outcome', 'effect', 'permit'],
  },
  {
    field: 'result',
    label: 'Result',
    question: 'what came back',
    aliases: ['result', 'output', 'response', 'status', 'status_code', 'error', 'is_error', 'iserror', 'success', 'ok'],
  },
  {
    field: 'time',
    label: 'Time',
    question: 'when it happened',
    aliases: ['timestamp', 'time', 'ts', '@timestamp', 'datetime', 'date', 'created_at', 'start_time'],
  },
];

export interface LogFieldStat {
  field: LogField;
  label: string;
  present: number;
  /** Share of records, 0 to 1. */
  share: number;
  /** Key names that matched, most common first. Names only, never values. */
  matchedKeys: string[];
}

export interface LogFinding {
  id: string;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
}

export interface LogReport {
  lines: number;
  records: number;
  /** Lines that were not JSON objects. */
  unreadable: number;
  fields: LogFieldStat[];
  /** Records with a value that looks like a credential. */
  withSecrets: number;
  findings: LogFinding[];
}

const MAX_DEPTH = 4;

/** Collect the lowercased key names of an object, nested, with the last segment of each path. */
function keysOf(value: unknown, depth = 0, out: Set<string> = new Set()): Set<string> {
  if (depth > MAX_DEPTH || typeof value !== 'object' || value === null) return out;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 5)) keysOf(item, depth + 1, out);
    return out;
  }
  for (const [key, child] of Object.entries(value)) {
    if (child === null || child === undefined || child === '') continue;
    out.add(key.toLowerCase());
    keysOf(child, depth + 1, out);
  }
  return out;
}

function parseRecords(text: string): { records: unknown[]; lines: number; unreadable: number; raw: string[] } {
  const trimmed = text.trim();
  const records: unknown[] = [];
  const raw: string[] = [];
  let unreadable = 0;
  if (trimmed.startsWith('[')) {
    try {
      const arr = JSON.parse(trimmed) as unknown;
      if (Array.isArray(arr)) {
        for (const item of arr) {
          if (typeof item === 'object' && item !== null && !Array.isArray(item)) {
            records.push(item);
            raw.push(JSON.stringify(item));
          } else unreadable++;
        }
        return { records, lines: arr.length, unreadable, raw };
      }
    } catch {
      // Fall through to line-by-line.
    }
  }
  let lines = 0;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '') continue;
    lines++;
    try {
      const value = JSON.parse(line) as unknown;
      if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
        records.push(value);
        raw.push(line);
      } else unreadable++;
    } catch {
      unreadable++;
    }
  }
  return { records, lines, unreadable, raw };
}

const percent = (share: number): string => `${Math.round(share * 100)}%`;

export function inspectLogs(text: string): LogReport {
  const { records, lines, unreadable, raw } = parseRecords(text);
  const present: Record<string, number> = {};
  const matched: Record<string, Map<string, number>> = {};
  for (const spec of LOG_FIELDS) {
    present[spec.field] = 0;
    matched[spec.field] = new Map();
  }
  let withSecrets = 0;

  records.forEach((record, i) => {
    const keys = keysOf(record);
    for (const spec of LOG_FIELDS) {
      const hits = spec.aliases.filter((a) => keys.has(a));
      if (hits.length > 0) {
        present[spec.field] = (present[spec.field] ?? 0) + 1;
        const m = matched[spec.field] as Map<string, number>;
        for (const h of hits) m.set(h, (m.get(h) ?? 0) + 1);
      }
    }
    if (secretKindsInText(raw[i] ?? '').length > 0) withSecrets++;
  });

  const fields: LogFieldStat[] = LOG_FIELDS.map((spec) => {
    const count = present[spec.field] ?? 0;
    return {
      field: spec.field,
      label: spec.label,
      present: count,
      share: records.length === 0 ? 0 : count / records.length,
      matchedKeys: [...(matched[spec.field] as Map<string, number>).entries()].sort((a, b) => b[1] - a[1]).map(([k]) => k),
    };
  });

  const findings: LogFinding[] = [];
  if (records.length === 0) {
    findings.push({
      id: 'LOG-000',
      severity: 'high',
      title: 'No readable records',
      message: lines === 0 ? 'The input is empty.' : `None of the ${lines} line${lines === 1 ? '' : 's'} is a JSON object.`,
      fix: 'Give one JSON object per line (JSON Lines), or a JSON array of objects.',
    });
    return { lines, records: 0, unreadable, fields, withSecrets: 0, findings };
  }

  const critical = new Set<LogField>(['who', 'tool', 'decision']);
  LOG_FIELDS.forEach((spec, i) => {
    const stat = fields[i] as LogFieldStat;
    if (stat.share >= 1) return;
    const severity: Severity = stat.share === 0 ? (critical.has(spec.field) ? 'high' : 'medium') : stat.share < 0.5 ? 'medium' : 'low';
    findings.push({
      id: `LOG-${String(i + 1).padStart(3, '0')}`,
      severity,
      title: stat.share === 0 ? `No record says ${spec.label.toLowerCase()}` : `${spec.label} is missing from some records`,
      message:
        stat.share === 0
          ? `None of the ${records.length} records show ${spec.question}.`
          : `${stat.present} of ${records.length} records (${percent(stat.share)}) show ${spec.question}; the rest do not.`,
      fix: `Add ${spec.label.toLowerCase()} (${spec.question}) to every record, under one stable key name.`,
    });
  });
  if (withSecrets > 0) {
    findings.push({
      id: 'LOG-008',
      severity: 'high',
      title: 'Credentials appear in the log',
      message: `${withSecrets} of ${records.length} records contain a value that looks like a credential. The values are not shown here.`,
      fix: 'Redact tokens, keys and passwords before a record is written, then rotate any that were logged.',
    });
  }
  if (unreadable > 0) {
    findings.push({
      id: 'LOG-009',
      severity: 'info',
      title: 'Some lines were not JSON objects',
      message: `${unreadable} of ${lines} lines were skipped.`,
      fix: 'Write one JSON object per line.',
    });
  }
  return { lines, records: records.length, unreadable, fields, withSecrets, findings };
}

const ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

export function formatLogsText(report: LogReport): string {
  const out: string[] = ['Log check (key names only; values are never copied)', ''];
  out.push(`  Records read    ${report.records} of ${report.lines} lines`);
  if (report.records > 0) {
    out.push('', '  What each record says');
    for (const f of report.fields) {
      const bar = `${f.present}/${report.records}`.padStart(9);
      const keys = f.matchedKeys.length > 0 ? `  (${f.matchedKeys.slice(0, 3).join(', ')})` : '';
      out.push(`    ${f.label.padEnd(10)} ${percent(f.share).padStart(4)} ${bar}${keys}`);
    }
  }
  out.push('');
  if (report.findings.length === 0) out.push('No findings. Every record has every field.');
  for (const finding of [...report.findings].sort((a, b) => ORDER[a.severity] - ORDER[b.severity])) {
    out.push(`${finding.severity.toUpperCase().padEnd(6)} ${finding.id}  ${finding.title}`);
    out.push(`       ${finding.message}`);
    out.push(`       Fix: ${finding.fix}`);
  }
  out.push('', 'Fields are found by key name. A log that has them can still be wrong; this does not check that records are true.');
  return out.join('\n');
}

export function formatLogsJson(report: LogReport): string {
  return JSON.stringify(report, null, 2);
}

export function logsMeetThreshold(report: LogReport, failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  const limit = ORDER[failOn];
  return report.findings.some((f) => ORDER[f.severity] <= limit);
}
