import type { Severity } from '../core/types';
import { formatLogsJson, formatLogsText, type LogFinding, type LogReport } from '../core/logs';
import { h, icon, severityShape } from './dom';
import { copyText, download, SEVERITY_LABEL, severityBar } from './render';
import { countBySeverity } from './viewmodel';

function verdict(report: LogReport): HTMLElement {
  const counts = countBySeverity(report.findings);
  const actionable = counts.high + counts.medium + counts.low;
  const parts = (['high', 'medium', 'low'] as Severity[])
    .filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`);
  const title =
    actionable === 0
      ? 'These records answer every question'
      : `${actionable} gap${actionable === 1 ? '' : 's'} in the log: ${parts.join(', ')}`;
  const legend = h('ul', { class: 'legend' });
  for (const s of ['high', 'medium', 'low'] as Severity[]) {
    legend.append(h('li', {}, severityShape(s), h('span', {}, `${SEVERITY_LABEL[s]} `), h('strong', {}, String(counts[s]))));
  }
  return h(
    'section',
    { class: 'card verdict', 'aria-labelledby': 'lv-title' },
    h('h2', { id: 'lv-title' }, title),
    h(
      'p',
      { class: 'muted' },
      `${report.records} record${report.records === 1 ? '' : 's'} read from ${report.lines} line${report.lines === 1 ? '' : 's'}. This checks that the evidence exists, not that it is true.`,
    ),
    severityBar(counts),
    legend,
  );
}

/** Bar width buckets that exist in the stylesheet. */
function bucket(share: number): string {
  if (share <= 0) return 'w0';
  if (share >= 1) return 'w100';
  if (share >= 0.75) return 'w75';
  if (share >= 0.5) return 'w50';
  if (share >= 0.25) return 'w25';
  return 'w10';
}

function coverage(report: LogReport): HTMLElement {
  const rows = h('div', { class: 'coverage' });
  for (const f of report.fields) {
    const pct = Math.round(f.share * 100);
    const tone = f.share >= 1 ? '' : f.share >= 0.5 ? 'warn' : 'bad';
    rows.append(
      h(
        'div',
        { class: 'cov-row' },
        h('span', { class: 'cov-label' }, f.label),
        h('div', { class: 'life-bar', 'aria-hidden': 'true' }, h('span', { class: `life-fill ${bucket(f.share)} ${tone}`.trim() })),
        h('span', { class: 'cov-pct' }, `${pct}%`),
        h(
          'span',
          { class: 'cov-keys muted small' },
          f.matchedKeys.length > 0 ? `found as ${f.matchedKeys.slice(0, 3).join(', ')}` : 'not found',
        ),
      ),
    );
  }
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'lc-title' },
    h('h2', { id: 'lc-title' }, 'What each record tells you'),
    h('p', { class: 'muted' }, 'Share of records that carry each answer. Fields are found by key name; values are not copied.'),
    rows,
  );
}

function finding(f: LogFinding, open: boolean): HTMLElement {
  return h(
    'details',
    { class: `finding sev-${f.severity}`, open: open ? true : undefined },
    h(
      'summary',
      {},
      icon('chevron'),
      h('span', { class: `sev ${f.severity}` }, severityShape(f.severity), SEVERITY_LABEL[f.severity]),
      h('span', { class: 'ftitle' }, f.title),
    ),
    h(
      'div',
      { class: 'fbody' },
      h('p', {}, f.message),
      h(
        'div',
        { class: 'fix' },
        h('p', {}, h('strong', {}, 'Fix '), f.fix),
        h(
          'button',
          { type: 'button', class: 'btn small ghost', onclick: (e: Event) => void copyText(f.fix, e.currentTarget as HTMLElement) },
          'Copy fix',
        ),
      ),
      h('div', { class: 'factions' }, h('span', { class: 'rule-id' }, f.id)),
    ),
  );
}

function exportBar(report: LogReport): HTMLElement {
  return h(
    'div',
    { class: 'exportbar' },
    h(
      'button',
      { type: 'button', class: 'btn', onclick: (e: Event) => void copyText(formatLogsText(report), e.currentTarget as HTMLElement) },
      icon('copy'),
      'Copy summary',
    ),
    h(
      'button',
      { type: 'button', class: 'btn', onclick: () => download('log-check.json', 'application/json', formatLogsJson(report)) },
      icon('download'),
      'Download JSON',
    ),
  );
}

export function renderLogs(container: HTMLElement, report: LogReport): void {
  if (report.records === 0) {
    container.replaceChildren(
      h(
        'section',
        { class: 'card soft' },
        h('h2', {}, 'No records could be read'),
        h('p', { class: 'muted' }, report.findings[0]?.message ?? ''),
        h('p', { class: 'muted' }, report.findings[0]?.fix ?? ''),
      ),
    );
    return;
  }
  const list = h('div', { class: 'group' });
  report.findings.forEach((f, i) => list.append(finding(f, i === 0)));
  container.replaceChildren(
    verdict(report),
    coverage(report),
    h(
      'section',
      { class: 'card', 'aria-labelledby': 'lf-title' },
      h('h2', { id: 'lf-title' }, 'Gaps'),
      report.findings.length === 0 ? h('p', { class: 'muted' }, 'No gaps found.') : list,
    ),
    exportBar(report),
  );
}
