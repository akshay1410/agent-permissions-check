import type { LineRange } from '../core/locate';
import { OWASP_URL, owaspLabel } from '../core/owasp';
import { redactConfig } from '../core/redact';
import { formatJson, formatMarkdown } from '../core/report';
import { formatSarif } from '../core/sarif';
import { issueUrl } from '../core/feedback';
import type { ConfigFile, Finding, ScanResult, Severity } from '../core/types';
import pkg from '../../package.json';
import { h, icon, severityShape, svg } from './dom';
import {
  CLASS_LABELS,
  CLASS_ORDER,
  type Annotations,
  capabilityMatrix,
  controlTiles,
  countBySeverity,
  groupByControl,
  groupByRule,
  type IndexedFinding,
  headline,
} from './viewmodel';

export interface RenderContext {
  file: ConfigFile;
  result: ScanResult;
  annotations: Annotations;
  /** The pasted text, used for line numbers in SARIF and for the share-safe copy. */
  text?: string;
  onShow: (range: LineRange) => void;
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

const CONTROL_LABEL: Record<string, string> = {
  identity: 'Identity',
  authorisation: 'Authorisation',
  approval: 'Approval',
  containment: 'Containment',
  evidence: 'Evidence',
};

const sr = (text: string) => h('span', { class: 'sr-only' }, text);

// ---------------------------------------------------------------- small helpers

function flash(button: HTMLElement, text: string): void {
  const original = button.textContent ?? '';
  button.textContent = text;
  window.setTimeout(() => {
    button.textContent = original;
  }, 1400);
}

export async function copyText(text: string, button: HTMLElement): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    flash(button, 'Copied');
  } catch {
    flash(button, 'Copy not available');
  }
}

export function download(name: string, mime: string, content: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const link = h('a', { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------- verdict

export function severityBar(counts: ReturnType<typeof countBySeverity>): SVGElement {
  const root = svg('svg', {
    class: 'sevbar',
    viewBox: '0 0 100 10',
    preserveAspectRatio: 'none',
    role: 'img',
    'aria-label': `High ${counts.high}, medium ${counts.medium}, low ${counts.low}`,
  });
  root.append(svg('rect', { class: 'seg none', x: 0, y: 0, width: 100, height: 10 }));
  if (counts.total > 0) {
    let x = 0;
    for (const s of ['high', 'medium', 'low', 'info'] as Severity[]) {
      if (counts[s] === 0) continue;
      const width = (counts[s] / counts.total) * 100;
      root.append(svg('rect', { class: `seg ${s}`, x, y: 0, width, height: 10 }));
      x += width;
    }
  }
  return root;
}

function verdict(result: ScanResult): HTMLElement {
  const counts = countBySeverity(result.findings);
  const text = headline(counts);
  const legend = h('ul', { class: 'legend' });
  for (const s of ['high', 'medium', 'low'] as Severity[]) {
    legend.append(
      h('li', {}, severityShape(s), h('span', {}, `${SEVERITY_LABEL[s]} `), h('strong', {}, String(counts[s]))),
    );
  }
  return h(
    'section',
    { class: 'card verdict', 'aria-labelledby': 'verdict-title' },
    h('h2', { id: 'verdict-title' }, text.title),
    h('p', { class: 'muted' }, text.detail),
    severityBar(counts),
    legend,
    fixFirst(result),
  );
}

/** Jump to a finding, open it, and move keyboard focus to it. */
function goToFinding(index: number): void {
  const el = document.getElementById(`finding-${index}`) as HTMLDetailsElement | null;
  if (!el) return;
  const filtered = document.querySelector<HTMLElement>('.filterbar [aria-pressed="true"]');
  if (el.hidden && filtered) (filtered.parentElement?.firstElementChild as HTMLElement | null)?.click();
  el.open = true;
  el.scrollIntoView({ block: 'center' });
  el.querySelector<HTMLElement>('summary')?.focus();
}

/** The three most severe findings, each a link to its own entry below. */
function fixFirst(result: ScanResult): HTMLElement | null {
  const all = result.findings.map((finding, index) => ({ finding, index }));
  const top = groupByRule(all.filter((x) => x.finding.severity === 'high' || x.finding.severity === 'medium')).slice(0, 3);
  if (top.length === 0) return null;
  const list = h('ol', { class: 'fixfirst' });
  for (const group of top) {
    const lead = group[0];
    if (!lead) continue;
    const f = lead.finding;
    list.append(
      h(
        'li',
        {},
        h(
          'button',
          { type: 'button', class: 'linkbtn', onclick: () => goToFinding(lead.index) },
          h('span', { class: `sev ${f.severity}` }, severityShape(f.severity), SEVERITY_LABEL[f.severity]),
          h(
            'span',
            { class: 'fcol' },
            h(
              'span',
              { class: 'ftitle' },
              f.title,
              group.length > 1
                ? h('span', { class: 'fserver' }, `${group.length} places`)
                : f.server
                  ? h('span', { class: 'fserver' }, f.server)
                  : null,
            ),
            h('span', { class: 'fmsg' }, group.length > 1 ? group.map((x) => x.finding.server ?? x.finding.file).join(', ') : f.message),
          ),
        ),
      ),
    );
  }
  const more = groupByRule(all).length - top.length;
  return h(
    'div',
    { class: 'fixfirst-wrap' },
    h('h3', {}, 'Fix first'),
    list,
    more > 0 ? h('p', { class: 'muted small' }, `${more} more below, grouped by control.`) : null,
  );
}

function permissionsCard(file: ConfigFile): HTMLElement | null {
  const a = file.agent;
  if (!a) return null;
  const row = (label: string, items: string[]): HTMLElement =>
    h(
      'div',
      { class: 'perm-row' },
      h('h3', {}, label, h('span', { class: 'count' }, String(items.length))),
      items.length === 0
        ? h('p', { class: 'muted small' }, 'None.')
        : h('ul', { class: 'perm-list' }, ...items.map((i) => h('li', {}, h('code', {}, i)))),
    );
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'perm-title' },
    h('h2', { id: 'perm-title' }, 'What this file lets the agent do'),
    h(
      'p',
      { class: 'muted' },
      `Claude Code ${a.scope} settings. Allow rules skip the prompt. Ask rules always prompt. Deny rules block.`,
    ),
    row('Allowed without asking', a.allow),
    row('Always asks', a.ask),
    row('Denied', a.deny),
    a.defaultMode ? h('p', {}, h('strong', {}, 'Default mode '), h('code', {}, a.defaultMode)) : null,
  );
}

/** What a VS Code settings.json lets the chat agent do without asking. */
function vscodeCard(file: ConfigFile): HTMLElement | null {
  const v = file.vscode;
  if (!v) return null;
  const approved = (rules: Record<string, unknown>, field: string): string[] =>
    Object.entries(rules)
      .filter(([, value]) => value === true || (typeof value === 'object' && value !== null && (value as Record<string, unknown>)[field] === true))
      .map(([key]) => key);
  const row = (label: string, items: string[]): HTMLElement =>
    h(
      'div',
      { class: 'perm-row' },
      h('h3', {}, label, h('span', { class: 'count' }, String(items.length))),
      items.length === 0
        ? h('p', { class: 'muted small' }, 'None.')
        : h('ul', { class: 'perm-list' }, ...items.map((i) => h('li', {}, h('code', {}, i)))),
    );
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'vscode-title' },
    h('h2', { id: 'vscode-title' }, 'What this file lets the agent do'),
    h('p', { class: 'muted' }, `VS Code ${v.scope} settings. Approved terminal commands and addresses skip the prompt.`),
    h(
      'p',
      {},
      h('strong', {}, 'Every tool call approved '),
      h('code', {}, v.globalAutoApprove ? 'on' : 'off'),
      ' ',
      h('strong', {}, 'Default terminal block rules '),
      h('code', {}, v.ignoreDefaultTerminalRules ? 'turned off' : 'in place'),
    ),
    row('Terminal commands approved without asking', approved(v.terminalAutoApprove, 'approve')),
    row('Addresses approved without asking', approved(v.urlAutoApprove, 'approveRequest')),
  );
}

// ---------------------------------------------------------------- control strip

function controls(result: ScanResult): HTMLElement {
  const list = h('ol', { class: 'controls' });
  controlTiles(result).forEach((tile, i) => {
    let status: Array<Node | string>;
    if (tile.status === 'not-assessable') {
      status = [icon('dash'), 'Not assessable here'];
    } else if (tile.worst) {
      status = [
        severityShape(tile.worst),
        `${tile.count} finding${tile.count === 1 ? '' : 's'}`,
        sr(`, worst is ${tile.worst}`),
      ];
    } else {
      status = [icon('dash'), 'No findings in the file'];
    }
    list.append(
      h(
        'li',
        { class: `ctl ${tile.status}${tile.worst ? ` sev-${tile.worst}` : ''}` },
        h('span', { class: 'ctl-step' }, String(i + 1)),
        h('span', { class: 'ctl-name' }, CONTROL_LABEL[tile.control] ?? tile.control),
        h('span', { class: 'ctl-question' }, tile.question),
        h('span', { class: 'ctl-status' }, ...status),
      ),
    );
  });
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'controls-title' },
    h('h2', { id: 'controls-title' }, 'Five controls'),
    h('p', { class: 'muted' }, 'Where this config stands against each control. Evidence cannot be judged from a config file.'),
    list,
  );
}

// ---------------------------------------------------------------- capability matrix

function dot(on: boolean, warn = false, unknown = false): HTMLElement {
  const cell = h('td', { class: 'cell' });
  if (unknown) {
    cell.append(h('span', { class: 'dot unknown', 'aria-hidden': 'true' }, '?'), sr('unknown'));
  } else {
    cell.append(
      h('span', { class: `dot ${on ? (warn ? 'on warn' : 'on') : 'off'}`, 'aria-hidden': 'true' }),
      sr(on ? 'yes' : 'no'),
    );
  }
  return cell;
}

function matrix(file: ConfigFile): HTMLElement {
  const m = capabilityMatrix(file);
  const head = h('tr', {}, h('th', { scope: 'col' }, 'Server'));
  for (const c of CLASS_ORDER) head.append(h('th', { scope: 'col' }, CLASS_LABELS[c]));
  head.append(h('th', { scope: 'col' }, 'Runs without asking'));

  const body = h('tbody');
  for (const row of m.rows) {
    const tr = h('tr');
    tr.append(
      h(
        'th',
        { scope: 'row' },
        h('span', { class: 'srv-name' }, row.name),
        h('span', { class: 'srv-label' }, row.label ?? 'not recognised'),
      ),
    );
    for (const c of CLASS_ORDER) tr.append(dot(row.classes[c], false, !row.known));
    tr.append(
      row.unattended
        ? h(
            'td',
            { class: 'cell' },
            h('span', { class: 'dot on warn', 'aria-hidden': 'true' }),
            sr('yes: '),
            h('span', { class: 'unattended' }, row.unattended),
          )
        : dot(false, false, !row.known),
    );
    body.append(tr);
  }

  const together = h(
    'tr',
    { class: m.allThree ? 'together alert' : 'together' },
    h('th', { scope: 'row' }, 'Together'),
  );
  for (const c of CLASS_ORDER) together.append(dot(m.combined[c]));
  together.append(dot(m.anyUnattended, true));

  const note = m.allThree
    ? h(
        'p',
        { class: 'callout' },
        'All three are present in one setup. Content from an untrusted source can steer an agent that holds private data and can send it out. This is the combination prompt injection needs.',
      )
    : h(
        'p',
        { class: 'muted' },
        'Prompt injection needs all three: private data, untrusted content, and a way out. This setup does not combine all three.',
      );

  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'matrix-title' },
    h('h2', { id: 'matrix-title' }, 'What the agent can reach'),
    h(
      'div',
      { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Capability table, scrollable' },
      h('table', { class: 'matrix' }, h('thead', {}, head), body, h('tfoot', {}, together)),
    ),
    note,
  );
}

// ---------------------------------------------------------------- findings

function places(group: IndexedFinding[], ctx: RenderContext): HTMLElement {
  const list = h('ul', { class: 'places' });
  for (const { finding: f, index } of group) {
    const range = ctx.annotations.ranges[index] ?? null;
    list.append(
      h(
        'li',
        {},
        h(
          'div',
          { class: 'place-head' },
          f.server ? h('span', { class: 'fserver' }, f.server) : null,
          range ? h('span', { class: 'fserver' }, range.start === range.end ? `line ${range.start}` : `lines ${range.start}-${range.end}`) : null,
          range
            ? h('button', { type: 'button', class: 'btn small', onclick: () => ctx.onShow(range) }, icon('jump'), 'Show in config')
            : null,
        ),
        h('p', {}, f.message),
      ),
    );
  }
  return list;
}

function finding(group: IndexedFinding[], ctx: RenderContext, open: boolean): HTMLElement {
  const lead = group[0] as IndexedFinding;
  const f = lead.finding;
  const index = lead.index;
  const many = group.length > 1;
  const range = ctx.annotations.ranges[index] ?? null;

  const fixCopy = h(
    'button',
    {
      type: 'button',
      class: 'btn small ghost',
      onclick: (e: Event) => void copyText(f.fix, e.currentTarget as HTMLElement),
    },
    'Copy fix',
  );
  const actions = h('div', { class: 'factions' });
  if (range && !many) {
    actions.append(
      h(
        'button',
        { type: 'button', class: 'btn small', onclick: () => ctx.onShow(range) },
        icon('jump'),
        'Show in config',
      ),
    );
  }
  if (f.learnMore) {
    actions.append(h('a', { class: 'link', href: f.learnMore, rel: 'noopener noreferrer' }, 'Read more'));
  }
  for (const id of f.owasp ?? []) {
    actions.append(
      h(
        'a',
        { class: 'chip', href: OWASP_URL, rel: 'noopener noreferrer', title: owaspLabel(id) },
        `OWASP ${id}`,
        sr(` (${owaspLabel(id).split(': ')[1] ?? ''})`),
      ),
    );
  }
  actions.append(h('span', { class: 'rule-id' }, f.ruleId));
  actions.append(
    h(
      'a',
      { class: 'link', href: issueUrl('wrong-result', f.ruleId), rel: 'noopener noreferrer', target: '_blank' },
      'Wrong result? Report it',
    ),
  );

  return h(
    'details',
    { class: `finding sev-${f.severity}`, id: `finding-${index}`, open: open ? true : undefined },
    h(
      'summary',
      {},
      icon('chevron'),
      h('span', { class: `sev ${f.severity}` }, severityShape(f.severity), SEVERITY_LABEL[f.severity]),
      h('span', { class: 'ftitle' }, f.title),
      many ? h('span', { class: 'fserver' }, `${group.length} places`) : f.server ? h('span', { class: 'fserver' }, f.server) : null,
    ),
    h(
      'div',
      { class: 'fbody' },
      many ? places(group, ctx) : h('p', {}, f.message),
      h('p', { class: 'why' }, h('strong', {}, 'Why it matters '), f.rationale),
      h('div', { class: 'fix' }, h('p', {}, h('strong', {}, 'Fix '), f.fix), fixCopy),
      actions,
    ),
  );
}

function checklist(items: Finding[]): string {
  const order: Severity[] = ['high', 'medium', 'low', 'info'];
  const sorted = [...items].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return sorted
    .map((f) => `- [ ] **${SEVERITY_LABEL[f.severity]}** ${f.title}${f.server ? ` (${f.server})` : ''}: ${f.fix}`)
    .join('\n');
}

function filterBar(items: Finding[], section: HTMLElement): HTMLElement {
  const counts = countBySeverity(items);
  const bar = h('div', { class: 'filterbar', role: 'group', 'aria-label': 'Filter findings by severity' });
  const buttons: Array<{ key: Severity | 'all'; el: HTMLElement }> = [];

  const apply = (key: Severity | 'all') => {
    for (const b of buttons) b.el.setAttribute('aria-pressed', String(b.key === key));
    section.querySelectorAll<HTMLElement>('details.finding').forEach((d) => {
      d.hidden = key !== 'all' && !d.classList.contains(`sev-${key}`);
    });
    section.querySelectorAll<HTMLElement>('.group').forEach((g) => {
      g.hidden = g.querySelectorAll('details.finding:not([hidden])').length === 0;
    });
  };

  const add = (key: Severity | 'all', label: string, count: number) => {
    if (key !== 'all' && count === 0) return;
    const el = h(
      'button',
      { type: 'button', class: 'fchip', 'aria-pressed': String(key === 'all'), onclick: () => apply(key) },
      label,
      h('span', { class: 'count' }, String(count)),
    );
    buttons.push({ key, el });
    bar.append(el);
  };
  add('all', 'All', counts.total);
  for (const s of ['high', 'medium', 'low', 'info'] as Severity[]) add(s, SEVERITY_LABEL[s], counts[s]);

  bar.append(
    h(
      'button',
      {
        type: 'button',
        class: 'btn small ghost fchecklist',
        onclick: (e: Event) => void copyText(checklist(items), e.currentTarget as HTMLElement),
      },
      icon('copy'),
      'Copy as checklist',
    ),
  );
  return bar;
}

function findings(ctx: RenderContext): HTMLElement {
  const section = h(
    'section',
    { class: 'card', 'aria-labelledby': 'findings-title' },
    h('h2', { id: 'findings-title' }, 'Findings'),
  );
  if (ctx.result.findings.length === 0) {
    section.append(
      h(
        'p',
        { class: 'muted' },
        'No findings. That only covers what a config file can show. ',
        h('a', { href: issueUrl('missed-risk'), rel: 'noopener noreferrer', target: '_blank' }, 'Think a risk was missed?'),
      ),
    );
    return section;
  }
  section.append(filterBar(ctx.result.findings, section));
  let first = true;
  for (const group of groupByControl(ctx.result.findings)) {
    const block = h(
      'div',
      { class: 'group' },
      h(
        'h3',
        {},
        CONTROL_LABEL[group.control] ?? group.control,
        h('span', { class: 'count' }, String(groupByRule(group.items).length)),
      ),
    );
    for (const cluster of groupByRule(group.items)) {
      block.append(finding(cluster, ctx, first));
      first = false;
    }
    section.append(block);
  }
  return section;
}

// ---------------------------------------------------------------- share-safe copy

function shareSafe(ctx: RenderContext): HTMLElement | null {
  if (ctx.text === undefined || !ctx.result.findings.some((f) => f.ruleId === 'APC-ID-001')) return null;
  const text = ctx.text;
  return h(
    'section',
    { class: 'card callout-card', 'aria-labelledby': 'share-title' },
    h('h2', { id: 'share-title' }, 'Sharing this? Remove the secrets first'),
    h(
      'p',
      { class: 'muted' },
      'This config holds credentials. Copy a version with those values replaced by a marker before you paste it into an issue, a chat or a ticket. Nothing leaves this page.',
    ),
    h(
      'button',
      {
        type: 'button',
        class: 'btn',
        onclick: (e: Event) => {
          const button = e.currentTarget as HTMLElement;
          try {
            void copyText(redactConfig(text).text, button);
          } catch {
            flash(button, 'Could not read the config');
          }
        },
      },
      icon('copy'),
      'Copy without secrets',
    ),
    h('p', { class: 'muted small' }, 'Comments are not kept in the copy.'),
  );
}

// ---------------------------------------------------------------- export

function exportBar(result: ScanResult, text?: string): HTMLElement {
  return h(
    'div',
    { class: 'exportbar' },
    h(
      'button',
      {
        type: 'button',
        class: 'btn',
        onclick: () => download('agent-permissions-report.md', 'text/markdown', formatMarkdown(result)),
      },
      icon('download'),
      'Download report',
    ),
    h(
      'button',
      {
        type: 'button',
        class: 'btn',
        onclick: () => download('agent-permissions-report.json', 'application/json', formatJson(result)),
      },
      icon('download'),
      'Download JSON',
    ),
    h(
      'button',
      {
        type: 'button',
        class: 'btn',
        onclick: () =>
          download(
            'agent-permissions.sarif',
            'application/sarif+json',
            formatSarif(result, pkg.version, text === undefined ? undefined : new Map([['pasted config', text]])),
          ),
      },
      icon('download'),
      'Download SARIF',
    ),
    h(
      'button',
      {
        type: 'button',
        class: 'btn',
        onclick: (e: Event) => void copyText(formatMarkdown(result), e.currentTarget as HTMLElement),
      },
      icon('copy'),
      'Copy summary',
    ),
  );
}

// ---------------------------------------------------------------- public

export function renderResults(container: HTMLElement, ctx: RenderContext): void {
  const notes = ctx.file.warnings.map((w) => h('p', { class: 'note' }, w));
  container.replaceChildren(
    verdict(ctx.result),
    ...notes,
    ...[shareSafe(ctx)].filter((n): n is HTMLElement => n !== null),
    controls(ctx.result),
    ...[
      ctx.file.agent ? permissionsCard(ctx.file) : null,
      vscodeCard(ctx.file),
      !ctx.file.agent && !ctx.file.instructions && (ctx.file.servers.length > 0 || !(ctx.file.vscode || ctx.file.codex))
        ? matrix(ctx.file)
        : null,
    ].filter((n): n is HTMLElement => n !== null),
    findings(ctx),
    exportBar(ctx.result, ctx.text),
  );
}

export function renderMessage(container: HTMLElement, title: string, detail: string): void {
  container.replaceChildren(
    h('section', { class: 'card soft' }, h('h2', {}, title), h('p', { class: 'muted' }, detail)),
  );
}

export function renderAnnotated(list: HTMLElement, text: string, annotations: Annotations): void {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const items = lines.map((line, i) => {
    const severity = annotations.lineSeverity.get(i + 1);
    const prev = annotations.lineSeverity.get(i);
    const li = h('li', { class: severity ? `flag ${severity}` : undefined });
    if (severity && prev !== severity) li.append(sr(`Flagged ${severity}: `));
    li.append(h('code', {}, line === '' ? ' ' : line));
    return li;
  });
  list.replaceChildren(...items);
}
