import type { Severity } from '../core/types';
import {
  formatDuration,
  formatTokenJson,
  formatTokenText,
  isBroadScope,
  type TokenFinding,
  type TokenReport,
} from '../core/token';
import { glyph, h, icon, severityShape } from './dom';
import { copyText, download, SEVERITY_LABEL, severityBar } from './render';
import { countBySeverity } from './viewmodel';

const CONTROL_LABEL: Record<string, string> = {
  identity: 'Identity',
  authorisation: 'Authorisation',
};

function verdict(report: TokenReport): HTMLElement {
  const counts = countBySeverity(report.findings);
  const actionable = counts.high + counts.medium + counts.low;
  const parts = (['high', 'medium', 'low'] as Severity[])
    .filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`);
  const title =
    actionable === 0 ? 'Nothing to flag in these claims' : `${actionable} thing${actionable === 1 ? '' : 's'} to look at: ${parts.join(', ')}`;
  const legend = h('ul', { class: 'legend' });
  for (const s of ['high', 'medium', 'low'] as Severity[]) {
    legend.append(h('li', {}, severityShape(s), h('span', {}, `${SEVERITY_LABEL[s]} `), h('strong', {}, String(counts[s]))));
  }
  return h(
    'section',
    { class: 'card verdict', 'aria-labelledby': 'tv-title' },
    h('h2', { id: 'tv-title' }, title),
    h(
      'p',
      { class: 'muted' },
      'This reads the claims only. The signature was not verified, so it does not show that the token is genuine.',
    ),
    severityBar(counts),
    legend,
  );
}

function node(kind: 'person' | 'bot' | 'server', role: string, name: string | undefined, sub: string, missing: string): HTMLElement {
  return h(
    'div',
    { class: name ? 'chain-node' : 'chain-node empty-node' },
    glyph(kind),
    h('span', { class: 'chain-role' }, role),
    h('span', { class: 'chain-name' }, name ?? missing),
    h('span', { class: 'chain-sub' }, sub),
  );
}

function arrow(): HTMLElement {
  return h('span', { class: 'chain-arrow', 'aria-hidden': 'true' }, glyph('arrow'));
}

function chain(report: TokenReport): HTMLElement {
  const f = report.facts;
  const own = f.subject !== undefined && f.subject === f.authorizedParty;
  const person = own ? undefined : f.subject;
  const actor = f.actors.length > 0 ? f.actors.join(' via ') : undefined;
  const personSub = own ? 'The agent is acting as itself' : f.subject ? 'Who the token represents' : 'No subject in the token';
  const actorSub = actor
    ? 'Recorded in the act claim'
    : f.authorizedParty
      ? `Client ${f.authorizedParty}, not recorded as actor`
      : 'A server cannot tell the agent from the person';
  const serverName = f.audience.length > 0 ? f.audience.join(', ') : undefined;
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'chain-title' },
    h('h2', { id: 'chain-title' }, 'Who is acting, and where it works'),
    h(
      'div',
      { class: 'chain' },
      node('person', 'On behalf of', person, personSub, own ? 'no person' : 'not set'),
      arrow(),
      node('bot', 'Acting party', actor, actorSub, 'not recorded'),
      arrow(),
      node('server', 'Valid at', serverName, serverName ? 'The audience of the token' : 'Not limited to one server', 'any server'),
    ),
  );
}

function lifetimeBar(report: TokenReport, now: number): HTMLElement {
  const f = report.facts;
  let label: string;
  let width = 'w50';
  let tone = '';
  if (f.expiresAt === undefined) {
    label = 'Never expires';
    width = 'w100';
    tone = 'bad';
  } else if (f.expiresAt <= now) {
    label = `Expired ${formatDuration(now - f.expiresAt)} ago`;
    width = 'w10';
  } else {
    const life = f.lifetime ?? f.expiresAt - now;
    label = `${f.lifetime !== undefined ? 'Valid for ' : 'Expires in '}${formatDuration(life)}`;
    if (life <= 3600) width = 'w10';
    else if (life <= 6 * 3600) width = 'w25';
    else if (life <= 86400) width = 'w50';
    else if (life <= 7 * 86400) {
      width = 'w75';
      tone = 'warn';
    } else {
      width = 'w100';
      tone = 'bad';
    }
  }
  return h(
    'div',
    { class: 'life' },
    h('span', {}, label),
    h('div', { class: 'life-bar', 'aria-hidden': 'true' }, h('span', { class: `life-fill ${width} ${tone}`.trim() })),
  );
}

function details(report: TokenReport, now: number): HTMLElement {
  const f = report.facts;
  const when = (t?: number): string => (t === undefined ? 'not set' : new Date(t * 1000).toISOString().replace('.000Z', 'Z'));
  const scopes = h('div', { class: 'chips' });
  if (f.scopes.length === 0) scopes.append(h('span', { class: 'muted' }, 'none listed'));
  for (const s of f.scopes) scopes.append(h('span', { class: isBroadScope(s) ? 'scope broad' : 'scope' }, s));
  const row = (label: string, ...value: Array<Node | string>): HTMLElement =>
    h('div', {}, h('dt', {}, label), h('dd', {}, ...value));
  return h(
    'section',
    { class: 'card', 'aria-labelledby': 'td-title' },
    h('h2', { id: 'td-title' }, 'What the token says'),
    h(
      'dl',
      { class: 'facts' },
      row('Issuer', f.issuer ?? 'not set'),
      row('Client', f.authorizedParty ?? 'not set'),
      row('Scopes', scopes),
      row('Issued', when(f.issuedAt)),
      row('Expires', when(f.expiresAt)),
      row('Algorithm', f.algorithm ?? 'not set'),
      ...(f.otherClaims.length > 0 ? [row('Not examined', f.otherClaims.join(', '))] : []),
    ),
    lifetimeBar(report, now),
  );
}

function finding(f: TokenFinding, open: boolean): HTMLElement {
  return h(
    'details',
    { class: `finding sev-${f.severity}`, open: open ? true : undefined },
    h(
      'summary',
      {},
      icon('chevron'),
      h('span', { class: `sev ${f.severity}` }, severityShape(f.severity), SEVERITY_LABEL[f.severity]),
      h('span', { class: 'ftitle' }, f.title),
      h('span', { class: 'fserver' }, CONTROL_LABEL[f.control] ?? f.control),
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

function findings(report: TokenReport): HTMLElement {
  const section = h(
    'section',
    { class: 'card', 'aria-labelledby': 'tf-title' },
    h('h2', { id: 'tf-title' }, 'Findings'),
  );
  if (report.findings.length === 0) {
    section.append(h('p', { class: 'muted' }, 'No findings.'));
    return section;
  }
  const list = h('div', { class: 'group' });
  report.findings.forEach((f, i) => list.append(finding(f, i === 0)));
  section.append(list);
  return section;
}

function exportBar(report: TokenReport): HTMLElement {
  return h(
    'div',
    { class: 'exportbar' },
    h(
      'button',
      { type: 'button', class: 'btn', onclick: (e: Event) => void copyText(formatTokenText(report), e.currentTarget as HTMLElement) },
      icon('copy'),
      'Copy summary',
    ),
    h(
      'button',
      { type: 'button', class: 'btn', onclick: () => download('token-check.json', 'application/json', formatTokenJson(report)) },
      icon('download'),
      'Download JSON',
    ),
  );
}

export function renderToken(container: HTMLElement, report: TokenReport, now: number = Math.floor(Date.now() / 1000)): void {
  if (!report.readable) {
    container.replaceChildren(
      h(
        'section',
        { class: 'card soft' },
        h('h2', {}, 'This token cannot be read here'),
        h('p', { class: 'muted' }, report.findings[0]?.message ?? ''),
        h('p', { class: 'muted' }, report.findings[0]?.fix ?? ''),
      ),
    );
    return;
  }
  container.replaceChildren(verdict(report), chain(report), details(report, now), findings(report), exportBar(report));
}
