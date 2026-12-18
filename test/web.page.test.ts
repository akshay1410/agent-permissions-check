// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';

const html = readFileSync(resolve(process.cwd(), 'site/check/index.html'), 'utf8');

function $(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing #${id}`);
  return node;
}

describe('web page', () => {
  beforeAll(async () => {
    const parsed = new DOMParser().parseFromString(html, 'text/html');
    parsed.querySelectorAll('script').forEach((s) => s.remove());
    document.body.innerHTML = parsed.body.innerHTML;
    await import('../src/web/main');
  });

  it('starts on the empty state', () => {
    expect($('empty').hidden).toBe(false);
    expect($('output').hidden).toBe(true);
  });

  it('renders every result section after loading the sample', () => {
    $('sample-empty').click();
    expect($('empty').hidden).toBe(true);
    const out = $('output');
    expect(out.hidden).toBe(false);
    expect(out.querySelector('.verdict h2')?.textContent).toMatch(/finding/);
    expect(out.querySelectorAll('.ctl')).toHaveLength(5);
    expect(out.querySelectorAll('table.matrix tbody tr').length).toBe(3);
    expect(out.querySelector('tr.together.alert')).not.toBeNull();
    expect(out.querySelectorAll('details.finding').length).toBeGreaterThan(0);
    expect(out.querySelectorAll('details.finding[open]')).toHaveLength(1);
    expect(out.querySelector('.sevbar')).not.toBeNull();
  });

  it('filters findings by severity and keeps the group headings in step', () => {
    $('sample-empty').click();
    const out = $('output');
    const all = out.querySelectorAll('details.finding').length;
    const chips = Array.from(out.querySelectorAll<HTMLButtonElement>('.fchip'));
    expect(chips[0]?.getAttribute('aria-pressed')).toBe('true');
    const high = chips.find((c) => c.textContent?.startsWith('High'));
    expect(high).toBeDefined();
    high?.click();
    const visible = Array.from(out.querySelectorAll<HTMLElement>('details.finding')).filter((d) => !d.hidden);
    expect(visible.length).toBeGreaterThan(0);
    expect(visible.length).toBeLessThan(all);
    expect(visible.every((d) => d.classList.contains('sev-high'))).toBe(true);
    for (const g of Array.from(out.querySelectorAll<HTMLElement>('.group'))) {
      expect(g.hidden).toBe(g.querySelector('details.finding:not([hidden])') === null);
    }
    chips[0]?.click();
    expect(Array.from(out.querySelectorAll<HTMLElement>('details.finding')).every((d) => !d.hidden)).toBe(true);
  });

  it('offers SARIF, OWASP ids and a share-safe copy where credentials are present', async () => {
    const settle = () => new Promise((r) => setTimeout(r, 300));
    $('sample-empty').click();
    const out = $('output');
    expect(Array.from(out.querySelectorAll('.exportbar .btn')).some((b) => b.textContent?.includes('SARIF'))).toBe(true);
    expect(out.querySelectorAll('.chip').length).toBeGreaterThan(0);
    const input = $('input') as HTMLTextAreaElement;
    input.value = '{"mcpServers":{"a":{"command":"node","args":["s.js"],"env":{"API_TOKEN":"ghp_' + 'a1B2'.repeat(9) + '"}}}}';
    input.dispatchEvent(new Event('input'));
    await settle();
    expect(out.querySelector('#share-title')).not.toBeNull();
    expect(out.textContent).not.toContain('a1B2a1B2');
    input.value = '{"mcpServers":{"a":{"command":"node","args":["s.js"]}}}';
    input.dispatchEvent(new Event('input'));
    await settle();
    expect(out.querySelector('#share-title')).toBeNull();
    $('sample').click();
  });

  it('never shows a secret value and never uses inline styles', () => {
    expect($('output').textContent).not.toContain('not-a-real-token');
    expect($('annotated').textContent).toContain('not-a-real-token'); // the user's own text, shown back to them
    expect(document.querySelectorAll('[style]')).toHaveLength(0);
  });

  it('marks flagged lines in the annotated view and jumps to them', () => {
    expect($('annotated').querySelectorAll('li.flag').length).toBeGreaterThan(0);
    const show = Array.from($('output').querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Show in config'),
    );
    expect(show).toBeDefined();
    show?.click();
    expect($('panel-annotated').hidden).toBe(false);
    expect($('annotated').querySelectorAll('li.focus').length).toBeGreaterThan(0);
  });

  it('shows a soft message for text that is not a config', () => {
    const input = $('input') as HTMLTextAreaElement;
    input.value = '{ not json';
    $('sample-empty'); // element still present
    input.dispatchEvent(new Event('paste'));
    return new Promise<void>((resolve) =>
      setTimeout(() => {
        expect($('output').textContent).toContain('not a config');
        resolve();
      }, 30),
    );
  });

  it('returns to the empty state when cleared', () => {
    $('clear').click();
    expect($('empty').hidden).toBe(false);
  });

  it('switches to the token mode and shows a sample token without echoing it', () => {
    $('mode-token').click();
    expect($('view-token').hidden).toBe(false);
    expect($('view-config').hidden).toBe(true);
    expect($('mode-token').getAttribute('aria-selected')).toBe('true');
    expect($('token-empty').hidden).toBe(false);

    $('token-sample-empty').click();
    const out = $('token-output');
    expect($('token-empty').hidden).toBe(true);
    expect(out.hidden).toBe(false);
    expect(out.querySelector('.verdict h2')?.textContent).toMatch(/to look at/);
    expect(out.querySelectorAll('.chain-node')).toHaveLength(3);
    expect(out.querySelectorAll('.scope.broad').length).toBeGreaterThan(0);
    expect(out.querySelectorAll('details.finding').length).toBeGreaterThan(0);
    const token = ($('token-input') as HTMLTextAreaElement).value;
    expect(out.textContent).not.toContain(token);
    expect(out.textContent).not.toContain('c2FtcGxl');
    expect(document.querySelectorAll('[style]')).toHaveLength(0);
  });

  it('shows a soft message for a token it cannot read, and clears', () => {
    const input = $('token-input') as HTMLTextAreaElement;
    input.value = 'opaque-token-value';
    input.dispatchEvent(new Event('paste'));
    return new Promise<void>((resolve) =>
      setTimeout(() => {
        expect($('token-output').textContent).toContain('cannot be read');
        $('token-clear').click();
        expect($('token-empty').hidden).toBe(false);
        resolve();
      }, 30),
    );
  });
});
