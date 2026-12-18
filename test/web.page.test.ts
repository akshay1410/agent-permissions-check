// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';

const html = readFileSync(resolve(process.cwd(), 'site/index.html'), 'utf8');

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
});
