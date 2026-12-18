import { GLYPHS } from './glyphs';

type Value = string | number | boolean | undefined | ((event: Event) => void);
type Child = Node | string | null | undefined | false;

const SVG_NS = 'http://www.w3.org/2000/svg';

function applyProps(node: Element, props: Record<string, Value>): void {
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === false) continue;
    if (typeof value === 'function') {
      node.addEventListener(key.replace(/^on/, '').toLowerCase(), value);
    } else if (key === 'class') {
      node.setAttribute('class', String(value));
    } else {
      node.setAttribute(key, value === true ? '' : String(value));
    }
  }
}

function appendChildren(node: Element, children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
}

/**
 * Build an HTML element. Strings become text nodes, so config content is never parsed as HTML.
 * There is deliberately no way to set an inline style or inner HTML.
 */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Record<string, Value> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  applyProps(node, props);
  appendChildren(node, children);
  return node;
}

export function svg(
  tag: string,
  props: Record<string, Value> = {},
  ...children: Child[]
): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  applyProps(node, props);
  appendChildren(node, children);
  return node as SVGElement;
}

// ---------------------------------------------------------------- icons

const PATHS: Record<string, string[]> = {
  check: ['M3 8.5l3.2 3L13 4.5'],
  dash: ['M4 8h8'],
  copy: ['M5.5 5.5h7v7h-7z', 'M3 10.5V3.5h7'],
  download: ['M8 2.5v8', 'M4.5 7.5L8 11l3.5-3.5', 'M3 13.5h10'],
  lock: ['M3.5 7h9v6.5h-9z', 'M5.5 7V5.2a2.5 2.5 0 0 1 5 0V7'],
  chevron: ['M6 3.5L10.5 8 6 12.5'],
  jump: ['M3 8h9', 'M8.5 4.5L12 8l-3.5 3.5'],
};

export type IconName = keyof typeof PATHS;

/** Larger stroke icon (24 grid) from the shared glyph set. */
export function glyph(name: string): SVGElement {
  const root = svg('svg', {
    class: 'glyph',
    viewBox: '0 0 24 24',
    width: 24,
    height: 24,
    'aria-hidden': 'true',
    focusable: 'false',
  });
  for (const d of GLYPHS[name] ?? []) root.append(svg('path', { d }));
  return root;
}

export function icon(name: IconName): SVGElement {
  const root = svg('svg', {
    class: 'icon',
    viewBox: '0 0 16 16',
    width: 16,
    height: 16,
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 1.6,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
    focusable: 'false',
  });
  for (const d of PATHS[name] ?? []) root.append(svg('path', { d }));
  return root;
}

/** Severity shape so meaning never depends on colour alone: diamond, triangle, circle. */
export function severityShape(severity: string): SVGElement {
  const root = svg('svg', {
    class: `shape ${severity}`,
    viewBox: '0 0 16 16',
    width: 12,
    height: 12,
    'aria-hidden': 'true',
    focusable: 'false',
  });
  if (severity === 'high') root.append(svg('path', { d: 'M8 1.5l6.5 6.5L8 14.5 1.5 8z' }));
  else if (severity === 'medium') root.append(svg('path', { d: 'M8 2l6.5 11.5h-13z' }));
  else root.append(svg('circle', { cx: 8, cy: 8, r: 5.5 }));
  return root;
}
