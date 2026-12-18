/** Stroke icons on a 24 by 24 grid. Shared by the page script and the static page builder. */
export const GLYPHS: Record<string, string[]> = {
  person: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M4.5 20.5c.8-3.6 3.8-5.5 7.5-5.5s6.7 1.9 7.5 5.5'],
  bot: ['M5 9h14v10H5z', 'M12 9V5.5', 'M12 5.5a1 1 0 1 0 0-.01', 'M9 13.5v1.2', 'M15 13.5v1.2', 'M2.5 13v3', 'M21.5 13v3'],
  server: ['M4 4.5h16v6H4z', 'M4 13.5h16v6H4z', 'M7.5 7.5h.01', 'M7.5 16.5h.01', 'M11 7.5h6', 'M11 16.5h6'],
  key: ['M8 18.5a3.5 3.5 0 1 1 0-7 3.5 3.5 0 0 1 0 7z', 'M10.5 13l8-8', 'M15.5 8l2.5 2.5', 'M18 5.5l1.8 1.8'],
  lock: ['M5 11h14v9H5z', 'M8 11V8a4 4 0 0 1 8 0v3', 'M12 15v2'],
  approve: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M8 12.5l3 3 5-6'],
  box: ['M12 3l8 4v10l-8 4-8-4V7z', 'M4 7l8 4 8-4', 'M12 11v10'],
  ledger: ['M6 3.5h9l3 3v14H6z', 'M15 3.5v3h3', 'M9 11h6', 'M9 14.5h6', 'M9 18h3'],
  shield: ['M12 2.5l8 3v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10v-6z', 'M8.5 12l2.5 2.5 4.5-5'],
  clock: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7v5l3 2'],
  terminal: ['M3.5 5h17v14h-17z', 'M7 10l3 2.5L7 15', 'M12.5 15h4.5'],
  nocloud: ['M7 18h10a4 4 0 0 0 .8-7.9A6 6 0 0 0 6.3 9.6 4.2 4.2 0 0 0 7 18z', 'M4 4l16 16'],
  globe: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M3 12h18', 'M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z'],
  braces: ['M8.5 4C6.5 4 6 5 6 6.5v2C6 10 5 11.5 3.5 12 5 12.5 6 14 6 15.5v2C6 19 6.5 20 8.5 20', 'M15.5 4c2 0 2.5 1 2.5 2.5v2c0 1.5 1 3 2.5 3.5-1.5.5-2.5 2-2.5 3.5v2c0 1.5-.5 2.5-2.5 2.5'],
  idcard: ['M3.5 6h17v12h-17z', 'M8.5 12a1.8 1.8 0 1 0 0-.01', 'M6 16c.5-1.4 1.5-2 2.5-2s2 .6 2.5 2', 'M14 10h4', 'M14 14h3'],
  arrow: ['M4 12h15', 'M13.5 6.5L19 12l-5.5 5.5'],
  check: ['M5 12.5l4.5 4.5L19 7.5'],
  layers: ['M12 3l9 5-9 5-9-5z', 'M3 13l9 5 9-5'],
  code: ['M8 7l-5 5 5 5', 'M16 7l5 5-5 5', 'M13.5 5l-3 14'],
  eye: ['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z', 'M12 14.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6z'],
  package: ['M12 3l8 4v10l-8 4-8-4V7z', 'M12 11v10', 'M8 5l8 4'],
};

export function glyphSvg(name: string, className = 'glyph'): string {
  const paths = GLYPHS[name];
  if (!paths) throw new Error(`unknown glyph: ${name}`);
  const d = paths.map((p) => `<path d="${p}"/>`).join('');
  return `<svg class="${className}" viewBox="0 0 24 24" width="24" height="24" aria-hidden="true" focusable="false">${d}</svg>`;
}
