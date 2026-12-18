/**
 * Builds the documentation pages: content/<name>.html -> site/<name>/index.html.
 * Each content file starts with a comment line: <!-- title: ...  | description: ... -->
 * and holds the page body. The shared header, navigation and footer live here.
 */
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SITE = 'site';
const CONTENT = 'content';
const REPO = 'https://github.com/akshay1410/agent-permissions-check';
const ARTICLES = 'https://akshay1410.github.io/writing/';

interface NavItem {
  label: string;
  href: string; // relative to the site root, or absolute
  page?: string;
  external?: boolean;
}

const NAV: NavItem[] = [
  { label: 'Check a config', href: '', page: 'index' },
  { label: 'How it works', href: 'how-it-works/', page: 'how-it-works' },
  { label: 'Use the CLI', href: 'cli/', page: 'cli' },
  { label: 'Examples', href: 'examples/', page: 'examples' },
  { label: 'Rules', href: 'rules/', page: 'rules' },
  { label: 'Troubleshooting', href: 'troubleshooting/', page: 'troubleshooting' },
  { label: 'Articles', href: 'articles/', page: 'articles' },
  { label: 'GitHub', href: REPO, external: true },
];

const escape = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

function nav(current: string): string {
  const items = NAV.map((item) => {
    const href = item.external ? item.href : `../${item.href}`;
    const attrs = item.external ? ' rel="noopener noreferrer"' : '';
    const here = item.page === current ? ' aria-current="page"' : '';
    return `<li><a href="${href}"${here}${attrs}>${escape(item.label)}</a></li>`;
  });
  return `<nav class="nav" aria-label="Main"><ul>${items.join('')}</ul></nav>`;
}

function page(name: string, title: string, description: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'none'; form-action 'none'; base-uri 'none'">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="${escape(description)}">
  <title>${escape(title)} | Agent permissions check</title>
  <link rel="stylesheet" href="../style.css">
</head>
<body>
  <a class="skip" href="#content">Skip to the content</a>
  <header class="top">
    <a class="brand" href="../">
      <svg class="logo" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M12 2.5l8 3v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10v-6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>
      <span class="brand-name">Agent permissions check</span>
    </a>
    ${nav(name)}
  </header>
  <main id="content" class="doc">
${body}
  </main>
  <footer class="foot">
    <p>Open source under Apache-2.0: <a href="${REPO}" rel="noopener noreferrer">source and issues</a>. Written to go with the <a href="https://akshay1410.github.io/framework/" rel="noopener noreferrer">five-control framework</a> and the <a href="${ARTICLES}" rel="noopener noreferrer">articles</a>. Results are indicators from a config file; a clean result does not mean a setup is safe.</p>
  </footer>
</body>
</html>
`;
}

let count = 0;
for (const file of readdirSync(CONTENT).filter((f) => f.endsWith('.html'))) {
  const name = file.replace(/\.html$/, '');
  const raw = readFileSync(join(CONTENT, file), 'utf8');
  const meta = /^<!--\s*title:\s*(.+?)\s*\|\s*description:\s*(.+?)\s*-->\s*/.exec(raw);
  if (!meta) throw new Error(`${file}: first line must be <!-- title: ... | description: ... -->`);
  const body = raw.slice(meta[0].length);
  const dir = join(SITE, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'index.html'), page(name, meta[1] ?? name, meta[2] ?? '', body));
  count++;
}
process.stdout.write(`built ${count} pages\n`);
