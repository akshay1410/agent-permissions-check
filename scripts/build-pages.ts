/**
 * Builds every page of the site from content/<name>.html.
 * Each content file starts with: <!-- title: ...  | description: ... -->
 *
 *   home  -> site/index.html        (landing page, full-width sections)
 *   check -> site/check/index.html  (the tool; loads ../app.js)
 *   other -> site/<name>/index.html (documentation, wrapped in a header band)
 *
 * Macros in content files:
 *   {{icon:name}}  inline SVG from src/web/glyphs.ts
 *   {{rules}}      number of config rules
 *   {{token}}      number of token checks
 */
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rules } from '../src/core/rules';
import { glyphSvg } from '../src/web/glyphs';

const SITE = 'site';
const CONTENT = 'content';
const REPO = 'https://github.com/akshay1410/agent-permissions-check';
const ARTICLES = 'https://akshay1410.github.io/writing/';
const FRAMEWORK = 'https://akshay1410.github.io/framework/';

interface NavItem {
  label: string;
  href: string; // relative to the site root, or absolute
  page?: string;
  external?: boolean;
}

const NAV: NavItem[] = [
  { label: 'Check', href: 'check/', page: 'check' },
  { label: 'How it works', href: 'how-it-works/', page: 'how-it-works' },
  { label: 'CLI', href: 'cli/', page: 'cli' },
  { label: 'Examples', href: 'examples/', page: 'examples' },
  { label: 'Rules', href: 'rules/', page: 'rules' },
  { label: 'Roadmap', href: 'roadmap/', page: 'roadmap' },
  { label: 'Help', href: 'troubleshooting/', page: 'troubleshooting' },
  { label: 'Articles', href: 'articles/', page: 'articles' },
];

const escape = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

const tokenChecks = new Set(
  readFileSync('src/core/token.ts', 'utf8').match(/APC-TK-\d{3}/g) ?? [],
).size;

function macros(html: string): string {
  return html
    .replace(/\{\{icon:([a-z]+)\}\}/g, (_, name: string) => glyphSvg(name))
    .replace(/\{\{rules\}\}/g, String(rules.length))
    .replace(/\{\{token\}\}/g, String(tokenChecks));
}

function header(current: string, base: string): string {
  const items = NAV.map((item) => {
    const here = item.page === current ? ' aria-current="page"' : '';
    return `<li><a href="${base}${item.href}"${here}>${escape(item.label)}</a></li>`;
  }).join('');
  return `<header class="top">
    <div class="top-in">
      <a class="brand" href="${base || './'}" aria-label="Agent permissions check, home">
        <span class="brand-mark">${glyphSvg('shield')}</span>
        <span class="brand-name">Agent permissions check</span>
      </a>
      <nav class="nav" aria-label="Main"><ul>${items}<li><a href="${REPO}" rel="noopener noreferrer">GitHub</a></li></ul></nav>
      <a class="btn primary small top-cta" href="${base}check/">Check a config</a>
    </div>
  </header>`;
}

function footer(base: string): string {
  const link = (label: string, href: string, ext = false): string =>
    `<li><a href="${href}"${ext ? ' rel="noopener noreferrer"' : ''}>${escape(label)}</a></li>`;
  return `<footer class="foot">
    <div class="foot-in">
      <div>
        <a class="brand" href="${base || './'}"><span class="brand-mark">${glyphSvg('shield')}</span><span class="brand-name">Agent permissions check</span></a>
        <p class="about">An open-source check for AI agent identity and permissions. It runs on your machine and sends nothing anywhere.</p>
      </div>
      <div><h4>Use it</h4><ul>${link('Check a config', `${base}check/`)}${link('Check a token', `${base}check/#token`)}${link('Command line', `${base}cli/`)}${link('Examples', `${base}examples/`)}</ul></div>
      <div><h4>Learn</h4><ul>${link('How it works', `${base}how-it-works/`)}${link('Rules', `${base}rules/`)}${link('Roadmap', `${base}roadmap/`)}${link('Help', `${base}troubleshooting/`)}</ul></div>
      <div><h4>Project</h4><ul>${link('Source and issues', REPO, true)}${link('The articles', ARTICLES, true)}${link('Five-control framework', FRAMEWORK, true)}${link('Licence: Apache-2.0', `${REPO}/blob/main/LICENSE`, true)}</ul></div>
    </div>
    <p class="foot-base">Results are indicators from what you give it. A clean result does not mean a setup is safe.</p>
  </footer>`;
}

function csp(script: boolean): string {
  const scriptSrc = script ? "script-src 'self'; connect-src 'none'; " : '';
  return `default-src 'none'; ${scriptSrc}style-src 'self'; img-src 'none'; form-action 'none'; base-uri 'none'`;
}

function shell(opts: {
  name: string;
  base: string;
  title: string;
  description: string;
  body: string;
  script?: boolean;
  skipTarget: string;
}): string {
  const { name, base, title, description, body, script, skipTarget } = opts;
  const full = name === 'home' ? 'Agent permissions check: see what your AI agents are allowed to do' : `${title} | Agent permissions check`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${csp(Boolean(script))}">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="${escape(description)}">
  <title>${escape(full)}</title>
  <link rel="stylesheet" href="${base}style.css">
</head>
<body>
  <a class="skip" href="#${skipTarget}">Skip to the content</a>
  ${header(name, base)}
${body}
  ${footer(base)}${script ? `\n  <script src="${base}app.js"></script>` : ''}
</body>
</html>
`;
}

/** Documentation pages: pull the h1 and lead paragraph into a header band. */
function docBody(body: string): string {
  const h1 = /^\s*<h1>([\s\S]*?)<\/h1>\s*/.exec(body);
  if (!h1) return `  <main id="content" class="doc">\n${body}\n  </main>`;
  let rest = body.slice(h1[0].length);
  const lead = /^\s*<p class="lead">([\s\S]*?)<\/p>\s*/.exec(rest);
  if (lead) rest = rest.slice(lead[0].length);
  return `  <div class="doc-hero"><div class="doc-hero-in"><div class="wrap"><h1>${h1[1]}</h1>${lead ? `<p class="lead">${lead[1]}</p>` : ''}</div></div></div>
  <main id="content" class="doc">
${rest}
  </main>`;
}

let count = 0;
for (const file of readdirSync(CONTENT).filter((f) => f.endsWith('.html'))) {
  const name = file.replace(/\.html$/, '');
  const raw = macros(readFileSync(join(CONTENT, file), 'utf8'));
  const meta = /^<!--\s*title:\s*(.+?)\s*\|\s*description:\s*(.+?)\s*-->\s*/.exec(raw);
  if (!meta) throw new Error(`${file}: first line must be <!-- title: ... | description: ... -->`);
  const title = meta[1] ?? name;
  const description = meta[2] ?? '';
  const body = raw.slice(meta[0].length);

  const isHome = name === 'home';
  const isTool = name === 'check';
  const base = isHome ? '' : '../';
  const html = shell({
    name,
    base,
    title,
    description,
    body: isHome || isTool ? body : docBody(body),
    script: isTool,
    skipTarget: isHome || isTool ? 'main' : 'content',
  });
  if (isHome) {
    writeFileSync(join(SITE, 'index.html'), html);
  } else {
    mkdirSync(join(SITE, name), { recursive: true });
    writeFileSync(join(SITE, name, 'index.html'), html);
  }
  count++;
}
process.stdout.write(`built ${count} pages\n`);
