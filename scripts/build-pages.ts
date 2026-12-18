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
 *   {{run:risky}} {{run:careful}} {{run:token}}
 *                  real tool output, produced from the code at build time
 *
 * <pre><code class="lang-bash|json|yaml|output"> blocks become coloured code blocks with a copy button.
 * <pre data-title="..."> sets the label on the block's bar.
 */
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { formatText } from '../src/core/report';
import { rules } from '../src/core/rules';
import { formatTokenText, inspectToken } from '../src/core/token';
import { glyphSvg } from '../src/web/glyphs';
import { highlight, unescapeHtml, type Lang } from './highlight';

const SITE = 'site';
const CONTENT = 'content';
const REPO = 'https://github.com/akshay1410/agent-permissions-check';
const ARTICLES = 'https://akshay1410.github.io/writing/';
const FRAMEWORK = 'https://akshay1410.github.io/framework/';
const SITE_PATH = '/agent-permissions-check/'; // used only by the 404 page, which can be served from any depth

interface NavItem {
  label: string;
  href: string; // relative to the site root, or absolute
  page?: string;
  external?: boolean;
}

const NAV: NavItem[] = [
  { label: 'Check', href: 'check/', page: 'check' },
  { label: 'How it works', href: 'how-it-works/', page: 'how-it-works' },
  { label: 'Examples', href: 'examples/', page: 'examples' },
  { label: 'Run locally', href: 'run-locally/', page: 'run-locally' },
  { label: 'CLI', href: 'cli/', page: 'cli' },
  { label: 'Rules', href: 'rules/', page: 'rules' },
  { label: 'Roadmap', href: 'roadmap/', page: 'roadmap' },
  { label: 'Help', href: 'troubleshooting/', page: 'troubleshooting' },
];

const escape = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

const tokenChecks = new Set(
  readFileSync('src/core/token.ts', 'utf8').match(/APC-TK-\d{3}/g) ?? [],
).size;

/** The output the tool really prints for one of the example configs. */
function runExample(name: string): string {
  const path = `examples/${name}/.mcp.json`;
  const result = scan([parseConfig(path, readFileSync(path, 'utf8'))]);
  const text = formatText(result, { color: false, verbose: false, width: 96 });
  return `<pre data-title="node dist/cli.js examples/${name}"><code class="lang-output">${escape(text)}</code></pre>`;
}

/** The output for a made-up token. The token itself is never printed. */
function runToken(): string {
  const now = 1_800_000_000;
  const part = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');
  const claims = {
    iss: 'http://auth.example.test',
    sub: 'jane@example.test',
    azp: 'notes-agent',
    scope: 'files:read files:write repo:*',
    iat: now,
    exp: now + 7 * 86400,
  };
  const token = `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.c2FtcGxl`;
  const text = formatTokenText(inspectToken(token, now));
  return `<pre data-title="pbpaste | node dist/cli.js token -"><code class="lang-output">${escape(text)}</code></pre>`;
}

function macros(html: string): string {
  return html
    .replace(/\{\{icon:([a-z]+)\}\}/g, (_, name: string) => glyphSvg(name))
    .replace(/\{\{run:(risky|careful)\}\}/g, (_, name: string) => runExample(name))
    .replace(/\{\{run:token\}\}/g, () => runToken())
    .replace(/\{\{rules\}\}/g, String(rules.length))
    .replace(/\{\{token\}\}/g, String(tokenChecks));
}

const BAR_LABEL: Record<string, string> = { bash: 'Terminal', json: 'JSON', yaml: 'YAML', output: 'Output', text: 'Text' };

/** Turn plain <pre><code> blocks into coloured blocks with a title bar and a copy button. */
function codeBlocks(html: string): string {
  return html.replace(
    /<pre(?: data-title="([^"]*)")?><code(?: class="lang-([a-z]+)")?>([\s\S]*?)<\/code><\/pre>/g,
    (_, title: string | undefined, lang: string | undefined, body: string) => {
      const kind = (lang && lang in BAR_LABEL ? lang : 'text') as Lang;
      const label = title ?? BAR_LABEL[kind];
      return `<div class="codeblock" data-lang="${kind}"><div class="codeblock-bar"><span class="codeblock-label">${
        kind === 'text' ? '' : glyphSvg(kind === 'bash' || kind === 'output' ? 'terminal' : 'braces', 'glyph')
      }${label}</span><button class="copy" type="button" data-copy aria-label="Copy this code">${glyphSvg('copy', 'glyph')}<span class="copy-label">Copy</span></button></div><pre><code>${highlight(kind, unescapeHtml(body))}</code></pre></div>`;
    },
  );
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
      <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="site-nav" aria-label="Menu">${glyphSvg('menu')}</button>
      <nav class="nav" id="site-nav" aria-label="Main"><ul>${items}<li><a href="${REPO}" rel="noopener noreferrer">GitHub</a></li></ul></nav>
      <button class="theme-toggle" type="button" aria-label="Switch to dark mode" title="Switch to dark mode"><span class="i-moon">${glyphSvg('moon')}</span><span class="i-sun">${glyphSvg('sun')}</span></button>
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
      <div><h4>Use it</h4><ul>${link('Check a config', `${base}check/`)}${link('Check a token', `${base}check/#token`)}${link('Run it locally', `${base}run-locally/`)}${link('Command line', `${base}cli/`)}${link('Examples', `${base}examples/`)}</ul></div>
      <div><h4>Learn</h4><ul>${link('How it works', `${base}how-it-works/`)}${link('Rules', `${base}rules/`)}${link('Roadmap', `${base}roadmap/`)}${link('Help', `${base}troubleshooting/`)}</ul></div>
      <div><h4>Project</h4><ul>${link('Source and issues', REPO, true)}${link('The articles', ARTICLES, true)}${link('Five-control framework', FRAMEWORK, true)}${link('Licence: Apache-2.0', `${REPO}/blob/main/LICENSE`, true)}</ul></div>
    </div>
    <p class="foot-base">Results are indicators from what you give it. A clean result does not mean a setup is safe.</p>
  </footer>`;
}

function csp(): string {
  return "default-src 'none'; script-src 'self'; connect-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'";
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
  <meta http-equiv="Content-Security-Policy" content="${csp()}">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="${escape(description)}">
  <title>${escape(full)}</title>
  <meta name="theme-color" content="#0b7285">
  <link rel="icon" type="image/svg+xml" href="${base}favicon.svg">
  <link rel="stylesheet" href="${base}style.css">
  <script src="${base}site.js"></script>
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
  const raw = codeBlocks(macros(readFileSync(join(CONTENT, file), 'utf8')));
  const meta = /^<!--\s*title:\s*(.+?)\s*\|\s*description:\s*(.+?)\s*-->\s*/.exec(raw);
  if (!meta) throw new Error(`${file}: first line must be <!-- title: ... | description: ... -->`);
  const title = meta[1] ?? name;
  const description = meta[2] ?? '';
  const body = raw.slice(meta[0].length);

  const isHome = name === 'home';
  const isTool = name === 'check';
  const base = name === '404' ? SITE_PATH : isHome ? '' : '../';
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
  } else if (name === '404') {
    writeFileSync(join(SITE, '404.html'), html);
  } else {
    mkdirSync(join(SITE, name), { recursive: true });
    writeFileSync(join(SITE, name, 'index.html'), html);
  }
  count++;
}
process.stdout.write(`built ${count} pages\n`);
