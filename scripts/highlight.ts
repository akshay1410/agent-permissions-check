/** Tiny syntax colouring for the code blocks on the site. Runs at build time; the page gets plain spans. */

const esc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const tk = (cls: string, s: string): string => `<span class="tk-${cls}">${esc(s)}</span>`;

export function unescapeHtml(s: string): string {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}

function bashLine(line: string): string {
  if (/^\s*#/.test(line)) return tk('comment', line);
  const re = /(#.*$)|("(?:[^"\\]|\\.)*"|'[^']*')|(\s+)|(\|\||&&|\||;|>>?|<)|(--?[A-Za-z][\w-]*(?:=[^\s]*)?)|(\$\{?[A-Za-z_][\w]*\}?)|([^\s"'|&;<>]+)/y;
  let out = '';
  let expectCommand = true;
  let pos = 0;
  while (pos < line.length) {
    re.lastIndex = pos;
    const m = re.exec(line);
    if (!m) {
      out += esc(line.slice(pos));
      break;
    }
    pos = re.lastIndex;
    if (m[1] !== undefined) out += tk('comment', m[1]);
    else if (m[2] !== undefined) out += tk('str', m[2]);
    else if (m[3] !== undefined) out += m[3];
    else if (m[4] !== undefined) {
      out += tk('op', m[4]);
      expectCommand = m[4] !== '>' && m[4] !== '>>' && m[4] !== '<';
    } else if (m[5] !== undefined) out += tk('flag', m[5]);
    else if (m[6] !== undefined) out += tk('var', m[6]);
    else if (m[7] !== undefined) {
      const word = m[7];
      if (expectCommand && !/^[A-Z_]+=/.test(word)) {
        out += tk('cmd', word);
        expectCommand = false;
      } else out += esc(word);
    }
  }
  return out;
}

function jsonLine(line: string): string {
  const re = /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\b\d+(?:\.\d+)?\b)|\b(true|false|null)\b/g;
  let out = '';
  let last = 0;
  for (const m of line.matchAll(re)) {
    out += esc(line.slice(last, m.index));
    if (m[1] !== undefined) out += m[2] !== undefined ? tk('key', m[1]) + esc(m[2]) : tk('str', m[1]);
    else if (m[3] !== undefined) out += tk('num', m[3]);
    else out += tk('lit', m[4] ?? '');
    last = (m.index ?? 0) + m[0].length;
  }
  return out + esc(line.slice(last));
}

function yamlLine(line: string): string {
  if (/^\s*#/.test(line)) return tk('comment', line);
  const m = /^(\s*(?:-\s+)?)([A-Za-z_][\w.-]*)(:)(.*)$/.exec(line);
  if (!m) return esc(line);
  const rest = m[4] ?? '';
  const value = /^\s*(#.*)$/.test(rest) ? tk('comment', rest) : /^\s+\S/.test(rest) ? esc(rest.slice(0, rest.length - rest.trimStart().length)) + tk('str', rest.trimStart()) : esc(rest);
  return esc(m[1] ?? '') + tk('key', m[2] ?? '') + esc(m[3] ?? '') + value;
}

function outputLine(line: string): string {
  const sev = /^(\s+)(HIGH|MEDIUM|LOW)(\s+)(.*)$/.exec(line);
  if (sev) return esc(sev[1] ?? '') + tk(`sev-${(sev[2] ?? '').toLowerCase()}`, sev[2] ?? '') + esc(sev[3] ?? '') + tk('bold', sev[4] ?? '');
  const id = /^(\s+)(APC-[A-Z]{2}-\d{3})(,.*)$/.exec(line);
  if (id) return esc(id[1] ?? '') + tk('id', id[2] ?? '') + tk('dim', id[3] ?? '');
  const fix = /^(\s+)(Fix:)(.*)$/.exec(line);
  if (fix) return esc(fix[1] ?? '') + tk('fix', fix[2] ?? '') + esc(fix[3] ?? '');
  if (/^(Controls|Findings|Verdict)\b/.test(line) || /^\s{2}(Findings \(|What this setup)/.test(line)) return tk('head', line);
  if (/^\S.*\.(json|md)\s{2}/.test(line)) return tk('head', line);
  if (/^\s+(identity|authorisation|approval|containment|evidence)\s/.test(line)) {
    const c = /^(\s+)(\S+)(\s+)(.*)$/.exec(line);
    if (c) return esc(c[1] ?? '') + tk('ctl', c[2] ?? '') + esc(c[3] ?? '') + (/not assessable/.test(c[4] ?? '') ? tk('dim', c[4] ?? '') : tk('bold', c[4] ?? ''));
  }
  if (/^These are indicators|^Run with --verbose|^\s+(Runs without asking)/.test(line)) return tk('dim', line);
  return esc(line);
}

export type Lang = 'bash' | 'json' | 'yaml' | 'output' | 'text';

export function highlight(lang: Lang, code: string): string {
  const line = { bash: bashLine, json: jsonLine, yaml: yamlLine, output: outputLine, text: esc }[lang];
  return code
    .replace(/\n+$/, '')
    .split('\n')
    .map((l) => line(l))
    .join('\n');
}
