export interface LineRange {
  /** 1-based, inclusive. */
  start: number;
  end: number;
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function skipString(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length) {
    if (text[i] === '\\') i += 2;
    else if (text[i] === '"') return i + 1;
    else i++;
  }
  return text.length;
}

/** Replace comment text with spaces (keeping newlines) so searches ignore it. */
function maskComments(text: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const end = skipString(text, i);
      out += text.slice(i, end);
      i = end;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') {
        out += ' ';
        i++;
      }
    } else if (c === '/' && text[i + 1] === '*') {
      const found = text.indexOf('*/', i + 2);
      const end = found === -1 ? text.length : found + 2;
      out += text.slice(i, end).replace(/[^\n]/g, ' ');
      i = end;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** Where a finding sits in the original text: the server entry, or the line an instruction-file finding names. */
export function locateFinding(text: string, f: { server?: string; line?: number }): LineRange | null {
  if (f.server) return locateServer(text, f.server);
  if (f.line !== undefined) return { start: f.line, end: f.line };
  return null;
}

/**
 * Find the lines of a server entry (`"name": { ... }`) in the original config text.
 * Returns null when the key cannot be found.
 */
export function locateServer(text: string, name: string): LineRange | null {
  const pattern = new RegExp(`${escapeRegExp(JSON.stringify(name))}\\s*:\\s*\\{`);
  const match = pattern.exec(maskComments(text));
  if (!match) return null;

  const start = lineAt(text, match.index);
  let depth = 0;
  let i = match.index + match[0].length - 1;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      i = skipString(text, i);
      continue;
    }
    if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 2;
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return { start, end: lineAt(text, i) };
    }
    i++;
  }
  return { start, end: lineAt(text, text.length) };
}
