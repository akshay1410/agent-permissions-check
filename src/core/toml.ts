/**
 * A small TOML reader for client config files such as Codex `config.toml`.
 * It covers what those files use: tables, arrays of tables, dotted keys, strings
 * (basic, literal and multi-line), numbers, booleans, arrays and inline tables.
 * Dates and times are kept as strings. It throws an Error with a line number on input it cannot read.
 */

type Rec = Record<string, unknown>;

const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

class Reader {
  i = 0;
  constructor(readonly s: string) {}

  line(): number {
    let n = 1;
    for (let k = 0; k < this.i && k < this.s.length; k++) if (this.s[k] === '\n') n++;
    return n;
  }
  fail(msg: string): never {
    throw new Error(`TOML line ${this.line()}: ${msg}`);
  }
  peek(): string {
    return this.s[this.i] ?? '';
  }
  eof(): boolean {
    return this.i >= this.s.length;
  }
  /** Skip spaces and tabs only. */
  blanks(): void {
    while (this.peek() === ' ' || this.peek() === '\t') this.i++;
  }
  /** Skip spaces, newlines and comments. */
  space(): void {
    for (;;) {
      const c = this.peek();
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') this.i++;
      else if (c === '#') while (!this.eof() && this.peek() !== '\n') this.i++;
      else return;
    }
  }
}

function basicString(r: Reader, multi: boolean): string {
  let out = '';
  for (;;) {
    if (r.eof()) r.fail('a string is not closed.');
    const c = r.peek();
    if (multi ? r.s.startsWith('"""', r.i) : c === '"') {
      r.i += multi ? 3 : 1;
      return out;
    }
    if (!multi && c === '\n') r.fail('a string is not closed.');
    if (c === '\\') {
      const n = r.s[r.i + 1] ?? '';
      r.i += 2;
      if (n === 'n') out += '\n';
      else if (n === 't') out += '\t';
      else if (n === 'r') out += '\r';
      else if (n === '"' || n === '\\') out += n;
      else if (n === 'b') out += '\b';
      else if (n === 'f') out += '\f';
      else if (n === 'u' || n === 'U') {
        const len = n === 'u' ? 4 : 8;
        const hex = r.s.slice(r.i, r.i + len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) r.fail('a unicode escape is not valid.');
        out += String.fromCodePoint(parseInt(hex, 16));
        r.i += len;
      } else if (multi && (n === '\n' || n === ' ' || n === '\t' || n === '\r')) {
        // A trailing backslash joins lines and drops the whitespace after it.
        while (/\s/.test(r.peek())) r.i++;
      } else r.fail(`the escape \\${n} is not valid.`);
      continue;
    }
    out += c;
    r.i++;
  }
}

function literalString(r: Reader, multi: boolean): string {
  const end = multi ? "'''" : "'";
  const at = r.s.indexOf(end, r.i);
  if (at === -1 || (!multi && r.s.slice(r.i, at).includes('\n'))) r.fail('a string is not closed.');
  const out = r.s.slice(r.i, at);
  r.i = at + end.length;
  return out;
}

function readString(r: Reader): string {
  const q = r.peek();
  const multi = r.s.startsWith(q.repeat(3), r.i);
  r.i += multi ? 3 : 1;
  if (multi && r.peek() === '\r') r.i++;
  if (multi && r.peek() === '\n') r.i++;
  return q === '"' ? basicString(r, multi) : literalString(r, multi);
}

function readKeyPart(r: Reader): string {
  r.blanks();
  const c = r.peek();
  if (c === '"' || c === "'") {
    r.i++;
    return c === '"' ? basicString(r, false) : literalString(r, false);
  }
  const m = /^[A-Za-z0-9_-]+/.exec(r.s.slice(r.i, r.i + 200));
  if (!m) r.fail('a key is expected here.');
  r.i += m[0].length;
  return m[0];
}

function readKeyPath(r: Reader): string[] {
  const parts = [readKeyPart(r)];
  for (;;) {
    r.blanks();
    if (r.peek() !== '.') return parts;
    r.i++;
    parts.push(readKeyPart(r));
  }
}

function readValue(r: Reader): unknown {
  r.blanks();
  const c = r.peek();
  if (c === '"' || c === "'") return readString(r);
  if (c === '[') {
    r.i++;
    const list: unknown[] = [];
    for (;;) {
      r.space();
      if (r.peek() === ']') {
        r.i++;
        return list;
      }
      list.push(readValue(r));
      r.space();
      if (r.peek() === ',') r.i++;
      else if (r.peek() !== ']') r.fail('"," or "]" is expected in an array.');
    }
  }
  if (c === '{') {
    r.i++;
    const table: Rec = {};
    for (;;) {
      r.blanks();
      if (r.peek() === '}') {
        r.i++;
        return table;
      }
      const path = readKeyPath(r);
      r.blanks();
      if (r.peek() !== '=') r.fail('"=" is expected after a key.');
      r.i++;
      assign(r, table, path, readValue(r));
      r.blanks();
      if (r.peek() === ',') r.i++;
      else if (r.peek() !== '}') r.fail('"," or "}" is expected in an inline table.');
    }
  }
  const m = /^[^\s,\]}#]+/.exec(r.s.slice(r.i, r.i + 200));
  if (!m) r.fail('a value is expected here.');
  const raw = m[0];
  r.i += raw.length;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  if (/^[+-]?(\d[\d_]*)$/.test(raw)) return parseInt(raw.replace(/_/g, ''), 10);
  if (/^0x[0-9a-f_]+$/i.test(raw)) return parseInt(raw.replace(/_/g, ''), 16);
  if (/^[+-]?(\d[\d_]*)(\.\d[\d_]*)?([eE][+-]?\d+)?$/.test(raw)) return parseFloat(raw.replace(/_/g, ''));
  if (raw === 'inf' || raw === '+inf') return Infinity;
  if (raw === '-inf') return -Infinity;
  if (raw === 'nan' || raw === '+nan' || raw === '-nan') return NaN;
  // Dates and times.
  if (/^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}/.test(raw)) return raw;
  return r.fail(`"${raw.slice(0, 20)}" is not a value TOML accepts.`);
}

function descend(r: Reader, root: Rec, path: string[]): Rec {
  let cur = root;
  for (const key of path) {
    const next = cur[key];
    if (next === undefined) {
      const made: Rec = {};
      cur[key] = made;
      cur = made;
    } else if (Array.isArray(next)) {
      const last = next[next.length - 1];
      if (!isRec(last)) r.fail(`"${key}" is not a table.`);
      cur = last;
    } else if (isRec(next)) cur = next;
    else r.fail(`"${key}" is already set to a value.`);
  }
  return cur;
}

function assign(r: Reader, table: Rec, path: string[], value: unknown): void {
  const parent = descend(r, table, path.slice(0, -1));
  const key = path[path.length - 1] as string;
  if (key in parent) r.fail(`"${key}" is set twice.`);
  parent[key] = value;
}

export function parseToml(text: string): Rec {
  const r = new Reader(text.replace(/^\uFEFF/, ''));
  const root: Rec = {};
  let current: Rec = root;
  for (;;) {
    r.space();
    if (r.eof()) return root;
    if (r.peek() === '[') {
      const array = r.s.startsWith('[[', r.i);
      r.i += array ? 2 : 1;
      const path = readKeyPath(r);
      r.blanks();
      if (!r.s.startsWith(array ? ']]' : ']', r.i)) r.fail('a table header is not closed.');
      r.i += array ? 2 : 1;
      if (array) {
        const parent = descend(r, root, path.slice(0, -1));
        const key = path[path.length - 1] as string;
        const list: unknown = parent[key] ?? (parent[key] = []);
        if (!Array.isArray(list)) r.fail(`"${key}" is not an array of tables.`);
        const entry: Rec = {};
        (list as unknown[]).push(entry);
        current = entry;
      } else {
        current = descend(r, root, path);
      }
    } else {
      const path = readKeyPath(r);
      r.blanks();
      if (r.peek() !== '=') r.fail('"=" is expected after a key.');
      r.i++;
      assign(r, current, path, readValue(r));
    }
    r.blanks();
    if (r.peek() === '#') while (!r.eof() && r.peek() !== '\n') r.i++;
    if (!r.eof() && r.peek() !== '\n' && r.peek() !== '\r') r.fail('unexpected text after a value.');
  }
}
