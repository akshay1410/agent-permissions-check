import { parseJsonc } from './jsonc';
import { looksLikeSecret } from './secrets';

const MARK = '<redacted>';

export interface Redacted {
  /** The config as JSON with secret values replaced. Comments are not kept. */
  text: string;
  /** How many values were replaced. */
  count: number;
}

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * Replace credentials in an MCP config with a marker so the rest can be shared in an
 * issue or chat. Uses the same rules as the check, so what is flagged is what is removed.
 */
export function redactConfig(text: string): Redacted {
  let count = 0;
  const mark = (): string => {
    count++;
    return MARK;
  };

  const redactString = (value: string, key: string): string => {
    if (looksLikeSecret(key, value)) {
      const scheme = /^(bearer|basic|token)\s+/i.exec(value.trim());
      return scheme ? `${scheme[0]}${mark()}` : mark();
    }
    let out = value;
    // user:password@host
    out = out.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@\s:]*:[^/@\s]+@/i, (_m, p: string) => `${p}${mark()}@`);
    // secret-looking query parameters
    const q = out.indexOf('?');
    if (q > -1) {
      const head = out.slice(0, q + 1);
      const rest = out
        .slice(q + 1)
        .split('&')
        .map((pair) => {
          const [k = '', ...v] = pair.split('=');
          return v.length > 0 && looksLikeSecret(safeDecode(k), safeDecode(v.join('='))) ? `${k}=${mark()}` : pair;
        })
        .join('&');
      out = head + rest;
    }
    return out;
  };

  const redactArgs = (args: unknown[]): unknown[] => {
    const strings = args.map((a) => (typeof a === 'string' ? a : null));
    return args.map((arg, i) => {
      const a = strings[i];
      if (a === null || a === undefined) return arg;
      let m = /^--?([\w-]+)=(.*)$/.exec(a);
      if (m && looksLikeSecret(m[1] as string, m[2] as string)) return `--${m[1]}=${mark()}`;
      const prev = strings[i - 1];
      const flag = prev ? /^--?([\w-]+)$/.exec(prev) : null;
      if (flag && !a.startsWith('-') && looksLikeSecret(flag[1] as string, a)) return mark();
      m = /^([A-Za-z_]\w*)=(.+)$/.exec(a);
      if (m && looksLikeSecret(m[1] as string, m[2] as string)) return `${m[1]}=${mark()}`;
      m = /^([\w-]+):\s*(.+)$/.exec(a);
      if (m && !(m[2] as string).startsWith('//') && looksLikeSecret(m[1] as string, m[2] as string)) {
        return `${m[1]}: ${mark()}`;
      }
      return redactString(a, '');
    });
  };

  const walk = (node: unknown, key: string): unknown => {
    if (typeof node === 'string') return redactString(node, key);
    if (Array.isArray(node)) return key === 'args' ? redactArgs(node) : node.map((n) => walk(n, key));
    if (isRec(node)) return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, walk(v, k)]));
    return node;
  };

  const root = parseJsonc(text);
  const redacted = walk(root, '');
  return { text: JSON.stringify(redacted, null, 2), count };
}
