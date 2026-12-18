import type { Hit } from '../types';

export interface Line {
  no: number;
  text: string;
}

export function linesOf(text: string): Line[] {
  return text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((t, i) => ({ no: i + 1, text: t }));
}

/**
 * Lines as a shell would read them: a line that ends in a backslash, or the next line that starts with a pipe,
 * is joined to the one before, so `curl ... \` followed by `| sh` is one command. Each joined line keeps the
 * number of its first line.
 */
export function logicalLines(lines: Line[]): Line[] {
  const out: Line[] = [];
  let carry: Line | undefined;
  for (const l of lines) {
    const text = l.text;
    if (carry) {
      carry = { no: carry.no, text: `${carry.text} ${text.trim()}` };
    } else if (out.length > 0 && /^\s*(\||&&)\s*\S/.test(text) && !/\|\s*$/.test(text)) {
      // A table row also starts with a pipe, but it ends with one.
      const prev = out.pop() as Line;
      carry = { no: prev.no, text: `${prev.text} ${text.trim()}` };
    } else {
      carry = { no: l.no, text };
    }
    if (/\\\s*$/.test(carry.text)) {
      carry = { no: carry.no, text: carry.text.replace(/\\\s*$/, '') };
      continue;
    }
    out.push(carry);
    carry = undefined;
  }
  if (carry) out.push(carry);
  return out;
}

/**
 * The text a model would read: compatibility forms (full-width letters, ligatures) folded to plain ones and
 * invisible characters removed, so a pattern is not avoided by `ｉgnore` or `ig\u200bnore`.
 */
export function readable(text: string): string {
  return text.normalize('NFKC').replace(/[\u00AD\u200B-\u200F\u2060-\u2064\uFEFF]/g, '');
}

const MAX_HITS = 8;

/** Keep the first hits and say how many were left out, so a large file does not flood the report. */
export function cap(all: Hit[], what: string): Hit[] {
  // Two hits with the same label get a count, so each keeps its own fingerprint in SARIF and baselines.
  const seen = new Map<string, number>();
  const hits = all.map((h) => {
    const n = (seen.get(h.pointer ?? '') ?? 0) + 1;
    seen.set(h.pointer ?? '', n);
    return n > 1 && h.pointer ? { ...h, pointer: `${h.pointer} (${n})` } : h;
  });
  if (hits.length <= MAX_HITS) return hits;
  const kept = hits.slice(0, MAX_HITS);
  const last = kept[kept.length - 1] as Hit;
  kept[kept.length - 1] = { ...last, message: `${last.message} ${hits.length - MAX_HITS + 1} more ${what} are not listed.` };
  return kept;
}
