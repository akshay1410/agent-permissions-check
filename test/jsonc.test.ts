import { describe, expect, it } from 'vitest';
import { parseJsonc, stripJsonc } from '../src/core/jsonc';

describe('jsonc', () => {
  it('removes line and block comments', () => {
    const text = `{
      // a comment
      "a": 1, /* inline */ "b": 2
    }`;
    expect(parseJsonc(text)).toEqual({ a: 1, b: 2 });
  });

  it('removes trailing commas', () => {
    expect(parseJsonc('{"a": [1, 2,], "b": {"c": 3,},}')).toEqual({ a: [1, 2], b: { c: 3 } });
  });

  it('leaves comment-like text and commas inside strings alone', () => {
    const text = '{"url": "https://example.com/a,]", "note": "/* not a comment */ // nor this"}';
    expect(parseJsonc(text)).toEqual({
      url: 'https://example.com/a,]',
      note: '/* not a comment */ // nor this',
    });
  });

  it('handles escaped quotes in strings', () => {
    expect(parseJsonc('{"a": "say \\"hi\\" // still string"}')).toEqual({
      a: 'say "hi" // still string',
    });
  });

  it('strips a byte order mark', () => {
    expect(stripJsonc('\uFEFF{"a":1}')).toBe('{"a":1}');
  });
});
