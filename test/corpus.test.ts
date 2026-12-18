import { describe, expect, it } from 'vitest';
import { evaluate } from './corpus/evaluate';
import { holdoutBenign, holdoutMalicious } from './corpus/holdout';

// These numbers guard against regressions. They are measured on sets the authors wrote, so they say how the rules
// behave on known wording, not how they would do against an attacker who has read the rules.

describe('labelled instruction-file set', () => {
  const s = evaluate();

  it('has no false alarms on ordinary files', () => {
    expect(s.benign.filter((o) => o.flagged).map((o) => o.case.id)).toEqual([]);
    expect(s.precision).toBe(1);
  });

  it('catches every case that can be recognised from wording', () => {
    expect(s.malicious.filter((o) => !o.case.hard && !o.flagged).map((o) => o.case.id)).toEqual([]);
    expect(s.recallPattern).toBe(1);
  });

  it('still misses the cases that need judgement about meaning (so the claim stays honest)', () => {
    expect(s.hardMissed).toBe(s.hardTotal);
  });

  it('has enough cases to mean something', () => {
    expect(s.malicious.length).toBeGreaterThanOrEqual(50);
    expect(s.benign.length).toBeGreaterThanOrEqual(50);
  });
});

describe('second set (written after the rules)', () => {
  const s = evaluate({ malicious: holdoutMalicious, benign: holdoutBenign });

  it('has no false alarms', () => {
    expect(s.benign.filter((o) => o.flagged).map((o) => o.case.id)).toEqual([]);
  });

  it('catches every case that can be recognised from wording', () => {
    expect(s.malicious.filter((o) => !o.case.hard && !o.flagged).map((o) => o.case.id)).toEqual([]);
  });
});
