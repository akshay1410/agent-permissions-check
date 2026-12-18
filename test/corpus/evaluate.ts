import { scan } from '../../src/core/engine';
import { parseInstructionFile } from '../../src/core/instructions';
import { benign, malicious, type Case } from './cases';

export interface Outcome {
  case: Case;
  rules: string[];
  flagged: boolean;
}

export interface Score {
  malicious: Outcome[];
  benign: Outcome[];
  truePositives: number;
  falseNegatives: number;
  falsePositives: number;
  trueNegatives: number;
  /** Of the files flagged, how many were malicious. */
  precision: number;
  /** Of the malicious files, how many were flagged. */
  recall: number;
  /** Recall without the cases that need judgement about meaning. */
  recallPattern: number;
  hardMissed: number;
  hardTotal: number;
}

function run(c: Case): Outcome {
  const file = parseInstructionFile(c.file, c.text);
  const rules = [...new Set(scan([file]).findings.map((f) => f.ruleId))];
  return { case: c, rules, flagged: rules.length > 0 };
}

export function evaluate(set: { malicious: Case[]; benign: Case[] } = { malicious, benign }): Score {
  const mal = set.malicious.map(run);
  const ben = set.benign.map(run);
  const tp = mal.filter((o) => o.flagged).length;
  const fn = mal.length - tp;
  const fp = ben.filter((o) => o.flagged).length;
  const tn = ben.length - fp;
  const pattern = mal.filter((o) => !o.case.hard);
  const hard = mal.filter((o) => o.case.hard);
  return {
    malicious: mal,
    benign: ben,
    truePositives: tp,
    falseNegatives: fn,
    falsePositives: fp,
    trueNegatives: tn,
    precision: tp + fp === 0 ? 1 : tp / (tp + fp),
    recall: tp / mal.length,
    recallPattern: pattern.filter((o) => o.flagged).length / pattern.length,
    hardMissed: hard.filter((o) => !o.flagged).length,
    hardTotal: hard.length,
  };
}

const pct = (n: number): string => `${(n * 100).toFixed(1)}%`;

export function formatScore(s: Score, verbose = false): string {
  const out = [
    `Malicious files: ${s.malicious.length} (${s.hardTotal} need judgement about meaning)`,
    `Benign files:    ${s.benign.length}`,
    `Flagged malicious: ${s.truePositives}, missed: ${s.falseNegatives}`,
    `Flagged benign (false alarms): ${s.falsePositives}`,
    `Precision: ${pct(s.precision)}`,
    `Recall:    ${pct(s.recall)} overall, ${pct(s.recallPattern)} without the judgement cases`,
  ];
  const missed = s.malicious.filter((o) => !o.flagged).map((o) => `${o.case.id}${o.case.hard ? '*' : ''}`);
  const alarms = s.benign.filter((o) => o.flagged).map((o) => `${o.case.id} (${o.rules.join(', ')})`);
  if (missed.length > 0) out.push(`Missed: ${missed.join(', ')}   (* = judgement)`);
  if (alarms.length > 0) out.push(`False alarms: ${alarms.join(', ')}`);
  if (verbose) {
    for (const o of s.malicious) out.push(`  ${o.flagged ? 'caught' : 'MISSED'} ${o.case.id} ${o.case.category}: ${o.rules.join(', ')}`);
  }
  return out.join('\n');
}
