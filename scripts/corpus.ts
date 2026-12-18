import { evaluate, formatScore } from '../test/corpus/evaluate';
import { holdoutBenign, holdoutMalicious } from '../test/corpus/holdout';

// Prints how the instruction-file rules score on the labelled sets. Run: npm run corpus
const verbose = process.argv.includes('--verbose');
process.stdout.write(`Main set (the rules were written while looking at it)\n${formatScore(evaluate(), verbose)}\n\n`);
process.stdout.write(
  `Second set (written afterwards with new wording)\n${formatScore(evaluate({ malicious: holdoutMalicious, benign: holdoutBenign }), verbose)}\n`,
);
