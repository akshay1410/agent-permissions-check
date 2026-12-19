/**
 * Local survey: scan a folder of MCP config files and count how often each rule fires.
 * Usage: npm run survey -- <folder-with-json-files> [--json]
 *
 * Reads local files only. Prints counts, never file contents or values.
 * To fill the folder from public repositories, see scripts/collect.ts.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { formatSurvey, surveyTexts } from './survey-lib';

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) yield* walk(full);
    else if (name.endsWith('.json')) yield full;
  }
}

const args = process.argv.slice(2);
const json = args.includes('--json');
const dir = args.find((a) => !a.startsWith('--'));
if (!dir) {
  console.error('Usage: npm run survey -- <folder-with-json-files> [--json]');
  process.exit(2);
}

function* texts() {
  for (const path of walk(dir as string)) yield { path, text: readFileSync(path, 'utf8') };
}
const stats = surveyTexts(texts());
console.log(json ? JSON.stringify(stats, null, 2) : formatSurvey(stats));
