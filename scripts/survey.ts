/**
 * Local survey: scan a folder of MCP config files and count how often each rule fires.
 * Usage: npm run survey -- <folder-with-json-files>
 *
 * Reads local files only. Prints counts, never file contents or values.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (name.endsWith('.json')) out.push(full);
  }
  return out;
}

const dir = process.argv[2];
if (!dir) {
  console.error('Usage: npm run survey -- <folder-with-json-files>');
  process.exit(2);
}

const counts = new Map<string, number>();
const filesWith = new Map<string, number>();
let scanned = 0;
let skipped = 0;
let withServers = 0;
let withHigh = 0;

for (const path of walk(dir)) {
  try {
    const file = parseConfig(path, readFileSync(path, 'utf8'));
    if (file.servers.length === 0) {
      skipped++;
      continue;
    }
    withServers++;
    scanned++;
    const result = scan([file]);
    const seen = new Set<string>();
    for (const f of result.findings) {
      counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) + 1);
      seen.add(f.ruleId);
    }
    for (const id of seen) filesWith.set(id, (filesWith.get(id) ?? 0) + 1);
    if (result.findings.some((f) => f.severity === 'high')) withHigh++;
  } catch {
    skipped++;
  }
}

console.log(`Files with MCP servers: ${withServers}  (skipped or unparsable: ${skipped})`);
console.log(`Files with at least one high finding: ${withHigh}`);
console.log('');
console.log('rule         findings  files');
for (const id of [...counts.keys()].sort()) {
  console.log(`${id.padEnd(12)} ${String(counts.get(id)).padStart(8)}  ${String(filesWith.get(id) ?? 0).padStart(5)}`);
}
