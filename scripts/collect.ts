/**
 * Collect public MCP config files for the survey.
 * Usage: GITHUB_TOKEN=... npm run collect -- <out-folder> [max-files]
 *
 * Uses the GitHub code search API (needs a token with no scopes) to find files
 * named .mcp.json, then downloads each one from raw.githubusercontent.com.
 * Saved files are named by repository and path hash, so the survey can count
 * distinct repositories. Credentials in public files are never printed here;
 * the survey only counts rule hits.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [, , out, maxArg] = process.argv;
const token = process.env.GITHUB_TOKEN;
if (!out || !token) {
  console.error('Usage: GITHUB_TOKEN=... npm run collect -- <out-folder> [max-files]');
  process.exit(2);
}
const max = Math.min(Number(maxArg ?? 200) || 200, 1000);
mkdirSync(out, { recursive: true });

const headers = { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'User-Agent': 'agentgovern-survey' };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Hit {
  repository: { full_name: string; fork: boolean };
  path: string;
}

let saved = 0;
const seenRepos = new Set<string>();
for (let page = 1; saved < max && page <= 10; page++) {
  const url = `https://api.github.com/search/code?q=${encodeURIComponent('filename:.mcp.json mcpServers')}&per_page=100&page=${page}`;
  const res = await fetch(url, { headers });
  if (!res.ok) {
    console.error(`search failed: ${res.status} ${res.statusText}`);
    break;
  }
  const body = (await res.json()) as { items: Hit[] };
  if (body.items.length === 0) break;
  for (const hit of body.items) {
    if (saved >= max) break;
    if (hit.repository.fork || seenRepos.has(hit.repository.full_name)) continue;
    seenRepos.add(hit.repository.full_name);
    const raw = `https://raw.githubusercontent.com/${hit.repository.full_name}/HEAD/${hit.path}`;
    const file = await fetch(raw, { headers: { 'User-Agent': 'agentgovern-survey' } });
    if (!file.ok) continue;
    const name = createHash('sha256').update(`${hit.repository.full_name}/${hit.path}`).digest('hex').slice(0, 16);
    writeFileSync(join(out, `${name}.json`), await file.text());
    saved++;
    await sleep(250);
  }
  await sleep(6500);
}
console.log(`Saved ${saved} files from ${seenRepos.size} repositories into ${out}. Now run: npm run survey -- ${out}`);
