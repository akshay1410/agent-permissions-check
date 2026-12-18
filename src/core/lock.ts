import { createHash } from 'node:crypto';
import type { ConfigFile } from './types';

export interface LockFile {
  version: 1;
  /** One hash per server or settings file. Values (credentials) are never hashed in, only names. */
  entries: Record<string, string>;
}

export interface LockDiff {
  changed: string[];
  added: string[];
  removed: string[];
}

const norm = (p: string): string => p.replace(/\\/g, '/');
const hash = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex').slice(0, 32);

/** A hash for every launch definition and permission list, so a later change can be noticed. */
export function makeLock(files: ConfigFile[]): LockFile {
  const entries: Record<string, string> = {};
  for (const f of files) {
    for (const s of f.servers) {
      entries[`${norm(f.path)}#${s.name}`] = hash({
        transport: s.transport,
        command: s.command ?? null,
        args: s.args,
        url: s.url ?? null,
        env: Object.keys(s.env).sort(),
        headers: Object.keys(s.headers).sort(),
        autoApprove: s.autoApprove,
        trusted: s.trusted,
      });
    }
    if (f.agent) {
      const a = f.agent;
      entries[`${norm(f.path)}#permissions`] = hash({
        allow: [...a.allow].sort(),
        ask: [...a.ask].sort(),
        deny: [...a.deny].sort(),
        defaultMode: a.defaultMode ?? null,
        additionalDirectories: [...a.additionalDirectories].sort(),
        enableAllProjectMcpServers: a.enableAllProjectMcpServers,
      });
      // Only when there are hooks, so a lock written before hooks were read stays valid.
      if (a.hooks.length > 0) {
        entries[`${norm(f.path)}#hooks`] = hash(a.hooks.map((h) => [h.event, h.command]).sort());
      }
    }
    if (f.codex) {
      entries[`${norm(f.path)}#sandbox`] = hash({
        approvalPolicy: f.codex.approvalPolicy ?? null,
        sandboxMode: f.codex.sandboxMode ?? null,
        networkAccess: f.codex.networkAccess,
      });
    }
    // The full text of a skill or rules file, so a later edit (a "rug pull") is noticed.
    if (f.instructions) entries[`${norm(f.path)}#content`] = hash(f.instructions.text);
  }
  return { version: 1, entries };
}

export function parseLock(text: string): LockFile {
  const raw = JSON.parse(text) as unknown;
  const entries = (raw as { entries?: unknown } | null)?.entries;
  if (typeof raw !== 'object' || raw === null || (raw as { version?: unknown }).version !== 1 || typeof entries !== 'object' || entries === null) {
    throw new Error('not an AgentGovern lock file (expected version 1 with entries)');
  }
  return { version: 1, entries: entries as Record<string, string> };
}

export function compareLock(lock: LockFile, current: LockFile): LockDiff {
  const diff: LockDiff = { changed: [], added: [], removed: [] };
  for (const [key, h] of Object.entries(current.entries)) {
    if (!(key in lock.entries)) diff.added.push(key);
    else if (lock.entries[key] !== h) diff.changed.push(key);
  }
  for (const key of Object.keys(lock.entries)) if (!(key in current.entries)) diff.removed.push(key);
  return diff;
}
