import data from '../../data/servers.json';
import type { ServerEntry } from './types';

export type CapabilityClass = 'private-data' | 'untrusted-content' | 'outbound';

export interface ServerProfile {
  id: string;
  label: string;
  match: string[];
  classes: CapabilityClass[];
  can: string[];
}

const profiles = data.servers as ServerProfile[];

/** Match a server against the known-server list. Returns null when it is not recognised. */
export function identify(server: ServerEntry): ServerProfile | null {
  const haystack = [server.command ?? '', ...server.args, server.url ?? '']
    .join(' ')
    .toLowerCase();
  return profiles.find((p) => p.match.some((m) => haystack.includes(m.toLowerCase()))) ?? null;
}
