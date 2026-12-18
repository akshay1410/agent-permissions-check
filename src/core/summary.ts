import { identify } from './profiles';
import type { ConfigFile } from './types';

export interface ServerSummary {
  name: string;
  label: string;
  can: string[];
  /** What runs without asking, in words. Null when nothing is auto-approved. */
  unattended: string | null;
}

export interface FileSummary {
  known: ServerSummary[];
  unknown: string[];
}

/** Plain-language view of what a config lets an agent do. */
export function summarise(file: ConfigFile): FileSummary {
  const known: ServerSummary[] = [];
  const unknown: string[] = [];
  for (const server of file.servers) {
    if (server.disabled) continue;
    let unattended: string | null = null;
    if (server.trusted || server.autoApprove === '*') unattended = 'every tool';
    else if (server.autoApprove) unattended = server.autoApprove.join(', ');
    const profile = identify(server);
    if (profile) {
      known.push({ name: server.name, label: profile.label, can: profile.can, unattended });
    } else {
      unknown.push(server.name);
    }
  }
  return { known, unknown };
}
