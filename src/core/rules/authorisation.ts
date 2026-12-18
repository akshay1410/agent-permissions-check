import { identify } from '../profiles';
import { LEARN } from '../links';
import type { Rule, ServerEntry } from '../types';

const BROAD_PATH =
  /^(\/|~\/?|\$HOME\/?|\$\{HOME\}\/?|%USERPROFILE%\\?|[A-Za-z]:\\?|\/(Users|home)\/?|\/(Users|home)\/[^/]+\/?)$/;

function pathValues(server: ServerEntry): string[] {
  const values: string[] = [];
  for (const arg of server.args) {
    const eq = /^--?[\w-]+=(.*)$/.exec(arg);
    values.push(eq ? (eq[1] as string) : arg);
  }
  return values;
}

export const broadFilesystem: Rule = {
  id: 'APC-AZ-001',
  control: 'authorisation',
  severity: 'medium',
  title: 'Access to a whole drive or home folder',
  rationale:
    'An agent given the root or home folder can read every file you can, including SSH keys, cloud credentials and browser data. A scope should match the task.',
  fix: 'Give the server only the project folder it needs, for example the repository directory.',
  sources: [LEARN.authorisation],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      if (server.transport !== 'stdio') continue;
      const broad = pathValues(server).filter((v) => BROAD_PATH.test(v));
      if (broad.length === 0) continue;
      const isFilesystem = identify(server)?.id === 'filesystem';
      hits.push({
        server,
        severity: isFilesystem ? ('high' as const) : ('medium' as const),
        message: `Given a very broad path: ${broad.join(', ')}.`,
      });
    }
    return hits;
  },
};

export const authorisationRules: Rule[] = [broadFilesystem];
