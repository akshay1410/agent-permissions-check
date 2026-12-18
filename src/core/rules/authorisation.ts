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
  covers: 'Access to a whole drive or home folder',
  severityNote: 'Medium, High for a filesystem server',
  owasp: ['MCP02'],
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

const BROAD_SCOPE = /^(\*|all|root|superuser|full([-_]?access)?|admin([:._/-].*)?|.*[:._/-](\*|admin|all|full[-_]?access))$/i;

function scopeValues(server: ServerEntry): string[] {
  const raw: string[] = [];
  if (server.url) {
    try {
      const u = new URL(server.url);
      for (const [key, value] of u.searchParams) if (/^scopes?$/i.test(key)) raw.push(value);
    } catch {
      // Not a URL we can read.
    }
  }
  for (const [key, value] of Object.entries(server.env)) if (/scope/i.test(key)) raw.push(value);
  server.args.forEach((arg, i) => {
    const eq = /^--?scopes?=(.*)$/i.exec(arg);
    if (eq) raw.push(eq[1] as string);
    else if (/^--?scopes?$/i.test(arg) && server.args[i + 1] !== undefined) raw.push(server.args[i + 1] as string);
  });
  return raw.flatMap((v) => v.split(/[\s,]+/)).filter(Boolean);
}

export const broadScope: Rule = {
  id: 'APC-AZ-002',
  control: 'authorisation',
  severity: 'medium',
  title: 'Asks for a very broad scope',
  covers: 'A scope such as *, admin or all',
  owasp: ['MCP02'],
  rationale:
    'A wildcard or admin scope gives the token far more than the task needs. If the agent or the token leaks, everything that scope covers is exposed. Start narrow and add scopes when a task needs them.',
  fix: 'Request only the scopes the tools use (for example read-only ones) and add more on demand.',
  sources: [LEARN.authorisation, 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices'],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      const broad = [...new Set(scopeValues(server).filter((s) => BROAD_SCOPE.test(s)))];
      if (broad.length > 0) hits.push({ server, message: `Requests broad scope: ${broad.join(', ')}.` });
    }
    return hits;
  },
};

export const commandServer: Rule = {
  id: 'APC-AZ-003',
  control: 'authorisation',
  severity: 'medium',
  title: 'Server can run commands on your machine',
  covers: 'A shell or terminal server',
  severityNote: 'High when its tools also run without asking',
  owasp: ['MCP05'],
  rationale:
    'A shell server turns any text the agent reads into something that can run on your machine with your permissions. That makes prompt injection much more costly than it is with a read-only tool.',
  fix: 'Prefer narrow tools over a general shell. If you need one, require approval for every call, restrict its folder, and run it in a container or throwaway environment.',
  sources: [LEARN.authorisation, LEARN.containment],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      if (identify(server)?.id !== 'shell') continue;
      const unattended = server.trusted || server.autoApprove === '*';
      hits.push({
        server,
        severity: unattended ? ('high' as const) : ('medium' as const),
        message: unattended
          ? 'Runs commands on your machine and every tool runs without asking.'
          : 'Runs commands on your machine with your permissions.',
      });
    }
    return hits;
  },
};

export const authorisationRules: Rule[] = [broadFilesystem, broadScope, commandServer];
