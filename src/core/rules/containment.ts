import { identify, type CapabilityClass } from '../profiles';
import { isSecretKey } from '../secrets';
import { LEARN } from '../links';
import type { Hit, Rule, ServerEntry } from '../types';

function baseName(command: string): string {
  const parts = command.replace(/\\/g, '/').split('/');
  return (parts[parts.length - 1] ?? '').replace(/\.(cmd|exe|bat)$/i, '').toLowerCase();
}

// ---------------------------------------------------------------- unpinned packages

export interface PackageSpec {
  runner: string;
  spec: string;
  kind: 'npm' | 'python' | 'image';
}

const DOCKER_VALUE_FLAGS = new Set([
  '-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '--network', '--net',
  '-w', '--workdir', '-u', '--user', '--entrypoint', '--mount', '--env-file', '--label',
  '-l', '--add-host', '--platform', '-m', '--memory', '--cpus', '--cap-add', '--cap-drop',
  '--security-opt', '--pid', '--hostname', '-h', '--restart',
]);

function firstPositional(args: string[], valueFlags: Set<string>): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a.startsWith('-')) {
      if (valueFlags.has(a)) i++;
      continue;
    }
    return a;
  }
  return undefined;
}

function flagValue(args: string[], names: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    for (const n of names) {
      if (a === n) return args[i + 1];
      if (a.startsWith(`${n}=`)) return a.slice(n.length + 1);
    }
  }
  return undefined;
}

export function packageSpec(server: ServerEntry): PackageSpec | undefined {
  if (!server.command) return undefined;
  const cmd = baseName(server.command);
  const args = server.args;
  const npmFlags = new Set(['-p', '--package', '-c', '--call', '--registry']);

  if (cmd === 'npx' || cmd === 'bunx') {
    const spec = flagValue(args, ['-p', '--package']) ?? firstPositional(args, npmFlags);
    return spec ? { runner: cmd, spec, kind: 'npm' } : undefined;
  }
  if ((cmd === 'pnpm' || cmd === 'yarn') && args[0] === 'dlx') {
    const spec = firstPositional(args.slice(1), npmFlags);
    return spec ? { runner: `${cmd} dlx`, spec, kind: 'npm' } : undefined;
  }
  if (cmd === 'npm' && args[0] === 'exec') {
    const spec = flagValue(args, ['-p', '--package']) ?? firstPositional(args.slice(1), npmFlags);
    return spec ? { runner: 'npm exec', spec, kind: 'npm' } : undefined;
  }
  if (cmd === 'bun' && args[0] === 'x') {
    const spec = firstPositional(args.slice(1), npmFlags);
    return spec ? { runner: 'bun x', spec, kind: 'npm' } : undefined;
  }
  if (cmd === 'uvx') {
    const spec = flagValue(args, ['--from']) ?? firstPositional(args, new Set(['--with', '--python', '-p', '--index-url']));
    return spec ? { runner: 'uvx', spec, kind: 'python' } : undefined;
  }
  if (cmd === 'pipx' && args[0] === 'run') {
    const spec = flagValue(args, ['--spec']) ?? firstPositional(args.slice(1), new Set(['--spec', '--python']));
    return spec ? { runner: 'pipx run', spec, kind: 'python' } : undefined;
  }
  if (cmd === 'docker' || cmd === 'podman') {
    const runIndex = args.indexOf('run');
    if (runIndex === -1) return undefined;
    const spec = firstPositional(args.slice(runIndex + 1), DOCKER_VALUE_FLAGS);
    return spec ? { runner: cmd, spec, kind: 'image' } : undefined;
  }
  return undefined;
}

/** Returns a reason string when the spec is not pinned, otherwise null. */
function unpinnedReason({ spec, kind }: PackageSpec): string | null {
  if (/^(\.|\/|~|file:)/.test(spec)) return null; // local path
  if (kind === 'image') {
    if (spec.includes('@sha256:')) return null;
    const last = spec.split('/').pop() as string;
    const tag = last.includes(':') ? last.split(':')[1] : undefined;
    if (!tag) return 'no tag given, so "latest" is used';
    if (tag === 'latest') return 'the "latest" tag is used';
    return null;
  }
  if (spec.includes('://') || /^(github|gitlab|git\+)/.test(spec)) {
    return /#[0-9a-f]{7,40}$/i.test(spec) ? null : 'the git source is not fixed to a commit';
  }
  if (kind === 'python') {
    if (/==\d/.test(spec) || /@\d+\.\d+\.\d+/.test(spec)) return null;
    return 'no exact version given';
  }
  // npm: strip the scope's leading "@" before looking for a version
  const at = spec.indexOf('@', 1);
  if (at === -1) return 'no version given, so the latest release is used';
  const version = spec.slice(at + 1);
  if (/^\d+\.\d+\.\d+([-+].*)?$/.test(version)) return null;
  return `"${version}" is not an exact version`;
}

export const unpinnedPackage: Rule = {
  id: 'APC-CT-001',
  control: 'containment',
  severity: 'medium',
  title: 'Server code is not pinned to a version',
  rationale:
    'A launcher that fetches the latest release runs new code every time it starts. A compromised or changed release reaches your machine with the access you gave the server.',
  fix: 'Pin an exact version (for example package@1.2.3, a specific image tag or digest) and update it on purpose.',
  sources: [LEARN.containment],
  covers: 'Server code not pinned to a version',
  owasp: ['MCP04'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const spec = packageSpec(server);
      if (!spec) continue;
      const reason = unpinnedReason(spec);
      if (reason) {
        const shown = spec.spec.replace(/:\/\/[^/@\s]+@/, '://[redacted]@');
        hits.push({ server, message: `${spec.runner} starts "${shown}": ${reason}.` });
      }
    }
    return hits;
  },
};

// ---------------------------------------------------------------- plaintext http

const LOCAL_HOSTS = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|.*\.localhost)$/i;

export const plaintextHttp: Rule = {
  id: 'APC-CT-002',
  control: 'containment',
  severity: 'medium',
  title: 'Remote server reached over plain http',
  rationale:
    'Traffic over http can be read or changed on the way. Tool arguments, results and any token in a header are exposed.',
  fix: 'Use an https URL. Plain http is acceptable only for a server on your own machine.',
  sources: [LEARN.containment],
  covers: 'A remote server over plain http',
  severityNote: 'Medium, High with a token',
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      if (!server.url) continue;
      let u: URL;
      try {
        u = new URL(server.url);
      } catch {
        continue;
      }
      if (u.protocol !== 'http:' || LOCAL_HOSTS.test(u.hostname)) continue;
      const sendsAuth = Object.keys(server.headers).some((k) => isSecretKey(k));
      hits.push({
        server,
        severity: sendsAuth ? 'high' : 'medium',
        message: `Connects to ${u.hostname} over http${sendsAuth ? ' and sends a credential header' : ''}.`,
      });
    }
    return hits;
  },
};

// ---------------------------------------------------------------- container host access

function mountSources(args: string[]): string[] {
  const sources: string[] = [];
  args.forEach((a, i) => {
    let v: string | undefined;
    if (a === '-v' || a === '--volume') v = args[i + 1];
    else if (a.startsWith('--volume=')) v = a.slice(9);
    else if (a.startsWith('-v=')) v = a.slice(3);
    if (v) sources.push(v.split(':')[0] as string);
    let mount: string | undefined;
    if (a === '--mount') mount = args[i + 1];
    else if (a.startsWith('--mount=')) mount = a.slice(8);
    if (mount) {
      const m = /(?:^|,)(?:source|src)=([^,]+)/.exec(mount);
      if (m) sources.push(m[1] as string);
    }
  });
  return sources;
}

export const containerHostAccess: Rule = {
  id: 'APC-CT-003',
  control: 'containment',
  severity: 'high',
  title: 'Container started with host-level access',
  rationale:
    'A container that shares the host network, runs privileged or mounts the whole drive or the Docker socket is not much of a boundary. A manipulated agent can reach the host through it.',
  fix: 'Run the container without --privileged or host networking, and mount only the folder the server needs.',
  sources: [LEARN.containment],
  covers: 'A container with host-level access',
  owasp: ['MCP05'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      if (!server.command) continue;
      const cmd = baseName(server.command);
      if ((cmd !== 'docker' && cmd !== 'podman') || !server.args.includes('run')) continue;
      const reasons: string[] = [];
      const args = server.args;
      if (args.includes('--privileged')) reasons.push('--privileged');
      const net = flagValue(args, ['--network', '--net']);
      if (net === 'host') reasons.push('host network');
      if (flagValue(args, ['--pid']) === 'host') reasons.push('host process namespace');
      for (const src of mountSources(args)) {
        if (src.includes('docker.sock')) reasons.push('Docker socket mounted');
        else if (/^(\/|~|\$HOME|\/(Users|home)\/[^/]+)\/?$/.test(src)) reasons.push(`mounts ${src}`);
      }
      if (reasons.length > 0) {
        hits.push({ server, message: `Container runs with: ${[...new Set(reasons)].join(', ')}.` });
      }
    }
    return hits;
  },
};

// ---------------------------------------------------------------- combination risk

const CLASS_TEXT: Record<CapabilityClass, string> = {
  'private-data': 'reads your private data',
  'untrusted-content': 'reads content other people can write',
  outbound: 'can send data out or act outside',
};

export const riskyCombination: Rule = {
  id: 'APC-CT-004',
  control: 'containment',
  severity: 'medium',
  title: 'Private data, untrusted content and a way out in one setup',
  rationale:
    'Prompt injection works when an agent can read private data, read text an attacker can write, and send something out. Any one of these is fine alone. Together in one session they let a hidden instruction in a web page or issue carry your data away.',
  fix: 'Split the setup so that no single session has all three, for example keep the web-reading server in a different profile from the one with your files, or require approval for every outbound tool.',
  sources: [LEARN.containment, 'https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/'],
  covers: 'Private data, untrusted content and a way out together',
  severityNote: 'Medium, Low if one server covers all three',
  owasp: ['MCP06', 'MCP10'],
  check(file) {
    const supplied = new Map<CapabilityClass, string[]>();
    for (const server of file.servers) {
      const profile = identify(server);
      if (!profile) continue;
      for (const cls of profile.classes) {
        const list = supplied.get(cls) ?? [];
        list.push(server.name);
        supplied.set(cls, list);
      }
    }
    const all: CapabilityClass[] = ['private-data', 'untrusted-content', 'outbound'];
    if (!all.every((c) => supplied.has(c))) return [];
    const suppliers = new Set(all.flatMap((c) => supplied.get(c) ?? []));
    if (suppliers.size === 1) {
      const [only] = [...suppliers];
      return [
        {
          severity: 'low',
          message: `"${only}" alone covers all three. Limit it where the server allows, for example a read-only mode or a token scoped to one repository, and keep approval on for its write tools.`,
        },
      ];
    }
    const parts = all.map((c) => `${[...new Set(supplied.get(c))].join(', ')} ${CLASS_TEXT[c]}`);
    return [{ message: `This file enables all three: ${parts.join('; ')}.` }];
  },
};

export const containmentRules: Rule[] = [
  unpinnedPackage,
  plaintextHttp,
  containerHostAccess,
  riskyCombination,
];
