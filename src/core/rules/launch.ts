import { LEARN } from '../links';
import type { Hit, Rule, Severity } from '../types';

export function baseName(command: string): string {
  const parts = command.replace(/\\/g, '/').split('/');
  return (parts[parts.length - 1] ?? '').replace(/\.(cmd|exe|bat)$/i, '').toLowerCase();
}

const RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

// ---------------------------------------------------------------- launch command

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'cmd', 'powershell', 'pwsh']);
const SHELL_FLAG = /^(-c|-lc|-ic|\/c|\/k|-command|-encodedcommand|-enc)$/i;

export interface Pattern {
  test: RegExp;
  reason: string;
  severity: Severity;
}

export const LAUNCH_PATTERNS: Pattern[] = [
  {
    test: /\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b/i,
    reason: 'downloads a script and runs it (curl | sh)',
    severity: 'high',
  },
  { test: /(^|[\s;&|])sudo(\s|$)/, reason: 'runs with sudo', severity: 'high' },
  {
    test: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r)\b/i,
    reason: 'deletes files recursively (rm -rf)',
    severity: 'high',
  },
  {
    test: /base64\s+(-d|--decode)|\beval\b|-encodedcommand\b/i,
    reason: 'decodes or evaluates hidden text before running it',
    severity: 'high',
  },
  {
    test: /\.(ssh|aws|gnupg|kube)(\/|\\|\s|$)|\/etc\/(passwd|shadow)|Library\/Keychains|\.docker\/config\.json/,
    reason: 'touches credential folders such as ~/.ssh or ~/.aws',
    severity: 'medium',
  },
  { test: /\bchmod\s+(-R\s+)?0?777\b/, reason: 'makes files world-writable (chmod 777)', severity: 'medium' },
];

export const riskyLaunch: Rule = {
  id: 'APC-CT-005',
  control: 'containment',
  severity: 'medium',
  title: 'Server starts through a shell or a risky command',
  covers: 'A launch command with a shell, sudo, curl | sh or rm -rf',
  severityNote: 'High for sudo, curl | sh, rm -rf or hidden text; Medium for a shell wrapper',
  owasp: ['MCP05', 'MCP04'],
  rationale:
    'The launch command runs on your machine with your permissions every time the client starts. A shell string hides what really runs, and patterns such as sudo, curl | sh or rm -rf turn a small mistake or a changed config into full control of the machine.',
  fix: 'Start the server directly (command plus arguments, for example npx with a pinned package) instead of through sh -c. Remove sudo, download-and-run and delete commands from the launch line, and keep the server away from credential folders.',
  sources: [LEARN.containment, 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      if (!server.command) continue;
      const reasons: Array<{ text: string; severity: Severity }> = [];
      const cmd = baseName(server.command);
      if (SHELLS.has(cmd) && server.args.some((a) => SHELL_FLAG.test(a))) {
        reasons.push({ text: `starts through a shell (${cmd})`, severity: 'medium' });
      }
      const line = [server.command, ...server.args].join(' ');
      for (const p of LAUNCH_PATTERNS) {
        if (p.test.test(line)) reasons.push({ text: p.reason, severity: p.severity });
      }
      if (reasons.length === 0) continue;
      const worst = reasons.reduce((a, b) => (RANK[b.severity] < RANK[a.severity] ? b : a)).severity;
      hits.push({
        server,
        severity: worst,
        message: `The launch command ${reasons.map((r) => r.text).join('; ')}.`,
      });
    }
    return hits;
  },
};

// ---------------------------------------------------------------- where a remote server lives

const TUNNELS =
  /(^|\.)(ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|pinggy\.io|lhr\.life|devtunnels\.ms|tunnelmole\.net|playit\.gg)$/i;
const METADATA_HOSTS = /^(metadata\.google\.internal|instance-data|metadata\.azure\.com)$/i;

type HostKind = 'metadata' | 'tunnel' | 'public-ip' | 'private' | null;

function hostKind(rawHost: string): HostKind {
  const host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (METADATA_HOSTS.test(host) || host === 'fd00:ec2::254') return 'metadata';
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    if (a === 127 || a === 0) return null; // loopback is handled by the http rule
    if (a === 169 && b === 254) return 'metadata';
    if (a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127)) {
      return 'private';
    }
    return 'public-ip';
  }
  if (host.includes(':')) {
    if (host === '::1') return null;
    if (/^(fc|fd)/.test(host) || host.startsWith('fe80')) return 'private';
    return 'public-ip';
  }
  if (TUNNELS.test(host)) return 'tunnel';
  return null;
}

const NORMAL_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:']);

export const oddEndpoint: Rule = {
  id: 'APC-CT-006',
  control: 'containment',
  severity: 'medium',
  title: 'Remote server at a tunnel, a bare address or an internal address',
  covers: 'A server URL that is a tunnel, raw IP or metadata address',
  severityNote: 'High for a metadata address or a non-http scheme; Medium for a tunnel or public IP; Low for a private address',
  owasp: ['MCP09'],
  rationale:
    'Tunnel hosts and bare IP addresses are easy to stand up and hard to attribute, which is how shadow servers appear in a setup. A cloud metadata address (169.254.169.254) is where instance credentials live, and a non-http scheme in a server URL has no business there.',
  fix: 'Use the provider\'s own https hostname for the server. If this is a server you run, give it a stable name and a certificate. Remove metadata addresses and non-http schemes from the config.',
  sources: [LEARN.containment, 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices'],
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
      if (!NORMAL_SCHEMES.has(u.protocol)) {
        hits.push({ server, severity: 'high', message: `The server URL uses the "${u.protocol.replace(':', '')}" scheme, not http or https.` });
        continue;
      }
      const kind = hostKind(u.hostname);
      if (kind === 'metadata') {
        hits.push({ server, severity: 'high', message: `The server URL points at ${u.hostname}, an address for cloud instance metadata and credentials.` });
      } else if (kind === 'tunnel') {
        hits.push({ server, message: `The server is reached through a temporary tunnel host (${u.hostname}).` });
      } else if (kind === 'public-ip') {
        hits.push({ server, message: `The server is reached by a bare IP address (${u.hostname}), so there is no name to verify.` });
      } else if (kind === 'private') {
        hits.push({ server, severity: 'low', message: `The server is on a private network address (${u.hostname}). Confirm you run it.` });
      }
    }
    return hits;
  },
};

// ---------------------------------------------------------------- TLS verification off

const TLS_ENV: Array<[RegExp, RegExp]> = [
  [/^NODE_TLS_REJECT_UNAUTHORIZED$/i, /^0$/],
  [/^PYTHONHTTPSVERIFY$/i, /^0$/],
  [/^GIT_SSL_NO_VERIFY$/i, /^(1|true)$/i],
  [/^(REQUESTS_VERIFY|SSL_VERIFY|VERIFY_SSL|TLS_VERIFY)$/i, /^(0|false|no)$/i],
];
const TLS_ARG =
  /^--?(insecure|no-check-certificate|ignore-certificate-errors|tls-skip-verify|skip-tls-verify|insecure-skip-tls-verify|no-verify-ssl|disable-ssl-verif\w*|no-ssl-verify|verify-ssl=(false|0)|ssl-verify=(false|0))$/i;

export const tlsOff: Rule = {
  id: 'APC-CT-007',
  control: 'containment',
  severity: 'medium',
  title: 'Certificate checking is turned off',
  covers: 'NODE_TLS_REJECT_UNAUTHORIZED=0, --insecure',
  rationale:
    'With certificate checking off, the server cannot prove who it is, so anyone on the path can pose as the service and read tokens and tool results.',
  fix: 'Remove the switch and trust the right certificate authority instead (for example NODE_EXTRA_CA_CERTS for a company CA).',
  sources: [LEARN.containment],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found: string[] = [];
      for (const [key, value] of Object.entries(server.env)) {
        if (TLS_ENV.some(([k, v]) => k.test(key) && v.test(value.trim()))) found.push(`${key}=${value.trim()}`);
      }
      for (const arg of server.args) if (TLS_ARG.test(arg)) found.push(arg);
      if (found.length > 0) hits.push({ server, message: `Certificate checking is off: ${[...new Set(found)].join(', ')}.` });
    }
    return hits;
  },
};

export const launchRules: Rule[] = [riskyLaunch, oddEndpoint, tlsOff];
