import { LEARN } from '../links';
import type { Hit, Rule, ServerEntry, Severity } from '../types';

function baseName(command: string): string {
  const parts = command.replace(/\\/g, '/').split('/');
  return (parts[parts.length - 1] ?? '').replace(/\.(cmd|exe|bat)$/i, '').toLowerCase();
}

/** Every `--flag value` and `--flag=value` pair in a launch line. A flag without a value gets ''. */
function flagPairs(args: string[]): Array<{ flag: string; value: string; raw: string }> {
  const pairs: Array<{ flag: string; value: string; raw: string }> = [];
  args.forEach((arg, i) => {
    const eq = /^(--?[\w-]+)=(.*)$/s.exec(arg);
    if (eq) {
      pairs.push({ flag: eq[1] as string, value: eq[2] as string, raw: arg });
      return;
    }
    if (/^--?[\w-]+$/.test(arg)) {
      const next = args[i + 1];
      const value = next !== undefined && !next.startsWith('-') ? next : '';
      pairs.push({ flag: arg, value, raw: value ? `${arg} ${value}` : arg });
    }
  });
  return pairs;
}

const TRUTHY = /^(1|true|yes|on|enabled?)$/i;
const FALSY = /^(0|false|no|off|none|disabled?)$/i;

// ---------------------------------------------------------------- listens on every interface

const BIND_FLAG = /^--?(host|hostname|bind|bind-address|bind-addr|listen|listen-address|listen-addr|address|addr|interface)$/i;
const BIND_ENV = /^(MCP_|FASTMCP_|SERVER_)?(HOST|HOSTNAME|BIND|BIND_ADDRESS|BIND_ADDR|LISTEN_ADDR|LISTEN_ADDRESS)$/i;
const ALL_INTERFACES = /^(0\.0\.0\.0|\[?::\]?|\*)(:\d+)?$/;

function publishesToAll(spec: string): boolean {
  const ports = spec.replace(/\/(tcp|udp|sctp)$/i, '');
  const bracketed = /^\[([^\]]*)\]:/.exec(ports);
  if (bracketed) return bracketed[1] === '::' || bracketed[1] === '';
  const parts = ports.split(':');
  if (parts.length === 2) return true; // host:container, no bind address, so every interface
  if (parts.length >= 3) {
    const host = (parts[0] as string).replace(/^\[|\]$/g, '');
    return host === '0.0.0.0' || host === '::' || host === '';
  }
  return false;
}

/** Ways a server is told to accept connections on every network interface. */
function listensOnAll(server: ServerEntry): string[] {
  const found: string[] = [];
  for (const { flag, value, raw } of flagPairs(server.args)) {
    if (BIND_FLAG.test(flag) && ALL_INTERFACES.test(value.trim())) found.push(raw);
  }
  for (const [key, value] of Object.entries(server.env)) {
    if (BIND_ENV.test(key) && ALL_INTERFACES.test(value.trim())) found.push(`${key}=${value.trim()}`);
  }
  if (server.command && ['docker', 'podman'].includes(baseName(server.command)) && server.args.includes('run')) {
    server.args.forEach((arg, i) => {
      let spec: string | undefined;
      if (arg === '-p' || arg === '--publish') spec = server.args[i + 1];
      else if (arg.startsWith('--publish=')) spec = arg.slice(10);
      else if (arg.startsWith('-p=')) spec = arg.slice(3);
      if (spec && !isReferenceOnly(spec) && publishesToAll(spec)) found.push(`publishes port ${spec} on all interfaces`);
      if (arg === '-P' || arg === '--publish-all') found.push('publishes every exposed port on all interfaces');
    });
  }
  return [...new Set(found)];
}

function isReferenceOnly(value: string): boolean {
  return /^\$\{[^}]+\}$/.test(value);
}

export const listensOnEveryInterface: Rule = {
  id: 'APC-CT-008',
  control: 'containment',
  severity: 'medium',
  title: 'Server listens on every network interface',
  covers: 'A server told to listen on 0.0.0.0, or a container port published to all interfaces',
  rationale:
    'A server bound to 0.0.0.0 (or a container port published without 127.0.0.1) answers anyone who can reach the machine: the local network, a coffee-shop Wi-Fi, a VPN. Local MCP servers have been exposed this way, and without a login a stranger gets the same tools your agent has.',
  fix: 'Bind to 127.0.0.1 (for a container, publish as 127.0.0.1:PORT:PORT). If other machines must reach it, put an authenticating proxy in front and keep the server itself on loopback.',
  sources: [LEARN.containment, 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found = listensOnAll(server);
      if (found.length > 0) {
        hits.push({ server, message: `Accepts connections on every network interface: ${found.join('; ')}.` });
      }
    }
    return hits;
  },
};

// ---------------------------------------------------------------- authentication switched off

const AUTH_OFF_FLAG =
  /^--?(no[-_]?auth(entication)?|disable[-_]?auth(entication)?|skip[-_]?auth(entication)?|insecure[-_]?no[-_]?auth|allow[-_]?anonymous|allow[-_]?unauthenticated|unauthenticated|auth[-_]?disabled)$/i;
const AUTH_MODE_FLAG = /^--?(auth|authentication|auth[-_]?mode|auth[-_]?type)$/i;
const AUTH_ENABLE_FLAG = /^--?(auth(entication)?[-_]?enabled|require[-_]?auth(entication)?|enable[-_]?auth(entication)?)$/i;

const AUTH_OFF_ENV =
  /^(MCP_)?(AUTH(ENTICATION)?_?DISABLED|DISABLE_AUTH(ENTICATION)?|NO_AUTH(ENTICATION)?|SKIP_AUTH(ENTICATION)?|ALLOW_ANONYMOUS|ALLOW_UNAUTHENTICATED|ANONYMOUS_ACCESS)$/i;
const AUTH_MODE_ENV = /^(MCP_)?AUTH(ENTICATION)?_(MODE|TYPE)$/i;
const AUTH_ENABLE_ENV = /^(MCP_)?(AUTH(ENTICATION)?_ENABLED|REQUIRE_AUTH(ENTICATION)?|ENABLE_AUTH(ENTICATION)?)$/i;

function authSwitchedOff(server: ServerEntry): string[] {
  const found: string[] = [];
  for (const { flag, value, raw } of flagPairs(server.args)) {
    const v = value.trim();
    if (AUTH_OFF_FLAG.test(flag) && (v === '' || TRUTHY.test(v))) found.push(raw);
    else if (AUTH_MODE_FLAG.test(flag) && FALSY.test(v)) found.push(raw);
    else if (AUTH_ENABLE_FLAG.test(flag) && FALSY.test(v)) found.push(raw);
  }
  for (const [key, rawValue] of Object.entries(server.env)) {
    const v = rawValue.trim();
    if (AUTH_OFF_ENV.test(key) && TRUTHY.test(v)) found.push(`${key}=${v}`);
    else if (AUTH_MODE_ENV.test(key) && FALSY.test(v)) found.push(`${key}=${v}`);
    else if (AUTH_ENABLE_ENV.test(key) && FALSY.test(v)) found.push(`${key}=${v}`);
  }
  return [...new Set(found)];
}

export const authOff: Rule = {
  id: 'APC-ID-003',
  control: 'identity',
  severity: 'medium',
  title: 'Authentication is switched off on the server',
  covers: 'A switch such as --no-auth or AUTH_DISABLED=true',
  severityNote: 'High when the server also listens on every network interface',
  owasp: ['MCP07'],
  rationale:
    'A server that skips authentication cannot tell who is calling it. On loopback that means any program on your machine; on a network it means anyone who can reach it. It is the most common shape of an exposed MCP server.',
  fix: 'Turn authentication on (a token or OAuth) even for local use, or keep the server on stdio so only the client that started it can talk to it. Do not combine a disabled login with a network address.',
  sources: [LEARN.identity, 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found = authSwitchedOff(server);
      if (found.length === 0) continue;
      const exposed = listensOnAll(server).length > 0;
      hits.push({
        server,
        severity: exposed ? 'high' : 'medium',
        message: `Authentication is turned off: ${found.join(', ')}${exposed ? ', and the server listens on every network interface' : ''}.`,
      });
    }
    return hits;
  },
};

// ---------------------------------------------------------------- administrator database account

const DB_URL =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|mssql|sqlserver|clickhouse|cockroachdb|oracle):\/\/([^:@/\s]+)(?::[^@/\s]*)?@/gi;
const ADMIN_USERS = new Set([
  'postgres', 'root', 'admin', 'administrator', 'sa', 'sys', 'sysdba', 'system', 'superuser', 'master', 'mongoadmin',
]);

function adminAccounts(server: ServerEntry): string[] {
  const texts = [...server.args, ...Object.values(server.env)];
  if (server.url) texts.push(server.url);
  const found = new Set<string>();
  for (const text of texts) {
    for (const m of text.matchAll(DB_URL)) {
      let user = m[2] as string;
      try {
        user = decodeURIComponent(user);
      } catch {
        // keep the raw text
      }
      if (ADMIN_USERS.has(user.toLowerCase())) found.add(`${(m[1] as string).toLowerCase()} as "${user}"`);
    }
  }
  return [...found];
}

export const adminDatabaseAccount: Rule = {
  id: 'APC-AZ-004',
  control: 'authorisation',
  severity: 'medium',
  title: 'Database connection uses an administrator account',
  covers: 'A database URL with a user such as postgres, root or admin',
  owasp: ['MCP02'],
  rationale:
    'An agent that connects as the database owner can read every table, change data and drop schemas. A manipulated prompt then has the same reach as the person who set the database up.',
  fix: 'Create a separate database user for the agent, grant it only the tables it needs (SELECT only to start with), and put that user in the connection string.',
  sources: [LEARN.authorisation],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found = adminAccounts(server);
      if (found.length > 0) hits.push({ server, message: `Connects to a database as an administrator account: ${found.join(', ')}.` });
    }
    return hits;
  },
};

// ---------------------------------------------------------------- write access switched on

const WRITE_ON_FLAG =
  /^--?(allow[-_]?write(s)?|enable[-_]?write(s)?|read[-_]?write|write[-_]?enabled?|allow[-_](dml|ddl|destructive|mutations?)|enable[-_](dml|ddl)|no[-_]?read[-_]?only|writable)$/i;
const READONLY_FLAG = /^--?(read[-_]?only|readonly)$/i;
const WRITE_ON_ENV = /^(MCP_)?(ALLOW_WRITE(S)?|ENABLE_WRITE(S)?|WRITE_ENABLED|ALLOW_DESTRUCTIVE|ALLOW_DML|ALLOW_DDL)$/i;
const READONLY_ENV = /^(MCP_)?(READ_?ONLY|READONLY_MODE)$/i;

function writeSwitchedOn(server: ServerEntry): string[] {
  const found: string[] = [];
  for (const { flag, value, raw } of flagPairs(server.args)) {
    const v = value.trim();
    if (WRITE_ON_FLAG.test(flag) && (v === '' || TRUTHY.test(v))) found.push(raw);
    else if (READONLY_FLAG.test(flag) && FALSY.test(v) && v !== '') found.push(raw);
  }
  for (const [key, rawValue] of Object.entries(server.env)) {
    const v = rawValue.trim();
    if (WRITE_ON_ENV.test(key) && TRUTHY.test(v)) found.push(`${key}=${v}`);
    else if (READONLY_ENV.test(key) && FALSY.test(v)) found.push(`${key}=${v}`);
  }
  return [...new Set(found)];
}

export const writeOn: Rule = {
  id: 'APC-AZ-005',
  control: 'authorisation',
  severity: 'low',
  title: 'Write access is switched on',
  covers: 'A switch such as --allow-write or READ_ONLY=false',
  severityNote: 'Medium when the server\'s tools also run without asking',
  owasp: ['MCP02'],
  rationale:
    'Many servers start read-only and need a switch to change data. Turning it on is sometimes the whole point, but it widens what a manipulated agent can do from reading to changing and deleting.',
  fix: 'Keep the server read-only unless the task needs writes. If it does, scope the credential to what may change, and keep approval on for the write tools.',
  sources: [LEARN.authorisation],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found = writeSwitchedOn(server);
      if (found.length === 0) continue;
      const unattended = server.trusted || server.autoApprove === '*' || (Array.isArray(server.autoApprove) && server.autoApprove.length > 0);
      hits.push({
        server,
        severity: (unattended ? 'medium' : 'low') as Severity,
        message: `Write access is turned on: ${found.join(', ')}${unattended ? ', and some tools run without asking' : ''}.`,
      });
    }
    return hits;
  },
};

// ---------------------------------------------------------------- sandbox or container confinement off

const SANDBOX_OFF_FLAG =
  /^--?(no[-_]sandbox|disable[-_](setuid[-_])?sandbox|disable[-_]web[-_]security|disable[-_](safety|safeguards?|guardrails?))$/i;
const SANDBOX_VALUE_FLAG = /^--?sandbox$/i;
const SANDBOX_OFF_ENV = /^(MCP_)?(DISABLE_SANDBOX|NO_SANDBOX)$/i;
const SANDBOX_ENV = /^(MCP_)?SANDBOX(_ENABLED)?$/i;
const STRONG_CAPS = new Set(['ALL', 'SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_READ_SEARCH', 'DAC_OVERRIDE']);

function confinementOff(server: ServerEntry): { items: string[]; severe: boolean } {
  const items: string[] = [];
  let severe = false;
  for (const { flag, value, raw } of flagPairs(server.args)) {
    const v = value.trim();
    if (SANDBOX_OFF_FLAG.test(flag)) items.push(raw);
    else if (SANDBOX_VALUE_FLAG.test(flag) && FALSY.test(v) && v !== '') items.push(raw);
  }
  for (const [key, rawValue] of Object.entries(server.env)) {
    const v = rawValue.trim();
    if (SANDBOX_OFF_ENV.test(key) && TRUTHY.test(v)) items.push(`${key}=${v}`);
    else if (SANDBOX_ENV.test(key) && FALSY.test(v)) items.push(`${key}=${v}`);
  }
  if (server.command && ['docker', 'podman'].includes(baseName(server.command)) && server.args.includes('run')) {
    const args = server.args;
    args.forEach((arg, i) => {
      const next = args[i + 1] ?? '';
      let opt: string | undefined;
      if (arg === '--security-opt') opt = next;
      else if (arg.startsWith('--security-opt=')) opt = arg.slice(15);
      if (opt && /(seccomp|apparmor|label)[=:](unconfined|disable)/i.test(opt)) {
        items.push(`--security-opt ${opt}`);
        severe = true;
      }
      let cap: string | undefined;
      if (arg === '--cap-add') cap = next;
      else if (arg.startsWith('--cap-add=')) cap = arg.slice(10);
      if (cap && STRONG_CAPS.has(cap.toUpperCase().replace(/^CAP_/, ''))) {
        items.push(`--cap-add ${cap}`);
        severe = true;
      }
      for (const ns of ['--ipc', '--userns', '--uts']) {
        if (arg === `${ns}=host` || (arg === ns && next === 'host')) items.push(`${ns} host`);
      }
    });
  }
  return { items: [...new Set(items)], severe };
}

export const confinementOffRule: Rule = {
  id: 'APC-CT-009',
  control: 'containment',
  severity: 'medium',
  title: 'A sandbox or container safeguard is turned off',
  covers: 'A switch such as --no-sandbox, --security-opt seccomp=unconfined or --cap-add SYS_ADMIN',
  severityNote: 'High for an unconfined container profile or a strong capability such as SYS_ADMIN',
  owasp: ['MCP05'],
  rationale:
    'Sandboxes and container profiles are what limit the damage when a tool is tricked into running something hostile. Switching one off removes the layer that was meant to catch it, and the agent then acts with whatever the process can do.',
  fix: 'Remove the switch. If a browser needs --no-sandbox inside a container, run that container as a non-root user with a minimal profile and no mounted secrets instead.',
  sources: [LEARN.containment],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const { items, severe } = confinementOff(server);
      if (items.length > 0) {
        hits.push({
          server,
          severity: severe ? 'high' : 'medium',
          message: `A safeguard is turned off: ${items.join(', ')}.`,
        });
      }
    }
    return hits;
  },
};

// ---------------------------------------------------------------- hidden or direction-changing characters

// Zero-width and joiner marks are left out on purpose: they are part of ordinary emoji and some scripts.
export const HIDDEN =
  /[\u200B\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD]|[\u{E0000}-\u{E007F}]/u;
const HIDDEN_ALL = new RegExp(HIDDEN.source, 'gu');

function codePoint(ch: string): string {
  return `U+${(ch.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, '0')}`;
}

function hiddenCharacters(server: ServerEntry): string[] {
  const fields: Array<[string, string]> = [['name', server.name]];
  if (server.command) fields.push(['command', server.command]);
  server.args.forEach((a, i) => fields.push([`argument ${i + 1}`, a]));
  for (const [k, v] of Object.entries(server.env)) {
    fields.push([`env name ${k}`, k]);
    fields.push([`env ${k}`, v]);
  }
  if (server.url) fields.push(['url', server.url]);
  for (const [k, v] of Object.entries(server.headers)) fields.push([`header ${k}`, v]);
  const found: string[] = [];
  for (const [where, text] of fields) {
    if (!HIDDEN.test(text)) continue;
    const points = [...new Set([...text.matchAll(HIDDEN_ALL)].map((m) => codePoint(m[0])))];
    found.push(`${where} (${points.join(', ')})`);
  }
  return found;
}

export const hiddenCharacterRule: Rule = {
  id: 'APC-CT-010',
  control: 'containment',
  severity: 'high',
  title: 'Hidden or direction-changing characters in the config',
  covers: 'Zero-width, bidirectional or Unicode tag characters in a server entry',
  rationale:
    'Characters you cannot see can make a launch line read differently from what runs, or carry text a person never notices. Reordering controls (the "Trojan Source" trick) and Unicode tag characters have both been used to hide instructions and commands in files that look harmless in review.',
  fix: 'Retype the value from a clean source, or paste it into an editor that shows invisible characters, and remove them. Treat the file as untrusted until you know how they got there.',
  sources: [LEARN.containment, 'https://trojansource.codes/'],
  check(file) {
    const hits: Hit[] = [];
    for (const server of file.servers) {
      const found = hiddenCharacters(server);
      if (found.length > 0) hits.push({ server, message: `Hidden characters found in: ${found.join('; ')}.` });
    }
    return hits;
  },
};

export const exposureRules: Rule[] = [
  authOff,
  adminDatabaseAccount,
  writeOn,
  listensOnEveryInterface,
  confinementOffRule,
  hiddenCharacterRule,
];
