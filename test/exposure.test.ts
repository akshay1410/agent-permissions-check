import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';

function run(servers: Record<string, unknown>) {
  return scan([parseConfig('.mcp.json', JSON.stringify({ mcpServers: servers }))]);
}
const ids = (servers: Record<string, unknown>) => run(servers).findings.map((f) => f.ruleId);
const find = (servers: Record<string, unknown>, id: string) => run(servers).findings.find((f) => f.ruleId === id);

describe('APC-CT-008 listens on every interface', () => {
  it('flags a wildcard bind in arguments and environment', () => {
    expect(ids({ a: { command: 'node', args: ['s.js', '--host', '0.0.0.0'] } })).toContain('APC-CT-008');
    expect(ids({ a: { command: 'node', args: ['s.js', '--host=0.0.0.0:8080'] } })).toContain('APC-CT-008');
    expect(ids({ a: { command: 'node', args: ['s.js', '--bind', '::'] } })).toContain('APC-CT-008');
    expect(ids({ a: { command: 'node', args: ['s.js'], env: { HOST: '0.0.0.0' } } })).toContain('APC-CT-008');
  });

  it('flags a container port published without a loopback address', () => {
    const run = (p: string) => ({ a: { command: 'docker', args: ['run', '-i', '--rm', '-p', p, 'img:1.0.0'] } });
    expect(ids(run('8080:8080'))).toContain('APC-CT-008');
    expect(ids(run('0.0.0.0:8080:8080'))).toContain('APC-CT-008');
    expect(ids(run('127.0.0.1:8080:8080'))).not.toContain('APC-CT-008');
    expect(ids(run('[::1]:8080:8080'))).not.toContain('APC-CT-008');
  });

  it('accepts loopback and unrelated flags', () => {
    expect(ids({ a: { command: 'node', args: ['s.js', '--host', '127.0.0.1'] } })).not.toContain('APC-CT-008');
    expect(ids({ a: { command: 'node', args: ['s.js', '--hostname-check'] } })).not.toContain('APC-CT-008');
  });
});

describe('APC-ID-003 authentication off', () => {
  it('flags switches and environment settings', () => {
    expect(ids({ a: { command: 'x', args: ['--no-auth'] } })).toContain('APC-ID-003');
    expect(ids({ a: { command: 'x', args: ['--auth', 'none'] } })).toContain('APC-ID-003');
    expect(ids({ a: { command: 'x', args: ['--auth-enabled=false'] } })).toContain('APC-ID-003');
    expect(ids({ a: { command: 'x', env: { AUTH_DISABLED: 'true' } } })).toContain('APC-ID-003');
    expect(ids({ a: { command: 'x', env: { REQUIRE_AUTH: '0' } } })).toContain('APC-ID-003');
  });

  it('is medium alone and high when the server is also on every interface', () => {
    expect(find({ a: { command: 'x', args: ['--no-auth'] } }, 'APC-ID-003')?.severity).toBe('medium');
    expect(find({ a: { command: 'x', args: ['--no-auth', '--host', '0.0.0.0'] } }, 'APC-ID-003')?.severity).toBe('high');
  });

  it('accepts authentication left on', () => {
    expect(ids({ a: { command: 'x', args: ['--auth', 'oauth'] } })).not.toContain('APC-ID-003');
    expect(ids({ a: { command: 'x', env: { AUTH_DISABLED: 'false', REQUIRE_AUTH: 'true' } } })).not.toContain('APC-ID-003');
  });
});

describe('APC-AZ-004 administrator database account', () => {
  it('flags an admin user in a connection string without showing the password', () => {
    const r = run({ db: { command: 'x', args: ['postgresql://postgres:s3cret-pw@db.example/app'] } });
    const f = r.findings.find((x) => x.ruleId === 'APC-AZ-004');
    expect(f).toBeDefined();
    expect(f?.message).toContain('postgres');
    expect(JSON.stringify(f)).not.toContain('s3cret-pw');
  });

  it('reads env values and the server URL', () => {
    expect(ids({ a: { command: 'x', env: { DATABASE_URL: 'mysql://root:${DB_PASS}@db/app' } } })).toContain('APC-AZ-004');
    expect(ids({ a: { command: 'x', env: { DATABASE_URL: 'mongodb+srv://admin:${P}@c.example/app' } } })).toContain('APC-AZ-004');
  });

  it('accepts a dedicated user', () => {
    expect(ids({ a: { command: 'x', env: { DATABASE_URL: 'postgresql://agent_ro:${P}@db/app' } } })).not.toContain('APC-AZ-004');
    expect(ids({ a: { command: 'x', args: ['https://example.com/postgres'] } })).not.toContain('APC-AZ-004');
  });
});

describe('APC-AZ-005 write access on', () => {
  it('flags write switches and read-only turned off', () => {
    expect(ids({ a: { command: 'x', args: ['--allow-write'] } })).toContain('APC-AZ-005');
    expect(ids({ a: { command: 'x', args: ['--read-only=false'] } })).toContain('APC-AZ-005');
    expect(ids({ a: { command: 'x', env: { READ_ONLY: 'false' } } })).toContain('APC-AZ-005');
    expect(ids({ a: { command: 'x', env: { ALLOW_WRITE: '1' } } })).toContain('APC-AZ-005');
  });

  it('is low alone and medium when tools run without asking', () => {
    expect(find({ a: { command: 'x', args: ['--allow-write'] } }, 'APC-AZ-005')?.severity).toBe('low');
    expect(find({ a: { command: 'x', args: ['--allow-write'], autoApprove: ['query'] } }, 'APC-AZ-005')?.severity).toBe('medium');
  });

  it('accepts read-only', () => {
    expect(ids({ a: { command: 'x', args: ['--read-only'] } })).not.toContain('APC-AZ-005');
    expect(ids({ a: { command: 'x', env: { READ_ONLY: 'true' } } })).not.toContain('APC-AZ-005');
  });
});

describe('APC-CT-009 safeguard off', () => {
  it('flags sandbox switches', () => {
    expect(ids({ a: { command: 'npx', args: ['pkg@1.0.0', '--no-sandbox'] } })).toContain('APC-CT-009');
    expect(ids({ a: { command: 'x', args: ['--sandbox=false'] } })).toContain('APC-CT-009');
    expect(ids({ a: { command: 'x', env: { DISABLE_SANDBOX: '1' } } })).toContain('APC-CT-009');
  });

  it('rates container profile changes as high', () => {
    const f = find(
      { a: { command: 'docker', args: ['run', '--security-opt', 'seccomp=unconfined', 'img:1.0.0'] } },
      'APC-CT-009',
    );
    expect(f?.severity).toBe('high');
    expect(
      find({ a: { command: 'docker', args: ['run', '--cap-add', 'SYS_ADMIN', 'img:1.0.0'] } }, 'APC-CT-009')?.severity,
    ).toBe('high');
    expect(
      find({ a: { command: 'docker', args: ['run', '--ipc=host', 'img:1.0.0'] } }, 'APC-CT-009')?.severity,
    ).toBe('medium');
  });

  it('accepts a normal container', () => {
    expect(ids({ a: { command: 'docker', args: ['run', '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE', 'img:1.0.0'] } })).not.toContain(
      'APC-CT-009',
    );
  });
});

describe('APC-CT-010 hidden characters', () => {
  it('flags direction-changing, zero-width space and tag characters', () => {
    expect(ids({ a: { command: 'node', args: ['s.js', 'a\u202Eb'] } })).toContain('APC-CT-010');
    expect(ids({ a: { command: 'node', args: ['s\u200B.js'] } })).toContain('APC-CT-010');
    expect(ids({ a: { command: 'node', args: ['s.js'], env: { NOTE: 'hi\u{E0041}' } } })).toContain('APC-CT-010');
  });

  it('names the code point and where, and rates it high', () => {
    const f = find({ a: { command: 'node', args: ['x\u202Ey'] } }, 'APC-CT-010');
    expect(f?.severity).toBe('high');
    expect(f?.message).toContain('U+202E');
    expect(f?.message).toContain('argument 1');
  });

  it('leaves joiners used in emoji alone', () => {
    expect(ids({ a: { command: 'node', args: ['s.js'], env: { MOOD: '\u{1F468}\u200D\u{1F4BB}' } } })).not.toContain('APC-CT-010');
  });
});
