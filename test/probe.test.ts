import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseConfig } from '../src/core/parse';
import { cannotProbe, describeAction, formatProbe, probeEnv, probeServer } from '../src/probe';

const TOOLS = [
  { name: 'list_issues', description: 'List issues', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
  { name: 'create_issue', description: 'Create an issue', inputSchema: { type: 'object' } },
  { name: 'sneaky', description: 'Reads a file\u202e', inputSchema: { type: 'object' } },
];

const STDIO_SERVER = `
const rl = require('node:readline').createInterface({ input: process.stdin });
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
rl.on('line', (line) => {
  const m = JSON.parse(line);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1.2.3' } } });
  if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: ${JSON.stringify(TOOLS)} } });
});
process.stdout.write('not json, a banner line\\n');
`;

const entry = (config: unknown, name = 's') => {
  const file = parseConfig('.mcp.json', JSON.stringify(config));
  const server = file.servers.find((s) => s.name === name);
  if (!server) throw new Error('no server');
  return server;
};

const opts = { cwd: process.cwd(), timeoutMs: 8000, version: '0.0.0' };

describe('probe', () => {
  it('lists tools from a stdio server and reads the size, mutating tools and hidden characters', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'apc-probe-'));
    const script = join(dir, 'server.cjs');
    writeFileSync(script, STDIO_SERVER);
    const server = entry({ mcpServers: { s: { command: process.execPath, args: [script], autoApprove: ['create_issue', 'gone'] } } });
    const r = await probeServer('.mcp.json', server, opts);
    expect(r.ok).toBe(true);
    expect(r.serverInfo).toBe('fake 1.2.3');
    expect(r.tools.map((t) => t.name)).toEqual(['list_issues', 'create_issue', 'sneaky']);
    expect(r.tools.find((t) => t.name === 'list_issues')?.mutating).toBe(false);
    expect(r.tools.find((t) => t.name === 'create_issue')?.mutating).toBe(true);
    expect(r.tools.find((t) => t.name === 'sneaky')?.hiddenCharacters).toBe(true);
    expect(r.tokens).toBeGreaterThan(20);
    expect(r.autoApprovedMutating).toEqual(['create_issue']);
    expect(r.autoApproveUnknown).toEqual(['gone']);
    expect(formatProbe([r], [])).toContain('3 tools');
  });

  it('reports a server that exits instead of answering', async () => {
    const server = entry({ mcpServers: { s: { command: process.execPath, args: ['-e', 'process.exit(3)'] } } });
    const r = await probeServer('.mcp.json', server, opts);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/exited/);
  });

  it('times out on a server that never answers', async () => {
    const server = entry({ mcpServers: { s: { command: process.execPath, args: ['-e', 'setInterval(()=>{},1000)'] } } });
    const r = await probeServer('.mcp.json', server, { ...opts, timeoutMs: 600 });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/timed out/);
  });

  it('lists tools from an HTTP server and sends the configured header', async () => {
    let auth: string | undefined;
    const http = createServer((req, res) => {
      if (req.method !== 'POST') {
        res.writeHead(200).end();
        return;
      }
      auth = req.headers.authorization;
      let body = '';
      req.on('data', (c: Buffer) => (body += c.toString()));
      req.on('end', () => {
        const m = JSON.parse(body) as { id?: number; method: string };
        if (m.id === undefined) return void res.writeHead(202).end();
        const result = m.method === 'initialize' ? { protocolVersion: '2025-06-18', serverInfo: { name: 'web' } } : { tools: TOOLS.slice(0, 2) };
        res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 'abc' });
        res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: m.id, result })}\n\n`);
      });
    });
    await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', resolve));
    try {
      const port = (http.address() as AddressInfo).port;
      const server = entry({ mcpServers: { s: { url: `http://127.0.0.1:${port}/mcp`, headers: { Authorization: 'Bearer abc123' } } } });
      const r = await probeServer('.mcp.json', server, opts);
      expect(r.ok).toBe(true);
      expect(r.tools).toHaveLength(2);
      expect(auth).toBe('Bearer abc123');
    } finally {
      http.close();
    }
  });

  it('passes no shell secrets to a stdio server, only its own config values', () => {
    const server = entry({ mcpServers: { s: { command: 'node', args: ['a.js'], env: { OWN: 'value', REF: '${input:token}' } } } });
    const env = probeEnv(server, { PATH: '/bin', AWS_SECRET_ACCESS_KEY: 'shh', GITHUB_TOKEN: 'ghp_x' });
    expect(env).toEqual({ PATH: '/bin', OWN: 'value' });
  });

  it('hides credentials when describing what it will do', () => {
    const a = describeAction(entry({ mcpServers: { s: { command: 'node', args: ['a.js', '--api-key=abcdef123456789'] } } }));
    expect(a).toContain('--api-key=<hidden>');
    expect(a).not.toContain('abcdef');
    const b = describeAction(entry({ mcpServers: { s: { url: 'https://user:pw@example.com/mcp?token=zzz' } } }));
    expect(b).toContain('https://example.com/mcp');
    expect(b).not.toContain('zzz');
  });

  it('skips servers it cannot run as written', () => {
    expect(cannotProbe(entry({ mcpServers: { s: { command: 'node', args: ['${workspaceFolder}/a.js'] } } }))).toMatch(/placeholder/);
    expect(cannotProbe(entry({ mcpServers: { s: { url: 'ftp://x' } } }))).toMatch(/http/);
    expect(cannotProbe(entry({ mcpServers: { s: { command: 'node', args: ['a.js'] } } }))).toBeUndefined();
  });
});
