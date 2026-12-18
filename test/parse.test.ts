import { describe, expect, it } from 'vitest';
import { detectClient, parseConfig } from '../src/core/parse';

describe('parseConfig', () => {
  it('reads Claude Desktop style mcpServers', () => {
    const file = parseConfig(
      'claude_desktop_config.json',
      JSON.stringify({
        mcpServers: { fs: { command: 'npx', args: ['-y', 'server-filesystem', '/tmp'] } },
      }),
    );
    expect(file.client).toBe('Claude Desktop');
    expect(file.servers).toHaveLength(1);
    expect(file.servers[0]).toMatchObject({ name: 'fs', transport: 'stdio', command: 'npx' });
  });

  it('reads VS Code style servers with comments and inputs', () => {
    const file = parseConfig(
      '.vscode/mcp.json',
      `{
        // VS Code allows comments
        "inputs": [{ "id": "tok", "type": "promptString", "password": true }],
        "servers": {
          "remote": { "type": "http", "url": "https://example.com/mcp",
            "headers": { "Authorization": "Bearer \${input:tok}" }, },
        },
      }`,
    );
    expect(file.client).toBe('VS Code');
    expect(file.servers[0]).toMatchObject({ transport: 'http', url: 'https://example.com/mcp' });
  });

  it('reads per-project servers from ~/.claude.json', () => {
    const file = parseConfig(
      '/home/a/.claude.json',
      JSON.stringify({
        projects: { '/home/a/proj': { mcpServers: { x: { command: 'node', args: ['s.js'] } } } },
      }),
    );
    expect(file.client).toBe('Claude Code (user)');
    expect(file.servers[0]?.pointer).toBe('projects./home/a/proj.mcpServers.x');
  });

  it('splits a command line placed in `command`', () => {
    const file = parseConfig(
      'x.json',
      JSON.stringify({ mcpServers: { a: { command: 'npx -y some-pkg@1.0.0' } } }),
    );
    expect(file.servers[0]).toMatchObject({ command: 'npx', args: ['-y', 'some-pkg@1.0.0'] });
  });

  it('normalises approval settings', () => {
    const file = parseConfig(
      'x.json',
      JSON.stringify({
        mcpServers: {
          a: { command: 'x', alwaysAllow: ['read_file'] },
          b: { command: 'x', autoApprove: ['*'] },
          c: { command: 'x', trust: true },
          d: { command: 'x', disabled: true },
        },
      }),
    );
    const [a, b, c, d] = file.servers;
    expect(a?.autoApprove).toEqual(['read_file']);
    expect(b?.autoApprove).toBe('*');
    expect(c?.trusted).toBe(true);
    expect(d?.disabled).toBe(true);
  });

  it('warns when no servers are present and throws on invalid JSON', () => {
    expect(parseConfig('x.json', '{}').warnings).toContain('No MCP servers found in this file.');
    expect(() => parseConfig('x.json', '{ nope')).toThrow();
  });

  it('detects the client from the path', () => {
    expect(detectClient('/p/.mcp.json')).toBe('Claude Code (project)');
    expect(detectClient('/p/.cursor/mcp.json')).toBe('Cursor');
    expect(detectClient('/p/other.json')).toBe('MCP config');
  });
});
