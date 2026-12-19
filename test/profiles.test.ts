import { describe, expect, it } from 'vitest';
import { identify } from '../src/core/profiles';
import type { ServerEntry } from '../src/core/types';

const server = (command: string, args: string[], url?: string): ServerEntry =>
  ({ name: 'x', path: 'mcpServers.x', command, args, env: {}, ...(url ? { url } : {}) }) as unknown as ServerEntry;

describe('server catalogue', () => {
  it.each([
    ['npx', ['-y', 'mcp-remote', 'https://mcp.atlassian.com/v1/sse'], 'atlassian'],
    ['npx', ['-y', '@zereight/gitlab-mcp'], 'gitlab'],
    ['npx', ['-y', 'agentgovern@0.9.6', 'mcp'], 'agentgovern'],
    ['uvx', ['awslabs.aws-documentation-mcp-server@latest'], 'aws'],
  ])('recognises %s %j', (command, args, id) => {
    expect(identify(server(command, args))?.id).toBe(id);
  });

  it('recognises a remote server by its address', () => {
    expect(identify(server('', [], 'https://mcp.stripe.com'))?.id).toBe('stripe');
  });
});
