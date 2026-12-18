import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { redactConfig } from '../src/core/redact';

const ghp = `ghp_${'a1B2'.repeat(9)}`;
const config = `{
  // comment
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@1.0.0", "--token", "${ghp}", "--api-key=abcdefgh12345678", "--port", "8080"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${ghp}", "LOG_LEVEL": "debug", "OK": "\${env:OK}" }
    },
    "remote": {
      "url": "https://user:hunter2hunter2@api.example.com/mcp?api_key=abcdefgh12345678&mode=read",
      "headers": { "Authorization": "Bearer ${ghp}" }
    }
  }
}`;

describe('redactConfig', () => {
  const out = redactConfig(config);

  it('removes every secret value', () => {
    expect(out.text).not.toContain(ghp);
    expect(out.text).not.toContain('abcdefgh12345678');
    expect(out.text).not.toContain('hunter2');
  });

  it('keeps what is not secret', () => {
    expect(out.text).toContain('server-github@1.0.0');
    expect(out.text).toContain('"LOG_LEVEL": "debug"');
    expect(out.text).toContain('${env:OK}');
    expect(out.text).toContain('mode=read');
    expect(out.text).toContain('Bearer <redacted>');
    expect(out.text).toContain('8080');
  });

  it('counts replacements and leaves no credential finding behind', () => {
    expect(out.count).toBeGreaterThanOrEqual(6);
    const after = scan([parseConfig('x.json', out.text)]);
    expect(after.findings.map((f) => f.ruleId)).not.toContain('APC-ID-001');
  });

  it('is stable when run twice', () => {
    expect(redactConfig(out.text).text).toBe(out.text);
  });
});
