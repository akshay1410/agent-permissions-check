import { describe, expect, it } from 'vitest';
import { formatLogsText, inspectLogs, logsMeetThreshold } from '../src/core/logs';

const full = { ts: '2026-12-19T10:00:00Z', user: 'alice', agent: 'coder', tool: 'read_file', arguments: { path: 'a' }, decision: 'allow', result: 'ok' };

describe('log check', () => {
  it('reports no findings when every record has every field', () => {
    const r = inspectLogs([full, full].map((x) => JSON.stringify(x)).join('\n'));
    expect(r.records).toBe(2);
    expect(r.findings).toEqual([]);
    expect(r.fields.every((f) => f.share === 1)).toBe(true);
  });

  it('flags a field that is missing everywhere as high for who, tool and decision', () => {
    const { user: _u, decision: _d, ...rest } = full;
    const r = inspectLogs(JSON.stringify(rest));
    const high = r.findings.filter((f) => f.severity === 'high').map((f) => f.title);
    expect(high).toEqual(expect.arrayContaining(['No record says who', 'No record says decision']));
    expect(logsMeetThreshold(r, 'high')).toBe(true);
    expect(logsMeetThreshold(r, 'none')).toBe(false);
  });

  it('finds nested fields, accepts a JSON array and counts unreadable lines', () => {
    const nested = { timestamp: 1, principal: { id: 'a' }, client_id: 'c', params: { name: 'x' }, method: 'tools/call', outcome: 'deny', response: {} };
    expect(inspectLogs(JSON.stringify([nested])).records).toBe(1);
    const r = inspectLogs(`${JSON.stringify(nested)}\nnot json\n42`);
    expect(r.records).toBe(1);
    expect(r.unreadable).toBe(2);
    expect(r.fields.find((f) => f.field === 'who')?.present).toBe(1);
  });

  it('flags credentials without printing them', () => {
    const secret = 'sk-abcdef1234567890abcdef';
    const r = inspectLogs(JSON.stringify({ ...full, note: `api_key=${secret}` }));
    expect(r.withSecrets).toBe(1);
    expect(r.findings.some((f) => f.id === 'LOG-008')).toBe(true);
    expect(formatLogsText(r)).not.toContain(secret);
    expect(JSON.stringify(r)).not.toContain(secret);
  });

  it('handles empty input', () => {
    const r = inspectLogs('');
    expect(r.records).toBe(0);
    expect(r.findings[0]?.id).toBe('LOG-000');
  });
});
