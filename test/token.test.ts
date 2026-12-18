import { describe, expect, it } from 'vitest';
import { formatTokenJson, formatTokenText, inspectToken, tokenMeetsThreshold } from '../src/core/token';

const b64 = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (claims: Record<string, unknown>, header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT' }): string =>
  `${b64(header)}.${b64(claims)}.c2lnbmF0dXJl`;

const NOW = 1_800_000_000;
const good = {
  iss: 'https://auth.example.com',
  sub: 'user-1',
  aud: 'https://mcp.example.com',
  azp: 'agent-client',
  act: { sub: 'agent-client' },
  scope: 'files:read',
  iat: NOW - 60,
  exp: NOW + 840,
};
const ids = (claims: Record<string, unknown>, header?: Record<string, unknown>): string[] =>
  inspectToken(jwt(claims, header), NOW).findings.map((f) => f.id);

describe('token check', () => {
  it('reports no problems for a delegated, narrow, short-lived token', () => {
    const r = inspectToken(jwt(good), NOW);
    expect(r.readable).toBe(true);
    expect(r.findings.filter((f) => f.severity !== 'info')).toEqual([]);
    expect(r.facts.actors).toEqual(['agent-client']);
    expect(r.facts.scopes).toEqual(['files:read']);
    expect(r.facts.lifetime).toBe(900);
  });

  it('accepts a Bearer prefix and surrounding whitespace', () => {
    expect(inspectToken(`  Bearer ${jwt(good)}\n`, NOW).readable).toBe(true);
  });

  it('treats opaque or malformed input as unreadable and says so', () => {
    for (const input of ['abc123', 'a.b.c', 'only.two', '..']) {
      const r = inspectToken(input, NOW);
      expect(r.readable).toBe(false);
      expect(r.findings[0]?.id).toBe('APC-TK-001');
    }
  });

  it('flags an unsigned token', () => {
    expect(ids(good, { alg: 'none' })).toContain('APC-TK-002');
  });

  it('flags a user token that cannot be told apart from the person', () => {
    const { act, azp, ...rest } = good;
    void act; void azp;
    expect(ids(rest)).toContain('APC-TK-007');
  });

  it('flags a user token with a client but no act claim at low severity', () => {
    const { act, ...rest } = good;
    void act;
    const r = inspectToken(jwt(rest), NOW);
    expect(r.findings.find((f) => f.id === 'APC-TK-006')?.severity).toBe('low');
  });

  it('recognises an agent acting as itself', () => {
    const { act, ...rest } = good;
    void act;
    expect(ids({ ...rest, sub: 'agent-client' })).toContain('APC-TK-005');
  });

  it('flags a missing subject', () => {
    const { sub, act, ...rest } = good;
    void sub; void act;
    expect(ids(rest)).toContain('APC-TK-004');
  });

  it('flags a missing, wildcard or multiple audience', () => {
    const { aud, ...noAud } = good;
    void aud;
    expect(ids(noAud)).toContain('APC-TK-008');
    expect(ids({ ...good, aud: '*' })).toContain('APC-TK-009');
    expect(ids({ ...good, aud: ['a', 'b'] })).toContain('APC-TK-010');
  });

  it('flags broad scopes in both string and list forms', () => {
    expect(ids({ ...good, scope: 'files:read admin' })).toContain('APC-TK-011');
    expect(ids({ ...good, scope: 'repo:*' })).toContain('APC-TK-011');
    expect(ids({ ...good, scp: ['full-access'] })).toContain('APC-TK-011');
    expect(ids({ ...good, scope: 'files:read mail:read' })).not.toContain('APC-TK-011');
  });

  it('does not treat words that merely contain "all" as broad', () => {
    expect(ids({ ...good, scope: 'calendar:read install' })).not.toContain('APC-TK-011');
  });

  it('checks lifetime and expiry', () => {
    const { exp, ...noExp } = good;
    void exp;
    expect(ids(noExp)).toContain('APC-TK-013');
    expect(ids({ ...good, exp: NOW + 10 * 86400 })).toContain('APC-TK-015');
    expect(ids({ ...good, exp: NOW - 5 })).toContain('APC-TK-014');
  });

  it('checks the issuer', () => {
    const { iss, ...noIss } = good;
    void iss;
    expect(ids(noIss)).toContain('APC-TK-016');
    expect(ids({ ...good, iss: 'http://auth.example.com' })).toContain('APC-TK-017');
  });

  it('reads a nested actor chain', () => {
    const r = inspectToken(jwt({ ...good, act: { sub: 'a', act: { sub: 'b' } } }), NOW);
    expect(r.facts.actors).toEqual(['a', 'b']);
  });

  it('lists other claims by name only and never prints their values', () => {
    const token = jwt({ ...good, email: 'someone@example.com', secret_thing: 'hunter2-value' });
    const r = inspectToken(token, NOW);
    expect(r.facts.otherClaims).toEqual(['email', 'secret_thing']);
    const text = formatTokenText(r) + formatTokenJson(r);
    expect(text).not.toContain('someone@example.com');
    expect(text).not.toContain('hunter2-value');
    expect(text).not.toContain(token);
    expect(text).not.toContain('c2lnbmF0dXJl');
  });

  it('sorts findings by severity and applies the threshold', () => {
    const r = inspectToken(jwt({ ...good, scope: 'admin', aud: undefined }), NOW);
    const order = r.findings.map((f) => f.severity);
    expect(order).toEqual([...order].sort((a, b) => ['high', 'medium', 'low', 'info'].indexOf(a) - ['high', 'medium', 'low', 'info'].indexOf(b)));
    expect(tokenMeetsThreshold(r, 'high')).toBe(true);
    expect(tokenMeetsThreshold(r, 'none')).toBe(false);
    expect(tokenMeetsThreshold(inspectToken(jwt(good), NOW), 'low')).toBe(false);
  });
});
