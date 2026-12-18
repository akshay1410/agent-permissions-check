import type { Control, Severity } from './types';

/**
 * Inspect a JWT access token without verifying it.
 *
 * Works only from the token itself: no keys, no network. It answers "what does this token say
 * about who is acting, for what, and for how long?". It cannot say whether the token is genuine.
 * The token text is never copied into the report.
 */

export interface TokenFinding {
  id: string;
  control: Control;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
}

export interface TokenFacts {
  issuer?: string;
  subject?: string;
  /** Acting party chain, outermost (current actor) first. */
  actors: string[];
  authorizedActor?: string;
  audience: string[];
  authorizedParty?: string;
  scopes: string[];
  issuedAt?: number;
  expiresAt?: number;
  /** Seconds between issue and expiry, when both are present. */
  lifetime?: number;
  algorithm?: string;
  /** Names of other claims present, so the reader knows they were not examined. */
  otherClaims: string[];
}

export interface TokenReport {
  /** False when the input is not a three-part JWT (for example an opaque token). */
  readable: boolean;
  facts: TokenFacts;
  findings: TokenFinding[];
  /** Always true: this check does not verify the signature. */
  signatureNotVerified: true;
}

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

const BROAD_SCOPE = /(^|[:._/-])(\*|all|admin|root|full[-_]?access|owner|superuser)($|[:._/-])/i;
export const isBroadScope = (scope: string): boolean => BROAD_SCOPE.test(scope);
const KNOWN_CLAIMS = new Set([
  'iss', 'sub', 'aud', 'azp', 'client_id', 'scope', 'scp', 'exp', 'iat', 'nbf', 'act', 'may_act',
]);

function decodeSegment(segment: string): unknown {
  const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function asNumber(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function asStringList(v: unknown): string[] {
  if (typeof v === 'string') return v.length > 0 ? [v] : [];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string' && x.length > 0);
  return [];
}

function actorLabel(a: unknown): string {
  if (!isRecord(a)) return 'unknown';
  return asString(a.sub) ?? asString(a.client_id) ?? 'unnamed actor';
}

function actorChain(act: unknown): string[] {
  const chain: string[] = [];
  let cur: unknown = act;
  while (isRecord(cur) && chain.length < 10) {
    chain.push(actorLabel(cur));
    cur = cur.act;
  }
  return chain;
}

export function formatDuration(seconds: number): string {
  const s = Math.abs(Math.round(seconds));
  if (s < 90) return `${s} seconds`;
  if (s < 5400) return `${Math.round(s / 60)} minutes`;
  if (s < 172800) return `${Math.round(s / 3600)} hours`;
  return `${Math.round(s / 86400)} days`;
}

const EMPTY_FACTS = (): TokenFacts => ({
  actors: [],
  audience: [],
  scopes: [],
  otherClaims: [],
});

/** Find the token inside whatever was pasted: a bare token, a header line, a curl command, or a JSON response. */
export function extractToken(input: string): string {
  const text = input.trim();
  if (text.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (isRecord(parsed)) {
        for (const key of ['access_token', 'id_token', 'token', 'accessToken', 'jwt']) {
          const value = parsed[key];
          if (typeof value === 'string' && value.trim() !== '') return extractToken(value);
        }
      }
    } catch {
      // not JSON after all: fall through to the text search
    }
  }
  const found = /eyJ[A-Za-z0-9_-]*={0,2}\.[A-Za-z0-9_-]*={0,2}\.[A-Za-z0-9_=-]*/.exec(text);
  if (found) return found[0].replace(/=+(?=\.|$)/g, '');
  return text
    .replace(/^authorization\s*:\s*/i, '')
    .replace(/^bearer\s+/i, '')
    .replace(/^["'`]+|["'`,;]+$/g, '')
    .replace(/\s+/g, '');
}

export function inspectToken(input: string, nowSeconds: number = Math.floor(Date.now() / 1000)): TokenReport {
  const raw = extractToken(input);
  const unreadable = (message: string): TokenReport => ({
    readable: false,
    facts: EMPTY_FACTS(),
    signatureNotVerified: true,
    findings: [
      {
        id: 'APC-TK-001',
        control: 'identity',
        severity: 'info',
        title: 'Token cannot be read here',
        message,
        fix: 'For an opaque token, ask the issuer\'s introspection endpoint (RFC 7662). For a JWT, paste the whole token including both dots.',
      },
    ],
  });

  const parts = raw.split('.');
  if (parts.length === 5) {
    return unreadable('This looks like an encrypted token (five parts). Its claims cannot be read without the key.');
  }
  if (parts.length !== 3 || parts.some((p, i) => i < 2 && p.length === 0)) {
    return unreadable(
      parts.length === 1
        ? `The input has no dots, so it is not a JWT. It may be an opaque token (${raw.length} characters). Nothing can be said about it from here.`
        : `The input has ${parts.length} dot-separated parts, and a JWT has three. It may be cut short, or an opaque token.`,
    );
  }

  let header: unknown;
  let claims: unknown;
  try {
    header = decodeSegment(parts[0]!);
    claims = decodeSegment(parts[1]!);
  } catch {
    return unreadable('The first two parts are not valid base64url JSON, so this is not a JWT.');
  }
  if (!isRecord(header) || !isRecord(claims)) {
    return unreadable('The token header or payload is not a JSON object.');
  }

  const facts = EMPTY_FACTS();
  facts.algorithm = asString(header.alg);
  facts.issuer = asString(claims.iss);
  facts.subject = asString(claims.sub);
  facts.audience = asStringList(claims.aud);
  facts.authorizedParty = asString(claims.azp) ?? asString(claims.client_id);
  facts.issuedAt = asNumber(claims.iat);
  facts.expiresAt = asNumber(claims.exp);
  if (facts.issuedAt !== undefined && facts.expiresAt !== undefined) {
    facts.lifetime = facts.expiresAt - facts.issuedAt;
  }
  facts.scopes = asStringList(claims.scp);
  if (typeof claims.scope === 'string') {
    facts.scopes = [...new Set([...facts.scopes, ...claims.scope.split(/\s+/).filter(Boolean)])];
  } else if (Array.isArray(claims.scope)) {
    facts.scopes = [...new Set([...facts.scopes, ...asStringList(claims.scope)])];
  }
  facts.actors = actorChain(claims.act);
  if (isRecord(claims.may_act)) facts.authorizedActor = actorLabel(claims.may_act);
  facts.otherClaims = Object.keys(claims).filter((k) => !KNOWN_CLAIMS.has(k)).sort();

  const findings: TokenFinding[] = [];
  const add = (f: TokenFinding): void => void findings.push(f);

  // Signature algorithm.
  if (facts.algorithm === undefined || facts.algorithm.toLowerCase() === 'none') {
    add({
      id: 'APC-TK-002',
      control: 'identity',
      severity: 'high',
      title: 'Token is unsigned',
      message: 'The header declares no signature algorithm ("none"), so anyone could have written these claims.',
      fix: 'Reject unsigned tokens at the server. Do not trust any claim in this token.',
    });
  }

  // Who is acting.
  const own = facts.subject !== undefined && facts.subject === facts.authorizedParty;
  if (facts.actors.length > 0) {
    add({
      id: 'APC-TK-003',
      control: 'identity',
      severity: facts.actors.length > 3 ? 'low' : 'info',
      title: 'Delegation is recorded',
      message:
        facts.actors.length > 3
          ? `The act claim names ${facts.actors.length} parties in a chain. Only the outermost actor should be used for decisions; a long chain is hard to audit.`
          : 'The act claim names who is acting for the subject, so a server can tell the person from the agent.',
      fix: facts.actors.length > 3 ? 'Shorten the delegation chain, or record the chain in the audit log.' : 'Keep it. Log both the subject and the actor for every call.',
    });
  } else if (facts.subject === undefined) {
    add({
      id: 'APC-TK-004',
      control: 'identity',
      severity: 'medium',
      title: 'No subject',
      message: 'The token has no sub claim, so it does not say who it represents.',
      fix: 'Issue tokens that carry a subject (the user or the agent itself).',
    });
  } else if (own) {
    add({
      id: 'APC-TK-005',
      control: 'identity',
      severity: 'info',
      title: 'Agent acting as itself',
      message: 'The subject is the client itself. No person is attached to this token, so a person cannot be held to account for what it does.',
      fix: 'Fine for background jobs. For work done for a user, exchange the user\'s token for a delegated one (RFC 8693) so an act claim records the agent.',
    });
  } else if (facts.authorizedParty !== undefined) {
    add({
      id: 'APC-TK-006',
      control: 'identity',
      severity: 'low',
      title: 'User token with a client, but no actor recorded',
      message: `The token is for ${facts.subject} and was issued to client ${facts.authorizedParty}, but has no act claim. A server sees the user, not the agent.`,
      fix: 'Use token exchange (RFC 8693) to issue a delegated token with an act claim for the agent.',
    });
  } else {
    add({
      id: 'APC-TK-007',
      control: 'identity',
      severity: 'medium',
      title: 'Cannot tell the person from the agent',
      message: 'The token names a subject but neither a client nor an actor. If an agent presents it, the server will treat the agent as that person.',
      fix: 'Issue delegated tokens with an act claim (RFC 8693), and include the client in azp or client_id.',
    });
  }

  // Audience.
  if (facts.audience.length === 0) {
    add({
      id: 'APC-TK-008',
      control: 'authorisation',
      severity: 'medium',
      title: 'Not bound to a server',
      message: 'The token has no aud claim, so any server that trusts the issuer could accept it. That makes replay and token passthrough possible.',
      fix: 'Request the token with a resource parameter (RFC 8707) so the audience is the one MCP server, and have the server reject other audiences.',
    });
  } else if (facts.audience.some((a) => a === '*')) {
    add({
      id: 'APC-TK-009',
      control: 'authorisation',
      severity: 'high',
      title: 'Audience is a wildcard',
      message: 'The audience is "*", so the token is not limited to one server.',
      fix: 'Issue the token for one resource (RFC 8707).',
    });
  } else if (facts.audience.length > 1) {
    add({
      id: 'APC-TK-010',
      control: 'authorisation',
      severity: 'low',
      title: 'Token is valid at several servers',
      message: `The audience lists ${facts.audience.length} servers. A leak at one is usable at the others.`,
      fix: 'Prefer one token per server.',
    });
  }

  // Scopes.
  const broad = facts.scopes.filter((s) => BROAD_SCOPE.test(s));
  if (broad.length > 0) {
    add({
      id: 'APC-TK-011',
      control: 'authorisation',
      severity: 'high',
      title: 'Broad scope',
      message: `The scope list contains ${broad.map((s) => `"${s}"`).join(', ')}, which grants wide access in one step.`,
      fix: 'Start with the smallest read scope and ask for more only when a tool needs it (step-up).',
    });
  } else if (facts.scopes.length > 10) {
    add({
      id: 'APC-TK-012',
      control: 'authorisation',
      severity: 'low',
      title: 'Many scopes',
      message: `The token carries ${facts.scopes.length} scopes. Clients often request everything a server lists.`,
      fix: 'Request only the scopes the task needs.',
    });
  }

  // Lifetime.
  if (facts.expiresAt === undefined) {
    add({
      id: 'APC-TK-013',
      control: 'identity',
      severity: 'high',
      title: 'Token never expires',
      message: 'There is no exp claim, so a leaked token works until it is revoked by hand.',
      fix: 'Issue short-lived access tokens and use refresh tokens with rotation.',
    });
  } else if (facts.expiresAt <= nowSeconds) {
    add({
      id: 'APC-TK-014',
      control: 'identity',
      severity: 'info',
      title: 'Token has expired',
      message: `It expired ${formatDuration(nowSeconds - facts.expiresAt)} ago. The rest of the report describes how it was issued.`,
      fix: 'Nothing to fix. Check a current token.',
    });
  } else if (facts.lifetime !== undefined && facts.lifetime > 86400) {
    add({
      id: 'APC-TK-015',
      control: 'identity',
      severity: 'medium',
      title: 'Long-lived token',
      message: `The token is valid for ${formatDuration(facts.lifetime)}. A leak stays useful for that long.`,
      fix: 'Shorten access token lifetime to an hour or less.',
    });
  }

  // Issuer.
  if (facts.issuer === undefined) {
    add({
      id: 'APC-TK-016',
      control: 'identity',
      severity: 'low',
      title: 'No issuer',
      message: 'The token has no iss claim, so a server cannot tell which authorization server vouches for it.',
      fix: 'Include iss and have servers accept only issuers they trust.',
    });
  } else if (!facts.issuer.startsWith('https://')) {
    add({
      id: 'APC-TK-017',
      control: 'identity',
      severity: 'medium',
      title: 'Issuer is not an https address',
      message: `The issuer is "${facts.issuer}". Issuer metadata fetched over plain http can be altered in transit.`,
      fix: 'Serve the authorization server over https.',
    });
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.id.localeCompare(b.id));
  return { readable: true, facts, findings, signatureNotVerified: true };
}

export function formatTokenText(report: TokenReport): string {
  const out: string[] = [];
  const f = report.facts;
  out.push('Token check (the signature is not verified; this reads the claims only)');
  if (!report.readable) {
    for (const finding of report.findings) out.push('', finding.message, `Next: ${finding.fix}`);
    return out.join('\n');
  }
  const when = (t?: number): string => (t === undefined ? 'not set' : new Date(t * 1000).toISOString());
  out.push('');
  out.push(`  Who it is for   ${f.subject ?? 'not set'}`);
  out.push(`  Acting party    ${f.actors.length > 0 ? f.actors.join(' <- ') : 'not recorded'}`);
  out.push(`  Client          ${f.authorizedParty ?? 'not set'}`);
  out.push(`  Issuer          ${f.issuer ?? 'not set'}`);
  out.push(`  Audience        ${f.audience.length > 0 ? f.audience.join(', ') : 'not set'}`);
  out.push(`  Scopes          ${f.scopes.length > 0 ? f.scopes.join(' ') : 'none listed'}`);
  out.push(`  Issued          ${when(f.issuedAt)}`);
  out.push(`  Expires         ${when(f.expiresAt)}${f.lifetime !== undefined ? ` (lifetime ${formatDuration(f.lifetime)})` : ''}`);
  out.push(`  Algorithm       ${f.algorithm ?? 'not set'}`);
  if (f.otherClaims.length > 0) out.push(`  Not examined    ${f.otherClaims.join(', ')}`);
  out.push('');
  if (report.findings.length === 0) out.push('No findings.');
  for (const finding of report.findings) {
    out.push(`${finding.severity.toUpperCase().padEnd(6)} ${finding.id}  ${finding.title}`);
    out.push(`       ${finding.message}`);
    out.push(`       Fix: ${finding.fix}`);
  }
  return out.join('\n');
}

export function formatTokenJson(report: TokenReport): string {
  return JSON.stringify(report, null, 2);
}

export function tokenMeetsThreshold(report: TokenReport, failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  const limit = SEVERITY_ORDER[failOn];
  return report.findings.some((f) => SEVERITY_ORDER[f.severity] <= limit);
}
