import { inlineCredentialLocations, isReference } from '../secrets';
import { LEARN } from '../links';
import type { Rule } from '../types';

export const inlineCredential: Rule = {
  id: 'APC-ID-001',
  control: 'identity',
  severity: 'high',
  title: 'Credential written directly in the config',
  rationale:
    'A secret stored in a config file is copied into backups, screenshots, repositories and chat. Anything that can read the file gets the same standing access as the agent.',
  fix: 'Do not write the secret in the file. Use an environment variable set outside it, or in VS Code an ${input:...} prompt. Then rotate the credential that was exposed.',
  sources: [LEARN.identity],
  covers: 'A credential written in the file',
  owasp: ['MCP01'],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      const where = inlineCredentialLocations(server);
      if (where.length > 0) {
        hits.push({ server, message: `Credential written in the file: ${where.join(', ')}.` });
      }
    }
    return hits;
  },
};

const AUTH_HEADER = /^(authorization|x-api-key|api-key|x-auth-token)$/i;

export const staticBearer: Rule = {
  id: 'APC-ID-002',
  control: 'identity',
  severity: 'low',
  title: 'Remote server authenticated with a fixed token',
  rationale:
    'A fixed token in a header makes the server see whoever owns the token, not the person using the agent, and the token is not tied to one service. An OAuth flow with a token meant for that server (RFC 8707 resource indicator) avoids both problems.',
  fix: 'If the server supports OAuth, let the client sign in so the token belongs to the person and to that server. Otherwise use the narrowest token the provider offers and keep it short-lived.',
  sources: [LEARN.identity, 'https://www.rfc-editor.org/rfc/rfc8707'],
  covers: 'A remote server using a fixed token',
  owasp: ['MCP01', 'MCP07'],
  check(file) {
    const hits = [];
    for (const server of file.servers) {
      if (server.transport !== 'http') continue;
      const header = Object.entries(server.headers).find(
        ([key, value]) => AUTH_HEADER.test(key) && value.trim().length > 0,
      );
      if (header) {
        const how = isReference(header[1]) ? 'taken from a variable' : 'written in the file';
        hits.push({
          server,
          message: `Sends a fixed credential in the ${header[0]} header (${how}).`,
        });
      }
    }
    return hits;
  },
};

export const identityRules: Rule[] = [inlineCredential, staticBearer];
