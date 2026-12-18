/** OWASP MCP Top 10 (beta). Ids and names only, so rules can say which risk they relate to. */
export const OWASP_URL = 'https://owasp.org/www-project-mcp-top-10/';

export const OWASP_MCP: Record<string, string> = {
  MCP01: 'Token mismanagement and secret exposure',
  MCP02: 'Privilege escalation via scope creep',
  MCP03: 'Tool poisoning',
  MCP04: 'Software supply chain attacks and dependency tampering',
  MCP05: 'Command injection and execution',
  MCP06: 'Prompt injection via contextual payloads',
  MCP07: 'Insufficient authentication and authorisation',
  MCP08: 'Lack of audit and telemetry',
  MCP09: 'Shadow MCP servers',
  MCP10: 'Context injection and over-sharing',
};

export function owaspLabel(id: string): string {
  return OWASP_MCP[id] ? `${id}: ${OWASP_MCP[id]}` : id;
}
