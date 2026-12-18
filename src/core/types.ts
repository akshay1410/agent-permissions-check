export type Severity = 'high' | 'medium' | 'low' | 'info';

export type Control =
  | 'identity'
  | 'authorisation'
  | 'approval'
  | 'containment'
  | 'evidence';

export const CONTROLS: Control[] = [
  'identity',
  'authorisation',
  'approval',
  'containment',
  'evidence',
];

/** One MCP server entry, normalised across clients. */
export interface ServerEntry {
  name: string;
  /** Location inside the file, for example `mcpServers.github`. */
  pointer: string;
  transport: 'stdio' | 'http' | 'unknown';
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  /** Tools that run without asking. `'*'` means every tool. `null` means not configured. */
  autoApprove: string[] | '*' | null;
  /** Client-specific "trust everything from this server" switch (for example Gemini CLI `trust`). */
  trusted: boolean;
  disabled: boolean;
}

/** What an agent's own settings file lets it do. Today: Claude Code `settings.json`. */
export interface AgentSettings {
  kind: 'claude-code';
  /** `user` is the file in your home folder. `project` is shared in the repository. `local` is personal to one project. */
  scope: 'user' | 'project' | 'local';
  allow: string[];
  ask: string[];
  deny: string[];
  defaultMode?: string;
  additionalDirectories: string[];
  enableAllProjectMcpServers: boolean;
}

export interface ConfigFile {
  path: string;
  client: string;
  servers: ServerEntry[];
  warnings: string[];
  /** Set when the file is an agent settings file rather than an MCP server list. */
  agent?: AgentSettings;
}

export interface Hit {
  message: string;
  server?: ServerEntry;
  /** Where in the file, for hits that are not about one server, for example `permissions.allow[2]`. */
  pointer?: string;
  severity?: Severity;
}

export interface Rule {
  id: string;
  control: Control;
  severity: Severity;
  title: string;
  rationale: string;
  fix: string;
  sources: string[];
  /** Short phrase for the rules table: what the rule looks for. */
  covers: string;
  /** When the severity moves from the default, in words. */
  severityNote?: string;
  /** Matching OWASP MCP Top 10 ids, for example `MCP01`. Only where the match is clear. */
  owasp?: string[];
  check(file: ConfigFile): Hit[];
}

export interface Finding {
  ruleId: string;
  control: Control;
  severity: Severity;
  title: string;
  message: string;
  rationale: string;
  fix: string;
  file: string;
  server?: string;
  pointer?: string;
  learnMore?: string;
  owasp?: string[];
}

export type ControlStatus = 'findings' | 'no-findings' | 'not-assessable';

export interface ControlSummary {
  control: Control;
  status: ControlStatus;
  count: number;
}

export interface SuppressedFinding extends Finding {
  suppression: { reason: string; until?: string };
}

export interface ScanResult {
  files: ConfigFile[];
  findings: Finding[];
  controls: ControlSummary[];
  /** Findings hidden by a config file or --ignore, kept so reports can say how many. */
  suppressed?: SuppressedFinding[];
  /** Notes about the config file itself, for example an expired suppression. */
  notes?: string[];
}
