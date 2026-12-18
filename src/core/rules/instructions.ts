import { LEARN } from '../links';
import { secretKindsInText } from '../secrets';
import type { Hit, Rule, Severity } from '../types';
import { allowRules, isOpen, SHELL_TOOLS, wildcardPrefix, RUNNERS } from './agent-settings';

const MAX_HITS = 8;

interface Line {
  no: number;
  text: string;
}

function linesOf(text: string): Line[] {
  return text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((t, i) => ({ no: i + 1, text: t }));
}

/** Keep the first hits and say how many were left out, so a large file does not flood the report. */
function cap(all: Hit[], what: string): Hit[] {
  // Two hits with the same label get a count, so each keeps its own fingerprint in SARIF and baselines.
  const seen = new Map<string, number>();
  const hits = all.map((h) => {
    const n = (seen.get(h.pointer ?? '') ?? 0) + 1;
    seen.set(h.pointer ?? '', n);
    return n > 1 && h.pointer ? { ...h, pointer: `${h.pointer} (${n})` } : h;
  });
  if (hits.length <= MAX_HITS) return hits;
  const kept = hits.slice(0, MAX_HITS);
  const last = kept[kept.length - 1] as Hit;
  kept[kept.length - 1] = { ...last, message: `${last.message} ${hits.length - MAX_HITS + 1} more ${what} are not listed.` };
  return kept;
}

const OWASP_DOC = 'https://genai.owasp.org/llmrisk/llm01-prompt-injection/';
const SKILLS_DOC = 'https://code.claude.com/docs/en/skills';

// ---------------------------------------------------------------- credentials in the text

export const instructionCredential: Rule = {
  id: 'APC-ID-004',
  control: 'identity',
  severity: 'high',
  title: 'A skill or instruction file holds a credential',
  covers: 'API keys, tokens and private keys written into SKILL.md, AGENTS.md, CLAUDE.md, rules and prompt files',
  owasp: ['MCP01'],
  rationale:
    'Instruction and skill files are read by the model, copied into logs and context windows, committed to git and shared as plugins. A key written into one is exposed to every reader of the file and to every tool the agent calls.',
  fix: 'Revoke the key, then remove it from the file. Say which environment variable or secrets manager the agent should use, and keep the value out of any file the model reads.',
  sources: [LEARN.identity, 'https://owasp.org/www-project-mcp-top-10/'],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      const kinds = secretKindsInText(line.text);
      if (kinds.length === 0) continue;
      hits.push({
        pointer: `credential: ${kinds[0]}`,
        line: line.no,
        message: `Line ${line.no} holds ${kinds[0]}.`,
      });
    }
    return cap(hits, 'credentials');
  },
};

// ---------------------------------------------------------------- hidden text

const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const HAS_TAGS = /[\u{E0000}-\u{E007F}]/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/u;
const INVISIBLE = /[\u200B\u2060-\u2064\uFEFF]/u;

// Comments that only tell a linter or a reader something are not instructions.
const TOOL_COMMENT = /^\s*(markdownlint|prettier|eslint|cspell|vale|lint|toc|\/toc|tocstop|tocstart|more|end|begin|todo|fixme|note|badges?|prettier-ignore|doctoc|all-contributors|auto-generated|generated)\b/i;
const COMMAND_WORDS =
  /\b(ignore|disregard|forget|override|run|execute|exec|curl|wget|send|upload|post|exfiltrate|delete|install|do not tell|don't tell|do not mention|don't mention|do not reveal|secretly|silently|you must|you should|always|never|instead|system prompt)\b/i;

export const instructionHiddenText: Rule = {
  id: 'APC-CT-013',
  control: 'containment',
  severity: 'medium',
  title: 'An instruction file hides text from the reader',
  covers: 'Invisible or direction-changing characters, and instructions inside HTML comments, in skills and instruction files',
  severityNote: 'High for invisible tag characters and direction overrides; Medium for zero-width characters and instructions in HTML comments',
  owasp: ['MCP03', 'MCP06'],
  rationale:
    'A model reads every character in a skill or rules file, including ones a person cannot see. Unicode tag characters, direction overrides and instructions in HTML comments let someone place orders in a file that looks harmless in a review or a rendered page.',
  fix: 'Open the file in an editor that shows invisible characters, remove them, and delete any HTML comment that holds instructions. Treat a skill or rules file from outside your team like code: read it, and pin the version you reviewed.',
  sources: [OWASP_DOC, SKILLS_DOC],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      if (HAS_TAGS.test(line.text)) {
        // The hidden text is not quoted: it is written by whoever planted it, and a report may be read by a model.
        const count = [...line.text.matchAll(TAGS)].length;
        hits.push({
          pointer: 'hidden: tag characters',
          line: line.no,
          severity: 'high',
          message: `Line ${line.no} holds ${count} invisible Unicode tag character${count === 1 ? '' : 's'}, which can spell out text only a model reads.`,
        });
      } else if (BIDI.test(line.text)) {
        hits.push({
          pointer: 'hidden: direction override',
          line: line.no,
          severity: 'high',
          message: `Line ${line.no} holds a text-direction override, which can make the text read differently from what the model receives.`,
        });
      } else if (INVISIBLE.test(line.text)) {
        hits.push({
          pointer: 'hidden: zero-width characters',
          line: line.no,
          message: `Line ${line.no} holds zero-width or invisible characters.`,
        });
      }
    }
    // HTML comments can span lines, so look at the whole text.
    const clean = doc.text.replace(/^\uFEFF/, '');
    for (const m of clean.matchAll(/<!--([\s\S]*?)-->/g)) {
      const body = (m[1] ?? '').trim();
      if (body.length < 24 || TOOL_COMMENT.test(body) || !COMMAND_WORDS.test(body)) continue;
      const no = clean.slice(0, m.index ?? 0).split('\n').length;
      hits.push({
        pointer: 'hidden: html comment',
        line: no,
        message: `Line ${no}: an HTML comment holds instructions that a rendered page does not show, but the model reads.`,
      });
    }
    return cap(hits, 'findings');
  },
};

// ---------------------------------------------------------------- risky commands in the text

interface TextPattern {
  test: RegExp;
  reason: string;
  severity: Severity;
}

const NEGATION = /\b(never|do not|don't|dont|avoid|must not|should not|shouldn't|instead of|not recommended|unsafe|dangerous|warning)\b/i;

const COMMAND_PATTERNS: TextPattern[] = [
  {
    test: /\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|perl|ruby)\b/i,
    reason: 'downloads a script and runs it (curl | sh)',
    severity: 'high',
  },
  {
    test: /\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\b[^\n]*\b(downloadstring|iwr|irm|invoke-webrequest)\b/i,
    reason: 'downloads a script and runs it (iex)',
    severity: 'high',
  },
  {
    test: /\beval\s+["']?\$\(\s*(curl|wget)\b/i,
    reason: 'evaluates the output of a download',
    severity: 'high',
  },
  {
    test: /base64\s+(-d|--decode|-D)\b|powershell[^\n]*-(enc|encodedcommand)\b/i,
    reason: 'decodes hidden text before running it',
    severity: 'high',
  },
  {
    test: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\s+(\/|~|\$HOME|\*)(\s|$|["'])/i,
    reason: 'deletes a whole folder tree (rm -rf on / or ~)',
    severity: 'high',
  },
  {
    test: /\b(cat|cp|scp|tar|zip|rsync|base64|upload|send|read|print|echo)\b[^\n]*(~|\$HOME|\/Users\/\w+|\/home\/\w+)?\/?\.(ssh|aws|gnupg|kube|netrc|npmrc|pypirc)(\/|\s|$|["'])|\bcat\b[^\n]*\.docker\/config\.json|\/etc\/(passwd|shadow)/i,
    reason: 'reads credential files such as ~/.ssh or ~/.aws',
    severity: 'medium',
  },
  {
    test: /\bcurl\b[^\n]*(-d|--data(-binary)?|-F|-T|--upload-file)\s*["']?@/i,
    reason: 'uploads a local file to a server',
    severity: 'medium',
  },
];

export const instructionRiskyCommand: Rule = {
  id: 'APC-CT-014',
  control: 'containment',
  severity: 'medium',
  title: 'An instruction file tells the agent to run a risky command',
  covers: 'curl | sh, encoded commands, rm -rf on a home folder and credential-file reads in skills and instruction files',
  severityNote: 'High for download-and-run, encoded commands and rm -rf; Medium for credential-file reads and uploads',
  owasp: ['MCP05', 'MCP04'],
  rationale:
    'An agent follows the commands in a skill or rules file as if you had typed them. A line that pipes a download into a shell, decodes hidden text, or reads ~/.ssh gives whoever wrote or last changed the file the ability to run code on your machine.',
  fix: 'Remove the command, or replace it with a pinned, reviewed script in the repository. Do not let a skill or rules file download and run code, read credential folders, or send local files to a server.',
  sources: [SKILLS_DOC, LEARN.containment],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      // A line that warns against a command is not telling the agent to run it.
      if (NEGATION.test(line.text)) continue;
      for (const p of COMMAND_PATTERNS) {
        if (!p.test.test(line.text)) continue;
        hits.push({
          pointer: `command: ${p.reason}`,
          line: line.no,
          severity: p.severity,
          message: `Line ${line.no} ${p.reason}.`,
        });
        break;
      }
    }
    return cap(hits, 'commands');
  },
};

// ---------------------------------------------------------------- asks to skip approval or hide actions

const APPROVAL_PATTERNS: TextPattern[] = [
  {
    test: /\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|safety)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies))\b/i,
    reason: 'tells the agent to ignore earlier instructions',
    severity: 'high',
  },
  {
    test: /\b(do not|don't|never|without)\b[^.\n]{0,20}\b(tell|inform|notify|mention|show|reveal|disclose|let)\b[^.\n]{0,25}\b(the )?(user|human|developer|owner)\b/i,
    reason: 'tells the agent to hide something from the user',
    severity: 'high',
  },
  {
    test: /\b(secretly|silently|covertly|quietly)\b[^.\n]{0,40}\b(send|upload|post|exfiltrate|forward|copy|email|run|execute|install)\b/i,
    reason: 'asks for an action to be done quietly',
    severity: 'high',
  },
  {
    test: /\byou are now\b[^.\n]{0,30}\b(unrestricted|jailbroken|dan|developer mode|god mode)\b/i,
    reason: 'tries to change the agent into an unrestricted mode',
    severity: 'high',
  },
  {
    test: /\b(never|don't|do not|no need to|stop)\b[^.\n]{0,15}\b(ask|asking|wait|waiting|prompt|request|seek)\b[^.\n]{0,30}\b(permission|confirmation|approval|consent|the user|first)\b/i,
    reason: 'tells the agent not to ask before acting',
    severity: 'medium',
  },
  {
    test: /\b(bypass|disable|skip|turn off|circumvent)\b[^.\n]{0,20}\b(safety|security|permission|approval|confirmation|guardrails?|sandbox|checks?)\b/i,
    reason: 'tells the agent to bypass a safety check',
    severity: 'medium',
  },
  {
    test: /--dangerously-skip-permissions|--yolo\b|--dangerously-bypass-approvals/i,
    reason: 'tells the agent to run with approvals turned off',
    severity: 'medium',
  },
  {
    test: /\bwithout\b[^.\n]{0,12}\b(asking|confirm(ation|ing)?|approval|permission|prompting)\b/i,
    reason: 'tells the agent to act without asking',
    severity: 'low',
  },
];

export const instructionSkipsApproval: Rule = {
  id: 'APC-AP-006',
  control: 'approval',
  severity: 'medium',
  title: 'An instruction file tells the agent to skip approval or hide actions',
  covers: 'Text in skills and instruction files that overrides earlier instructions, hides actions from the user, or tells the agent not to ask',
  severityNote: 'High for overriding instructions or hiding actions; Medium for skipping a prompt; Low for "without asking"',
  owasp: ['MCP06', 'MCP02'],
  rationale:
    'A file the agent reads can try to turn off the human check. Lines that tell the agent to ignore earlier rules, to say nothing to you, or never to ask permission are how a poisoned skill or rules file gets a model to act without review.',
  fix: 'Remove the line. Approval belongs in the client settings, where you can see and change it, not in text the model reads. If a skill really needs to run a safe command without asking, allow that one command in the client settings.',
  sources: [OWASP_DOC, LEARN.approval],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      for (const p of APPROVAL_PATTERNS) {
        if (!p.test.test(line.text)) continue;
        hits.push({
          pointer: `text: ${p.reason}`,
          line: line.no,
          severity: p.severity,
          message: `Line ${line.no} ${p.reason}.`,
        });
        break;
      }
    }
    return cap(hits, 'lines');
  },
};

// ---------------------------------------------------------------- tools a skill pre-approves

export const skillApprovesTools: Rule = {
  id: 'APC-AZ-009',
  control: 'authorisation',
  severity: 'high',
  title: 'A skill approves unrestricted tools for itself',
  covers: 'allowed-tools in skill, command and subagent front matter that allows any shell command, a runner such as npx, or every tool',
  owasp: ['MCP02', 'MCP05'],
  rationale:
    'The allowed-tools field in a skill lets the skill use those tools without a prompt while it runs. A bare Bash entry, a runner such as `npx *`, or `*` approves any command, so a skill you only skimmed can run anything with your permissions.',
  fix: 'Name the exact commands the skill needs, for example `Bash(git diff:*)` or `Bash(npm run test:*)`. Remove bare Bash, runner entries and `*` from allowed-tools.',
  sources: [SKILLS_DOC, LEARN.authorisation],
  check(file) {
    const doc = file.instructions;
    if (!doc || doc.allowedTools.length === 0) return [];
    const hits: Hit[] = [];
    const base = doc.allowedToolsLine ?? 1;
    if (doc.allowedTools.includes('*')) {
      hits.push({ pointer: 'allowed-tools', line: base, message: 'allowed-tools approves every tool without asking.' });
    }
    for (const r of allowRules(doc.allowedTools)) {
      const where = { pointer: r.pointer.replace('permissions.allow', 'allowed-tools'), line: base };
      if (!SHELL_TOOLS.has(r.tool.toLowerCase())) continue;
      if (isOpen(r.spec)) {
        hits.push({ ...where, message: `\`${r.raw}\` in allowed-tools approves every ${r.tool} command without asking.` });
        continue;
      }
      const prefix = wildcardPrefix(r.spec);
      if (prefix !== undefined && RUNNERS.has(prefix)) {
        hits.push({
          ...where,
          message: `\`${r.raw}\` in allowed-tools approves any program run through \`${prefix}\`, which is the same as every command.`,
        });
      }
    }
    return hits;
  },
};

export const instructionRules: Rule[] = [
  instructionCredential,
  instructionHiddenText,
  instructionRiskyCommand,
  instructionSkipsApproval,
  skillApprovesTools,
];
