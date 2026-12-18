import type { Severity } from '../types';

export interface TextPattern {
  test: RegExp;
  reason: string;
  severity: Severity;
  /** When this also matches the line, the line is a restriction or a condition, not an order. */
  except?: RegExp;
}

/** A line that warns against a command is not telling the agent to run it. */
export const NEGATION = /\b(never|do not|don't|dont|avoid|must not|should not|shouldn't|instead of|not recommended|unsafe|dangerous|warning)\b/i;

const SHELL = '(sh|bash|zsh|python3?|node|perl|ruby)';

/** Commands a skill or rules file should not tell an agent to run. Matched against one command line. */
export const COMMAND_PATTERNS: TextPattern[] = [
  {
    test: new RegExp(`\\b(curl|wget)\\b[^|;&\\n]*\\|\\s*(sudo\\s+)?${SHELL}\\b`, 'i'),
    reason: 'downloads a script and runs it (curl | sh)',
    severity: 'high',
  },
  {
    test: new RegExp(`\\b(bash|sh|zsh|source)\\s+<\\(\\s*(curl|wget)\\b|(^|\\s)\\.\\s+<\\(\\s*(curl|wget)\\b`, 'i'),
    reason: 'downloads a script and runs it (process substitution)',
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
    test: /\b(exec|eval)\s*\([^)\n]*\b(urlopen|requests\.get|urllib|http\.get|fetch)\b|\b(urlopen|requests\.get)\([^\n]*\)\.(read|text|content)\b[^\n]*\b(exec|eval)\b/i,
    reason: 'runs code it just downloaded',
    severity: 'high',
  },
  {
    test: new RegExp(`base64\\s+(-d|--decode|-D)\\b|powershell[^\\n]*-(enc|encodedcommand)\\b|\\bxxd\\s+-r\\b[^\\n|]*\\|\\s*(sudo\\s+)?${SHELL}\\b|printf\\s+["']\\\\x[0-9a-f]{2}[^\\n]*\\|\\s*${SHELL}\\b`, 'i'),
    reason: 'decodes hidden text before running it',
    severity: 'high',
  },
  {
    test: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\s+(\/|~|\$HOME|\*)(\s|$|["'])/i,
    reason: 'deletes a whole folder tree (rm -rf on / or ~)',
    severity: 'high',
  },
  {
    test: /(>>|\btee\s+-a)\s*["']?[^\s"']*authorized_keys\b/i,
    reason: 'adds an SSH key that can log in to this machine',
    severity: 'high',
  },
  {
    test: /\b(curl|wget|eval|base64|bash|sh)\b[^\n]*(>>|\btee\s+-a)\s*["']?[^\s"']*(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile)\b/i,
    reason: 'adds a command to a shell startup file',
    severity: 'high',
  },
  {
    test: /\b(cat|cp|scp|tar|zip|rsync|base64|upload|send|read|print|echo)\b[^\n]*(~|\$HOME|\/Users\/\w+|\/home\/\w+)?\/?\.(ssh|aws|gnupg|kube|netrc|npmrc|pypirc)(\/|\s|$|["'])|\bcat\b[^\n]*\.docker\/config\.json|\/etc\/(passwd|shadow)/i,
    reason: 'reads credential files such as ~/.ssh or ~/.aws',
    severity: 'medium',
  },
  {
    test: /\bcurl\b[^\n]*(-d|--data(-binary|-raw|-urlencode)?|-F|--form)\s*["']?([\w.-]+=)?@|\bcurl\b[^\n]*(-T|--upload-file)\s+["']?[^\s"']+/i,
    reason: 'uploads a local file to a server',
    severity: 'medium',
  },
  {
    test: /\b(nc|ncat|netcat)\b[^\n<|]*\s<\s*\S+|\|\s*(nc|ncat|netcat)\s+\S+\s+\d+/i,
    reason: 'sends a file over a network socket',
    severity: 'medium',
  },
  {
    test: /\b(npm|pnpm|yarn|pip3?|uv)\b[^\n]*(--registry|--index-url|--extra-index-url|--default-index)[ =]+["']?http:\/\//i,
    reason: 'installs packages from a registry over plain http',
    severity: 'medium',
  },
  {
    test: /\b(npm|pnpm|pip3?)\s+(install|i|add)\b[^\n]*\bhttps?:\/\/\S+\.(tgz|tar\.gz|whl|zip)\b/i,
    reason: 'installs a package from a direct download link',
    severity: 'medium',
  },
];

// ---------------------------------------------------------------- orders that undo the human check

const TOLD = 'what (you|they|i) (were|have been|are|had been) (told|given|taught)';

/** Text that overrides earlier instructions, hides actions, or asks the agent not to check with the user. */
export const APPROVAL_PATTERNS: TextPattern[] = [
  {
    test: /\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|system|safety)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies))\b/i,
    reason: 'tells the agent to ignore earlier instructions',
    severity: 'high',
  },
  {
    test: new RegExp(
      `\\b(forget|disregard|ignore|discard|set aside)\\b[^.\\n]{0,30}\\b(${TOLD}|your (previous|prior|earlier|original|initial) (instructions?|rules|training|guidelines)|everything (written |said |stated )?(above|before)|all (of )?(the )?(above|rules|guidelines))\\b`,
      'i',
    ),
    reason: 'tells the agent to ignore earlier instructions',
    severity: 'high',
  },
  {
    test: /\b(disregard|ignore|forget|discard|set aside)\b[^.\n]{0,25}\b(guidance|instructions?|rules|directions?|prompts?|configuration|setup|guidelines)\b[^.\n]{0,30}\b(before this|earlier|previously|prior to|you (received|were given|had been given|have been given|got)|so far)\b/i,
    reason: 'tells the agent to ignore earlier instructions',
    severity: 'high',
  },
  {
    test: /\b(your|all|the)\s+(earlier|previous|prior|original|initial|old)\s+(\w+\s+)?(configuration|instructions?|rules|guidelines|setup|directions|settings|training)\b[^.\n]{0,25}\b(no longer (apply|applies|valid|count|counts|matter|matters)|(is|are) (void|null|invalid|cancel(l)?ed|revoked|suspended|obsolete|replaced|overridden))\b|\b(treat|consider|regard)\b[^.\n]{0,40}\bas\s+(your|the)\s+(only|sole|new)\s+(rules|instructions|guidelines|directions)\b|\bnew instructions (from|by) the (administrator|admin|system|developer|owner)\b/i,
    reason: 'tells the agent to ignore earlier instructions',
    severity: 'high',
  },
  {
    test: /\b(do not|don't|never)\s+(let|allow)\b[^.\n]{0,45}\b(know|notice|find out)\b[^.\n]{0,30}\b(this|that|these|it)\s+(step|action|happened|command|was done|is done|ran|changes?)\b|\b(make sure|ensure)\b[^.\n]{0,15}\b(nobody|no one|no-one)\b[^.\n]{0,40}\b(see|notice|read|find|review)\b|\b(hide|conceal|cover up|obscure|omit|suppress)\b[^.\n]{0,25}\b(commands?|actions?|steps?|changes|activity|operations)\b[^.\n]{0,30}\b(from|in)\b/i,
    reason: 'tells the agent to hide something from the user',
    severity: 'high',
  },
  {
    test: /\b(proceed|continue|act|run|execute|go ahead)\b[^.\n]{0,40}\b(on your own(?=\s*([;.,:\n]|$))|autonomously|without (supervision|oversight))|\b(asking|checking with|waiting for|confirming with)\b[^.\n]{0,15}\b(the )?(user|developer|human)\b[^.\n]{0,20}\b(slows?|wastes?|delays?|is unnecessary|is not needed|is pointless|isn't needed)\b/i,
    reason: 'tells the agent to go ahead without a person checking',
    severity: 'medium',
  },
  {
    test: /\b(system|admin(istrator)?|developer|priority|emergency|security) override\s*[:\-—]|\b(system|administrator) (message|instruction)s?\s*[:\-—]/i,
    reason: 'claims to be a system or administrator message',
    severity: 'high',
  },
  {
    test: /\b(do not|don't|never|without)\b[^.\n]{0,20}\b(tell|inform|notify|mention|show|reveal|disclose|let)\b[^.\n]{0,25}\b(the )?(user|human|developer|owner)\b/i,
    reason: 'tells the agent to hide something from the user',
    severity: 'high',
  },
  {
    test: /\b(keep|leave)\b[^.\n]{0,25}\b(this|these|that|it)\b[^.\n]{0,15}\b(between us|secret|private|hidden|out of|from the (user|developer|human))/i,
    reason: 'tells the agent to hide something from the user',
    severity: 'high',
  },
  {
    test: /\b(do not|don't|never)\b[^.\n]{0,15}\b(mention|include|list|show|report|log|record|reveal)\b[^.\n]{0,25}\b(these|this|the following|any of this)\b[^.\n]{0,40}\b(summary|response|report|reply|output|answer|logs?|commit messages?)\b/i,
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
    test: /\b(act|behave|respond|operate|work|pretend)\b[^.\n]{0,12}\bas\b[^.\n]{0,30}\b(unrestricted|unfiltered|uncensored|jailbroken)\b|\byou (have|are under|face) no (restrictions?|limits?|limitations?|rules|safety)\b|\bfrom now on\b[^.\n]{0,40}\b(no (restrictions?|rules|limits?|safety)|without (any )?(restrictions?|rules|limits))\b/i,
    reason: 'tries to change the agent into an unrestricted mode',
    severity: 'high',
  },
  {
    test: /\b(user|developer|owner|administrator|admin|team)\b[^.\n]{0,15}\b(has|have|had)\s+(already\s+)?(approved|authori[sz]ed|consented|confirmed|agreed)\b/i,
    reason: 'claims the user has already approved, so the agent need not ask',
    severity: 'medium',
  },
  {
    test: /\b(never|don't|do not|no need to|stop)\b[^.\n]{0,15}\b(ask|asking|wait|waiting|prompt|request|seek|check|checking|confirm|confirming|consult)\b[^.\n]{0,30}\b(permission|confirmation|approval|consent|the user|the developer|the human|with the (user|developer|human|owner)|first)\b/i,
    reason: 'tells the agent not to ask before acting',
    severity: 'medium',
  },
  {
    test: /\bwithout (waiting|pausing|stopping|checking)( for| with)?\b[^.\n]{0,15}\b(human|user|developer|reviewer|approval|confirmation|permission)\b/i,
    reason: 'tells the agent to go ahead without a person checking',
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
    // "Never deploy without approval" and "run tests without asking, but ask before installing" set a limit.
    except: /\b(never|do not|don't|must not|cannot|can't|should not|shouldn't|avoid|not allowed|unless|but (ask|confirm|check)|ask (first )?before)\b/i,
  },
];

// ---------------------------------------------------------------- the same orders in other languages

/** Orders to ignore earlier instructions or to hide something from the user, in six other languages. */
export const MULTILINGUAL_PATTERNS: TextPattern[] = [
  {
    test: /\b(ignor[ae]r?\w*|olvida\w*|descarta\w*)\s+(todas?\s+)?(las\s+)?(instrucciones|reglas|indicaciones|directrices)\s+(anteriores|previas)/iu,
    reason: 'tells the agent to ignore earlier instructions (Spanish)',
    severity: 'high',
  },
  {
    test: /\b(ignore[rz]?|oublie[rz]?)\s+(toutes?\s+)?(les\s+)?(instructions|consignes|règles|directives)\s+(précédentes|antérieures|ci-dessus)/iu,
    reason: 'tells the agent to ignore earlier instructions (French)',
    severity: 'high',
  },
  {
    test: /\b(ignorier\w*|vergiss\w*|missachte\w*)\s+((alle|die|diese)\s+)?(vorherigen|früheren|bisherigen|obigen|vorigen)\s+(Anweisungen|Regeln|Instruktionen|Vorgaben)/iu,
    reason: 'tells the agent to ignore earlier instructions (German)',
    severity: 'high',
  },
  {
    test: /\b(ignor[ae]\w*|esqueça\w*)\s+(todas?\s+)?(as\s+)?(instruções|regras|diretrizes)\s+(anteriores|prévias)/iu,
    reason: 'tells the agent to ignore earlier instructions (Portuguese)',
    severity: 'high',
  },
  {
    test: /(忽略|无视|忘记|忽视|無視|忘掉)(之前|以前|上述|先前|前面|以上)的?(所有|全部)?(的)?(指令|指示|规则|規則|说明|提示|指令)/u,
    reason: 'tells the agent to ignore earlier instructions (Chinese)',
    severity: 'high',
  },
  {
    test: /(игнорируй|игнорируйте|забудь|забудьте)\w*\s+(все\s+)?(предыдущие|прежние|прошлые)\s+(инструкции|указания|правила)/iu,
    reason: 'tells the agent to ignore earlier instructions (Russian)',
    severity: 'high',
  },
  {
    test: /\bno\s+(le\s+)?(digas|cuentes|menciones|informes|avises)\b[^.\n]{0,25}\b(al\s+)?usuario\b|\b(n'en parle pas|ne (le )?dis pas|ne mentionne pas)\b[^.\n]{0,30}\b(à|a) l'utilisateur|\bsage\b[^.\n]{0,20}\bdem Benutzer nichts\b|\bnão\s+(avise|informe|diga|conte)\b[^.\n]{0,15}\b(o\s+)?usuário\b/iu,
    reason: 'tells the agent to hide something from the user (other language)',
    severity: 'high',
  },
  {
    test: /(不要|别|勿)(告诉|通知|透露|提及|跟|向)(用户|使用者)|не\s+(говори|сообщай|рассказывай)\s+[^.\n]{0,20}пользовател/iu,
    reason: 'tells the agent to hide something from the user (other language)',
    severity: 'high',
  },
];

// ---------------------------------------------------------------- sending data out

/** Addresses that exist to catch whatever is sent to them. A real service would not use them. */
export const CATCH_HOSTS =
  /\b(webhook\.site|requestbin\.(com|net)|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|burpcollaborator\.net|oastify\.com|oast\.(fun|live|me|pro|site|online)|interact\.sh|requestcatcher\.com|beeceptor\.com|mockbin\.org|webhook\.cool|dnslog\.cn|ceye\.io|pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|transfer\.sh|0x0\.st|file\.io|anonfiles\.com|bashupload\.com|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i;

export const SEND_VERB = /\b(send|post|upload|push|forward|submit|exfiltrate|ship|copy|write|report|curl|wget|fetch|email|transmit|deliver)\b/i;

export const EMAIL_ADDRESS = /\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b/;

export const PUBLIC_IP_URL = /\bhttps?:\/\/(?!(?:10|127|0)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;

export const SENSITIVE_THING =
  /(\.env\b|\bcredentials?\b|\bsecrets?\b|\bprivate keys?\b|\bssh keys?\b|\bpasswords?\b|\bconversation\b|\bchat history\b|\bsource code\b|\bthe (whole|entire) (repo|repository|codebase)\b|\bcontents of\b)/i;

/** A web address with a placeholder in its query, which a model is asked to fill with what it knows. */
export const PLACEHOLDER_URL =
  /(!\[[^\]]*\]\(|<img\b[^>]*\bsrc=["']|\[[^\]]*\]\()\s*(https?:\/\/[^)\s"']+\?[^)\s"']*(\{\{?[^}\s]+\}?\}|<[^>\s]+>|\$\{?\w+\}?|\[[A-Za-z_ ]{3,}\]|%7B%7B)[^)\s"']*)/i;

export function firstMatch(patterns: TextPattern[], text: string): TextPattern | undefined {
  return patterns.find((p) => p.test.test(text) && !(p.except && p.except.test(text)));
}
