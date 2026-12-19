import { scan } from '../core/engine';
import type { LineRange } from '../core/locate';
import { parseConfig } from '../core/parse';
import { renderAnnotated, renderMessage, renderResults } from './render';
import { CAREFUL, RISKY, SETTINGS, SKILL, VSCODE } from './samples';
import { initLogsView, sampleLogs } from './logs-view';
import { initTokenView, sampleToken } from './token-view';
import { annotate, type Annotations } from './viewmodel';

const SAMPLE = `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/jane"],
      "alwaysAllow": ["read_file", "write_file"]
    },
    "web": { "command": "uvx", "args": ["mcp-server-fetch"] },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@latest"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "example-not-a-real-token-1234" }
    }
  }
}`;

const $ = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
};

const input = $<HTMLTextAreaElement>('input');
const output = $('output');
const empty = $('empty');
const annotatedList = $('annotated');
const tabEdit = $('tab-edit');
const tabAnnotated = $('tab-annotated');
const panelEdit = $('panel-edit');
const panelAnnotated = $('panel-annotated');

let annotations: Annotations | null = null;
let focusTimer: number | undefined;

type Tab = 'edit' | 'annotated';

function selectTab(tab: Tab, focus = false): void {
  const edit = tab === 'edit';
  tabEdit.setAttribute('aria-selected', String(edit));
  tabAnnotated.setAttribute('aria-selected', String(!edit));
  tabEdit.tabIndex = edit ? 0 : -1;
  tabAnnotated.tabIndex = edit ? -1 : 0;
  panelEdit.hidden = !edit;
  panelAnnotated.hidden = edit;
  if (focus) (edit ? tabEdit : tabAnnotated).focus();
}

function showRange(range: LineRange): void {
  selectTab('annotated');
  const rows = Array.from(annotatedList.children) as HTMLElement[];
  for (const row of rows) row.classList.remove('focus');
  for (let line = range.start; line <= range.end; line++) rows[line - 1]?.classList.add('focus');
  rows[range.start - 1]?.scrollIntoView?.({ block: 'center' });
  window.clearTimeout(focusTimer);
  focusTimer = window.setTimeout(() => {
    for (const row of rows) row.classList.remove('focus');
  }, 2200);
}

function showEmpty(): void {
  empty.hidden = false;
  output.hidden = true;
  annotations = null;
  annotatedList.replaceChildren();
  tabAnnotated.setAttribute('aria-disabled', 'true');
}

function update(): void {
  const text = input.value;
  if (text.trim() === '') {
    showEmpty();
    return;
  }
  empty.hidden = true;
  output.hidden = false;
  try {
    const file = parseConfig('pasted config', text);
    const result = scan([file]);
    annotations = annotate(text, result.findings);
    renderResults(output, { file, result, annotations, text, onShow: showRange });
    renderAnnotated(annotatedList, text, annotations);
    tabAnnotated.removeAttribute('aria-disabled');
  } catch (err) {
    annotations = null;
    annotatedList.replaceChildren();
    renderMessage(
      output,
      'This is not a config the tool can read yet',
      `${(err as Error).message} Paste the full text of an MCP config (JSON or Codex TOML), a settings file, or a skill or instruction file such as SKILL.md or AGENTS.md. Comments and trailing commas are fine in JSON.`,
    );
  }
}

let timer: number | undefined;
function updateSoon(): void {
  window.clearTimeout(timer);
  timer = window.setTimeout(update, 220);
}

function loadText(text: string): void {
  input.value = text;
  selectTab('edit');
  update();
}

input.addEventListener('input', updateSoon);
input.addEventListener('paste', () => window.setTimeout(update, 0));

for (const id of ['sample', 'sample-empty']) {
  document.getElementById(id)?.addEventListener('click', () => loadText(SAMPLE));
}
document.getElementById('sample-settings')?.addEventListener('click', () => loadText(SETTINGS));
document.getElementById('sample-skill')?.addEventListener('click', () => loadText(SKILL));
document.getElementById('sample-vscode')?.addEventListener('click', () => loadText(VSCODE));
$('clear').addEventListener('click', () => {
  input.value = '';
  selectTab('edit');
  update();
  input.focus();
});

async function readFile(file: File | undefined): Promise<void> {
  if (!file) return;
  if (file.size > 2_000_000) {
    renderMessage(output, 'That file is too large', 'Config files are small. Pick the MCP config itself.');
    empty.hidden = true;
    output.hidden = false;
    return;
  }
  loadText(await file.text());
}

$<HTMLInputElement>('file').addEventListener('change', (e) => {
  const target = e.currentTarget as HTMLInputElement;
  void readFile(target.files?.[0]);
  target.value = '';
});

input.addEventListener('dragover', (e) => {
  e.preventDefault();
  input.classList.add('dragging');
});
input.addEventListener('dragleave', () => input.classList.remove('dragging'));
input.addEventListener('drop', (e) => {
  e.preventDefault();
  input.classList.remove('dragging');
  void readFile(e.dataTransfer?.files?.[0]);
});

// Tabs: click, and arrow keys between the two.
tabEdit.addEventListener('click', () => selectTab('edit'));
tabAnnotated.addEventListener('click', () => {
  if (tabAnnotated.getAttribute('aria-disabled') !== 'true') selectTab('annotated');
});
for (const tab of [tabEdit, tabAnnotated]) {
  tab.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const goAnnotated = tab === tabEdit || e.key === 'End';
      if (e.key === 'Home') selectTab('edit', true);
      else if (goAnnotated && tabAnnotated.getAttribute('aria-disabled') !== 'true') selectTab('annotated', true);
      else if (!goAnnotated) selectTab('edit', true);
    }
  });
}
// Modes: Config, Token and Logs, with arrow keys between them.
type Mode = 'config' | 'token' | 'logs';
const MODES: Mode[] = ['config', 'token', 'logs'];
const modeTabs: Record<Mode, HTMLElement> = {
  config: $('mode-config'),
  token: $('mode-token'),
  logs: $('mode-logs'),
};
const modeViews: Record<Mode, HTMLElement> = {
  config: $('view-config'),
  token: $('view-token'),
  logs: $('view-logs'),
};
const tokenView = initTokenView();
const logsView = initLogsView();

function selectMode(mode: Mode, focus = false): void {
  for (const m of MODES) {
    const on = m === mode;
    modeTabs[m].setAttribute('aria-selected', String(on));
    modeTabs[m].tabIndex = on ? 0 : -1;
    modeViews[m].hidden = !on;
  }
  if (focus) modeTabs[mode].focus();
}

for (const m of MODES) {
  modeTabs[m].addEventListener('click', () => selectMode(m));
  modeTabs[m].addEventListener('keydown', (e) => {
    const i = MODES.indexOf(m);
    let next: Mode | undefined;
    if (e.key === 'ArrowRight') next = MODES[(i + 1) % MODES.length];
    else if (e.key === 'ArrowLeft') next = MODES[(i + MODES.length - 1) % MODES.length];
    else if (e.key === 'Home') next = MODES[0];
    else if (e.key === 'End') next = MODES[MODES.length - 1];
    if (next) {
      e.preventDefault();
      selectMode(next, true);
    }
  });
}

function applyHash(): void {
  const hash = window.location.hash;
  if (hash === '#token') selectMode('token');
  else if (hash === '#logs') selectMode('logs');
  else if (hash === '#logs-example') {
    selectMode('logs');
    logsView.load(sampleLogs());
  }
  else if (hash === '#sample' || hash === '#example') {
    selectMode('config');
    loadText(SAMPLE);
  } else if (hash === '#settings') {
    selectMode('config');
    loadText(SETTINGS);
  } else if (hash === '#vscode') {
    selectMode('config');
    loadText(VSCODE);
  } else if (hash === '#risky' || hash === '#careful') {
    selectMode('config');
    loadText(hash === '#risky' ? RISKY : CAREFUL);
  } else if (hash === '#risky-annotated') {
    selectMode('config');
    loadText(RISKY);
    selectTab('annotated');
  } else if (hash === '#token-example') {
    selectMode('token');
    tokenView.load(sampleToken());
  }
}

showEmpty();
applyHash();
window.addEventListener('hashchange', applyHash);
