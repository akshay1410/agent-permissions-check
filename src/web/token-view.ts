import { inspectToken } from '../core/token';
import { renderToken } from './render-token';

const b64 = (o: unknown): string =>
  btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** A made-up token that shows several findings. The signature part is not a real signature. */
export function sampleToken(now: number = Math.floor(Date.now() / 1000)): string {
  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = {
    iss: 'http://auth.example.test',
    sub: 'jane@example.test',
    azp: 'notes-agent',
    scope: 'files:read files:write repo:*',
    iat: now,
    exp: now + 7 * 86400,
  };
  return `${b64(header)}.${b64(claims)}.c2FtcGxlLW5vdC1hLXJlYWwtc2lnbmF0dXJl`;
}

const byId = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
};

export function initTokenView(): { load: (text: string) => void } {
  const input = byId<HTMLTextAreaElement>('token-input');
  const output = byId('token-output');
  const empty = byId('token-empty');
  let timer: number | undefined;

  function update(): void {
    const text = input.value;
    if (text.trim() === '') {
      empty.hidden = false;
      output.hidden = true;
      output.replaceChildren();
      return;
    }
    empty.hidden = true;
    output.hidden = false;
    renderToken(output, inspectToken(text));
  }

  function load(text: string): void {
    input.value = text;
    update();
  }

  input.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(update, 200);
  });
  input.addEventListener('paste', () => window.setTimeout(update, 0));
  for (const id of ['token-sample', 'token-sample-empty']) {
    document.getElementById(id)?.addEventListener('click', () => load(sampleToken()));
  }
  byId('token-clear').addEventListener('click', () => {
    load('');
    input.focus();
  });
  return { load };
}
