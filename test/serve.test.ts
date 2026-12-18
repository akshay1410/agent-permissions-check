import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createLocalServer, listenLocal, resolveRequest } from '../src/serve';

let root: string;
let server: Server;
let port: number;

beforeAll(async () => {
  const base = mkdtempSync(join(tmpdir(), 'apc-serve-'));
  root = join(base, 'site');
  mkdirSync(join(root, 'check'), { recursive: true });
  writeFileSync(join(root, 'check', 'index.html'), '<h1>check</h1>');
  writeFileSync(join(root, 'app.js'), 'x');
  writeFileSync(join(root, '404.html'), 'gone');
  writeFileSync(join(base, 'secret.txt'), 'secret');
  server = createLocalServer(root);
  port = await listenLocal(server, 0);
});

afterAll(() => {
  server.close();
  rmSync(join(root, '..'), { recursive: true, force: true });
});

const get = (path: string) => fetch(`http://127.0.0.1:${port}${path}`);

describe('apc serve', () => {
  it('serves a folder index and a file with the right type', async () => {
    const page = await get('/check/');
    expect(page.status).toBe(200);
    expect(page.headers.get('content-type')).toContain('text/html');
    expect(await page.text()).toBe('<h1>check</h1>');
    expect((await get('/app.js')).headers.get('content-type')).toContain('javascript');
  });

  it('answers 404 with the not-found page', async () => {
    const res = await get('/nope');
    expect(res.status).toBe(404);
    expect(await res.text()).toBe('gone');
  });

  it('does not leave the served folder', async () => {
    expect(resolveRequest(root, '/../secret.txt')).toBeUndefined();
    expect(resolveRequest(root, '/%2e%2e/secret.txt')).toBeUndefined();
    expect(resolveRequest(root, '/check/%00')).toBeUndefined();
    const res = await get('/..%2fsecret.txt');
    expect(res.status).toBe(404);
  });

  it('refuses requests addressed to another host name', async () => {
    const status = await new Promise<number>((done, fail) => {
      const req = request({ host: '127.0.0.1', port, path: '/check/', headers: { host: 'evil.example' } }, (res) => {
        res.resume();
        done(res.statusCode ?? 0);
      });
      req.on('error', fail);
      req.end();
    });
    expect(status).toBe(403);
  });

  it('refuses methods other than GET and HEAD', async () => {
    const res = await fetch(`http://127.0.0.1:${port}/check/`, { method: 'POST' });
    expect(res.status).toBe(405);
  });

  it('moves to the next port when one is taken', async () => {
    const other = createLocalServer(root);
    const first = await listenLocal(other, 0);
    const second = createLocalServer(root);
    const next = await listenLocal(second, first);
    expect(next).toBeGreaterThan(first);
    other.close();
    second.close();
  });
});
