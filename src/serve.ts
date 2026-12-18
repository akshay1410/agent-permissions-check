import { createServer, type Server } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, normalize, resolve, sep } from 'node:path';

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function hostName(header: string | undefined): string {
  if (!header) return '';
  const end = header.startsWith('[') ? header.indexOf(']') + 1 : header.indexOf(':');
  return (end > 0 ? header.slice(0, end) : header).toLowerCase();
}

/** Resolve a URL path to a file inside root, or undefined when it falls outside or does not exist. */
export function resolveRequest(root: string, urlPath: string): string | undefined {
  let decoded: string;
  try {
    decoded = decodeURIComponent(urlPath.split('?')[0]?.split('#')[0] ?? '/');
  } catch {
    return undefined;
  }
  if (decoded.includes('\0')) return undefined;
  const base = resolve(root);
  let target = resolve(base, `.${normalize(`/${decoded}`)}`);
  if (target !== base && !target.startsWith(base + sep)) return undefined;
  if (existsSync(target) && statSync(target).isDirectory()) target = join(target, 'index.html');
  if (!existsSync(target) || !statSync(target).isFile()) return undefined;
  return target;
}

/** A static file server for the bundled web check. It only answers requests addressed to this machine. */
export function createLocalServer(root: string): Server {
  return createServer((req, res) => {
    const headers = {
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    };
    if (!LOCAL_HOSTS.has(hostName(req.headers.host))) {
      res.writeHead(403, headers).end('Forbidden');
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { ...headers, Allow: 'GET, HEAD' }).end('Method not allowed');
      return;
    }
    const file = resolveRequest(root, req.url ?? '/');
    if (!file) {
      const notFound = join(root, '404.html');
      const body = existsSync(notFound) ? readFileSync(notFound) : Buffer.from('Not found');
      res.writeHead(404, { ...headers, 'Content-Type': TYPES['.html'] as string }).end(req.method === 'HEAD' ? undefined : body);
      return;
    }
    const body = readFileSync(file);
    res
      .writeHead(200, { ...headers, 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream', 'Content-Length': body.length })
      .end(req.method === 'HEAD' ? undefined : body);
  });
}

/** Listen on the loopback address only, trying the next ports when one is taken. */
export function listenLocal(server: Server, port: number, tries = 10): Promise<number> {
  return new Promise((resolvePort, reject) => {
    let current = port;
    const attempt = (): void => {
      const onError = (err: NodeJS.ErrnoException): void => {
        if (err.code === 'EADDRINUSE' && port !== 0 && current < port + tries - 1) {
          current += 1;
          attempt();
        } else {
          reject(err);
        }
      };
      server.once('error', onError);
      server.listen(current, '127.0.0.1', () => {
        server.off('error', onError);
        const address = server.address();
        resolvePort(typeof address === 'object' && address ? address.port : current);
      });
    };
    attempt();
  });
}
