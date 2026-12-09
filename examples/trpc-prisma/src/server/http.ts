// One node:http server for the page and the API, on one origin: the page's
// requests are same-origin, so the CSRF Origin check has one value to allow
// and no CORS is needed. /trpc goes to the fetch adapter; the client's pages
// get the page shell; built assets are served from dist/client (or by Vite in
// development). Every response carries the security headers.
import { readFileSync, readdirSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, join, relative, sep } from 'node:path';
import { isRoutePath } from '../routes';
import { TRPC_ENDPOINT, type TrpcHandler } from './trpc-handler';

/** The largest request body the API reads; every auth input is far smaller. */
const MAX_BODY_BYTES = 64 * 1024;

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json',
  '.txt': 'text/plain; charset=utf-8',
};

/** Serves the page shell for a client route, or an asset; null when it is neither. */
export interface PageSource {
  page(url: URL): Promise<string>;
  /** Answers the request itself and returns true, or returns false to fall through. */
  asset(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean>;
}

/** The production build: every file under dist/client, listed once at startup. */
export function builtPages(root: string): PageSource {
  const files = new Map<string, string>();

  const walk = (folder: string): void => {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);

      if (entry.isDirectory()) walk(path);
      else files.set(`/${relative(root, path).split(sep).join('/')}`, path);
    }
  };

  walk(root);

  const shell = files.get('/index.html');

  if (shell === undefined) throw new Error(`No ${root}/index.html: run \`npm run build\` first`);

  const html = readFileSync(shell, 'utf8');

  return {
    page: () => Promise.resolve(html),
    asset: (_req, res, url) => {
      // Only a file the build wrote: a request path never reaches the file system.
      const file = files.get(url.pathname);

      if (file === undefined || url.pathname === '/index.html') return Promise.resolve(false);

      res.statusCode = 200;
      res.setHeader('content-type', CONTENT_TYPES[extname(file)] ?? 'application/octet-stream');

      // Vite names each asset by its content hash, so it never changes.
      res.setHeader(
        'cache-control',
        url.pathname.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
      );

      res.end(readFileSync(file));

      return Promise.resolve(true);
    },
  };
}

class BodyTooLarge extends Error {}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;

    if (size > MAX_BODY_BYTES) throw new BodyTooLarge();

    chunks.push(chunk);
  }

  return Buffer.concat(chunks);
}

/** The node:http request as a fetch Request, on the configured origin (never the Host header). */
async function toRequest(req: IncomingMessage, origin: string): Promise<Request> {
  const headers = new Headers();

  for (const [name, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) for (const each of value) headers.append(name, each);
    else if (value !== undefined) headers.set(name, value);
  }

  const method = req.method ?? 'GET';
  const body = method === 'GET' || method === 'HEAD' ? undefined : await readBody(req);

  return new Request(new URL(req.url ?? '/', origin), {
    method,
    headers,
    ...(body === undefined ? {} : { body: new Uint8Array(body) }),
  });
}

async function send(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;

  for (const [name, value] of response.headers) {
    if (name !== 'set-cookie') res.setHeader(name, value);
  }

  // Each cookie is its own header line; joining them would break them.
  const cookies = response.headers.getSetCookie();

  if (cookies.length > 0) res.setHeader('set-cookie', cookies);

  res.end(Buffer.from(await response.arrayBuffer()));
}

function plain(res: ServerResponse, status: number, text: string): void {
  res.statusCode = status;
  res.setHeader('content-type', 'text/plain; charset=utf-8');
  res.end(text);
}

export interface AppServerOptions {
  readonly origin: string;
  readonly trpc: TrpcHandler;
  /** Called once with the server (Vite's hot reload attaches to it in development). */
  readonly pages: (server: Server) => PageSource | Promise<PageSource>;
  readonly headers: Readonly<Record<string, string>>;
}

export function createAppServer({ origin, trpc, pages, headers }: AppServerOptions): Server {
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const source = await ready;

    for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);

    const url = new URL(req.url ?? '/', origin);

    if (url.pathname === TRPC_ENDPOINT || url.pathname.startsWith(`${TRPC_ENDPOINT}/`)) {
      await send(res, await trpc(await toRequest(req, origin), req.socket.remoteAddress));

      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      plain(res, 405, 'method not allowed');

      return;
    }

    if (isRoutePath(url.pathname)) {
      res.statusCode = 200;
      res.setHeader('content-type', CONTENT_TYPES['.html'] ?? 'text/html');
      // The shell holds no user data, but a new deploy must reach the browser at once.
      res.setHeader('cache-control', 'no-cache');
      res.end(await source.page(url));

      return;
    }

    if (await source.asset(req, res, url)) return;

    plain(res, 404, 'not found');
  };

  const server = createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      if (res.headersSent) {
        res.destroy();

        return;
      }

      if (error instanceof BodyTooLarge) {
        plain(res, 413, 'payload too large');

        return;
      }

      process.stderr.write(`[http] ${error instanceof Error ? error.name : 'error'}\n`);
      plain(res, 500, 'internal');
    });
  });

  const ready = Promise.resolve(pages(server));

  return server;
}
