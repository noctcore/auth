// The node:http server: one origin for the page and the API, the security
// headers on every response, and the page shell on every client route. The
// server listens on a loopback port the system picks, for this file only.
import { request, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAppServer, type PageSource } from '../src/server/http';
import { securityHeaders } from '../src/server/security-headers';
import { testApp } from './support';

const SHELL = '<!doctype html><title>shell</title>';

const pages: PageSource = {
  page: () => Promise.resolve(SHELL),
  asset: () => Promise.resolve(false),
};

interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

let port = 0;
let close: () => Promise<void>;

function call(path: string, method = 'GET', body?: string): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port, path, method, headers: { 'content-type': 'application/json' } },
      (res) => {
        const chunks: Buffer[] = [];

        res.on('data', (chunk: Buffer) => chunks.push(chunk));

        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );

    // The server may answer 413 and close before the whole body is written.
    req.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EPIPE' && error.code !== 'ECONNRESET') reject(error);
    });

    req.end(body);
  });
}

beforeAll(async () => {
  const { handle } = testApp();

  const server = createAppServer({
    origin: 'http://localhost:3200',
    trpc: handle,
    pages: () => pages,
    headers: securityHeaders({ dev: false, origin: 'http://localhost:3200', https: false }),
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;

  close = () => new Promise((resolve) => server.close(() => resolve()));
});

afterAll(() => close());

describe('the HTTP server', () => {
  it('serves the shell on a client route with CSP and no referrer', async () => {
    const reply = await call('/reset-password');

    expect(reply.status).toBe(200);
    expect(reply.body).toBe(SHELL);
    expect(reply.headers['referrer-policy']).toBe('no-referrer');

    const csp = reply.headers['content-security-policy'] ?? '';

    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain('unsafe-inline');
  });

  it('puts the same headers on the API', async () => {
    const reply = await call('/trpc/session');

    expect(reply.status).toBe(200);
    expect(reply.headers['referrer-policy']).toBe('no-referrer');
    expect(reply.headers['cache-control']).toContain('no-store');
    expect(reply.headers['set-cookie']?.length).toBeGreaterThan(0);
  });

  it('answers 404 for an unknown path and 405 for a post to a page', async () => {
    expect((await call('/nothing-here')).status).toBe(404);
    expect((await call('/verify-email', 'POST')).status).toBe(405);
  });

  it('refuses a body over the limit', async () => {
    expect((await call('/trpc/login', 'POST', 'x'.repeat(70 * 1024))).status).toBe(413);
  });

  it('allows inline styles and the hot-reload socket only in development', () => {
    const dev = securityHeaders({ dev: true, origin: 'http://localhost:3200', https: false });
    const prod = securityHeaders({ dev: false, origin: 'https://app.example', https: true });

    expect(dev['content-security-policy']).toContain('ws://localhost:3200');
    expect(prod['content-security-policy']).not.toContain('ws:');
    expect(prod['strict-transport-security']).toBe('max-age=31536000');
  });
});
