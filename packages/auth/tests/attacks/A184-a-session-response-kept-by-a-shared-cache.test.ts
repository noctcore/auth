// A184: one visitor's session response served to another by a shared cache,
// on a plain Node server.
//
// A response that sets a session, pre-session or CSRF cookie, or that was
// answered for a session, is kept by a CDN or a shared proxy because the app
// marked it cacheable: a `Cache-Control: public, max-age=600` set on the
// route, by a middleware that runs after the auth code, in the headers handed
// to `writeHead`, or a `CDN-Cache-Control` the CDN reads first. The next
// visitor gets the first one's answer and their `Set-Cookie`, and with it
// their session.
//
// Stopped by: http/no-store.ts (`enforceNoStore` marks a Node response
//   `Cache-Control: private, no-store` and marks it again as the headers go
//   out, dropping every cache header set by then or handed to `writeHead`;
//   `markNoStore` does the same to a fetch `Headers`), http/csrf-adapter.ts
//   (`appendSetCookie` calls `enforceNoStore`, so every cookie written to a
//   Node response carries the mark).
// Learn: Trust proxy and client IPs, "Caches in front of the app" (/auth/learn/trust-proxy-and-client-ips/)
import { once } from 'node:events';
import {
  createServer,
  get,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';

import { describe, expect, it } from 'vitest';

import { appendSetCookie } from '../../src/http/csrf-adapter';
import { enforceNoStore, markNoStore, NO_STORE, type NoStoreTarget } from '../../src/http/no-store';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

const PUBLIC = 'public, max-age=600';

const session = {
  name: '__Host-session',
  value: 'token',
  attributes: { httpOnly: true, secure: true, sameSite: 'lax' as const, path: '/' },
};

/** Serves one request with `handle` on a real Node server and returns the response headers. */
async function serve(handle: (res: ServerResponse) => void): Promise<IncomingHttpHeaders> {
  const server = createServer((_req, res) => handle(res));

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  try {
    const { port } = server.address() as AddressInfo;
    const request = get({ host: '127.0.0.1', port, path: '/', timeout: 5000 });
    const [response] = (await once(request, 'response')) as [IncomingMessage];

    response.resume();
    await once(response, 'end');

    return response.headers;
  } finally {
    server.close();
  }
}

/** A response object that records what `writeHead` received, for runtimes without a local server. */
function fakeResponse() {
  const set = new Map<string, string | string[]>();
  const written: unknown[][] = [];

  return {
    set,
    written,
    getHeader: (name: string) => set.get(name),
    getHeaderNames: () => [...set.keys()],
    setHeader: (name: string, value: string | string[]) => set.set(name.toLowerCase(), value),
    removeHeader: (name: string) => set.delete(name.toLowerCase()),
    writeHead(statusCode: number, ...rest: unknown[]) {
      written.push([statusCode, ...rest]);

      return this;
    },
  };
}

describe('A184: a session response kept by a shared cache, on a plain Node server', () => {
  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps a response that sets a cookie private, no-store over a later setHeader',
    async () => {
      const headers = await serve((res) => {
        appendSetCookie(res, session);
        // The app's own cache rule, set after the auth code ran.
        res.setHeader('Cache-Control', PUBLIC);
        res.setHeader('CDN-Cache-Control', PUBLIC);
        res.setHeader('Surrogate-Control', 'max-age=600');
        res.end('{}');
      });

      expect(headers['cache-control']).toBe('private, no-store');
      expect(headers['cdn-cache-control']).toBeUndefined();
      expect(headers['surrogate-control']).toBeUndefined();
      expect(headers['set-cookie']).toHaveLength(1);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps it over the headers handed to writeHead, as an object or a flat list',
    async () => {
      const object = await serve((res) => {
        appendSetCookie(res, session);
        res.writeHead(200, { 'Cache-Control': PUBLIC, 'X-Accel-Expires': '600', 'x-app': '1' });
        res.end();
      });

      expect(object['cache-control']).toBe(NO_STORE);
      expect(object['x-accel-expires']).toBeUndefined();
      expect(object['x-app']).toBe('1');

      const list = await serve((res) => {
        appendSetCookie(res, session);
        res.writeHead(200, 'OK', ['cache-control', PUBLIC, 'x-app', '1']);
        res.end();
      });

      expect(list['cache-control']).toBe(NO_STORE);
      expect(list['x-app']).toBe('1');
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps it over a hook of the app that sets Cache-Control as the headers go out',
    async () => {
      const headers = await serve((res) => {
        // A middleware that ran first and hooks the flush (the on-headers pattern).
        const writeHead = res.writeHead.bind(res) as (...args: unknown[]) => ServerResponse;

        res.writeHead = ((...args: unknown[]) => {
          res.setHeader('Cache-Control', PUBLIC);
          res.appendHeader('CDN-Cache-Control', PUBLIC);
          // Last: appended to the mark already set, which Node does without setHeader.
          res.appendHeader('Cache-Control', PUBLIC);

          return writeHead(...args);
        }) as typeof res.writeHead;

        appendSetCookie(res, session);
        res.end();
      });

      expect(headers['cache-control']).toBe(NO_STORE);
      expect(headers['cdn-cache-control']).toBeUndefined();
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps the mark alone over an appendHeader of Cache-Control in the middle of the response',
    async () => {
      let midway: unknown;

      const headers = await serve((res) => {
        appendSetCookie(res, session);
        res.appendHeader('Cache-Control', PUBLIC);
        // Read before anything else sets a header, which would set the mark again.
        midway = res.getHeader('cache-control');
        res.appendHeader('Surrogate-Control', 'max-age=600');
        res.end();
      });

      expect(midway).toBe(NO_STORE);
      expect(headers['cache-control']).toBe(NO_STORE);
      expect(headers['surrogate-control']).toBeUndefined();
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps the no-transform an event stream asks for, however it is set, and adds it nowhere else',
    async () => {
      // Handed to writeHead with the rest of the stream's headers.
      const stream = await serve((res) => {
        appendSetCookie(res, session);

        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'private, no-cache, no-store, must-revalidate, max-age=0, no-transform',
        });

        res.end();
      });

      expect(stream['cache-control']).toBe('private, no-store, no-transform');

      // Set before the mark, then after it with setHeader and appendHeader.
      const before = await serve((res) => {
        res.setHeader('Cache-Control', 'no-cache, No-Transform');
        appendSetCookie(res, session);
        res.end();
      });

      const after = await serve((res) => {
        enforceNoStore(res);
        res.setHeader('Cache-Control', ['no-cache', 'no-transform']);
        res.end();
      });

      const appended = await serve((res) => {
        enforceNoStore(res);
        res.appendHeader('Cache-Control', 'no-transform');
        res.end();
      });

      for (const headers of [before, after, appended]) {
        expect(headers['cache-control']).toBe('private, no-store, no-transform');
      }

      // A directive that only looks like it is not kept.
      const lookalike = await serve((res) => {
        enforceNoStore(res);
        res.setHeader('Cache-Control', 'no-transformed, x-no-transform');
        res.setHeader('Surrogate-Control', 'no-transform');
        res.end();
      });

      expect(lookalike['cache-control']).toBe(NO_STORE);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    "lets Node's own error for an odd-length header list handed to writeHead surface",
    async () => {
      let thrown: unknown;

      await serve((res) => {
        appendSetCookie(res, session);

        try {
          res.writeHead(200, ['x-app', '1', 'cache-control'] as unknown as string[]);
        } catch (error) {
          thrown = error;
        }

        res.end();
      });

      expect(thrown).toMatchObject({ code: 'ERR_INVALID_ARG_VALUE' });
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    "lets Node's own error for a header name that is not a string surface",
    async () => {
      let thrown: unknown;

      await serve((res) => {
        appendSetCookie(res, session);

        try {
          res.setHeader(undefined as unknown as string, 'x');
        } catch (error) {
          thrown = error;
        }

        res.end();
      });

      expect(thrown).toMatchObject({ code: 'ERR_INVALID_HTTP_TOKEN' });
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'keeps a response answered for a session private, with no cookie written',
    async () => {
      const marked = await serve((res) => {
        enforceNoStore(res);
        res.setHeader('cache-control', PUBLIC);
        res.end();
      });

      expect(marked['cache-control']).toBe(NO_STORE);

      // A response the library did not mark keeps the app's rule.
      const open = await serve((res) => {
        res.setHeader('cache-control', PUBLIC);
        res.end();
      });

      expect(open['cache-control']).toBe(PUBLIC);
    },
  );

  it('drops cache headers from every writeHead form and keeps the rest', () => {
    const res = fakeResponse();

    appendSetCookie(res, session);
    res.setHeader('cache-control', PUBLIC);
    res.setHeader('Cloudflare-CDN-Cache-Control', PUBLIC);
    res.setHeader('x-app', '1');

    res.writeHead(200, { 'Edge-Control': 'cache-maxage=600', Expires: 'never', 'x-a': '1' });

    res.writeHead(200, 'OK', [
      ['cache-control', PUBLIC],
      ['x-b', '2'],
    ]);

    res.writeHead(200, ['Surrogate-Control', 'max-age=600', 'x-c', '3']);
    // A flat list whose value is a list is still a flat list.
    res.writeHead(200, ['set-cookie', ['a=1', 'b=2'], 'Expires', 'never']);
    res.writeHead(200, 'OK', null);
    res.writeHead(204);

    expect(res.written).toEqual([
      [200, { 'x-a': '1' }],
      [200, 'OK', [['x-b', '2']]],
      [200, ['x-c', '3']],
      [200, ['set-cookie', ['a=1', 'b=2']]],
      [200, 'OK', null],
      [204],
    ]);

    expect([...res.set.keys()].sort()).toEqual(['cache-control', 'set-cookie', 'x-app']);
    expect(res.set.get('cache-control')).toBe(NO_STORE);
  });

  it('wraps writeHead once however many cookies are written', () => {
    const res = fakeResponse();

    appendSetCookie(res, session);
    const wrapped = res.writeHead;

    appendSetCookie(res, { ...session, name: 'csrf' });
    enforceNoStore(res);

    expect(res.writeHead).toBe(wrapped);
    expect(res.getHeader('set-cookie')).toHaveLength(2);

    res.writeHead(200, { 'cache-control': PUBLIC });
    expect(res.written).toEqual([[200, {}]]);
  });

  it('drops the cache headers set before the mark, and sets a removed mark again as the headers go out', () => {
    const res = fakeResponse();

    res.setHeader('Surrogate-Control', 'max-age=600');
    res.setHeader('cache-control', PUBLIC);
    appendSetCookie(res, session);

    expect([...res.set.keys()].sort()).toEqual(['cache-control', 'set-cookie']);
    expect(res.set.get('cache-control')).toBe(NO_STORE);

    // The app takes the mark off; the flush puts it back.
    res.removeHeader('cache-control');
    res.writeHead(200);

    expect(res.set.get('cache-control')).toBe(NO_STORE);
  });

  it('sets the mark on a response with no writeHead, and none of the optional methods', () => {
    const set = new Map<string, unknown>();
    const target: NoStoreTarget = { setHeader: (name, value) => set.set(name, value) };

    enforceNoStore(target);
    target.setHeader('cache-control', PUBLIC);

    expect(set.get('cache-control')).toBe(NO_STORE);
    expect(target.writeHead).toBeUndefined();
    expect(target.appendHeader).toBeUndefined();
  });

  it('removes nothing from a response that can list or remove headers but not both', () => {
    const listed = new Map<string, string | string[]>([['cdn-cache-control', PUBLIC]]);

    enforceNoStore({
      setHeader: (name, value) => listed.set(name, value),
      getHeaderNames: () => [...listed.keys()],
    });

    const removable = new Map<string, string | string[]>([['cdn-cache-control', PUBLIC]]);

    enforceNoStore({
      setHeader: (name, value) => removable.set(name, value),
      removeHeader: (name) => removable.delete(name),
    });

    for (const set of [listed, removable]) {
      expect(set.get('cdn-cache-control')).toBe(PUBLIC);
      expect(set.get('cache-control')).toBe(NO_STORE);
    }
  });

  it('marks a fetch Headers over the cache headers the handler set', () => {
    const headers = new Headers({
      'cache-control': PUBLIC,
      'CDN-Cache-Control': PUBLIC,
      'Fastly-CDN-Cache-Control': PUBLIC,
      'surrogate-control': 'max-age=600',
      'set-cookie': '__Host-session=token',
      'x-app': '1',
    });

    markNoStore(headers);

    const names: string[] = [];

    headers.forEach((_value, name) => names.push(name));

    expect(names.sort()).toEqual(['cache-control', 'set-cookie', 'x-app']);
    expect(headers.get('cache-control')).toBe(NO_STORE);
  });

  it('keeps the no-transform of a fetch Headers, and adds it to no other', () => {
    const stream = new Headers({ 'cache-control': 'no-cache, no-transform' });
    const other = new Headers({ 'cache-control': 'no-cache', 'surrogate-control': 'no-transform' });

    markNoStore(stream);
    markNoStore(other);

    expect(stream.get('cache-control')).toBe('private, no-store, no-transform');
    expect(other.get('cache-control')).toBe(NO_STORE);
  });

  it('keeps a no-transform handed to writeHead in any form, and reads only Cache-Control for it', () => {
    const pairs = fakeResponse();

    enforceNoStore(pairs);
    pairs.writeHead(200, [['Cache-Control', 'no-transform']]);
    expect(pairs.set.get('cache-control')).toBe('private, no-store, no-transform');

    const flat = fakeResponse();

    enforceNoStore(flat);
    flat.writeHead(200, ['cache-control', ['no-cache', 'no-transform']]);
    expect(flat.set.get('cache-control')).toBe('private, no-store, no-transform');

    const other = fakeResponse();

    enforceNoStore(other);
    other.writeHead(200, { 'Surrogate-Control': 'no-transform', 'x-a': 'no-transform' });
    other.setHeader('Edge-Control', 'no-transform');
    expect(other.set.get('cache-control')).toBe(NO_STORE);
  });
});
