// A151: an API key outside the Authorization header, or a session where a key
// belongs.
//
// A key in a query string lands in access logs, proxy logs, browser history and
// Referer headers; a key in a cookie is sent by the browser on its own, so a
// cross-site request rides on it the way CSRF rides on a session. The other
// way round, a key route that also accepts the session cookie is open to
// CSRF, and a key that `validateRequest` accepted would sign a script into the
// browser flows.
//
// Stopped by: plugins/api-keys/verify.ts (the key is read from the
//   `Authorization` header with the `Bearer` scheme and nowhere else; a key found
//   in the URL's path or query string or in any cookie header refuses the
//   request even with a valid header, before the failure windows and counting
//   nothing there, so a page cannot lock its visitor's address out with
//   key-shaped URLs; its log lines and audit rows are capped per address, and
//   name a key as exposed only when the whole key matches; a
//   header sent twice, also as two spellings or through Node's
//   `headersDistinct`, is refused; the session cookie is never read),
//   plugins/api-keys/format.ts (a key is not a session token's shape, so
//   `validateRequest` refuses it), session/session-manager.ts (`isTokenShape`).
// Learn: API keys (/auth/learn/api-keys/)
import { once } from 'node:events';
import { createServer, type IncomingMessage } from 'node:http';
import { connect, type AddressInfo } from 'node:net';

import { describe, expect, it } from 'vitest';

import { apiKeyApp, bearer, meta } from '../api-keys/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

describe('A151: an API key outside the Authorization header', () => {
  it('refuses a key in the query string, plain or percent-encoded, even beside a valid header', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    for (const url of [
      `https://api.example/repos?access_token=${token}`,
      `/repos?x=1&key=${encodeURIComponent(token)}`,
      `/repos?key=${token.replaceAll('_', '%5F')}`,
    ])
      expect(await t.auth.apiKeys.verify({ headers: bearer(token), url, meta: meta() })).toEqual({
        ok: false,
        code: 'invalid_token',
        reason: 'key_in_query',
      });

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        level: 'warn',
        message: 'API key sent outside the Authorization header; request refused',
      }),
    );
  });

  it('refuses a key in a cookie, and never reads one from there', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    expect(
      await t.auth.apiKeys.verify({
        headers: { ...bearer(token), cookie: `theme=dark; api_key=${token}` },
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'key_in_cookie' });

    expect(
      await t.auth.apiKeys.verify({ headers: new Headers({ cookie: `k=${token}` }), meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'key_in_cookie' });
  });

  it('never authenticates a key route with the session cookie', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    expect(
      await t.auth.apiKeys.verify({
        headers: { cookie: `${t.auth.cookieName}=${owner.token}` },
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'api_key_missing' });

    // Nor the session token moved into the header.
    expect(await t.verify(owner.token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('never authenticates the browser flows with a key, or with its secret alone', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());
    const secret = token.split('_')[2] ?? '';

    expect(await t.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(await t.auth.validateRequest({ token: secret, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(await t.verify(secret)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('refuses an Authorization header sent twice', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    expect(
      await t.auth.apiKeys.verify({
        headers: { authorization: [`Bearer ${token}`, `Bearer ${token}`] },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'invalid_api_key' });

    // A Fetch Headers joins the two values, which is no key either.
    const joined = new Headers();

    joined.append('authorization', `Bearer ${token}`);
    joined.append('authorization', `Bearer ${token}`);

    expect(await t.auth.apiKeys.verify({ headers: joined, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'invalid_api_key',
    });
  });

  it.skipIf(!hasLocalFilesAndSockets)(
    'refuses a header sent twice as two spellings, and as Node parses it into headersDistinct',
    async () => {
      const t = apiKeyApp();
      const { token } = await t.key(await t.user());

      expect(
        await t.auth.apiKeys.verify({
          headers: { Authorization: `Bearer ${token}`, authorization: `Bearer ${token}` },
          meta: meta(),
        }),
      ).toMatchObject({ ok: false, reason: 'invalid_api_key' });

      const parsed = await rawRequest(
        `GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${token}\r\nAuthorization: Bearer ${token}\r\nConnection: close\r\n\r\n`,
      );

      // Node keeps one Authorization in req.headers, so pass headersDistinct.
      expect(parsed.headers['authorization']).toBe(`Bearer ${token}`);

      expect(
        await t.auth.apiKeys.verify({ headers: parsed.headersDistinct, meta: meta() }),
      ).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    },
  );

  it('refuses a key in the URL path, naming the exposed key', async () => {
    const t = apiKeyApp();
    const { token, key } = await t.key(await t.user());

    expect(
      await t.auth.apiKeys.verify({
        headers: bearer(token),
        url: `/keys/${token}/use`,
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'key_in_path' });

    expect(t.audit.events.find((e) => e.reason === 'key_in_path')?.data).toEqual({
      key: key.id,
      verified: true,
    });

    expect(t.lines).toContainEqual(
      expect.objectContaining({ details: { where: 'path', key: key.id, verified: true } }),
    );
  });

  it('names a key as exposed only when its whole key matches, never on an id alone', async () => {
    const t = apiKeyApp();
    const { key } = await t.key(await t.user());

    for (const url of [`/x?q=acme_${key.id}_`, `/x?q=acme_${key.id}_${'0'.repeat(64)}`])
      await t.auth.apiKeys.verify({ headers: {}, url, meta: meta() });

    const rows = t.audit.events.filter((e) => e.reason === 'key_in_query').map((e) => e.data);

    expect(rows).toEqual([{ claimedKey: key.id }, { claimedKey: key.id }]);
    expect(JSON.stringify(t.lines)).not.toContain('verified');
  });

  it('caps the log lines and audit rows stray keys can cause, never the answer', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 2, window: '5m' } } });
    const ip = '198.51.100.31';

    for (let i = 0; i < 5; i++)
      expect(
        await t.auth.apiKeys.verify({
          headers: {},
          url: '/x?q=acme_' + '1'.repeat(24) + '_',
          meta: meta(ip),
        }),
      ).toEqual({ ok: false, code: 'invalid_token', reason: 'key_in_query' });

    expect(t.audit.events.filter((e) => e.reason === 'key_in_query')).toHaveLength(2);
    expect(t.audit.events.filter((e) => e.reason === 'api-key-stray')).toHaveLength(1);
  });

  it('counts no stray key on the address, so a page cannot lock its visitor out', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 2, window: '5m' } } });
    const { token } = await t.key(await t.user());
    const ip = '198.51.100.30';

    // What a cross-site <img> tag can make a browser send: no header, a key-shaped URL.
    for (let i = 0; i < 5; i++)
      expect(
        await t.auth.apiKeys.verify({
          headers: {},
          url: '/repos?x=acme_000000000000000000000000_',
          meta: meta(ip),
        }),
      ).toMatchObject({ reason: 'key_in_query' });

    expect(await t.verify(token, ip)).toMatchObject({ ok: true });
  });

  it('refuses a key in any of several cookie headers', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    for (const headers of [
      { authorization: [`Bearer ${token}`], cookie: ['a=1', `k=${token}`] },
      { ...bearer(token), Cookie: 'a=1', cookie: `k=${token}` },
      { ...bearer(token), cookie: [7 as never, `k=${token}`] },
    ])
      expect(await t.auth.apiKeys.verify({ headers, meta: meta() })).toMatchObject({
        ok: false,
        reason: 'key_in_cookie',
      });
  });
});

/** The request Node's own HTTP parser makes of `raw`. */
async function rawRequest(raw: string): Promise<IncomingMessage> {
  let seen: IncomingMessage | undefined;

  const server = createServer((req, res) => {
    seen = req;
    res.end();
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  const socket = connect((server.address() as AddressInfo).port, '127.0.0.1');

  socket.end(raw);
  socket.resume();
  await once(socket, 'close');
  server.close();

  if (!seen) throw new Error('no request parsed');

  return seen;
}
