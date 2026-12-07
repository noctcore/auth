// A156: an API key outside the Authorization header, or a session where a key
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
//   in the URL's query string or in a cookie refuses the request even with a valid
//   header; a header sent twice is refused; the session cookie is never read),
//   plugins/api-keys/format.ts (a key is not a session token's shape, so
//   `validateRequest` refuses it), session/session-manager.ts (`isTokenShape`).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, bearer, meta } from '../api-keys/setup';

describe('A156: an API key outside the Authorization header', () => {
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
});
