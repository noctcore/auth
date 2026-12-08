// The two checks every tRPC app should run, over in-memory stores, so the
// test needs no database. The docs guide (Use with tRPC) shows this file.
import { assertNoSecretQueries, assertProceduresGuarded } from '@noctcore/auth-trpc';
import { describe, expect, it } from 'vitest';
import { createAppRouter } from '../src/server/router';
import { ORIGIN, PASSWORD, testApp } from './support';

describe('the router', () => {
  it('every procedure has an access rule, and no query carries a secret', () => {
    const { auth } = testApp();
    const router = createAppRouter(auth, { emailVerification: 'link' });

    assertProceduresGuarded(router);
    assertNoSecretQueries(router);
  });

  it('a mutation without the CSRF token is refused, and passes with it', async () => {
    const { handle } = testApp();

    // The first query hands out the pre-session and CSRF cookies.
    const first = await handle(new Request(`${ORIGIN}/trpc/session`), '127.0.0.1');
    const cookies = first.headers.getSetCookie().map((line) => line.split(';')[0] ?? '');
    const csrf = cookies.find((c) => c.startsWith('csrf='))?.slice('csrf='.length) ?? '';

    const register = (headers: Record<string, string>) =>
      handle(
        new Request(`${ORIGIN}/trpc/register`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: ORIGIN, ...headers },
          body: JSON.stringify({ email: 'ada@example.com', password: PASSWORD }),
        }),
        '127.0.0.1',
      );

    expect((await register({ cookie: cookies.join('; ') })).status).toBe(403);
    expect((await register({ cookie: cookies.join('; '), 'x-csrf-token': csrf })).status).toBe(200);
  });
});
