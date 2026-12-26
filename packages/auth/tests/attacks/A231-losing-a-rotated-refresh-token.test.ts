// A231: losing a rotated refresh token to a concurrent refresh or an outage.
//
// A provider that rotates refresh tokens answers each refresh with a new one
// and treats the old one as spent; many revoke the whole grant when a spent
// one comes back (RFC 9700, section 4.14.2). Two refreshes of one linked
// account at once (two tabs, two workers, two processes of the app) that each
// send the kept refresh token make the provider see a spent token: it revokes
// the grant, and whichever write lands last decides what is kept, so the new
// refresh token is lost and the user has to sign in through the provider
// again. A refresh that reads an outage (a 503, a timeout, a refused client)
// as a revoked grant drops a refresh token that still works; one that keeps
// the old refresh token after a rotation keeps a spent one; and a refresh
// that logs or audits what the provider answered leaks the tokens.
//
// Stopped by: plugins/oauth/refresh.ts (one refresh per linked account at a
//   time, through a claim in the counter store keyed on the provider account,
//   so every process on the same counter store shares it; a call that does
//   not get the claim waits for it to go and answers with what the holder
//   stored, never calling the provider itself; the rotated refresh token is
//   written before the access token is returned, only over the tokens the
//   refresh read, through the store's `replaceTokens`; only a revoked grant
//   drops the kept tokens, any other failure keeps them; the audit row
//   carries the user id, a fixed reason and the provider (`data.provider`),
//   and the log line a reason and the error's class name, never its message),
//   throttle/throttle.ts (`claimProviderRefresh`),
//   plugins/oauth/token.ts (`invalid_grant` is the only revoked answer, with
//   a provider's own code in a 200 where it names one).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it, vi } from 'vitest';

import type { RefreshApp } from '../oauth/refresh-setup';
import { refreshApp } from '../oauth/refresh-setup';

type Session = Parameters<RefreshApp['kept']>[0];

/** Every token the fixture has issued for the subject so far. */
const issued = (app: RefreshApp) => [
  'access-sub-1',
  'refresh-sub-1',
  ...app.idp.refreshes.flatMap((_, i) => [`access-sub-1-r${i + 1}`, `refresh-sub-1-r${i + 1}`]),
];

/** After the refreshes: the kept refresh token is the one the provider still accepts, and works. */
async function stillRefreshes(app: RefreshApp, session: Session) {
  const kept = await app.kept(session);

  expect([...app.idp.grants.keys()]).toEqual([kept?.refreshToken]);

  app.ageTokens();

  expect(await app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
    ok: true,
  });
}

describe('A231: losing a rotated refresh token', () => {
  it('makes one provider call for a burst of refreshes in one process, and every call gets its token', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();

    const answers = await Promise.all(
      Array.from({ length: 5 }, () =>
        app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
      ),
    );

    const calls = [...app.idp.refreshes];

    await stillRefreshes(app, session);
    expect(calls).toEqual(['refresh-sub-1']);

    expect(new Set(answers.map((answer) => answer.ok && answer.value.accessToken))).toEqual(
      new Set(['access-sub-1-r1']),
    );
  });

  it('makes one provider call for refreshes from two processes sharing the stores', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const other = app.otherProcess();

    app.ageTokens();

    const answers = await Promise.all([
      app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
      other.refreshProviderTokens({ session, provider: 'acme' }),
      app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
      other.refreshProviderTokens({ session, provider: 'acme' }),
    ]);

    const calls = [...app.idp.refreshes];

    await stillRefreshes(app, session);
    expect(calls).toEqual(['refresh-sub-1']);
    expect(answers.every((answer) => answer.ok)).toBe(true);
  });

  it.each([
    ['a 503', () => new Response('', { status: 503 })],
    ['a refused client', () => Response.json({ error: 'invalid_client' }, { status: 401 })],
    ['a malformed request', () => Response.json({ error: 'invalid_request' }, { status: 400 })],
    ['a dropped connection', () => Response.error()],
  ])(
    'keeps the refresh token through %s, and refreshes once the provider is back',
    async (_, down) => {
      const app = await refreshApp();
      const { session } = await app.providerUser();
      const before = await app.kept(session);

      app.ageTokens();
      app.idp.tweaks.refreshDown = down;

      expect(
        await app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
      ).toMatchObject({ ok: false, code: 'oauth_failed', reason: 'refresh_failed' });

      expect(await app.kept(session)).toEqual(before);

      app.idp.tweaks.refreshDown = undefined;

      expect(
        await app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
      ).toMatchObject({ ok: true, value: { accessToken: 'access-sub-1-r1' } });

      expect(await app.kept(session)).toMatchObject({ refreshToken: 'refresh-sub-1-r1' });
    },
  );

  // Not covered: the provider rotated, and its answer was lost on the way
  // back. The new refresh token never reached the app, and the kept one is
  // spent, so the next refresh finds the grant revoked: the link stays, its
  // tokens go, and the user signs in through the provider again.
  it('cannot keep a refresh token whose rotation answer was lost, and asks for a sign-in', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();
    app.idp.tweaks.refreshResponse = () => Response.error();

    expect(await app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject(
      { ok: false, code: 'oauth_failed', reason: 'refresh_failed' },
    );

    app.idp.tweaks.refreshResponse = undefined;

    expect(await app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject(
      { ok: false, code: 'oauth_reconnect_required', reason: 'grant_revoked' },
    );

    expect(await app.kept(session)).toBeNull();
    expect(await app.store.listByUser(session.userId)).toHaveLength(1);
  });

  it('keeps no token in its answers, its log lines or its audit rows', async () => {
    const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() };
    const app = await refreshApp({ config: { logger } });
    const { session } = await app.providerUser();
    const other = app.otherProcess();
    const answers: unknown[] = [];

    const call = async (flows: Pick<typeof other, 'refreshProviderTokens'>) =>
      answers.push(await flows.refreshProviderTokens({ session, provider: 'acme' }));

    // A refresh, a burst across two processes, an outage, then a revoked grant.
    app.ageTokens();
    await call(app.auth.oauth);
    app.ageTokens();
    await Promise.all([call(app.auth.oauth), call(other)]);
    app.ageTokens();
    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });
    await call(app.auth.oauth);
    app.idp.tweaks.refreshDown = undefined;
    app.idp.revoke('sub-1');
    await call(app.auth.oauth);

    const tokens = issued(app);
    const answered = JSON.stringify(answers);

    const written = JSON.stringify([
      logger.info.mock.calls,
      logger.warn.mock.calls,
      logger.error.mock.calls,
      logger.debug.mock.calls,
      app.audit.events,
    ]);

    // Each answer carries an access token, never a refresh token.
    expect(
      tokens.filter((token) => token.startsWith('refresh') && answered.includes(token)),
    ).toEqual([]);

    expect(tokens.filter((token) => written.includes(token))).toEqual([]);

    expect(app.audit.events.map((event) => event.reason)).toEqual(
      expect.arrayContaining(['refresh_failed', 'grant_revoked']),
    );
  });
});
