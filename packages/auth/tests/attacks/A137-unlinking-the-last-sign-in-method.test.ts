// A137: locking an account out for good by unlinking its last sign-in
// method.
//
// An account created through a provider has no password. Unlinking its only
// provider (by mistake, or by someone with a stolen session) would leave no
// way to sign in. Two unlinks at once, of an account's last two providers,
// must not both pass a check made before either wrote.
//
// Stopped by: plugins/oauth/linking.ts (`unlink` needs fresh authentication
//   and asks the store to keep another account when the user has no
//   password), ports/provider-accounts.ts (`unlink` with `requireAnother`
//   decides and writes in one atomic step; checked by the conformance suite),
//   testing/memory/provider-account-store.ts, auth-prisma:
//   `provider-account-store.ts` (a version-guarded transaction).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { meta, oauthApp } from '../oauth/setup';

describe('A137: unlinking the last sign-in method', () => {
  it('refuses to unlink the only provider of an account without a password', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const session = result.value.session.session;

    expect(await app.auth.oauth.unlink({ session, provider: 'acme', meta: meta() })).toMatchObject({
      ok: false,
      code: 'last_sign_in_method',
    });

    expect(await app.store.find('acme', 's')).not.toBeNull();
  });

  it('lets only one of two concurrent unlinks of the last two providers through', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const session = result.value.session.session;

    await app.store.link({
      provider: 'second',
      subject: 'x',
      userId: session.userId,
      issuer: null,
      createdAt: 0,
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    const both = await Promise.all([
      app.auth.oauth.unlink({ session, provider: 'acme', meta: meta() }),
      app.auth.oauth.unlink({ session, provider: 'second', meta: meta() }),
    ]);

    expect(both.filter((r) => r.ok)).toHaveLength(1);
    expect(both.filter((r) => !r.ok && r.code === 'last_sign_in_method')).toHaveLength(1);
    expect(await app.store.listByUser(session.userId)).toHaveLength(1);
  });

  it('needs fresh authentication, so a stolen idle session cannot unlink', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    await app.link(ada.session, 's');
    app.clock.advance(11 * 60_000);

    expect(
      await app.auth.oauth.unlink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });
  });
});
