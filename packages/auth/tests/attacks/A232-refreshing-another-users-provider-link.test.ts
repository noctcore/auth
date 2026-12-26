// A232: refreshing another user's provider link through a session.
//
// `refreshProviderTokens` takes a session and a provider id, sends the kept
// refresh token of that link to the provider and answers with a new access
// token. A refresh that trusted the session object it was handed (its user
// id) instead of the stored session, that went on with a session already
// ended, or that looked the link up by provider id across users would let a
// signed-in user, or anyone holding an old session object, have the app
// refresh another user's link: the victim's access token handed over, or
// their rotated refresh token spent so their link needs a sign-in again.
//
// Stopped by: plugins/oauth/refresh.ts (the session is read live through
//   `liveOwner`, the link is looked up among that user's own links by the
//   exact provider id, the row is read again before the provider call, and
//   on a store with `replaceTokens` every write names that user, so it goes
//   ahead only while the row is still that user's link),
//   plugins/oauth/linking.ts (`liveOwner`), core/auth-core.ts
//   (`requireActingSession` refuses a session object whose user id is not
//   the stored session's). Not covered: on a store without `replaceTokens`,
//   a relink of the subject to another user between the refresh's last read
//   and its `setTokens` (tests/oauth/refresh.test.ts pins it).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { meta, refreshApp, type RefreshApp } from '../oauth/refresh-setup';

/** Alice signs in through the provider (tokens kept); Bob signs in with a password and links nothing. */
async function aliceAndBob() {
  const app = await refreshApp();
  const alice = await app.providerUser('alice');
  const bob = await app.passwordUser('bob@example.com');

  // Alice's access token is inside the skew: any refresh of her link calls the provider.
  app.ageTokens();

  return { app, alice, bob, before: await app.kept(alice.session) };
}

/** Nothing reached the provider and Alice's kept tokens are as they were. */
async function untouched(
  app: RefreshApp,
  alice: { readonly session: Parameters<RefreshApp['kept']>[0] },
  before: unknown,
) {
  expect(app.idp.refreshes).toEqual([]);
  expect(await app.kept(alice.session)).toEqual(before);
  expect([...app.idp.grants.keys()]).toEqual(['refresh-alice']);
}

describe("A232: refreshing another user's provider link", () => {
  it("refuses a session of a user without that link, and does not reach for another user's", async () => {
    const { app, alice, bob, before } = await aliceAndBob();

    expect(
      await app.auth.oauth.refreshProviderTokens({ session: bob.session, provider: 'acme' }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'not_linked' });

    await untouched(app, alice, before);
  });

  it("refuses a session object that names another user's id", async () => {
    const { app, alice, bob, before } = await aliceAndBob();
    const forged = { ...bob.session, userId: alice.userId };

    expect(
      await app.auth.oauth.refreshProviderTokens({ session: forged, provider: 'acme' }),
    ).toMatchObject({ ok: false, code: 'session_expired' });

    await untouched(app, alice, before);
  });

  it("refuses a made-up session object carrying another user's id", async () => {
    const { app, alice, before } = await aliceAndBob();
    const forged = { ...alice.session, id: 'made-up-session-id' };

    expect(
      await app.auth.oauth.refreshProviderTokens({ session: forged, provider: 'acme' }),
    ).toMatchObject({ ok: false, code: 'session_expired' });

    await untouched(app, alice, before);
  });

  it("refuses Alice's session once she signed out, from a second process too", async () => {
    const { app, alice } = await aliceAndBob();
    const rows = await app.store.listByUser(alice.userId);

    await app.auth.logout({ token: alice.token, meta: meta() });

    for (const flows of [app.auth.oauth, app.otherProcess()])
      expect(
        await flows.refreshProviderTokens({ session: alice.session, provider: 'acme' }),
      ).toMatchObject({ ok: false, code: 'session_expired' });

    expect(app.idp.refreshes).toEqual([]);
    expect(await app.store.listByUser(alice.userId)).toEqual(rows);
  });

  it('refreshes only the link of the session user when both users link the provider', async () => {
    const { app, alice, before } = await aliceAndBob();
    const carol = await app.providerUser('carol');

    app.ageTokens();

    expect(
      await app.auth.oauth.refreshProviderTokens({ session: carol.session, provider: 'acme' }),
    ).toMatchObject({ ok: true, value: { accessToken: 'access-carol-r1' } });

    expect(app.idp.refreshes).toEqual(['refresh-carol']);
    expect(await app.kept(alice.session)).toEqual(before);
    expect([...app.idp.grants.keys()].sort()).toEqual(['refresh-alice', 'refresh-carol-r1']);
  });
});
