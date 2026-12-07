// A134: a provider link that outlives account recovery.
//
// An intruder who holds the owner's session for a while (a stolen password,
// a session left open) links their own provider account from inside it, then
// moves the account to their address. The owner takes the account back with
// the revert link mailed to the old address, or with a password reset. If the
// link survived, the intruder would sign in through their provider and get a
// session for the owner's account again, past the recovery.
//
// Stopped by: plugins/oauth/linking.ts (`dropLinks`: the `email-reverted` and
//   `password-reset` revocations remove every link; every link to an existing
//   account mails its owner), plugins/oauth/index.ts (the `onSessionsRevoked`
//   hook), ports/provider-accounts.ts (`unlinkAll`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { changed } from '../flows/email-change-support';
import { NEW_PASSWORD } from '../flows/setup';
import { meta, oauthApp, type OAuthApp } from '../oauth/setup';

/** The intruder, in the owner's session: links their provider account, then takes the address. */
async function takeOver(app: OAuthApp) {
  const owner = await app.passwordUser('ada@example.com');

  app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });

  expect(await app.link(owner.session, 'mallory')).toMatchObject({
    ok: true,
    value: { kind: 'linked' },
  });

  const moved = await changed(app, owner.session, 'mallory@evil.example');

  return { owner, revert: moved.revert };
}

/** The intruder signs in through their provider: into a new account of their own, never the owner's. */
async function intruderSignsIn(app: OAuthApp, ownerId: string) {
  expect(await app.store.listByUser(ownerId)).toEqual([]);

  const result = await app.signIn('mallory');

  expect(result).toMatchObject({ ok: true, value: { kind: 'session', created: true } });

  const userId =
    result.ok && result.value.kind === 'session' ? result.value.session.session.userId : '';

  expect(userId).not.toBe(ownerId);
}

describe('A134: a provider link outliving account recovery', () => {
  it("removes the intruder's link when the owner reverts the address", async () => {
    const app = await oauthApp();
    const { owner, revert } = await takeOver(app);

    expect(await app.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    await intruderSignsIn(app, owner.userId);
  });

  it("removes the intruder's link when the owner resets the password", async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    await app.link(owner.session, 'mallory');

    await app.auth.requestPasswordReset({ email: owner.email, meta: meta() });
    await new Promise((resolve) => setTimeout(resolve, 0));

    const token = (app.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';

    expect(
      await app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });

    await intruderSignsIn(app, owner.userId);
  });

  it('mails the owner whenever a provider is linked to their account, with where it came from', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    await app.link(owner.session, 'mallory');

    expect(app.mailer.last('provider-linked')).toMatchObject({
      to: 'ada@example.com',
      userId: owner.userId,
      provider: 'acme',
      meta: { ip: meta().ip },
    });
  });
});
