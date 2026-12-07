// A134: a provider link that outlives account recovery.
//
// An intruder who holds the owner's session for a while (a stolen password,
// a session left open) links their own provider account from inside it, then
// moves the account to their address. The owner takes the account back with
// the revert link mailed to the old address, or with a password reset. If the
// link survived, the intruder would sign in through their provider and get a
// session for the owner's account again, past the recovery. So would a link
// that survived because removing it failed, a callback that read the link (or
// passed its session check) just before the recovery, or an owner who only
// changed the password and signed out everywhere.
//
// Stopped by: core/auth-core.ts (`revokeAllSessions` runs the
//   `secureAccount` hooks before and after the revocation, and throws when
//   one fails), plugins/oauth/linking.ts (`dropLinks`: a recovery removes
//   every link, a password change or a sign-out everywhere does for an
//   account with a password; a login re-reads the link after its epoch, a
//   link from a session re-checks the session after its write; a link that
//   adds a method mails the owner), plugins/oauth/index.ts (the
//   `secureAccount` hook), ports/provider-accounts.ts (`unlinkAll`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it, vi } from 'vitest';

import { changed } from '../flows/email-change-support';
import { NEW_PASSWORD, PASSWORD } from '../flows/setup';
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

/** The owner resets the password through the mailed link. */
async function resetPassword(app: OAuthApp, email: string) {
  await app.auth.requestPasswordReset({ email, meta: meta() });
  await new Promise((resolve) => setTimeout(resolve, 0));

  const token = (app.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';

  expect(
    await app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() }),
  ).toMatchObject({ ok: true });
}

/** Holds the next provider-account lookup, after it read the store, until released. */
function holdFirstFind(app: OAuthApp) {
  const find = app.store.find.bind(app.store);
  let release = () => undefined as void;
  let arrive = () => undefined as void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  const reached = new Promise<void>((resolve) => (arrive = resolve));

  vi.spyOn(app.store, 'find').mockImplementationOnce(async (provider, subject) => {
    const found = await find(provider, subject);

    arrive();
    await gate;

    return found;
  });

  return { reached, release: () => release() };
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
    await resetPassword(app, owner.email);
    await intruderSignsIn(app, owner.userId);
  });

  it('fails the reset, with every session still ended, when the links cannot be removed', async () => {
    const app = await oauthApp({
      config: { logger: { warn: () => undefined, error: () => undefined } },
    });

    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    await app.link(owner.session, 'mallory');
    vi.spyOn(app.store, 'unlinkAll').mockRejectedValue(new Error('database down'));

    await expect(resetPassword(app, owner.email)).rejects.toThrow('database down');

    expect((await app.auth.validateRequest({ token: owner.token, meta: meta() })).ok).toBe(false);
  });

  it('gives a provider sign-in that read the link before the reset no session', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    await app.link(owner.session, 'mallory');

    // The intruder's callback has read the link when the owner's reset runs.
    const held = holdFirstFind(app);
    const signingIn = app.signIn('mallory');

    await held.reached;
    await resetPassword(app, owner.email);
    held.release();

    expect(await signingIn).toMatchObject({ ok: false, reason: 'link_removed' });
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
  });

  it('keeps no link written from a session the reset ended meanwhile', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });

    // The intruder's link callback has passed its session check when the reset runs.
    const held = holdFirstFind(app);
    const linking = app.link(owner.session, 'mallory');

    await held.reached;
    await resetPassword(app, owner.email);
    held.release();

    expect(await linking).toMatchObject({ ok: false, reason: 'link_raced' });
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
  });

  it('removes the links on a password change and on signing out everywhere, for an account with a password', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    await app.link(owner.session, 'mallory');

    expect(
      await app.auth.changePassword({
        session: owner.session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    expect(await app.store.listByUser(owner.userId)).toEqual([]);

    const again = await app.passwordUser('bob@example.com');

    await app.link(again.session, 'mallory');
    await app.auth.sessions.revokeAll({ session: again.session, meta: meta() });

    expect(await app.store.listByUser(again.userId)).toEqual([]);
  });

  it('keeps the links of an account without a password when it signs out everywhere', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const { session } = result.value.session;

    await app.auth.sessions.revokeAll({ session, meta: meta() });

    expect(await app.store.listByUser(session.userId)).toHaveLength(1);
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
