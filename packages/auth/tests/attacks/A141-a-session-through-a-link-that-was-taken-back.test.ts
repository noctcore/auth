// A141: a session through a provider link that was taken back.
//
// A link written while the account's sessions were being revoked is taken
// back (`link_raced`). Between its write and the takeback, the link is
// already in the store: a provider sign-in through it in that window would
// mint a session for the owner. If the takeback only deleted the row, that
// session would outlive it, and the intruder would hold the account with no
// link left to show for it.
//
// Stopped by: plugins/oauth/linking.ts (`undoLink` removes the row, only if
//   it is still that subject's, and then revokes every session of the user,
//   so the epoch moves after the row is gone), ports/provider-accounts.ts
//   (`unlink` with `subject`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it, vi } from 'vitest';

import { meta, oauthApp, PASSWORD, type OAuthApp } from '../oauth/setup';

/** Runs `during` right after the next link is written, before the flow checks it. */
function afterNextLink(app: OAuthApp, during: () => Promise<void>) {
  const link = app.store.link.bind(app.store);

  vi.spyOn(app.store, 'link').mockImplementationOnce(async (account) => {
    const written = await link(account);

    await during();

    return written;
  });
}

/** Runs `before` right before the next unlink reaches the store (the takeback's delete). */
function beforeNextUnlink(app: OAuthApp, before: () => Promise<void>) {
  const unlink = app.store.unlink.bind(app.store);

  vi.spyOn(app.store, 'unlink').mockImplementationOnce(async (input) => {
    await before();

    return unlink(input);
  });
}

/** A fresh password sign-in for the owner; its session. */
async function passwordSession(app: OAuthApp, email: string) {
  const login = await app.auth.login({ email, password: PASSWORD, meta: meta() });

  if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

  return login.value.session.session;
}

/** A full provider sign-in as `subject`; the session token it got, or null. */
async function signInToken(app: OAuthApp, subject: string): Promise<string | null> {
  const result = await app.signIn(subject);

  return result.ok && result.value.kind === 'session' ? result.value.session.token : null;
}

async function isLive(app: OAuthApp, token: string | null): Promise<boolean> {
  if (token === null) return false;

  return (await app.auth.validateRequest({ token, meta: meta() })).ok;
}

describe('A141: a session through a provider link that was taken back', () => {
  it('ends a session minted through a link from a session that ended meanwhile', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');
    let minted: string | null = null;

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });

    afterNextLink(app, async () => {
      // The owner's session ends after the link callback checked it...
      await app.stores.sessions.bumpEpoch(owner.userId);
      // ...and a sign-in through the fresh link lands before the takeback.
      minted = await signInToken(app, 'mallory');
    });

    expect(await app.link(owner.session, 'mallory')).toMatchObject({
      ok: false,
      reason: 'link_raced',
    });

    expect(minted).not.toBeNull();
    expect(await isLive(app, minted)).toBe(false);
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
    // The owner hears of no link that was taken back.
    expect(app.mailer.last('provider-linked')).toBeUndefined();
  });

  it('ends a session minted through an auto-link taken back after a revocation', async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');
    let minted: string | null = null;

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    afterNextLink(app, async () => {
      await app.stores.sessions.bumpEpoch(owner.userId);
      minted = await signInToken(app, 's');
    });

    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'link_raced' });
    expect(minted).not.toBeNull();
    expect(await isLive(app, minted)).toBe(false);
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
    expect(app.mailer.last('provider-linked')).toBeUndefined();
  });

  it('ends a session that read its epoch before the takeback revoked, through the row it deletes', async () => {
    // The takeback removes the row before it moves the epoch. A sign-in that
    // slips in just before the delete still finds the row, but read its epoch
    // before the move, so the revocation that follows ends its session. Were
    // the epoch to move first, that sign-in would read the new epoch and keep
    // a live session.
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');
    let minted: string | null = null;

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });

    afterNextLink(app, async () => {
      await app.stores.sessions.bumpEpoch(owner.userId);

      beforeNextUnlink(app, async () => {
        minted = await signInToken(app, 'mallory');
      });
    });

    expect(await app.link(owner.session, 'mallory')).toMatchObject({
      ok: false,
      reason: 'link_raced',
    });

    expect(minted).not.toBeNull();
    expect(await isLive(app, minted)).toBe(false);
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
  });

  it("leaves the owner's own account of the provider, linked before the takeback ran", async () => {
    const app = await oauthApp();
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    app.idp.user('ada-own', { email: 'ada@example.com', emailVerified: true });

    afterNextLink(app, async () => {
      await app.stores.sessions.bumpEpoch(owner.userId);

      // The owner signs back in, removes the stranger's account and links
      // their own one of the same provider, all before the takeback runs.
      const fresh = await passwordSession(app, owner.email);

      expect(
        await app.auth.oauth.unlink({ session: fresh, provider: 'acme', meta: meta() }),
      ).toMatchObject({ ok: true });

      expect(await app.link(fresh, 'ada-own')).toMatchObject({ ok: true });
    });

    expect(await app.link(owner.session, 'mallory')).toMatchObject({
      ok: false,
      reason: 'link_raced',
    });

    // The takeback removes only the subject it wrote.
    expect(await app.store.listByUser(owner.userId)).toEqual([
      expect.objectContaining({ provider: 'acme', subject: 'ada-own' }),
    ]);
  });
});
