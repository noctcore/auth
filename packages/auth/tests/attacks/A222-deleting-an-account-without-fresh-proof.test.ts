// A222: deleting an account without fresh proof of its owner.
//
// A stolen session cookie, an unlocked laptop or a session the owner forgot
// to end is enough to reach the account settings. Deleting the account from
// there destroys it for good (or closes it at once, with a grace period), so
// the request has to prove the owner is at the keyboard now: a session that
// is still live, signed in or re-entered within the fresh-auth window, and,
// when the account has a second factor, a step-up or a code. Each refusal
// writes nothing: no state, no job, no mail, no session ended.
//
// Stopped by: flows/account-deletion.ts (`requestDeletion` reads the session
//   through `requireActingSession` with `fresh: true`, then asks the
//   `beforeSensitiveAction` hooks with action `account_delete` before any
//   write), plugins/two-factor/hooks.ts (the hook demands a step-up or a code
//   from an account with a confirmed factor).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { graceApp } from '../flows/deletion-setup';
import { twoFactorApp } from '../two-factor/setup';
import { meta, PASSWORD } from './support';

describe('A222: deleting an account without fresh proof of its owner', () => {
  it('a session past the fresh-auth window is refused, and nothing is written', async () => {
    const t = graceApp();
    const { token, session } = await t.signedInUser();

    t.clock.advance(10 * 60_000 + 1);

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });

    await t.auth.flush();

    expect(t.jobs).toEqual([]);
    expect(t.mailer.last('account-deletion-requested')).toBeUndefined();
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
    expect(await t.sessionOf(token)).not.toBeNull();
  });

  it('a session that was signed out is refused, even inside the window', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.sessions.revokeAll({ session, meta: meta() });

    expect((await t.auth.accounts.requestDeletion({ session, meta: meta() })).ok).toBe(false);
    expect(t.jobs).toEqual([]);
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
  });

  it('a fresh session of an account with a second factor still needs the factor', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();
    const passed = await t.passed(secret);

    // The password alone, re-entered after the step-up expired: fresh, no factor.
    t.clock.advance(10 * 60_000 + 1);

    const fresh = await t.auth.reauthenticate({
      session: passed.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!fresh.ok) throw new Error(fresh.reason);

    for (const secondFactor of [undefined, '000000']) {
      const refused = await t.auth.accounts.requestDeletion({
        session: fresh.value.session,
        ...(secondFactor ? { secondFactor } : {}),
        meta: meta(),
      });

      expect(refused.ok).toBe(false);
    }

    expect(await t.stores.users.findById(userId)).not.toBeNull();
    expect((await t.auth.accounts.status(userId)).disabled).toBe(false);
    expect(await t.sessionOf(fresh.value.token)).not.toBeNull();
  });
});
