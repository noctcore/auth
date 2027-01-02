// A243: exporting an account without fresh proof of its owner.
//
// A stolen session cookie, an unlocked laptop or a session the owner forgot
// to end reaches the account settings. The export gathers in one file what
// is otherwise spread over many pages: the address, every device and where
// it signed in from, the linked providers, the keys, the scopes, the audit
// trail. So the export asks the owner to prove they are at the keyboard now,
// as a deletion does: a session that is still live, signed in or re-entered
// within the fresh-auth window, of an account that owes no action, and, when
// the account has a second factor, a step-up or a code. An account the
// two-factor enforcement confines to enrolling a factor has none yet, so its
// password alone would pass: its session is refused too. Each refusal
// answers no data and is audited as `account.export_refused`.
//
// Stopped by: flows/account-export.ts (`exportOwnData` reads the session
//   through `requireActingSession` with `fresh: true`, refuses a session a
//   `sessionStanding` hook answers `enrollment-only` with
//   `two_factor_enrollment_required`, then asks the `beforeSensitiveAction`
//   hooks with action `account_export` before it reads anything),
//   plugins/two-factor/hooks.ts (the hook demands a step-up or a code from
//   an account with a confirmed factor).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { twoFactor } from '../../src/plugins/two-factor';
import { MemoryTwoFactorStore } from '../../src/testing';
import { exportApp } from '../flows/export-setup';
import { testCipher } from '../two-factor/setup';
import { meta, PASSWORD, setup } from './support';

/** An app whose two-factor enforcement requires a factor, with `graceEndsAt` as the grace window. */
function enforcedApp(graceEndsAt: number | null) {
  return setup({
    plugins: [
      twoFactor({
        store: new MemoryTwoFactorStore(),
        cipher: testCipher().cipher,
        issuer: 'Acme',
        enforcement: () => ({ required: true, graceEndsAt }),
      }),
    ],
  });
}

describe('A243: exporting an account without fresh proof of its owner', () => {
  it('a session past the fresh-auth window is refused, and nothing is read out', async () => {
    const t = setup();
    const { session, token } = await t.signedInUser();

    t.clock.advance(10 * 60_000 + 1);

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toEqual({
      ok: false,
      code: 'fresh_auth_required',
      reason: 'stale_authentication',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'account.export_refused',
      reason: 'stale_authentication',
    });

    // The session itself is left as it was.
    expect(await t.sessionOf(token)).not.toBeNull();
  });

  it('a session that was signed out is refused, even inside the window', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.sessions.revokeAll({ session, meta: meta() });

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toEqual({
      ok: false,
      code: 'session_expired',
      reason: 'session_not_active',
    });
  });

  it('a fresh session of an account with a second factor still needs the factor', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere();

    // The password alone, re-entered after the step-up expired: fresh, no factor.
    t.clock.advance(10 * 60_000 + 1);

    const fresh = await t.auth.reauthenticate({
      session: account.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!fresh.ok) throw new Error(fresh.reason);

    for (const [secondFactor, code] of [
      [undefined, 'second_factor_required'],
      ['000000', 'invalid_second_factor'],
    ] as const) {
      const refused = await t.auth.accounts.exportOwnData({
        session: fresh.value.session,
        ...(secondFactor ? { secondFactor } : {}),
        meta: meta(),
      });

      expect(refused).toMatchObject({ ok: false, code });
    }

    expect(t.audit.events.filter((e) => e.type === 'account.export_refused')).toHaveLength(2);
    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('a fresh session confined to enrolling a factor is refused, one in its grace window is not', async () => {
    const confined = enforcedApp(null);
    const { session, token } = await confined.signedInUser();

    expect((await confined.sessionOf(token))?.twoFactor).toEqual({ state: 'enrollment-only' });

    expect(await confined.auth.accounts.exportOwnData({ session, meta: meta() })).toEqual({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_only',
    });

    expect(confined.audit.events.at(-1)).toMatchObject({
      type: 'account.export_refused',
      userId: session.userId,
      reason: 'enrollment_only',
    });

    expect(confined.audit.types()).not.toContain('account.exported');

    const grace = enforcedApp(Date.UTC(2100, 0, 1));
    const graced = await grace.signedInUser();

    expect((await grace.sessionOf(graced.token))?.twoFactor).toMatchObject({ state: 'grace' });

    expect(
      await grace.auth.accounts.exportOwnData({ session: graced.session, meta: meta() }),
    ).toMatchObject({ ok: true });
  });
});
