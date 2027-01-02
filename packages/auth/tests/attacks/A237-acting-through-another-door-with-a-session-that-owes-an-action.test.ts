// A237: acting through another door with a session whose account owes an action.
//
// A confined session (the account must change its password, verify its
// address or accept new terms first) is still a signed-in session: every flow
// that takes one is a door around the confinement. Through one that forgets
// to check, the holder of a breached password moves the address to a mailbox
// they own, enrols their own second factor or turns the owner's off, links
// their provider account, approves a device login, joins or runs a scope, or
// signs the owner out of every other device, all before the password is ever
// changed.
//
// Stopped by: core/auth-core.ts (`requireActingSession`, which every guarded
//   plugin method reads its session through, refuses a session whose account
//   owes an action, read from the store, with `action_required`; the flows
//   below ask `refusePendingActions`), flows/email-change.ts (the request
//   and both confirms), flows/session-management.ts (revoking another device
//   or every other one), flows/password-change.ts (a change only for
//   `change-password`), flows/email-verification.ts (a verification only for
//   `verify-email`), flows/account-deletion.ts and flows/account-export.ts
//   (a deletion request and an export of the account's data read the
//   session through `requireActingSession`),
//   plugins/two-factor/management.ts (`disable` and
//   `regenerateRecoveryCodes` refuse before their early answers),
//   flows/session-validation.ts (`requireFreshAuth` refuses for any check
//   that does not serve a pending action). What stays open, on purpose:
//   signing out (`logout`, revoking the session's own handle, `revokeAll`),
//   listing the sessions, proving the password again (`reauthenticate`,
//   whose new session is confined the same way), and the plugin methods that
//   only read or take away (listing and revoking keys, reading or refusing a
//   device code, listing links, forgetting trusted devices).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { StoredSession } from '../../src/ports/stores';
import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { graceApp } from '../flows/deletion-setup';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from '../flows/setup';
import { oauthApp } from '../oauth/setup';
import { twoFactorApp } from '../two-factor/setup';
import { CASES, isWrite, record, RULES } from './plugin-doors';

afterEach(() => {
  vi.restoreAllMocks();
});

const REFUSED = { ok: false, code: 'action_required', reason: 'actions_pending' };
const ACTION = 'accept-terms';
const EMAIL = 'ada@example.com';

type Session = StoredSession<Record<string, never>>;

const GUARDED = Object.entries(RULES).flatMap(([plugin, methods]) =>
  Object.entries(methods)
    .filter(([, rule]) => rule.kind === 'guarded')
    .map(([method]) => `${plugin}.${method}`),
);

const ALLOWED = Object.entries(RULES).flatMap(([plugin, methods]) =>
  Object.entries(methods)
    .filter(([, rule]) => rule.kind === 'allowed')
    .map(([method]) => `${plugin}.${method}`),
);

/** A signed-in user of the core app whose account owes `accept-terms`, with a second session. */
async function restricted(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { token, session } = await t.signedInUser(EMAIL);

  const other = await t.auth.login({
    email: EMAIL,
    password: PASSWORD,
    meta: meta('198.51.100.9'),
  });

  if (!other.ok || other.value.kind !== 'session') throw new Error('login failed');

  await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

  return {
    ...t,
    token,
    session: session as Session,
    userId: session.userId,
    otherToken: other.value.session.token,
    otherSession: other.value.session.session as Session,
  };
}

/**
 * The plugin methods a confined session may still call, each set up to
 * succeed, with the check that it did. They only read or take away.
 */
const ALLOWED_CASES: Readonly<Record<string, () => Promise<() => Promise<unknown>>>> = {
  'apiKeys.list': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.key(owner);
    await t.auth.accounts.requireAction({ userId: owner.userId, action: ACTION });

    return async () => {
      const listed = await t.auth.apiKeys.list({ session: owner.session, meta: meta() });

      expect(listed).toMatchObject({ ok: true });
      expect(listed.ok && listed.value).toHaveLength(1);
    };
  },
  'apiKeys.revoke': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { key } = await t.key(owner);

    await t.auth.accounts.requireAction({ userId: owner.userId, action: ACTION });

    return async () => {
      expect(
        await t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() }),
      ).toMatchObject({ ok: true });

      expect(await t.store.listByUser(owner.userId)).toEqual([]);
    };
  },
  'apiKeys.revokeAll': async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.key(owner);
    await t.auth.accounts.requireAction({ userId: owner.userId, action: ACTION });

    return async () => {
      expect(
        await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() }),
      ).toMatchObject({ ok: true });

      expect(await t.store.listByUser(owner.userId)).toEqual([]);
    };
  },
  'deviceCode.lookup': async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const started = await t.start();

    await t.auth.accounts.requireAction({ userId: owner.userId, action: ACTION });

    return async () => {
      expect(
        await t.auth.deviceCode.lookup({
          session: owner.session,
          userCode: started.userCode,
          meta: meta(),
        }),
      ).toMatchObject({ ok: true });
    };
  },
  'deviceCode.deny': async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const started = await t.start();

    await t.auth.accounts.requireAction({ userId: owner.userId, action: ACTION });

    return async () => {
      expect(
        await t.auth.deviceCode.deny({
          session: owner.session,
          userCode: started.userCode,
          meta: meta(),
        }),
      ).toMatchObject({ ok: true });

      // Denied: the CLI gets no credential.
      expect(await t.pollNow(started.deviceCode)).toMatchObject({ ok: false });
    };
  },
  'oauth.accounts': async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    await t.auth.accounts.requireAction({ userId: user.userId, action: ACTION });

    return async () => {
      expect(await t.auth.oauth.accounts(user.session)).toEqual({ ok: true, value: [] });
    };
  },
  'twoFactor.revokeTrustedDevices': async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();

    await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

    return async () => {
      expect(await t.auth.twoFactor.revokeTrustedDevices({ session, meta: meta() })).toMatchObject({
        ok: true,
      });
    };
  },
};

describe('A237: acting through another door with a session that owes an action', () => {
  describe('the plugin doors', () => {
    it.each(GUARDED)('%s refuses the session and writes nothing for the account', async (name) => {
      const setupCase = CASES[name];

      if (!setupCase) throw new Error(`no case for ${name}`);

      const scenario = await setupCase();

      await scenario.restrict(ACTION);

      const events = record();
      const result = await scenario.call();

      // The OAuth callback also clears its state cookie.
      expect(result).toMatchObject(REFUSED);
      // Only the writes the case declares before the guard (a per-IP count).
      expect(events.filter(isWrite)).toEqual((scenario.before?.events ?? []).filter(isWrite));
    });

    it('has a case for every method left open', () => {
      expect(Object.keys(ALLOWED_CASES).sort()).toEqual([...ALLOWED].sort());
    });

    it.each(ALLOWED)(
      '%s still works for the session: it only reads or takes away',
      async (name) => {
        const setupCase = ALLOWED_CASES[name];

        if (!setupCase) throw new Error(`no case for ${name}`);

        await (
          await setupCase()
        )();
      },
    );
  });

  describe('the core flows', () => {
    /** A change to another address requested before the action was set, with its mail. */
    async function changeRequested(kind: 'code' | 'link') {
      const t = setup({ emailChange: { kind } });
      const { session } = await t.signedInUser(EMAIL);

      await t.stores.users.markEmailVerified(session.userId, EMAIL as never);

      const requested = await t.auth.requestEmailChange({
        session,
        newEmail: 'grace@example.com',
        meta: meta(),
      });

      if (!requested.ok) throw new Error(requested.reason);

      await settled();

      const mail = t.mailer.last('email-change-confirm') as
        { code?: string; url?: string } | undefined;

      await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

      return { ...t, session, mail, userId: session.userId };
    }

    it('refuses an email change request and its code, and moves no address', async () => {
      const t = await changeRequested('code');
      const code = t.mail?.code ?? '';

      expect(
        await t.auth.requestEmailChange({
          session: t.session,
          newEmail: 'mallory@example.com',
          meta: meta(),
        }),
      ).toEqual(REFUSED);

      expect(
        await t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
      ).toEqual(REFUSED);

      expect((await t.stores.users.findById(t.userId))?.email).toBe(EMAIL);

      // Left unspent: once the action is done the same code finishes the change.
      await t.auth.accounts.clearAction({ userId: t.userId, action: ACTION });

      expect(
        await t.auth.confirmEmailChangeCode({ session: t.session, code, meta: meta() }),
      ).toMatchObject({ ok: true });
    });

    it('refuses an email change link, and moves no address', async () => {
      const t = await changeRequested('link');
      const token = (t.mail?.url ?? '').split('#')[1] ?? '';

      expect(
        await t.auth.confirmEmailChangeLink({ session: t.session, token, meta: meta() }),
      ).toEqual(REFUSED);

      expect((await t.stores.users.findById(t.userId))?.email).toBe(EMAIL);

      await t.auth.accounts.clearAction({ userId: t.userId, action: ACTION });

      expect(
        await t.auth.confirmEmailChangeLink({ session: t.session, token, meta: meta() }),
      ).toMatchObject({ ok: true });
    });

    it('refuses revoking another device or every other one, and ends nothing', async () => {
      const t = await restricted();
      const handle = t.auth.sessions.handle(t.otherSession.id);

      expect(await t.auth.sessions.revoke({ session: t.session, handle, meta: meta() })).toEqual(
        REFUSED,
      );

      expect(await t.auth.sessions.revokeOthers({ session: t.session, meta: meta() })).toEqual(
        REFUSED,
      );

      expect(await t.sessionOf(t.otherToken)).not.toBeNull();
    });

    it('refuses a password change and a verification the actions do not include', async () => {
      const t = await restricted();

      expect(
        await t.auth.changePassword({
          session: t.session,
          currentPassword: PASSWORD,
          newPassword: NEW_PASSWORD,
          meta: meta(),
        }),
      ).toEqual(REFUSED);

      const code = t.mailer.last('verify-email')?.code ?? '';

      expect(await t.auth.requestEmailVerification({ session: t.session, meta: meta() })).toEqual(
        REFUSED,
      );

      expect(await t.auth.verifyEmailCode({ session: t.session, code, meta: meta() })).toEqual(
        REFUSED,
      );

      expect((await t.stores.users.findById(t.userId))?.emailVerified).toBe(false);
    });

    it('refuses a verification link followed with the session, and leaves it unspent', async () => {
      const t = setup({ emailVerification: { kind: 'link' } });
      const { session } = await t.signedInUser(EMAIL);
      const token = (t.mailer.last('verify-email')?.url ?? '').split('#')[1] ?? '';

      await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

      expect(await t.auth.verifyEmailLink({ token, session, meta: meta() })).toEqual(REFUSED);

      await t.auth.accounts.clearAction({ userId: session.userId, action: ACTION });

      expect(await t.auth.verifyEmailLink({ token, session, meta: meta() })).toMatchObject({
        ok: true,
      });
    });

    it('refuses a deletion request', async () => {
      const t = graceApp();
      const { session } = await t.signedInUser(EMAIL);

      await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

      expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toEqual(REFUSED);
      expect(t.jobs).toEqual([]);
    });

    it('refuses an export of the account data, and reads nothing out', async () => {
      const t = setup();
      const { session } = await t.signedInUser(EMAIL);

      await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

      expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toEqual(REFUSED);

      expect(t.audit.events.at(-1)).toMatchObject({
        type: 'account.export_refused',
        reason: 'actions_pending',
      });

      expect(t.audit.types()).not.toContain('account.exported');
    });

    it('refuses any fresh-auth check that serves none of the actions', async () => {
      const t = await restricted();
      const valid = await t.sessionOf(t.token);

      if (!valid) throw new Error('no session');

      expect(t.auth.requireFreshAuth(valid)).toEqual(REFUSED);
      expect(t.auth.requireFreshAuth(valid, { action: 'change-password' })).toEqual(REFUSED);
      expect(t.auth.requireFreshAuth(valid, { action: ACTION })).toMatchObject({ ok: true });
    });

    it('keeps signing out and reading the session list open', async () => {
      const t = await restricted();
      const third = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

      if (!third.ok || third.value.kind !== 'session') throw new Error('login failed');

      expect(await t.auth.sessions.list(t.session)).toHaveLength(3);

      // Its own handle: this device signs out.
      const own = t.auth.sessions.handle(t.session.id);

      expect(
        await t.auth.sessions.revoke({ session: t.session, handle: own, meta: meta() }),
      ).toMatchObject({ ok: true });

      expect(await t.sessionOf(t.token)).toBeNull();

      await t.auth.logout({ token: t.otherToken, meta: meta() });

      expect(await t.sessionOf(t.otherToken)).toBeNull();

      await t.auth.sessions.revokeAll({
        session: third.value.session.session as Session,
        meta: meta(),
      });

      expect(await t.sessionOf(third.value.session.token)).toBeNull();
    });

    it('lets the session prove the password again, and the new session stays confined', async () => {
      const t = await restricted();

      const proved = await t.auth.reauthenticate({
        session: t.session,
        password: PASSWORD,
        meta: meta(),
      });

      if (!proved.ok) throw new Error(proved.reason);

      expect(proved.value.pendingActions).toEqual([ACTION]);
      expect((await t.sessionOf(proved.value.token))?.pendingActions).toEqual([ACTION]);
    });
  });
});
