// A239: a forced password change that keeps the same password.
//
// `change-password` is required because the password is known to someone
// else (the breach check found it, an admin saw it leak). A change that
// accepts the current password again (typed the same, typed in another
// Unicode form, or one the stored hash accepts anyway), that clears the
// action without proving the current password, or that leaves the other
// sessions signed in, satisfies the requirement and changes nothing: the
// breached password still opens the account, and whoever holds it keeps the
// sessions they already have.
//
// Stopped by: flows/password-change.ts (a change the account owes, read from
//   the store, asks for the current password first; then the new one is
//   refused with `password_unchanged` when it is the current one once
//   normalised or when the current hash accepts it; a written password ends
//   every session; then `change-password` is taken off, with an
//   `account.action_cleared` row, actor `self`, and this session is
//   re-issued, owing nothing; only a change the account owed when the flow
//   read its actions clears it, and never one whose sessions could not be
//   ended), flows/password-write.ts (`closeAfterWrite` tells a failed
//   revocation from a failed sweep of the reset links),
//   flows/pending-actions.ts (`clearFinishedAction`). Not covered: a change
//   back to the old password later (no password history is kept), and a
//   password reset, which proves the mailbox, not the old password, and does
//   not clear the action.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { PasswordHasher, PasswordResetJob } from '../../src';
import type { StoredSession } from '../../src/ports/stores';
import { plainHasher } from '../../src/testing';
import { meta, NEW_PASSWORD, PASSWORD, setup } from '../flows/setup';

const EMAIL = 'ada@example.com';
const UNCHANGED = { ok: false, code: 'password_unchanged', reason: 'password_same_as_current' };

type Session = StoredSession<Record<string, never>>;

async function forced(password = PASSWORD, overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const registered = await t.auth.register({ email: EMAIL, password, meta: meta() });

  if (!registered.ok) throw new Error(registered.reason);

  const signIn = async (ip: string) => {
    const login = await t.auth.login({ email: EMAIL, password, meta: meta(ip) });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    return login.value.session;
  };

  const mine = await signIn('203.0.113.7');
  const thief = await signIn('198.51.100.66');

  await t.auth.accounts.requireAction({ userId: mine.session.userId, action: 'change-password' });

  return { ...t, mine, thief, userId: mine.session.userId };
}

const change = (
  t: Awaited<ReturnType<typeof forced>>,
  currentPassword: string,
  newPassword: string,
) =>
  t.auth.changePassword({
    session: t.mine.session as Session,
    currentPassword,
    newPassword,
    meta: meta(),
  });

afterEach(() => {
  vi.restoreAllMocks();
});

const cleared = (t: { audit: { events: readonly { type: string }[] } }) =>
  t.audit.events.filter((e) => e.type === 'account.action_cleared');

describe('A239: a forced password change that keeps the same password', () => {
  it('refuses the current password, typed the same, and changes nothing', async () => {
    const t = await forced();

    expect(await change(t, PASSWORD, PASSWORD)).toEqual(UNCHANGED);

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
    expect(await t.sessionOf(t.thief.token)).not.toBeNull();
    expect(t.audit.events.filter((e) => e.type === 'password.changed')).toEqual([]);
  });

  it('refuses it typed in another Unicode form', async () => {
    const composed = 'caf\u00e9 au lait, no sugar';
    const decomposed = 'cafe\u0301 au lait, no sugar';
    const t = await forced(composed);

    expect(await change(t, composed, decomposed)).toEqual(UNCHANGED);
    expect(await change(t, decomposed, composed)).toEqual(UNCHANGED);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });

  it('refuses a different text the current hash accepts', async () => {
    // A legacy hash that reads only the first 24 characters, as some older
    // schemes truncate.
    const plain = plainHasher();

    const truncating: PasswordHasher = {
      hash: (password) => plain.hash(password.slice(0, 24)),
      verify: (hash, password) => plain.verify(hash, password.slice(0, 24)),
      needsRehash: () => false,
    };

    const long = 'correct horse battery staple, twice over';

    const t = await forced(long, {
      password: { hasher: truncating, breachCheck: false },
    });

    expect(await change(t, long, `${long.slice(0, 24)} and something else`)).toEqual(UNCHANGED);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });

  it('asks for the current password before anything else', async () => {
    const t = await forced();

    for (const current of ['', 'a guess at the password', NEW_PASSWORD]) {
      const refused = await change(t, current, NEW_PASSWORD);

      expect(refused).toMatchObject({ ok: false, code: 'invalid_credentials' });
    }

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
    expect(await t.sessionOf(t.thief.token)).not.toBeNull();
  });

  it('with a new password: the old one stops working, every other session ends, then the action clears', async () => {
    const t = await forced();
    const changed = await change(t, PASSWORD, NEW_PASSWORD);

    if (!changed.ok) throw new Error(changed.reason);

    expect(await t.sessionOf(t.thief.token)).toBeNull();
    expect(await t.sessionOf(t.mine.token)).toBeNull();
    expect(await t.sessionOf(changed.value.token)).not.toBeNull();

    expect(changed.value.pendingActions).toEqual([]);

    // The sessions end, then the action comes off, then this one is re-issued.
    const order = t.audit.events
      .map((e) => e.type)
      .filter((type) =>
        ['sessions.revoked', 'account.action_cleared', 'session.created'].includes(type),
      )
      .slice(-3);

    expect(order).toEqual(['sessions.revoked', 'account.action_cleared', 'session.created']);

    expect(t.audit.events.find((e) => e.type === 'account.action_cleared')).toMatchObject({
      userId: t.userId,
      data: { action: 'change-password', actor: 'self' },
    });

    expect(await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
    });
  });

  it('keeps the action when the other sessions could not be ended, and throws', async () => {
    const t = await forced();
    const outage = new Error('session store down');

    // The revocation's first store step: the epoch that fences every session out.
    vi.spyOn(t.stores.sessions, 'bumpEpoch').mockRejectedValueOnce(outage);

    await expect(change(t, PASSWORD, NEW_PASSWORD)).rejects.toBe(outage);

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
    expect(cleared(t)).toEqual([]);
  });

  it('keeps the action when a secureAccount hook fails after the revocation, and throws', async () => {
    const failure = new Error('key store down');

    const t = await forced(PASSWORD, {
      hooks: {
        secureAccount: () => {
          throw failure;
        },
      },
    });

    await expect(change(t, PASSWORD, NEW_PASSWORD)).rejects.toBe(failure);

    expect(await t.sessionOf(t.thief.token)).toBeNull();
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
    expect(cleared(t)).toEqual([]);
  });

  it('clears it when only the sweep of the reset links failed and the sessions ended, then throws', async () => {
    const t = await forced();
    const outage = new Error('token store down');
    const { tokens } = t.auth.context;
    const revokeAll = tokens.revokeAll.bind(tokens);

    // The sweep before the write passes; both tries after it fail.
    vi.spyOn(tokens, 'revokeAll').mockImplementationOnce(revokeAll).mockRejectedValue(outage);

    await expect(change(t, PASSWORD, NEW_PASSWORD)).rejects.toBe(outage);

    expect(await t.sessionOf(t.thief.token)).toBeNull();
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
    expect(cleared(t)).toHaveLength(1);
  });

  it('leaves an action required while an unforced change ran: that change never checked it', async () => {
    const live: { app?: Awaited<ReturnType<typeof forced>> } = {};

    const racing = await forced(PASSWORD, {
      hooks: {
        // Lands after the change read the actions and before it writes.
        beforePasswordChange: async ({ user }) => {
          await live.app?.auth.accounts.requireAction({
            userId: user.id,
            action: 'change-password',
          });
        },
      },
    });

    await racing.auth.accounts.clearAction({ userId: racing.userId, action: 'change-password' });
    live.app = racing;

    const changed = await change(racing, PASSWORD, NEW_PASSWORD);

    expect(changed).toMatchObject({ ok: true });
    expect(await racing.auth.accounts.pendingActions(racing.userId)).toEqual(['change-password']);
    // The one clear is the setup's own, before the change started.
    expect(cleared(racing)).toHaveLength(1);
    expect(changed.ok && changed.value.pendingActions).toEqual(['change-password']);
  });

  it('keeps the action after a password reset: proving the mailbox is not the change', async () => {
    const jobs: PasswordResetJob[] = [];

    const t = await forced(PASSWORD, {
      passwordReset: { enqueue: async (job) => void jobs.push(job) },
    });

    await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });

    while (jobs.length) await t.auth.jobs.processPasswordReset(jobs.shift() as PasswordResetJob);

    const token = (t.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';
    const reset = await t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

    expect(reset).toMatchObject({ ok: true });
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });
});
