import { describe, expect, it, vi } from 'vitest';

import { changed, requestCode, tokenOf } from './email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from './setup';
import { counterKeys } from '../../src/throttle/counter-keys';

const holdKey = (email: string) => `email-reserved:${email}`;

const NEW = 'grace@example.com';

describe('requestEmailChange', () => {
  it('mails a code to the new address and leaves the login on the old one', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    const requested = await t.auth.requestEmailChange({
      session,
      newEmail: ' Grace@Example.com ',
      meta: meta(),
    });

    expect(requested).toEqual({ ok: true, value: { expiresAt: t.clock.now() + 15 * 60_000 } });

    const mail = t.mailer.last('email-change-confirm');

    expect(mail).toMatchObject({ to: NEW, userId: session.userId });
    expect(mail?.code).toMatch(/^\d{8}$/u);
    expect(mail?.url).toBeUndefined();
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_requested',
      userId: session.userId,
      data: { kind: 'code' },
    });
  });

  it('refuses a session that is no longer live', async () => {
    const t = setup();
    const { session, token } = await t.signedInUser();

    await t.auth.logout({ token, meta: meta() });

    expect(await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() })).toMatchObject(
      {
        ok: false,
        code: 'session_expired',
        reason: 'session_not_active',
      },
    );

    // Refused before the request door and without an audit row of its own.
    expect(t.audit.events.some((e) => e.type === 'email.change_failed')).toBe(false);

    expect(
      await t.stores.counters.get(counterKeys.rateLimit(`email-change-request:${session.userId}`)),
    ).toBeNull();
  });

  it('refuses a stale credential proof, an invalid address and the current address', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'not an address', meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_email', reason: 'email_malformed' });

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'ADA@example.com', meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_email', reason: 'email_unchanged' });

    t.clock.advance(10 * 60_000 + 1);

    expect(await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() })).toMatchObject(
      {
        ok: false,
        code: 'fresh_auth_required',
      },
    );

    expect(
      t.audit.events.filter((e) => e.type === 'email.change_failed').map((e) => e.reason),
    ).toEqual(['email_malformed', 'email_unchanged', 'stale_authentication']);
  });

  it('answers a missing user as an ended session', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.stores.users.softDelete(session.userId);

    expect(await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() })).toMatchObject(
      {
        ok: false,
        code: 'session_expired',
        reason: 'user_missing',
      },
    );
  });

  it('limits requests per account and per new address', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    for (let i = 0; i < 3; i++)
      expect(
        (await t.auth.requestEmailChange({ session, newEmail: `n${i}@example.com`, meta: meta() }))
          .ok,
      ).toBe(true);

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'n4@example.com', meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:email-change-request',
    });

    const u = setup();
    const target = 'shared@example.com';

    for (let i = 0; i < 3; i++) {
      const other = await u.signedInUser(`user${i}@example.com`, `198.51.100.${i + 1}`);

      expect(
        (
          await u.auth.requestEmailChange({
            session: other.session,
            newEmail: target,
            meta: meta(),
          })
        ).ok,
      ).toBe(true);
    }

    const last = await u.signedInUser('user9@example.com', '198.51.100.9');

    expect(
      await u.auth.requestEmailChange({ session: last.session, newEmail: target, meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:email-change-address',
    });
  });

  it('runs the beforeEmailChange hooks with the normalised address and honours a refusal', async () => {
    const seen: string[] = [];

    const t = setup({
      hooks: {
        beforeEmailChange: ({ newEmail, secondFactor }) => {
          seen.push(`${newEmail}:${secondFactor ?? '-'}`);

          return { refuse: true, code: 'forbidden', reason: 'policy' };
        },
      },
    });

    const { session } = await t.signedInUser();

    expect(
      await t.auth.requestEmailChange({
        session,
        newEmail: 'GRACE@example.com',
        secondFactor: '123456',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'policy' });

    expect(seen).toEqual([`${NEW}:123456`]);
    expect(t.mailer.last('email-change-confirm')).toBeUndefined();
  });

  it('mails a link in link mode', async () => {
    const t = setup({ emailChange: { kind: 'link' } });
    const { session } = await t.signedInUser();

    const requested = await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    expect(requested).toEqual({ ok: true, value: { expiresAt: t.clock.now() + 60 * 60_000 } });

    expect(t.mailer.last('email-change-confirm')?.url).toMatch(
      /^https:\/\/app\.example\/email\/confirm#[0-9a-f]{64}$/u,
    );
  });
});

describe('confirmEmailChangeCode', () => {
  it('moves the account, verifies the new address, ends every other session and mails the old one', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    const other = await t.auth.login({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    if (!other.ok || other.value.kind !== 'session') throw new Error('login failed');

    const code = await requestCode(t, session, NEW);
    const confirmed = await t.auth.confirmEmailChangeCode({ session, code, meta: meta() });

    if (!confirmed.ok || !confirmed.value.session) throw new Error('confirm failed');

    expect(confirmed.value.session.session.id).not.toBe(session.id);
    expect(confirmed.value.session.session.authenticatedAt).toBe(session.authenticatedAt);

    expect(await t.stores.users.findById(session.userId)).toMatchObject({
      email: NEW,
      emailVerified: true,
    });

    expect(await t.sessionOf(other.value.session.token)).toBeNull();
    expect(await t.sessionOf(confirmed.value.session.token)).not.toBeNull();

    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({ to: 'ada@example.com', newEmail: NEW, userId: session.userId });
    expect(notice?.revertUrl).toMatch(/^https:\/\/app\.example\/email\/revert#[0-9a-f]{64}$/u);
    expect(notice?.revertExpiresAt?.getTime()).toBe(t.clock.now() + 7 * 24 * 60 * 60_000);
    expect(t.audit.types()).toContain('email.changed');

    // The new address is now the login; the old one is not.
    const login = await t.auth.login({
      email: NEW,
      password: PASSWORD,
      meta: meta('198.51.100.1'),
    });

    expect(login.ok).toBe(true);

    expect(
      (
        await t.auth.login({
          email: 'ada@example.com',
          password: PASSWORD,
          meta: meta('198.51.100.2'),
        })
      ).ok,
    ).toBe(false);
  });

  it('voids reset and verification tokens mailed to the old address', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() });
    await new Promise((resolve) => setTimeout(resolve, 0));

    const reset = tokenOf(t.mailer.last('password-reset')?.url);

    expect(reset).not.toBe('');

    await changed(t, session, NEW);

    expect(
      await t.auth.resetPassword({ token: reset, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('refuses a wrong code and counts it', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);
    const wrong = code === '00000000' ? '11111111' : '00000000';

    expect(
      await t.auth.confirmEmailChangeCode({ session, code: wrong, meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'email_change_mismatch',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_failed',
      userId: session.userId,
    });
  });

  it('answers an unknown code without naming an account', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    expect(
      await t.auth.confirmEmailChangeCode({ session, code: '12345678', meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'email_change_unknown',
    });

    expect(t.audit.events.at(-1)).toMatchObject({ type: 'email.change_failed' });
    expect(t.audit.events.at(-1)?.userId).toBeUndefined();
  });

  it('refuses a session that ended since the request, and leaves the code unspent', async () => {
    const t = setup();
    const { session, token } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    await t.auth.logout({ token, meta: meta() });

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toEqual({
      ok: false,
      code: 'session_expired',
      reason: 'session_not_active',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_failed',
      userId: session.userId,
      reason: 'session_not_active',
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    expect(await t.stores.tokens.findByUser('email-change', session.userId)).toMatchObject({
      attempts: 0,
    });
  });

  it('a pending change dies when the owner signs out everywhere, signs out other devices, or changes the password', async () => {
    type App = ReturnType<typeof setup>;
    type Session = Parameters<App['auth']['sessions']['revokeAll']>[0]['session'];

    const signOuts = [
      (t: App, session: Session) => t.auth.sessions.revokeAll({ session, meta: meta() }),
      (t: App, session: Session) => t.auth.sessions.revokeOthers({ session, meta: meta() }),
      (t: App, session: Session) =>
        t.auth.changePassword({
          session,
          currentPassword: PASSWORD,
          newPassword: NEW_PASSWORD,
          meta: meta(),
        }),
    ];

    for (const signOut of signOuts) {
      const t = setup();
      const { session } = await t.signedInUser();

      await requestCode(t, session, NEW);
      await signOut(t, session);

      expect(await t.stores.tokens.findByUser('email-change', session.userId)).toBeNull();
    }
  });

  it('refuses when the new address was taken between the request and the confirmation', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    await t.auth.register({ email: NEW, password: PASSWORD, meta: meta() });

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      code: 'email_in_use',
      reason: 'email_change_taken',
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    // The revert link and the hold written before the move are withdrawn,
    // so the next change is not refused as pending a revert.
    expect(await t.stores.tokens.findByUser('email-revert', session.userId)).toBeNull();

    expect(
      await t.auth.context.tokens.findKeyed('email-reserved', holdKey('ada@example.com')),
    ).toBeNull();

    expect((await requestCode(t, session, 'other@example.com')).length).toBeGreaterThan(0);
  });

  it('refuses a confirm while a revert link for the address the account has is live', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    await t.auth.context.tokens.issueLink('email-revert', session.userId, 60_000, {
      email: 'old@example.com',
      to: 'ada@example.com',
    });

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toEqual({
      ok: false,
      code: 'forbidden',
      reason: 'email_change_pending_revert',
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');
  });

  it('re-issues the session for the user at the new, verified address, after revoking with reason email-changed', async () => {
    const created: { email: string; emailVerified: boolean; via: string }[] = [];
    const revoked: string[] = [];

    const t = setup({
      hooks: {
        beforeSessionCreate: ({ user, via }) =>
          void created.push({ email: user.email, emailVerified: user.emailVerified, via }),
        onSessionsRevoked: ({ reason }) => void revoked.push(reason),
      },
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    expect(created.at(-1)).toEqual({ email: NEW, emailVerified: true, via: 'email-changed' });
    expect(revoked).toEqual(['email-changed']);

    await t.auth.revertEmailChange({ token: after.revert, meta: meta() });

    expect(revoked).toEqual(['email-changed', 'email-reverted']);
  });

  it('a hold is no obstacle to the account it is held for', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.context.tokens.putKeyed('email-reserved', session.userId, holdKey(NEW), 60_000);

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    expect(t.mailer.last('email-change-confirm')).toMatchObject({ to: NEW });
    expect(t.mailer.sent.some((m) => m.type === 'email-change-in-use')).toBe(false);
  });

  it('refuses a new address held for another account, as taken', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    await t.auth.context.tokens.putKeyed('email-reserved', 'someone-else', holdKey(NEW), 60_000);

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      code: 'email_in_use',
      reason: 'email_change_taken',
    });

    expect(await t.stores.tokens.findByUser('email-revert', session.userId)).toBeNull();
  });

  it('writes the revert link before the move, so a store error leaves no moved address without one', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);
    const users = t.stores.users;
    const real = users.changeEmail.bind(users);

    users.changeEmail = () => Promise.reject(new Error('store down'));

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(await t.stores.tokens.findByUser('email-revert', session.userId)).toMatchObject({
      data: { email: 'ada@example.com', to: NEW },
    });

    // The address did not move, so that link does not count as a pending revert.
    // The failed confirm ended every session (its write might still land): sign in again.
    users.changeEmail = real;

    const login = await t.auth.login({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    expect(
      (await requestCode(t, login.value.session.session as typeof session, 'other@example.com'))
        .length,
    ).toBeGreaterThan(0);
  });

  it('refuses when the store loses the compare-and-set', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);
    const users = t.stores.users;

    users.changeEmail = async () => 'stale';

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'email_change_stale',
    });
  });

  it('refuses a proof whose user is gone or whose stored addresses are unreadable', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    await t.stores.users.softDelete(session.userId);

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_change_address_changed',
    });

    const u = setup();
    const signed = await u.signedInUser();

    await u.stores.tokens.put({
      purpose: 'email-change',
      userId: signed.session.userId,
      hash: 'x',
      expiresAt: u.clock.now() + 60_000,
      attempts: 0,
      data: {},
    });

    const forged = await u.auth.context.tokens.issueLink(
      'email-change',
      signed.session.userId,
      60_000,
      {},
    );

    expect(
      await u.auth.confirmEmailChangeLink({
        token: forged.token,
        session: signed.session,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'email_change_address_changed' });

    const half = await u.auth.context.tokens.issueLink(
      'email-change',
      signed.session.userId,
      60_000,
      {
        email: NEW,
      },
    );

    expect(
      await u.auth.confirmEmailChangeLink({
        token: half.token,
        session: signed.session,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'email_change_address_changed' });
  });

  it('is rate limited per IP', async () => {
    const t = setup({ throttle: { doors: { 'email-change': { limit: 1, window: '1m' } } } });
    const { session } = await t.signedInUser();

    await t.auth.confirmEmailChangeCode({ session, code: '12345678', meta: meta() });

    expect(
      await t.auth.confirmEmailChangeCode({ session, code: '12345678', meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'rate_limited',
    });

    expect(
      await t.auth.confirmEmailChangeLink({ token: 'x', session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'rate_limited' });
  });

  it('passes on a re-issue refusal from the core', async () => {
    const t = setup({
      hooks: {
        beforeSessionCreate: ({ via }) =>
          via === 'email-changed' ? { refuse: true, code: 'forbidden', reason: 'no' } : undefined,
      },
    });

    const { session } = await t.signedInUser();
    const code = await requestCode(t, session, NEW);

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
    });
  });
});

describe('confirmEmailChangeLink', () => {
  it('confirms in a signed-in session of the same account', async () => {
    const t = setup({ emailChange: { kind: 'link' } });
    const { session } = await t.signedInUser();

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    const token = tokenOf(t.mailer.last('email-change-confirm')?.url);
    const confirmed = await t.auth.confirmEmailChangeLink({ token, session, meta: meta() });

    expect(confirmed.ok && confirmed.value.session.session.userId).toBe(session.userId);
    expect((await t.stores.users.findById(session.userId))?.email).toBe(NEW);
  });

  it('refuses without the account session and leaves the link unspent', async () => {
    const t = setup({ emailChange: { kind: 'link' } });
    const { session } = await t.signedInUser();
    const stranger = await t.signedInUser('eve@example.com', '198.51.100.20');

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    const token = tokenOf(t.mailer.last('email-change-confirm')?.url);

    for (const other of [null, stranger.session]) {
      expect(
        await t.auth.confirmEmailChangeLink({ token, session: other, meta: meta() }),
      ).toMatchObject({
        ok: false,
        code: 'session_expired',
        reason: 'email_change_session_required',
      });

      expect(t.audit.events.at(-1)).toEqual(
        expect.objectContaining({
          type: 'email.change_failed',
          userId: session.userId,
          reason: 'session_required',
        }),
      );
    }

    expect((await t.auth.confirmEmailChangeLink({ token, session, meta: meta() })).ok).toBe(true);

    expect(await t.auth.confirmEmailChangeLink({ token, session, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_change_unknown',
    });
  });

  it('refuses in a session that ended since the request, and leaves the link unspent', async () => {
    const t = setup({ emailChange: { kind: 'link' } });
    const { session, token: cookie } = await t.signedInUser();

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    const token = tokenOf(t.mailer.last('email-change-confirm')?.url);

    await t.auth.logout({ token: cookie, meta: meta() });

    expect(await t.auth.confirmEmailChangeLink({ token, session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'email_change_session_required',
    });

    expect((await t.auth.context.tokens.peekLink('email-change', token)).status).toBe('valid');
  });
});

describe('revertEmailChange', () => {
  it('restores the old address, removes the password, ends every session and flags the account', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect(await t.stores.users.findCredentialById(session.userId)).toMatchObject({
      email: 'ada@example.com',
      emailVerified: true,
      passwordHash: null,
    });

    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);

    expect(t.audit.events.find((e) => e.type === 'email.change_reverted')).toMatchObject({
      userId: session.userId,
      data: { review: true, passwordCleared: true },
    });

    expect(t.mailer.last('email-change-reverted')).toMatchObject({ to: 'ada@example.com' });

    // The next sign-in needs a reset, which goes to the restored address.
    expect(
      (
        await t.auth.login({
          email: 'ada@example.com',
          password: PASSWORD,
          meta: meta('198.51.100.3'),
        })
      ).ok,
    ).toBe(false);
  });

  it('blocks the lost address for the account, until the block lapses', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    await t.auth.revertEmailChange({ token: after.revert, meta: meta() });

    await t.stores.users.setPasswordHash(
      session.userId,
      await t.auth.context.hasher.hash(PASSWORD),
    );

    const login = await t.auth.login({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta('198.51.100.4'),
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const fresh = login.value.session.session;

    expect(
      await t.auth.requestEmailChange({ session: fresh, newEmail: NEW, meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'email_change_blocked',
    });

    expect(
      (
        await t.auth.requestEmailChange({
          session: fresh,
          newEmail: 'other@example.com',
          meta: meta(),
        })
      ).ok,
    ).toBe(true);
  });

  it('refuses an unknown, malformed or expired link', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    expect(await t.auth.revertEmailChange({ token: 'nope', meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'email_revert_unknown',
    });

    t.clock.advance(7 * 24 * 60 * 60_000 + 1);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_expired',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_revert_failed',
      userId: session.userId,
      data: { review: true },
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(NEW);
  });

  it('when the old address has an account again, locks the account out anyway and keeps the link', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    // The hold keeps sign-up off the address; a store write gets past it.
    const squatter = await t.stores.users.create({
      email: 'ada@example.com' as never,
      passwordHash: 'x',
    });

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: false,
      code: 'email_in_use',
      reason: 'email_revert_address_taken',
    });

    const account = await t.stores.users.findCredentialById(session.userId);

    expect(account).toMatchObject({ email: NEW, passwordHash: null });
    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_revert_failed',
      userId: session.userId,
      reason: 'email_revert_address_taken',
      data: { review: true, passwordCleared: true, lockedOut: true },
    });

    await t.stores.users.setEmail(squatter?.id ?? '', 'elsewhere@example.com' as never);

    expect((await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).ok).toBe(true);
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');
  });

  /** A taken-address revert whose password-only write (after the lockout) does `second`. */
  async function lockedButNotCleared(second: (write: () => Promise<unknown>) => Promise<never>) {
    const t = setup({ logger: { warn: () => undefined, error: () => undefined } });
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    await t.stores.users.create({ email: 'ada@example.com' as never, passwordHash: 'x' });

    const users = t.stores.users;
    const write = users.changeEmail.bind(users);

    vi.spyOn(users, 'changeEmail')
      .mockImplementationOnce(write)
      .mockImplementation(async (...args) => second(() => write(...args)));

    return { t, session, after };
  }

  /** The lockout holds, no session is left, and the owner's link lives as long as the lockout. */
  async function expectHeld(t: ReturnType<typeof setup>, userId: string, revert: string) {
    const lockout = await t.auth.context.tokens.findLive('email-revert-lockout', userId);

    expect(lockout).not.toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);

    expect(await t.auth.context.tokens.peekLink('email-revert', revert)).toMatchObject({
      status: 'valid',
      expiresAt: lockout?.expiresAt,
    });
  }

  it('ends the sessions and stretches the link when the removal throws after the lockout', async () => {
    const { t, session, after } = await lockedButNotCleared(async () => {
      throw new Error('store down');
    });

    expect(await t.stores.sessions.listByUser(session.userId)).not.toEqual([]);

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    await expectHeld(t, session.userId, after.revert);
  });

  it('ends the sessions and stretches the link when the removal loses every race after the lockout', async () => {
    const { t, session, after } = await lockedButNotCleared(async () => 'stale' as never);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_stale',
    });

    await expectHeld(t, session.userId, after.revert);
  });

  it('throws when a revert that lost every race after the lockout cannot end the sessions', async () => {
    const { t, session, after } = await lockedButNotCleared(async () => 'stale' as never);

    const revokeAll = vi
      .spyOn(t.auth.context, 'revokeAllSessions')
      .mockRejectedValueOnce(new Error('session store down'));

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'session store down',
    );

    // The refusal is still audited for review, and the lockout and the
    // stretched link stay, so the owner can click again.
    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_revert_failed',
      userId: session.userId,
      reason: 'email_revert_stale',
      data: { review: true },
    });

    const lockout = await t.auth.context.tokens.findLive('email-revert-lockout', session.userId);

    expect(lockout).not.toBeNull();

    expect(await t.auth.context.tokens.peekLink('email-revert', after.revert)).toMatchObject({
      status: 'valid',
      expiresAt: lockout?.expiresAt,
    });

    expect(await t.stores.sessions.listByUser(session.userId)).not.toEqual([]);

    // The click again: the old address is still taken, and this run's
    // revocation goes through.
    revokeAll.mockRestore();
    vi.mocked(t.stores.users.changeEmail).mockImplementationOnce(async () => 'taken');

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_stale',
    });

    await expectHeld(t, session.userId, after.revert);
  });

  it('refuses with user_missing, ending the sessions and stretching the link, when the account looks gone after the lockout', async () => {
    const { t, session, after } = await lockedButNotCleared(async () => 'stale' as never);
    const users = t.stores.users;
    const find = users.findById.bind(users);
    let reads = 0;

    // The first read finds the old address taken, the second writes the
    // lockout and loses its race, the third finds the account gone.
    vi.spyOn(users, 'findById').mockImplementation(async (id) => (++reads === 3 ? null : find(id)));

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'user_missing',
    });

    expect(reads).toBe(3);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_revert_failed',
      userId: session.userId,
      reason: 'user_missing',
      data: { review: true },
    });

    // The account still exists (a lagging read): its sessions are ended and
    // the owner's link lives as long as the lockout.
    await expectHeld(t, session.userId, after.revert);
  });

  it('releases the hold on the restored address', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    expect(
      await t.auth.context.tokens.findKeyed('email-reserved', holdKey('ada@example.com')),
    ).not.toBeNull();

    await t.auth.revertEmailChange({ token: after.revert, meta: meta() });

    expect(
      await t.auth.context.tokens.findKeyed('email-reserved', holdKey('ada@example.com')),
    ).toBeNull();
  });

  it('reads the address again once when a change lands mid-revert, then gives up', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const users = t.stores.users;
    const real = users.changeEmail.bind(users);
    let calls = 0;

    users.changeEmail = async (id, change) => (++calls === 1 ? 'stale' : real(id, change));

    expect((await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).ok).toBe(true);
    expect(calls).toBe(2);

    const u = setup();
    const signed = await u.signedInUser();
    const other = await changed(u, signed.session, NEW);

    let writes = 0;

    u.stores.users.changeEmail = async () => (writes++, 'stale');

    expect(await u.auth.revertEmailChange({ token: other.revert, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'email_revert_stale',
    });

    expect(writes).toBe(3);
  });

  it('refuses a link whose user is gone or whose stored address is unreadable', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    const other = await t.signedInUser('eve@example.com', '198.51.100.30');

    const unreadable = await t.auth.context.tokens.issueLink(
      'email-revert',
      other.session.userId,
      60_000,
      {},
    );

    // A link for a live user but without an address to restore moves nothing.
    expect(await t.auth.revertEmailChange({ token: unreadable.token, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'user_missing',
    });

    expect((await t.stores.users.findById(other.session.userId))?.email).toBe('eve@example.com');

    await t.stores.users.softDelete(session.userId);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'user_missing',
    });

    const forged = await t.auth.context.tokens.issueLink('email-revert', 'someone', 60_000, {});

    expect(await t.auth.revertEmailChange({ token: forged.token, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'user_missing',
    });
  });

  it('a revert to the address the account already has still locks it down without a block', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    const token = await t.auth.context.tokens.issueLink('email-revert', session.userId, 60_000, {
      email: 'ada@example.com',
      to: 'ada@example.com',
    });

    expect((await t.auth.revertEmailChange({ token: token.token, meta: meta() })).ok).toBe(true);
    expect(await t.auth.context.tokens.findLive('email-change-block', session.userId)).toBeNull();
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
  });

  it('refuses a link once the account no longer names the address it moved to, or names none', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    await t.stores.users.setEmail(session.userId, 'settled@example.com' as never);

    const moved = {
      ok: false,
      code: 'invalid_token',
      reason: 'email_revert_address_moved',
    };

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual(moved);

    // One revert link per user: this replaces the one above.
    const orphan = await t.auth.context.tokens.issueLink('email-revert', session.userId, 60_000, {
      email: 'old@example.com',
    });

    expect(await t.auth.revertEmailChange({ token: orphan.token, meta: meta() })).toEqual(moved);

    expect(await t.stores.users.findCredentialById(session.userId)).toMatchObject({
      email: 'settled@example.com',
      passwordHash: expect.stringMatching(/./u) as unknown,
    });
  });

  /** A revert whose `secureAccount` step fails once the address is back, until `failing` is cleared. */
  async function failedRevert() {
    const calls: string[] = [];
    const state = { failing: true };

    const t = setup({
      logger: { warn: () => undefined, error: () => undefined },
      hooks: {
        secureAccount: ({ reason }: { reason: string }) => {
          calls.push(reason);

          if (state.failing) throw new Error('store down');
        },
      },
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    // The first run moved the address back before the hook failed.
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    state.failing = false;
    calls.length = 0;

    return { t, session, revert: after.revert, calls };
  }

  /** A revert whose address write commits and then throws, once. */
  async function failedRevertInTheWrite() {
    const calls: string[] = [];

    const t = setup({
      hooks: { secureAccount: ({ reason }: { reason: string }) => void calls.push(reason) },
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const users = t.stores.users;
    const write = users.changeEmail.bind(users);

    vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
      await write(...args);

      throw new Error('connection lost after commit');
    });

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    expect(calls).toEqual([]);

    return { t, session, revert: after.revert, calls };
  }

  it('runs every securing step again when the link is retried after a run that failed', async () => {
    const { t, session, revert, calls } = await failedRevert();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect(calls).toEqual(['email-reverted', 'email-reverted']);
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(t.mailer.last('email-change-reverted')).toBeDefined();

    expect(
      await t.auth.context.tokens.findLive('email-change-block', session.userId),
    ).toMatchObject({ data: { email: NEW } });

    // Spent once a run succeeds: single use as before.
    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_unknown',
    });
  });

  it("removes a password set since the failed run on the retry, the owner's too", async () => {
    const { t, session, revert, calls } = await failedRevert();

    // Someone set a password in between: the owner, or an intruder's reset link.
    await t.stores.users.setPasswordHash(session.userId, 'plain:since');
    t.mailer.sent.length = 0;

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect(calls).toEqual(['email-reverted', 'email-reverted']);
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();

    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(t.mailer.last('email-change-reverted')).toMatchObject({ to: 'ada@example.com' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_reverted',
      data: { passwordCleared: true },
    });

    expect(await t.auth.context.tokens.findLive('email-reserved', session.userId)).toBeNull();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_unknown',
    });
  });

  it('keeps the marker when a retry fails too, without writing it again', async () => {
    const { t, session, revert } = await failedRevert();

    const failing = vi
      .spyOn(t.auth.context, 'revokeAllSessions')
      .mockRejectedValueOnce(new Error('still down'));

    // Re-filing would remove the marker and put it back; a put that fails would drop it.
    const put = vi.spyOn(t.stores.tokens, 'put').mockRejectedValue(new Error('put failed'));

    await expect(t.auth.revertEmailChange({ token: revert, meta: meta() })).rejects.toThrow(
      'still down',
    );

    put.mockRestore();
    failing.mockRestore();
    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', revert)).not.toBeNull();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
  });

  it('lets the retry marker die with the revert link, not a fixed time after the failed run', async () => {
    const calls: string[] = [];

    const t = setup({
      logger: { warn: () => undefined, error: () => undefined },
      hooks: {
        secureAccount: () => {
          calls.push('run');
          throw new Error('store down');
        },
      },
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const link = await t.auth.context.tokens.findLive('email-revert', session.userId);

    // Half the link's life passes before the failed run.
    t.clock.set((t.clock.now() + (link?.expiresAt ?? 0)) / 2);

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(
      await t.auth.context.tokens.findKeyed('email-revert-retry', after.revert),
    ).not.toBeNull();

    t.clock.set((link?.expiresAt ?? 0) + 1);

    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', after.revert)).toBeNull();
  });

  it('files the marker when the address write commits and then throws', async () => {
    const { t, session, revert, calls } = await failedRevertInTheWrite();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect(calls).toEqual(['email-reverted', 'email-reverted']);
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');
  });

  it('keeps the marker when a retry write commits and then throws, without writing it again', async () => {
    const { t, session, revert } = await failedRevert();
    const users = t.stores.users;
    const write = users.changeEmail.bind(users);

    vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
      await write(...args);

      throw new Error('connection lost after commit');
    });

    // Re-filing would remove the marker and put it back; a put that fails would drop it.
    const put = vi.spyOn(t.stores.tokens, 'put').mockRejectedValue(new Error('put failed'));

    await expect(t.auth.revertEmailChange({ token: revert, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    put.mockRestore();
    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', revert)).not.toBeNull();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
  });

  it('stops before the address write when the sweep before it fails, and files no marker', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const changeEmail = vi.spyOn(t.stores.users, 'changeEmail');

    vi.spyOn(t.auth.context.tokens, 'revokeAll').mockRejectedValueOnce(new Error('store down'));

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(changeEmail).not.toHaveBeenCalled();

    expect(await t.stores.users.findCredentialById(session.userId)).toMatchObject({
      email: NEW,
      passwordHash: expect.stringMatching(/./u) as unknown,
    });

    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', after.revert)).toBeNull();

    // The link is unspent: the next click runs as a first one.
    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect(await t.stores.users.findCredentialById(session.userId)).toMatchObject({
      email: 'ada@example.com',
      passwordHash: null,
    });
  });

  it('files no marker when the address write throws before it commits', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    const changeEmail = vi
      .spyOn(t.stores.users, 'changeEmail')
      .mockRejectedValueOnce(new Error('store down'));

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    changeEmail.mockRestore();
    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', after.revert)).toBeNull();

    // The account never moved: the link works as on a first click.
    expect((await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).ok).toBe(true);
  });

  it('refuses the link on an account moved back by hand, without a failed run behind it', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    await t.stores.users.setEmail(session.userId, 'ada@example.com' as never);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'email_revert_address_moved',
    });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).not.toBeNull();
  });

  it('logs a retry marker that could not be written, and the retry meets the old refusal', async () => {
    const lines: string[] = [];

    const t = setup({
      logger: { warn: () => undefined, error: (message: string) => void lines.push(message) },
      hooks: {
        secureAccount: () => {
          throw new Error('store down');
        },
      },
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const put = t.auth.context.tokens.putKeyed.bind(t.auth.context.tokens);

    t.auth.context.tokens.putKeyed = async (purpose, ...rest) => {
      if (purpose === 'email-revert-retry') throw new Error('token store down');

      return put(purpose, ...rest);
    };

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(lines).toContain('The email revert retry marker was not written');

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_address_moved',
    });
  });

  it('is rate limited per IP', async () => {
    const t = setup({ throttle: { doors: { 'email-change-revert': { limit: 1, window: '1m' } } } });

    await t.auth.revertEmailChange({ token: 'a', meta: meta() });

    expect(await t.auth.revertEmailChange({ token: 'a', meta: meta() })).toMatchObject({
      ok: false,
      code: 'rate_limited',
    });
  });
});

describe('email change configuration', () => {
  it('refuses link mode without its URL, a short revert window and a bad code length', () => {
    expect(() =>
      setup({ emailChange: { kind: 'link' }, urls: { resetPassword: (x) => x } }),
    ).toThrow('urls.confirmEmailChange is required');

    expect(() => setup({ emailChange: { revertTtl: '6d' } })).toThrow('at least 7 days');

    expect(() => setup({ emailChange: { digits: 5 } })).toThrow(
      'emailChange.digits must be 6 to 9',
    );
  });

  it('throws a configuration error when the store or the revert URL is missing', async () => {
    const t = setup({ urls: { resetPassword: (x) => x, verifyEmail: (x) => x } });
    const { session } = await t.signedInUser();

    await expect(
      t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() }),
    ).rejects.toThrow('urls.revertEmailChange is required');

    const u = setup();
    const signed = await u.signedInUser();

    // An adapter written before `changeEmail` existed.
    (u.stores.users as unknown as { changeEmail: undefined }).changeEmail = undefined;

    for (const run of [
      () => u.auth.requestEmailChange({ session: signed.session, newEmail: NEW, meta: meta() }),
      () => u.auth.confirmEmailChangeCode({ session: signed.session, code: '1', meta: meta() }),
      () => u.auth.confirmEmailChangeLink({ token: '1', session: null, meta: meta() }),
      () => u.auth.revertEmailChange({ token: '1', meta: meta() }),
    ])
      await expect(run()).rejects.toThrow('user store with changeEmail');
  });
});

describe('a link builder of the email change that throws', () => {
  /** `urls` whose `broken` one throws an error quoting its token, and what the app could log. */
  function brokenLink(broken: 'confirmEmailChange' | 'revertEmailChange') {
    const tokens: string[] = [];
    const lines: string[] = [];

    const write = (message: string, context?: unknown) =>
      void lines.push(`${message} ${JSON.stringify(context)}`);

    const link = (token: string) => `https://app.example/change#${token}`;

    const t = setup({
      emailChange: { kind: broken === 'confirmEmailChange' ? 'link' : 'code' },
      logger: { warn: write, error: write },
      urls: {
        resetPassword: link,
        verifyEmail: link,
        confirmEmailChange: link,
        revertEmailChange: link,
        [broken]: (token: string) => {
          tokens.push(token);

          throw new Error(`no link for ${token}`, { cause: token });
        },
      },
    });

    return { t, tokens, lines };
  }

  /** The caller gets the replaced error, and neither it nor the log can name the token. */
  async function expectNoToken(
    call: Promise<unknown>,
    { tokens, lines }: { tokens: string[]; lines: string[] },
    message: string,
  ) {
    const thrown = await call.then(
      () => null,
      (error: unknown) => error as Error,
    );

    expect(tokens).toHaveLength(1);
    expect(thrown).toEqual(new Error(message));
    expect(thrown?.cause).toBeUndefined();
    expect(String(thrown?.stack)).not.toContain(tokens[0]);
    expect(lines).toEqual([expect.stringContaining(`${message} {"userId":`)]);
    expect(lines[0]).toContain('"error":"Error"');
    expect(lines[0]).not.toContain(tokens[0]);
  }

  it.each(['free', 'taken'])(
    'keeps the confirm token from the caller, whose address it does not prove (%s address)',
    async (address) => {
      const broken = brokenLink('confirmEmailChange');
      const { session } = await broken.t.signedInUser();

      if (address === 'taken') await broken.t.signedInUser(NEW);

      const message = 'urls.confirmEmailChange threw; no email change mail was sent';

      // The mail is off the response path, so the answer is the one of any request.
      expect(
        await broken.t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() }),
      ).toMatchObject({ ok: true });

      await settled();

      expect(broken.tokens).toHaveLength(1);

      expect(broken.lines).toEqual([
        expect.stringContaining(`${message} {"userId":`),
        expect.stringContaining('Background task failed: mail email-change'),
      ]);

      expect(broken.lines[1]).toContain(message);
      expect(broken.lines.join()).not.toContain(broken.tokens[0]);
    },
  );

  it('keeps the revert token from the caller, and moves no address', async () => {
    const broken = brokenLink('revertEmailChange');
    const { session } = await broken.t.signedInUser();
    const code = await requestCode(broken.t, session, NEW);

    await expectNoToken(
      broken.t.auth.confirmEmailChangeCode({ session, code, meta: meta() }),
      broken,
      'urls.revertEmailChange threw; no email change mail was sent',
    );

    expect((await broken.t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');
  });
});
