// A212: using an account after the app disabled it (auth.accounts.disable).
//
// The app closes an account for fraud, a ban or dormancy. Whoever holds the
// account, or something it issued, keeps trying: a sign-in already under way
// when the disable lands, a reset or email change link mailed before it, a
// trusted-device token, an invitation, an old session after the account is
// opened again, a second factor enrolled (or removed) while it is closed so
// the account holds the attacker's factor once it is opened again. An outsider probes the login and reset doors to learn which
// accounts are disabled.
//
// Stopped by: flows/accounts.ts (the disabled state is written before the
//   revocation epoch is bumped, then sessions, one-time tokens and what plugins
//   hold are ended; enable voids the tokens again and restores nothing),
//   core/auth-core.ts (every issue pins the epoch, then reads the disabled
//   state, so a sign-in racing the disable is fenced by the mint), flows/login.ts
//   (the state is read for every address, known or not; a disabled account is
//   answered like a wrong password unless `accounts.revealDisabled`, and then
//   named only by the issue after its second factor),
//   flows/session-validation.ts, flows/password-reset*.ts, flows/email-change.ts,
//   plugins/two-factor/hooks.ts, plugins/two-factor/challenge.ts (no
//   enrollment challenge for a disabled account), plugins/two-factor/enrollment.ts
//   and plugins/two-factor/step-up.ts (no factor, recovery code or step-up
//   proof written for it, from a session or challenge the revocation missed
//   included; a confirmation reads the state again after its writes),
//   plugins/invitations/accept.ts.
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { describe, expect, it, vi } from 'vitest';

import type { AuthUser, StoredSession } from '../../src/ports/stores';
import { invitationApp } from '../invitations/setup';
import { twoFactorApp, type TwoFactorApp } from '../two-factor/setup';
import {
  countingHasher,
  EMAIL,
  meta,
  NEW_PASSWORD,
  PASSWORD,
  queued,
  recordStoreCalls,
  registered,
  settled,
  setup,
  tokenOf,
} from './support';

type Session = StoredSession<Record<string, never>>;

/** A promise and the function that settles it. */
function gate() {
  let open = () => undefined as void;
  const opened = new Promise<void>((resolve) => (open = resolve));

  return { opened, open };
}

async function trustedDevice(t: TwoFactorApp, secret: string) {
  const challenge = (await t.challenged()).challenge;

  const done = await t.auth.twoFactor.verifyChallenge({
    challenge,
    proof: { kind: 'totp', code: t.codeFor(secret) },
    rememberDevice: true,
    meta: meta(),
  });

  if (!done.ok || !done.value.trustedDevice) throw new Error('no device');

  t.nextStep();

  return done.value.trustedDevice.token;
}

describe('A212: using an account after the app disabled it', () => {
  it('a sign-in whose session write is under way when the disable lands gets no live session', async () => {
    const t = await registered();
    const userId = (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';

    const create = t.stores.sessions.create.bind(t.stores.sessions);
    const held = gate();
    const reached = gate();

    t.stores.sessions.create = async (...args) => {
      reached.open();
      await held.opened;

      return create(...args);
    };

    const login = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await reached.opened;
    await t.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    held.open();

    const answer = await login;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('a session issued by an app or plugin path while the disable lands is never live', async () => {
    const t = await registered();
    const user = await t.stores.users.findCredentialByEmail(EMAIL as never);
    const userId = user?.id ?? '';
    const getEpoch = t.stores.sessions.getEpoch.bind(t.stores.sessions);
    const held = gate();
    const reached = gate();
    let first = true;

    // An SSO or plugin sign-in has no epoch of its own. The disable lands
    // after the issue checked the disabled state on admission and before it
    // read the epoch, so an epoch read late would already be the bumped one.
    t.stores.sessions.getEpoch = async (id) => {
      if (first) {
        first = false;
        reached.open();
        await held.opened;
      }

      return getEpoch(id);
    };

    const issued = t.auth.context.issueSession(user as AuthUser, { via: 'sso', meta: meta() });

    await reached.opened;
    await t.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    held.open();

    const answer = await issued;
    const token = answer.ok ? answer.value.token : '';

    expect(answer.ok).toBe(false);
    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('a sign-in whose password check is under way when the disable lands is refused', async () => {
    const { hasher } = countingHasher();
    const held = gate();
    const reached = gate();

    const t = await registered({
      password: {
        breachCheck: false,
        hasher: {
          ...hasher,
          verify: async (hash, password) => {
            reached.open();
            await held.opened;

            return hasher.verify(hash, password);
          },
        },
      },
    });

    const userId = (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';
    const login = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await reached.opened;
    await t.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    held.open();

    expect(await login).toMatchObject({ ok: false, code: 'invalid_credentials' });
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('a reset link mailed before the disable is dead after it, and after the account is opened again', async () => {
    const t = setup();
    const { session } = await t.signedInUser(EMAIL);

    await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await settled();

    const link = tokenOf(t.mailer.last('password-reset')?.url);

    await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    await t.auth.accounts.enable({ userId: session.userId });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    const login = await t.auth.login({ email: EMAIL, password: NEW_PASSWORD, meta: meta() });

    expect(login.ok).toBe(false);
  });

  it('an email change link mailed before the disable changes nothing after it', async () => {
    const t = setup({ emailChange: { kind: 'link' } });
    const { session } = await t.signedInUser(EMAIL);

    await t.auth.requestEmailChange({ session, newEmail: 'eve@example.com', meta: meta() });

    const link = tokenOf(t.mailer.last('email-change-confirm')?.url);

    await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

    expect((await t.auth.confirmEmailChangeLink({ token: link, session, meta: meta() })).ok).toBe(
      false,
    );

    await t.auth.accounts.enable({ userId: session.userId });

    const fresh = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const again = fresh.ok && fresh.value.kind === 'session' ? fresh.value.session.session : null;

    expect(
      await t.auth.confirmEmailChangeLink({ token: link, session: again as Session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(EMAIL);
  });

  it('a trusted-device token stops skipping the second factor, during the disable and after enable', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();
    const stolen = await trustedDevice(t, secret);

    await t.auth.accounts.disable({ userId, reason: 'banned' });

    expect(await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
    });

    await t.auth.accounts.enable({ userId });

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    expect(
      await t.auth.twoFactor.verifyChallenge({
        challenge: login.value.challenge,
        proof: { kind: 'trusted-device', token: stolen },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'device_not_trusted' });
  });

  it('with revealDisabled, a disabled account with a second factor is challenged like any other, and named only after the factor', async () => {
    const t = twoFactorApp({}, { accounts: { revealDisabled: true } });
    const { secret, userId } = await t.enrolled();

    await t.auth.accounts.disable({ userId, reason: 'banned' });

    // The password alone: the answer an enabled account with a factor gets.
    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login).toMatchObject({ ok: true, value: { kind: 'challenge' } });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    const wrong = await t.auth.twoFactor.verifyChallenge({
      challenge: login.value.challenge,
      proof: { kind: 'totp', code: t.codeFor(secret, 10) },
      meta: meta(),
    });

    expect(wrong).toMatchObject({ ok: false, code: 'invalid_second_factor' });

    const right = await t.auth.twoFactor.verifyChallenge({
      challenge: login.value.challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      meta: meta(),
    });

    expect(right).toMatchObject({ ok: false, code: 'account_disabled' });
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('a disabled account cannot accept an invitation, with or without a session', async () => {
    const t = invitationApp({ acceptWithoutSession: true });
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');

    await t.auth.accounts.disable({ userId: invited.userId, reason: 'banned' });

    for (const session of [null, invited.session])
      expect((await t.auth.invitations.accept({ session, token, meta: meta() })).ok).toBe(false);

    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('invitations a disabled account sent are withdrawn', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');

    await t.auth.accounts.disable({ userId: inviter.userId, reason: 'banned' });

    expect(
      (await t.auth.invitations.accept({ session: invited.session, token, meta: meta() })).ok,
    ).toBe(false);

    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('opening the account again brings back no session it had', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.disable({ userId: session.userId, reason: 'dormant' });
    await t.auth.accounts.enable({ userId: session.userId });

    expect(await t.sessionOf(token)).toBeNull();

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login.ok).toBe(true);
  });

  it('login answers and store calls do not tell a disabled account from a wrong password or no account', async () => {
    const { hasher, verified } = countingHasher();
    const t = await registered({ password: { hasher, breachCheck: false } });
    const { session: other } = await t.signedInUser('grace@example.com');

    await t.auth.accounts.disable({ userId: other.userId, reason: 'banned' });

    const { calls } = recordStoreCalls(t.stores);

    const trace = async (email: string, password: string, ip: string) => {
      calls.length = 0;
      verified.length = 0;

      const answer = await t.auth.login({ email, password, meta: meta(ip) });

      return {
        answer: answer.ok ? 'ok' : answer.code,
        calls: [...calls],
        verifies: verified.length,
      };
    };

    const active = await trace(EMAIL, 'wrong passphrase!', '192.0.2.1');
    const unknown = await trace('ghost@example.com', 'wrong passphrase!', '192.0.2.2');
    const disabled = await trace('grace@example.com', 'wrong passphrase!', '192.0.2.3');

    expect(active.answer).toBe('invalid_credentials');
    expect(unknown).toEqual(active);
    expect(disabled).toEqual(active);
    expect(active.calls).toContain('users.findDisabled');

    // With the right password the answer is still a wrong password's.
    const right = await trace('grace@example.com', PASSWORD, '192.0.2.4');

    expect(right.answer).toBe('invalid_credentials');
    expect(right.verifies).toBe(1);
  });

  it('a reset request for a disabled account answers like any other and sends nothing', async () => {
    const t = queued();
    const { session } = await t.signedInUser(EMAIL);

    await t.signedInUser('grace@example.com');
    await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

    const { calls } = recordStoreCalls(t.stores);

    const trace = async (email: string) => {
      calls.length = 0;

      const answer = await t.auth.requestPasswordReset({ email, meta: meta() });

      return { answer, calls: [...calls] };
    };

    const disabled = await trace(EMAIL);

    expect(await trace('grace@example.com')).toEqual(disabled);
    expect(await trace('ghost@example.com')).toEqual(disabled);

    await t.drain();

    const resets = t.mailer.sent.filter((mail) => mail.type === 'password-reset');

    expect(resets.map((mail) => mail.to)).toEqual(['grace@example.com']);
  });

  it('with revealDisabled and a required factor, a disabled account without one gets no enrollment and enrolls nothing', async () => {
    const policy = { required: false };

    const t = twoFactorApp(
      { required: () => policy.required },
      { accounts: { revealDisabled: true } },
    );

    const { session } = await t.signedIn();

    policy.required = true;
    await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login).toMatchObject({ ok: false, code: 'account_disabled' });
    expect(await t.store.findFactor(session.userId)).toBeNull();
    expect(t.audit.events.some((e) => e.type === 'login.challenge')).toBe(false);
  });

  it('the app-started challenge writes nothing for a disabled account', async () => {
    for (const revealDisabled of [false, true]) {
      const policy = { required: false };
      const t = twoFactorApp({ required: () => policy.required }, { accounts: { revealDisabled } });
      const { session } = await t.signedIn();

      policy.required = true;
      await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

      const put = vi.spyOn(t.stores.tokens, 'put');
      const started = await t.auth.twoFactor.challenge({ userId: session.userId, meta: meta() });

      expect(started).toMatchObject({
        ok: false,
        code: revealDisabled ? 'account_disabled' : 'invalid_credentials',
      });

      expect(put).not.toHaveBeenCalled();
      expect(await t.store.findFactor(session.userId)).toBeNull();
    }
  });

  it.each([
    { revealDisabled: false, answer: { ok: false, code: 'invalid_credentials' }, writes: 0 },
    {
      revealDisabled: true,
      answer: { ok: true },
      writes: 1,
    },
  ])(
    'with a confirmed factor and revealDisabled $revealDisabled, the app-started challenge answers like a password sign-in',
    async ({ revealDisabled, answer, writes }) => {
      const t = twoFactorApp({}, { accounts: { revealDisabled } });
      const { userId } = await t.enrolled();

      await t.auth.accounts.disable({ userId, reason: 'banned' });

      const put = vi.spyOn(t.stores.tokens, 'put');

      expect(await t.auth.twoFactor.challenge({ userId, meta: meta() })).toMatchObject(answer);
      expect(put).toHaveBeenCalledTimes(writes);
    },
  );

  it('a session or enrollment challenge left over after the disable enrolls and confirms no factor', async () => {
    const policy = { required: false };
    const t = twoFactorApp({ required: () => policy.required });
    const { session } = await t.signedIn();
    const userId = session.userId;

    policy.required = true;

    const enrolling = await t.challenged();
    const started = await t.auth.twoFactor.enroll({ challenge: enrolling.challenge, meta: meta() });

    if (!started.ok) throw new Error('enroll failed');

    // The state alone, as when every step after it failed: the session and
    // the challenge are still there.
    await t.stores.users.disableAccount(userId, {
      disabledAt: t.clock.now(),
      reason: 'banned',
      actor: null,
    });

    const code = t.codeFor(started.value.secret);

    expect(
      await t.auth.twoFactor.verifyChallenge({
        challenge: enrolling.challenge,
        proof: { kind: 'totp', code },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'invalid_credentials', reason: 'disabled_account' });

    for (const typed of [t.codeFor(started.value.secret, 10), code])
      expect(
        await t.auth.twoFactor.confirmEnrollment({ session, code: typed, meta: meta() }),
      ).toMatchObject({ ok: false, code: 'session_expired' });

    expect(await t.store.findFactor(userId)).toMatchObject({ confirmed: false });

    await t.store.deleteFactor(userId);

    const put = vi.spyOn(t.store, 'putPendingFactor');

    expect(await t.auth.twoFactor.enroll({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(
      await t.auth.twoFactor.enroll({ challenge: enrolling.challenge, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'disabled_account' });

    expect(put).not.toHaveBeenCalled();
    expect(t.audit.events.some((e) => e.type === 'two_factor.enabled')).toBe(false);
  });

  it('a disable landing while a session confirms its enrollment confirms no factor', async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();
    const userId = session.userId;
    const started = await t.auth.twoFactor.enroll({ session, meta: meta() });

    if (!started.ok) throw new Error('enroll failed');

    const find = t.store.findFactor.bind(t.store);

    // The state lands after the confirmation's first check, as the
    // confirmation reads the pending factor.
    t.store.findFactor = async (id) => {
      await t.stores.users.disableAccount(userId, {
        disabledAt: t.clock.now(),
        reason: 'banned',
        actor: null,
      });

      return find(id);
    };

    expect(
      await t.auth.twoFactor.confirmEnrollment({
        session,
        code: t.codeFor(started.value.secret),
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    expect(await find(userId)).toMatchObject({ confirmed: false });
  });

  it('a disable landing after a session confirmed its enrollment takes the factor and its codes back', async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();
    const userId = session.userId;
    const started = await t.auth.twoFactor.enroll({ session, meta: meta() });

    if (!started.ok) throw new Error('enroll failed');

    const replace = t.store.replaceRecoveryCodes.bind(t.store);
    let landed = false;

    // The state lands once the factor is confirmed and its codes written,
    // after every check before the writes passed.
    t.store.replaceRecoveryCodes = async (id, hashes) => {
      await replace(id, hashes);

      if (landed) return;

      landed = true;

      await t.stores.users.disableAccount(userId, {
        disabledAt: t.clock.now(),
        reason: 'banned',
        actor: null,
      });
    };

    expect(
      await t.auth.twoFactor.confirmEnrollment({
        session,
        code: t.codeFor(started.value.secret),
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    expect(await t.store.findFactor(userId)).toBeNull();
    expect(await t.store.countRecoveryCodes(userId)).toBe(0);
    expect(t.audit.events.some((e) => e.type === 'two_factor.enabled')).toBe(false);
    expect(t.mailer.last('two-factor-enabled')).toBeUndefined();
  });

  it('a session left over after the disable records no step-up and spends no recovery code', async () => {
    const t = twoFactorApp();
    const { session, userId, recoveryCodes } = await t.enrolled();

    const proof = await t.store.findStepUp(session.id);

    t.clock.advance(1000);

    await t.stores.users.disableAccount(userId, {
      disabledAt: t.clock.now(),
      reason: 'banned',
      actor: null,
    });

    const codes = await t.store.countRecoveryCodes(userId);

    expect(
      await t.auth.twoFactor.stepUp({
        session,
        proof: { kind: 'recovery-code', code: recoveryCodes[0] ?? '' },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    expect(await t.store.countRecoveryCodes(userId)).toBe(codes);
    expect(await t.store.findStepUp(session.id)).toEqual(proof);
    expect(t.audit.events.some((e) => e.type === 'two_factor.step_up')).toBe(false);
  });

  it('a session left over after the disable neither removes the factor nor takes new recovery codes', async () => {
    const t = twoFactorApp();
    const { session, userId } = await t.enrolled();

    await t.stores.users.disableAccount(userId, {
      disabledAt: t.clock.now(),
      reason: 'banned',
      actor: null,
    });

    const before = t.audit.events.length;

    for (const call of [t.auth.twoFactor.regenerateRecoveryCodes, t.auth.twoFactor.disable])
      expect(await call({ session, meta: meta() })).toMatchObject({
        ok: false,
        code: 'session_expired',
      });

    expect(await t.auth.twoFactor.requireStepUp(session)).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(await t.store.findFactor(userId)).toMatchObject({ confirmed: true });

    expect(t.audit.events.slice(before).map((e) => e.type)).not.toContain(
      'two_factor.recovery_codes_generated',
    );
  });
});
