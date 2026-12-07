/* eslint-disable @typescript-eslint/no-unsafe-assignment -- asymmetric matchers are typed any */
// The hooks the plugin hands the core: what they answer for a user with no factor, a
// pending one and a confirmed one, and the refusal when another hook replaced the stamp.
import { describe, expect, it } from 'vitest';

import { definePlugin } from '../../src';
import { EMAIL, meta, PASSWORD, standingApp, twoFactorApp } from './setup';

describe('secondFactorActive and passwordResetRequirements', () => {
  it('answer false for no factor and for a pending one, true for a confirmed one', async () => {
    const t = twoFactorApp();

    const hooks = (
      t.auth.context as never as { hooks: Record<string, ((c: unknown) => unknown)[]> }
    ).hooks;

    const active = async (user: unknown) =>
      Promise.all((hooks['secondFactorActive'] ?? []).map((hook) => hook({ user })));

    const requirements = async (user: unknown) =>
      Promise.all((hooks['passwordResetRequirements'] ?? []).map((hook) => hook({ user }))).then(
        (all) => all.filter((r) => r !== undefined),
      );

    const plain = await t.signedIn('plain@example.com');
    const pending = await t.signedIn('pending@example.com');

    await t.auth.twoFactor.enroll({ session: pending.session, meta: meta() });

    const done = await t.enrolled('done@example.com');
    const userOf = async (id: string) => (await t.stores.users.findById(id)) as unknown;

    expect(await active(await userOf(plain.session.userId))).toEqual([false]);
    expect(await active(await userOf(pending.session.userId))).toEqual([false]);
    expect(await active(await userOf(done.userId))).toEqual([true]);

    expect(await requirements(await userOf(plain.session.userId))).toEqual([
      { secondFactor: false },
    ]);

    expect(await requirements(await userOf(pending.session.userId))).toEqual([
      { secondFactor: false },
    ]);

    expect(await requirements(await userOf(done.userId))).toEqual([{ secondFactor: true }]);
  });
});

describe('a sessionAttributes hook that replaces the standing stamp', () => {
  it('refuses the sign-in and logs it for the operator', async () => {
    const logged: { message: string; context: unknown }[] = [];

    const forger = definePlugin({
      id: 'forger',
      hooks: {
        sessionAttributes: () => ({ twoFactorStanding: `1.${'a'.repeat(64)}` }),
      },
    });

    const t = standingApp('at-issue', { required: false }, {
      plugins: [forger],
      logger: {
        warn: () => undefined,
        error: (message: string, context?: unknown) => void logged.push({ message, context }),
      },
    } as never);

    const registered = await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(registered.ok).toBe(true);

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login).toMatchObject({ ok: false, reason: 'two_factor_standing_replaced' });

    expect(logged).toContainEqual({
      message:
        'twoFactor: a sessionAttributes hook replaced twoFactorStanding; the session is refused',
      context: { userId: expect.any(String) },
    });
  });
});

describe('session re-issue after email verification or email change with a confirmed factor', () => {
  it('allows the re-issued session after email verification once step-up has expired', async () => {
    const t = twoFactorApp();
    const { session } = await t.enrolled();
    const verifyCode = t.mailer.last('verify-email')?.code ?? '';

    // Expire the 10m step-up while keeping the 15m verification code live.
    t.clock.advance(10 * 60_000);

    const verified = await t.auth.verifyEmailCode({
      session,
      code: verifyCode,
      meta: meta(),
    });

    expect(verified.ok && verified.value.session !== null).toBe(true);
  });

  it('allows the re-issued session after email change without a step-up on the current session', async () => {
    const t = twoFactorApp();
    const { session, secret } = await t.enrolled();
    const verifyCode = t.mailer.last('verify-email')?.code ?? '';

    const verified = await t.auth.verifyEmailCode({
      session,
      code: verifyCode,
      meta: meta(),
    });

    if (!verified.ok || !verified.value.session) throw new Error('email verify failed');

    const requested = await t.auth.requestEmailChange({
      session: verified.value.session.session,
      newEmail: 'ada-new@example.com',
      secondFactor: t.codeFor(secret),
      meta: meta(),
    });

    if (!requested.ok) throw new Error(`email change request failed: ${requested.reason}`);

    const changeCode = t.mailer.last('email-change-confirm')?.code ?? '';

    const changed = await t.auth.confirmEmailChangeCode({
      session: verified.value.session.session,
      code: changeCode,
      meta: meta(),
    });

    expect(changed.ok).toBe(true);
  });
});
