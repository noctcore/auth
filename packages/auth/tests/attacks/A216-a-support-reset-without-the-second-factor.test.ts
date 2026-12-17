// A216: a support reset that skips the second factor.
//
// An attacker who controls the victim's mailbox talks support into sending a
// reset (`auth.admin.sendPasswordReset`). If a reset support sends were
// trusted more than one the user asked for (applied on the link alone, or
// turning the factor off), the help desk would beat the second factor.
//
// Stopped by: flows/password-reset-request.ts (`adminSendPasswordReset` runs
//   the same per-account work as a user's request: the same purpose, link or
//   code and rules), flows/password-reset.ts and plugins/two-factor/hooks.ts
//   (applying it runs `beforePasswordReset`, which demands the factor; the
//   factor is never touched by a reset). Only the explicit admin
//   `twoFactor.reset` removes the factor.
// Learn: Password reset (/auth/learn/password-reset/), Second factors (/auth/learn/second-factors/)
import { describe, expect, it } from 'vitest';

import { meta, NEW_PASSWORD, PASSWORD, settled, tokenOf } from './support';
import { EMAIL, twoFactorApp, type TwoFactorApp } from '../two-factor/setup';

const ACTOR = 'support-7';

async function supportLink(t: TwoFactorApp, userId: string) {
  const sent = await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR, meta: meta() });

  expect(sent).toEqual({ sent: true });
  await settled();

  return tokenOf(t.mailer.last('password-reset')?.url);
}

describe('A216: a support reset that skips the second factor', () => {
  it('asks for the factor on apply, and the link and password stay as they were without it', async () => {
    const t = twoFactorApp();
    const { userId } = await t.enrolled();
    const token = await supportLink(t, userId);
    const before = await t.stores.users.findCredentialById(userId);

    const inspected = await t.auth.inspectPasswordReset({ token, meta: meta() });

    expect(inspected.ok && inspected.value.secondFactorRequired).toBe(true);

    const reset = await t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

    expect(reset).toMatchObject({ ok: false, code: 'second_factor_required' });

    expect((await t.stores.users.findCredentialById(userId))?.passwordHash).toBe(
      before?.passwordHash,
    );
  });

  it('keeps the factor through the reset: the next sign-in is still challenged', async () => {
    const t = twoFactorApp();
    const { userId, secret } = await t.enrolled();
    const token = await supportLink(t, userId);

    const reset = await t.auth.resetPassword({
      token,
      password: NEW_PASSWORD,
      secondFactor: t.codeFor(secret),
      meta: meta(),
    });

    expect(reset.ok).toBe(true);
    expect((await t.store.findFactor(userId))?.confirmed).toBe(true);

    const login = await t.auth.login({ email: EMAIL, password: NEW_PASSWORD, meta: meta() });

    expect(login.ok && login.value.kind).toBe('challenge');
  });

  it('asks for the factor in code mode too', async () => {
    const t = twoFactorApp({}, { passwordReset: { kind: 'code' } });
    const { userId } = await t.enrolled();

    await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR });
    await settled();

    const code = t.mailer.last('password-reset-code')?.code ?? '';
    const ticket = await t.auth.verifyPasswordResetCode({ email: EMAIL, code, meta: meta() });

    if (!ticket.ok) throw new Error(ticket.reason);

    const reset = await t.auth.resetPassword({
      token: ticket.value.ticket,
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(reset).toMatchObject({ ok: false, code: 'second_factor_required' });
  });

  it('applies without the factor only after the explicit admin factor reset', async () => {
    const t = twoFactorApp();
    const { userId } = await t.enrolled();

    await t.auth.twoFactor.reset({ userId, actor: ACTOR, meta: meta() });

    const token = await supportLink(t, userId);
    const reset = await t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

    expect(reset.ok).toBe(true);

    const old = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(old).toMatchObject({ ok: false, code: 'invalid_credentials' });
  });
});
