// A150: creating an API key without the owner: with a key, a stale or stolen
// session, or without the second factor.
//
// A key outlives every session, so minting one is how a thief turns a moment
// of access into a standing credential: a key that mints a second key before
// it is revoked, a session cookie lifted hours ago, a session confined to
// enrolling a factor, or a password without the factor the owner set up.
//
// Stopped by: plugins/api-keys/create.ts (`create` and `authorizeCreation` take a
//   session and read it live from the store, so a key, which has none, or a
//   hand-built session object is refused; then fresh authentication
//   (`session.freshAuthAge`); then the `beforeSensitiveAction` hooks; then no
//   enrollment-only standing), plugins/two-factor/hooks.ts (`beforeSensitiveAction`
//   demands a step-up in this session or a code with the request, the check a
//   password change runs), core/hooks.ts (`beforeSensitiveAction`).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, apiKeyTwoFactorApp, meta, PASSWORD } from '../api-keys/setup';

const request = { name: 'CI', scopes: ['repo:read'], expiresIn: '1d' as const };

describe('A150: creating an API key without a fresh owner', () => {
  it('refuses a key, or a session object made from one, in place of a session', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token, key } = await t.key(owner);
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    const asSession = [
      verified.value,
      { ...owner.session, id: key.id },
      { ...owner.session, id: token },
      { ...owner.session, userId: 'someone-else' },
    ];

    for (const session of asSession) {
      for (const flow of [t.auth.apiKeys.create, t.auth.apiKeys.authorizeCreation])
        expect(await flow({ ...request, session: session as never, meta: meta() })).toEqual({
          ok: false,
          code: 'session_expired',
          reason: 'session_not_active',
        });
    }

    expect(await t.store.listByUser(owner.userId)).toHaveLength(1);
  });

  it('refuses a session whose last sign-in is older than freshAuthAge', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    t.clock.advance(10 * 60_000 + 1);

    expect(
      await t.auth.apiKeys.create({ ...request, session: owner.session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'fresh_auth_required' });
  });

  it('demands the second factor: a step-up in this session, or a code with the request', async () => {
    const t = apiKeyTwoFactorApp();
    const { session, secret } = await t.enrolled();
    // A password re-entry issues a new session: fresh, with no step-up of its own.
    const again = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    if (!again.ok) throw new Error('reauthenticate failed');

    const current = again.value.session;

    expect(await t.auth.apiKeys.create({ ...request, session: current, meta: meta() })).toEqual({
      ok: false,
      code: 'second_factor_required',
      reason: 'api_key_create_second_factor_missing',
    });

    expect(
      await t.auth.apiKeys.create({
        ...request,
        session: current,
        secondFactor: '000000',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'invalid_second_factor' });

    t.nextStep();

    expect(
      await t.auth.apiKeys.create({
        ...request,
        session: current,
        secondFactor: t.codeFor(secret),
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    expect(await t.store.listByUser(session.userId)).toHaveLength(1);
  });

  it('accepts the step-up proved in this session', async () => {
    const t = apiKeyTwoFactorApp();
    const { session } = await t.enrolled();

    expect(await t.auth.apiKeys.create({ ...request, session, meta: meta() })).toMatchObject({
      ok: true,
    });
  });

  it('refuses a session confined to enrolling a factor', async () => {
    const t = apiKeyTwoFactorApp({ twoFactor: { enforcement: () => ({ required: true }) } });
    const owner = await t.user();

    expect((await t.sessionOf(owner.token))?.twoFactor).toEqual({ state: 'enrollment-only' });

    expect(
      await t.auth.apiKeys.create({ ...request, session: owner.session, meta: meta() }),
    ).toEqual({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_only',
    });
  });

  it('refuses a user who owes a factor, even inside the grace window', async () => {
    const t = apiKeyTwoFactorApp({
      twoFactor: { enforcement: () => ({ required: true, graceEndsAt: Date.UTC(2099, 0, 1) }) },
    });

    const owner = await t.user();

    expect((await t.sessionOf(owner.token))?.twoFactor).toMatchObject({ state: 'grace' });

    expect(
      await t.auth.apiKeys.create({ ...request, session: owner.session, meta: meta() }),
    ).toEqual({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_pending',
    });
  });
});
