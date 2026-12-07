// A132: getting past an account's second factor by signing in through a
// provider with the same address.
//
// An account with a second factor is protected by more than its address. If
// a provider sign-in with a verified matching address linked to it and
// signed in, whoever controls the mailbox (or the provider account) would
// skip the factor.
//
// Stopped by: plugins/oauth/linking.ts (no auto-link to an account whose
//   `secondFactorActive` hooks say true, and a hook that throws counts as
//   true; every sign-in runs the `loginChallenge` hooks first),
//   plugins/two-factor/hooks.ts (`secondFactorActive` for a confirmed factor;
//   `beforeSessionCreate` refuses an `oauth` session for it),
//   core/hooks.ts (`secondFactorActive`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A132: auto-linking past a second factor', () => {
  it('refuses to link a provider account to an account with a confirmed factor', async () => {
    const app = await oauthApp({ twoFactor: true });
    const victim = await app.passwordUser('ada@example.com');

    await app.enroll(victim.session);
    app.idp.user('attacker', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('attacker')).toMatchObject({
      ok: false,
      code: 'oauth_link_required',
      reason: 'second_factor_active',
    });

    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });

  it('still asks for the factor when the owner linked the provider themselves', async () => {
    const app = await oauthApp({ twoFactor: true });
    const owner = await app.passwordUser('ada@example.com');

    expect(await app.link(owner.session, 'owner')).toMatchObject({ ok: true });

    await app.enroll(owner.session);

    const result = await app.signIn('owner');

    expect(result).toMatchObject({ ok: true, value: { kind: 'challenge' } });

    expect(result.ok && result.value.kind === 'challenge' && result.value.methods).toContain(
      'totp',
    );
  });
});
