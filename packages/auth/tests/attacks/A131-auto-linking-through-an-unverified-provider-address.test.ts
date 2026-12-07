// A131: taking over an account by signing in at a provider that does not
// vouch for the address.
//
// Many providers let anyone put any address on an account without proving
// it. If the plugin linked by address alone, the attacker would add the
// victim's address at such a provider, sign in here, and land in the
// victim's account.
//
// Stopped by: plugins/oauth/linking.ts (an address the provider does not
//   mark verified names no account: not one to link, not a new one),
//   plugins/oauth/oidc.ts (`email_verified` counts only as the boolean
//   `true`), plugins/oauth/provider.ts (`checkedIdentity`: a strict flag).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A131: auto-linking through an unverified provider address', () => {
  it("refuses to link the victim's account to a provider account with the address unverified", async () => {
    const app = await oauthApp();
    const victim = await app.passwordUser('ada@example.com');

    for (const emailVerified of [false, undefined, 'true', 1]) {
      app.idp.user('attacker', { email: 'ada@example.com', emailVerified });

      expect(await app.signIn('attacker'), String(emailVerified)).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'provider_email_unverified',
      });
    }

    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });

  it('matches the address as the configured policy spells it, so a case change does not slip past', async () => {
    const app = await oauthApp();

    await app.passwordUser('ada@example.com');
    app.idp.user('attacker', { email: 'ADA@Example.com', emailVerified: false });

    expect(await app.signIn('attacker')).toMatchObject({ reason: 'provider_email_unverified' });
  });
});
