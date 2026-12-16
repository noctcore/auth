// A133: pre-hijacking an account through a provider.
//
// The attacker prepares an account before the victim arrives, then waits for
// the victim to make it theirs while the attacker keeps a way in:
//
// - a password account with the victim's address (never verified), which a
//   later provider sign-in by the victim would link to, leaving the
//   attacker's password working;
// - a provider account with the victim's address unverified, used to sign up
//   here before the victim, leaving the attacker's provider linked after the
//   victim takes the address back with a password reset;
// - the attacker's provider linked from inside such a pre-made account.
//
// Stopped by: plugins/oauth/linking.ts (no auto-link to an account whose own
//   address is unverified; no sign-up from an address the provider does not
//   vouch for), plugins/oauth/authorize.ts (`authorizeLink` refuses an account
//   whose address is unverified).
// Learn: Account linking (/auth/learn/account-linking/); Email verification and account pre-hijacking
import { describe, expect, it } from 'vitest';

import { meta, oauthApp } from '../oauth/setup';

describe('A133: pre-hijacking an account through a provider', () => {
  it("never links the victim's provider sign-in to a password account the attacker pre-made", async () => {
    const app = await oauthApp();
    const premade = await app.passwordUser('ada@example.com', false);

    app.idp.user('victim', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('victim')).toMatchObject({
      ok: false,
      code: 'oauth_link_required',
      reason: 'local_email_unverified',
    });

    expect(await app.store.listByUser(premade.userId)).toEqual([]);
  });

  it("never creates an account from a provider that does not vouch for the victim's address", async () => {
    const app = await oauthApp();

    app.idp.user('attacker', { email: 'ada@example.com', emailVerified: false });

    expect(await app.signIn('attacker')).toMatchObject({
      ok: false,
      reason: 'provider_email_unverified',
    });

    // The address is still free for the victim.
    expect(
      await app.auth.register({
        email: 'ada@example.com',
        password: 'a long passphrase here',
        meta: meta(),
      }),
    ).toMatchObject({
      ok: true,
    });
  });

  it('refuses to link a provider from inside an account whose address is unverified', async () => {
    const app = await oauthApp();
    const premade = await app.passwordUser('ada@example.com', false);

    expect(
      await app.auth.oauth.authorizeLink({
        session: premade.session,
        provider: 'acme',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'email_unverified', reason: 'email_not_verified' });
  });
});
