// A129: redeeming a stolen authorization code without the PKCE verifier.
//
// An authorization code leaks (a log, a referrer, a malicious app on the
// device). The attacker replays it through their own browser, with a flow of
// their own: their state and cookie are valid, but the code was issued
// against the victim's PKCE challenge, so the token endpoint refuses the
// attacker's verifier.
//
// Stopped by: plugins/oauth/authorize.ts (a 256-bit verifier per flow, kept
//   only in the browser's state cookie; the plugin refuses a provider URL
//   without the S256 challenge), plugins/oauth/provider.ts
//   (`authorizationUrlProblem`), plugins/oauth/token.ts (the verifier sent
//   with the code), plugins/oauth/oidc.ts (PKCE always, and a provider that
//   lists its methods must list S256).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A129: a stolen authorization code without the PKCE verifier', () => {
  it("refuses the victim's code redeemed in the attacker's flow", async () => {
    const app = await oauthApp();

    app.idp.user('victim', { email: 'ada@example.com', emailVerified: true });

    const victims = await app.start();
    const stolen = app.idp.approve(victims.url, 'victim').get('code') ?? '';

    const attackers = await app.start();

    expect(
      await app.finish({ state: attackers.state, code: stolen }, app.cookieHeader(attackers)),
    ).toMatchObject({ ok: false, code: 'oauth_failed', reason: 'status_400' });

    expect(await app.store.find('acme', 'victim')).toBeNull();
  });

  it('refuses a provider that says it does not take S256', async () => {
    const app = await oauthApp();

    app.idp.tweaks.discovery = (d) => ({ ...d, code_challenge_methods_supported: ['plain'] });

    expect(
      await app.auth.oauth.authorize({ provider: 'acme', meta: { ip: '1.2.3.4' } }),
    ).toMatchObject({
      ok: false,
      reason: 'provider_unavailable',
    });
  });
});
