// A124: login CSRF through the OAuth callback.
//
// The attacker starts a flow, signs in at the provider as themselves, and
// stops before the callback. They send the victim the callback URL (or make
// the victim's browser load it). Without a binding to the browser, the
// victim would be signed in to the attacker's account, and whatever they then
// save (a card, a document) lands with the attacker.
//
// Stopped by: plugins/oauth/callback.ts (the callback needs the state cookie
//   the flow set in the browser that started it, with the same state),
//   plugins/oauth/state.ts (`__Host-`, HttpOnly, SameSite=Lax: no other
//   site and no sibling subdomain can set or read it).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A124: login CSRF through the OAuth callback', () => {
  it("refuses the attacker's callback in the victim's browser, with no cookie or with the victim's own", async () => {
    const app = await oauthApp();

    app.idp.user('attacker', { email: 'mallory@example.com', emailVerified: true });

    // The attacker's own flow, stopped at the callback.
    const attackers = await app.start();
    const link = app.idp.approve(attackers.url, 'attacker');

    // The victim has never started a flow.
    expect(await app.finish(link, null)).toMatchObject({
      ok: false,
      reason: 'state_cookie_missing',
    });

    // The victim started a flow of their own: their cookie names another state.
    const victims = await app.start();

    expect(await app.finish(link, app.cookieHeader(victims))).toMatchObject({
      ok: false,
      reason: 'state_mismatch',
    });

    expect(await app.store.find('acme', 'attacker')).toBeNull();
  });

  it('sets the state cookie so that no other site can send or plant it', async () => {
    const app = await oauthApp();
    const request = await app.start();

    expect(request.cookie.name).toBe('__Host-oauth-state');

    expect(request.cookie.attributes).toMatchObject({
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      path: '/',
    });
  });
});
