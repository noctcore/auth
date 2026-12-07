// A127: finishing an OAuth flow with a state that is missing, forged,
// replayed or expired.
//
// The state is what ties the provider's answer to a flow this server started.
// A callback without it, with one the attacker made up, with one already
// used, or with one past its lifetime, must end nowhere: no exchange, no
// session, no link.
//
// Stopped by: plugins/oauth/callback.ts (the state cookie must be there and
//   its state equal the `state` parameter in constant time; the cookie's state
//   is spent atomically in the token store before anything else, and must be
//   live), plugins/oauth/authorize.ts (256 random bits, 10 minutes, a subject
//   of its own per flow), plugins/oauth/state.ts.
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { oauthApp } from '../oauth/setup';

describe('A127: forged or replayed OAuth state', () => {
  it('refuses a callback without the state cookie, and never calls the provider', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const request = await app.start();
    const before = app.idp.requests.length;

    expect(await app.finish(app.idp.approve(request.url, 's'), null)).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'state_cookie_missing',
    });

    expect(app.idp.requests.length).toBe(before);
  });

  it('refuses a state parameter that is not the one in the cookie', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.set(
      'state',
      request.state.replace(/.$/u, (c) => (c === '0' ? '1' : '0')),
    );

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      code: 'oauth_failed',
      reason: 'state_mismatch',
    });
  });

  it('refuses a forged state and cookie pair the server never issued', async () => {
    const app = await oauthApp();
    const state = 'a'.repeat(64);

    expect(
      await app.finish(
        { state, code: 'stolen' },
        `__Host-oauth-state=${state}.${'b'.repeat(64)}.${'c'.repeat(64)}`,
      ),
    ).toMatchObject({ code: 'oauth_failed', reason: 'state_unknown' });
  });

  it('lets a flow finish once: a replayed callback is refused', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({ ok: true });

    const replayed = await app.finish(params, app.cookieHeader(request));

    expect(replayed.ok).toBe(false);
    expect(['state_consumed', 'state_unknown']).toContain(!replayed.ok && replayed.reason);
  });

  it('refuses a flow older than 10 minutes', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    app.clock.advance(10 * 60_000);

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      code: 'oauth_failed',
      reason: 'state_expired',
    });
  });
});
