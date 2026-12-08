// A197: finishing an OAuth flow at another provider than the one it started at.
//
// An app with two providers has one callback route per provider, and one
// state cookie per browser. An attacker who gets the browser's flow for
// provider A to land on provider B's callback (a mix-up through a provider
// that reflects or leaks the code, a tampered redirect, a link to B's route
// carrying A's query) would have B redeem A's code with the PKCE verifier
// and nonce A's flow made, and trust what B answers for a flow it never
// started: A's verifier handed to the wrong token endpoint, or an identity
// at B accepted for a sign-in or a link the user began at A.
//
// Stopped by: plugins/oauth/callback.ts (the flow's state is spent before
//   anything else, then must name the provider of the callback route, or the
//   callback is refused with `provider_mismatch` before the exchange; an
//   unknown provider id is refused the same way), plugins/oauth/authorize.ts
//   (each flow records the provider it started at).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import {
  codeChallenge,
  type ExchangeInput,
  type OAuthProvider,
  type ProviderIdentity,
} from '../../src/plugins/oauth';
import { meta, oauthApp, type OAuthApp } from '../oauth/setup';

/** Provider B: a working provider that records every exchange it is asked for. */
function providerB(): OAuthProvider & { readonly exchanged: ExchangeInput[] } {
  const exchanged: ExchangeInput[] = [];
  const redirectUri = 'https://app.example/auth/callback/other';

  return {
    id: 'other',
    redirectUri,
    exchanged,
    async authorizationUrl(input) {
      const url = new URL('https://other.example/authorize');

      url.searchParams.set('state', input.state);
      url.searchParams.set('redirect_uri', redirectUri);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('code_challenge', codeChallenge(input.codeVerifier));
      url.searchParams.set('code_challenge_method', 'S256');

      return url;
    },
    async exchange(input): Promise<ProviderIdentity> {
      exchanged.push(input);

      return {
        subject: 'attacker-at-b',
        email: 'ada@example.com',
        emailVerified: true,
        tokens: { accessToken: 'at', refreshToken: null, accessTokenExpiresAt: null },
      };
    },
  };
}

async function twoProviders() {
  const b = providerB();
  const app = await oauthApp({ providers: [b] });

  app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

  return { app, b };
}

/** The flow cannot be finished anywhere any more: the right callback refuses it too. */
async function expectSpent(app: OAuthApp, params: URLSearchParams, cookie: string, at: string) {
  const replayed = await app.finish(params, cookie, { provider: at });

  expect(replayed).toMatchObject({ ok: false, code: 'oauth_failed' });
  expect(['state_consumed', 'state_unknown']).toContain(!replayed.ok && replayed.reason);
}

describe('A197: finishing an OAuth flow at another provider', () => {
  it("refuses A's state and code at B's callback, never hands B the verifier, and spends the flow", async () => {
    const { app, b } = await twoProviders();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');
    const cookie = app.cookieHeader(request);
    const before = app.idp.requests.length;

    const result = await app.finish(params, cookie, { provider: 'other' });

    expect(result).toMatchObject({ ok: false, code: 'oauth_failed', reason: 'provider_mismatch' });
    expect(result.clearStateCookie).toMatchObject({ value: '', attributes: { maxAge: 0 } });
    expect(b.exchanged).toEqual([]);
    expect(app.idp.requests.length).toBe(before);

    await expectSpent(app, params, cookie, 'acme');
    expect(app.idp.requests.length).toBe(before);
    expect(await app.stores.users.findCredentialByEmail('ada@example.com' as never)).toBeNull();
  });

  it("refuses B's flow at A's callback the same way", async () => {
    const { app, b } = await twoProviders();
    const started = await app.auth.oauth.authorize({ provider: 'other', meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    const cookie = app.cookieHeader(started.value);
    const params = new URLSearchParams({ state: started.value.state, code: 'code-from-b' });
    const before = app.idp.requests.length;

    expect(await app.finish(params, cookie, { provider: 'acme' })).toMatchObject({
      ok: false,
      reason: 'provider_mismatch',
    });

    expect(app.idp.requests.length).toBe(before);
    await expectSpent(app, params, cookie, 'other');
    expect(b.exchanged).toEqual([]);
  });

  it.each([
    ['acme', 'other'],
    ['other', 'acme'],
  ])('refuses a link flow started for %s at %s, so no identity is linked', async (from, at) => {
    const { app, b } = await twoProviders();
    const owner = await app.passwordUser('owner@example.com');

    const started = await app.auth.oauth.authorizeLink({
      session: owner.session,
      provider: from,
      meta: meta(),
    });

    if (!started.ok) throw new Error(started.reason);

    const params =
      from === 'acme'
        ? app.idp.approve(started.value.url, 's')
        : new URLSearchParams({ state: started.value.state, code: 'code-from-b' });

    const cookie = app.cookieHeader(started.value);
    const before = app.idp.requests.length;
    const result = await app.finish(params, cookie, { provider: at, session: owner.session });

    expect(result).toMatchObject({ ok: false, reason: 'provider_mismatch' });
    expect(result.clearStateCookie).toMatchObject({ value: '', attributes: { maxAge: 0 } });
    expect(b.exchanged).toEqual([]);
    expect(app.idp.requests.length).toBe(before);
    expect(await app.store.listByUser(owner.userId)).toEqual([]);
    await expectSpent(app, params, cookie, from);
    expect(b.exchanged).toEqual([]);
  });

  it('refuses a callback for a provider id the app does not have, and spends the flow', async () => {
    const { app, b } = await twoProviders();

    for (const provider of ['nope', 'ACME', 'acme ', '__proto__', 'constructor']) {
      const request = await app.start();
      const params = app.idp.approve(request.url, 's');
      const cookie = app.cookieHeader(request);

      const before = app.idp.requests.length;
      const result = await app.finish(params, cookie, { provider });

      expect(result).toMatchObject({ ok: false, reason: 'provider_mismatch' });
      expect(result.clearStateCookie).toMatchObject({ value: '', attributes: { maxAge: 0 } });
      expect(app.idp.requests.length).toBe(before);

      await expectSpent(app, params, cookie, 'acme');
      expect(app.idp.requests.length).toBe(before);
    }

    expect(b.exchanged).toEqual([]);
  });
});
