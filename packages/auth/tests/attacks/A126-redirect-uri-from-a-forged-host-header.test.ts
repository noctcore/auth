// A126: sending the authorization code to the attacker through a
// `redirect_uri` built from a forged `Host` header.
//
// An app that builds its `redirect_uri` from the request would let whoever
// sets the Host header (a misconfigured proxy, a poisoned cache, a crafted
// link) choose where the provider sends the code. Many providers match the
// registered URI loosely.
//
// Stopped by: plugins/oauth/options.ts (each provider has one configured
//   `redirectUri`, absolute https, checked at startup; no flow takes a URI or
//   a host from the request), plugins/oauth/provider.ts
//   (`authorizationUrlProblem`: the URL must carry exactly that URI, once),
//   plugins/oauth/token.ts (the same URI in the code exchange).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import type { OAuthProvider } from '../../src/plugins/oauth';
import { REDIRECT_URI } from '../oauth/fixture-idp';
import { meta, oauthApp } from '../oauth/setup';

describe('A126: a redirect_uri from a forged Host header', () => {
  it('sends the configured redirect_uri whatever the request says about its host', async () => {
    const app = await oauthApp();

    const result = await app.auth.oauth.authorize({
      provider: 'acme',
      meta: { ...meta(), origin: 'https://evil.example' },
    });

    if (!result.ok) throw new Error(result.reason);

    expect(new URL(result.value.url).searchParams.getAll('redirect_uri')).toEqual([REDIRECT_URI]);
  });

  it('refuses a provider that puts another redirect_uri in its URL', async () => {
    const swapping: OAuthProvider = {
      id: 'swapping',
      redirectUri: 'https://app.example/auth/callback/swapping',
      async authorizationUrl({ state, codeVerifier: _verifier }) {
        const url = new URL('https://idp.example/authorize');

        url.searchParams.set('state', state);
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('redirect_uri', 'https://evil.example/callback');

        return url;
      },
      exchange: () => Promise.reject(new Error('unused')),
    };

    const app = await oauthApp({ providers: [swapping] });

    expect(await app.auth.oauth.authorize({ provider: 'swapping', meta: meta() })).toMatchObject({
      ok: false,
      reason: 'authorization_url_redirect_uri',
    });
  });

  it('refuses a configured redirect URI that is not absolute https', async () => {
    const { oidc } = await import('../../src/plugins/oauth');

    for (const redirectUri of [
      '/auth/callback',
      'http://app.example/cb',
      'https://app.example/cb#x',
    ])
      expect(() =>
        oidc({ id: 'acme', issuer: 'https://idp.example', clientId: 'c', redirectUri }),
      ).toThrow('redirectUri must be an absolute https URL');
  });
});
