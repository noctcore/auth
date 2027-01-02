// A247: a token the test identity provider signs, accepted by a real provider setup.
//
// The test provider's signing keys are public: its RS256 key is a fixed RSA
// key published in the package (app-testing/test-rsa-key.ts), and its ES256
// key comes from its seed, whose default is public too. So anyone can sign an
// ID token with either, with any claims: the real issuer, the app's client
// id, the flow's nonce, a victim's address marked verified. Slipped into the answer of a real provider's token
// endpoint (a compromised proxy, a mix-up, a test key left in a config), it
// must not sign anyone in. A real provider setup checks the signature against
// the key set of the issuer it was configured with, with its own allowed
// algorithms, so a key the issuer does not publish fails, whatever the claims
// say and whichever key id the header names.
//
// Stopped by: plugins/oauth/jwt.ts (`verifyIdToken`: the key is looked up in
//   the issuer's own key set by `kid`, refetched once for an unknown one, and
//   must verify the signature with an allowed algorithm), plugins/oauth/oidc.ts
//   (the key set comes from the configured issuer's discovery document).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { unverifiedClaims } from '../../src/plugins/oauth/jwt';
import { signTestIdToken, testOidcKey, testOidcRsaKey } from '../../src/app-testing/oidc-provider';
import { testOidcProvider } from '../../src/testing-entry';
import { CLIENT_ID, CLIENT_SECRET, ISSUER } from '../oauth/fixture-idp';
import { oauthApp } from '../oauth/setup';

const VICTIM = 'ada@example.com';

/**
 * A sign-in at the real provider whose token answer carries an ID token the
 * test key signed, with the claims of the real one (issuer, audience, nonce,
 * subject) and the victim's address marked verified.
 */
async function forged(options: {
  /** Which test key signs: the fixed RSA key (RS256) or the seed's P-256 key (ES256, the default here). */
  key?: 'RS256' | 'ES256';
  header?: (kid: string) => Record<string, unknown>;
  algorithms?: readonly ('RS256' | 'ES256')[];
}) {
  const app = await oauthApp(
    options.algorithms ? { oidc: { algorithms: options.algorithms } } : {},
  );

  const key =
    options.key === 'RS256' ? await testOidcRsaKey() : await testOidcKey('noctcore-test-oidc');

  const request = await app.start();
  const nonce = new URL(request.url).searchParams.get('nonce');
  const now = Math.floor(app.clock.now() / 1000);

  const claims = {
    iss: ISSUER,
    sub: 'victim',
    aud: CLIENT_ID,
    iat: now,
    exp: now + 600,
    nonce,
    email: VICTIM,
    email_verified: true,
  };

  const token = await signTestIdToken(
    key,
    claims,
    options.header ? options.header(key.jwk.kid) : undefined,
  );

  app.idp.user('victim', { email: VICTIM, emailVerified: true });
  app.idp.tweaks.tokenResponse = (body) => ({ ...body, id_token: token });

  const result = await app.finish(
    app.idp.approve(request.url, 'victim'),
    app.cookieHeader(request),
  );

  // The forged token is everything the real one is but its signature.
  expect(unverifiedClaims(token)).toEqual(claims);

  return { app, result };
}

describe('A247: a token the test identity provider signs, at a real provider setup', () => {
  it('refuses one the RSA test key signed at a default setup, which takes RS256: under the test key id, the real one, or none', async () => {
    for (const header of [
      undefined,
      () => ({ alg: 'RS256', kid: 'k1', typ: 'JWT' }),
      () => ({ alg: 'RS256', typ: 'JWT' }),
    ]) {
      const { app, result } = await forged({ key: 'RS256', ...(header ? { header } : {}) });

      expect(result).toMatchObject({ ok: false, code: 'oauth_failed' });
      expect(await app.store.find('acme', 'victim')).toBeNull();
      expect(await app.stores.users.findCredentialByEmail(VICTIM as never)).toBeNull();
    }
  });

  it('refuses one the ES256 test key signed: under the test key id, under the real key id, and where the setup allows ES256', async () => {
    for (const attempt of [
      {},
      { header: () => ({ alg: 'ES256', kid: 'k1', typ: 'JWT' }) },
      { header: () => ({ alg: 'RS256', kid: 'k1', typ: 'JWT' }) },
      { algorithms: ['RS256', 'ES256'] as const },
      { algorithms: ['RS256', 'ES256'] as const, header: () => ({ alg: 'ES256', kid: 'k1' }) },
    ]) {
      const { app, result } = await forged(attempt);

      expect(result).toMatchObject({ ok: false, code: 'oauth_failed' });
      expect(await app.store.find('acme', 'victim')).toBeNull();
      expect(await app.stores.users.findCredentialByEmail(VICTIM as never)).toBeNull();
    }
  });

  it("refuses one from the test provider's own token endpoint, set up with the real issuer and client, answering in place of the real one", async () => {
    for (const [algorithms, algorithm] of [
      [undefined, 'RS256'],
      [['RS256', 'ES256'], 'RS256'],
      [['RS256', 'ES256'], 'ES256'],
    ] as const) {
      let route: typeof globalThis.fetch = () => Promise.reject(new Error('not yet'));
      let now = () => 0;

      const app = await oauthApp({
        plugin: { http: { fetch: (input, init) => route(input, init) } },
        ...(algorithms ? { oidc: { algorithms } } : {}),
      });

      const impostor = testOidcProvider({
        algorithm,
        issuer: ISSUER,
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        now: () => now(),
        user: { sub: 'victim', email: VICTIM },
      });

      let answered = 0;

      now = () => app.clock.now();

      // Discovery and keys from the real issuer; the code exchange answered by the impostor.
      route = (input, init) => {
        const request = new Request(input, init);

        if (request.url !== `${ISSUER}/token`) return app.idp.fetch(request);

        answered++;

        return impostor.fetch(request);
      };

      const request = await app.start();
      const callback = impostor.approve(request.url);

      const result = await app.finish(
        Object.fromEntries(callback.searchParams),
        app.cookieHeader(request),
      );

      expect(answered).toBe(1);
      expect(result).toMatchObject({ ok: false, code: 'oauth_failed' });
      expect(await app.store.find('acme', 'victim')).toBeNull();
      expect(await app.stores.users.findCredentialByEmail(VICTIM as never)).toBeNull();
    }
  });
});
