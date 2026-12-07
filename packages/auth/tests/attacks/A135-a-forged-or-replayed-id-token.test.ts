// A135: signing in with an ID token that was not issued for this flow:
// minted for another client (wrong `aud`), by another issuer (a provider
// mix-up), replayed from another flow (wrong `nonce`), past its expiry, or
// signed with a key the provider does not publish, or with `none`.
//
// Stopped by: plugins/oauth/jwt.ts (`verifyIdToken`: the signature through
//   the provider's key set with only the allowed algorithms, then `iss`
//   exactly, `aud` and `azp`, `exp`, `iat`, `nbf`, and the nonce in constant
//   time), plugins/oauth/oidc.ts (the issuer of the discovery document must
//   be the configured one exactly, and the callback's `iss`, when present or
//   promised, must be it too), plugins/oauth/authorize.ts (a fresh nonce per
//   flow, kept in the browser's state cookie).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { rsaKey } from '../oauth/fixture-idp';
import { oauthApp } from '../oauth/setup';

async function attempt(tweak: (app: Awaited<ReturnType<typeof oauthApp>>) => Promise<void> | void) {
  const app = await oauthApp();

  app.idp.user('s', { email: 'ada@example.com', emailVerified: true });
  await tweak(app);

  const result = await app.signIn('s');

  expect(await app.store.find('acme', 's')).toBeNull();

  return result;
}

describe('A135: a forged or replayed ID token', () => {
  it('refuses a token minted for another client', async () => {
    expect(
      await attempt((app) => {
        app.idp.tweaks.claims = (c) => ({ ...c, aud: 'another-client' });
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_audience' });
  });

  it('refuses a token from another issuer, and a callback that names one', async () => {
    expect(
      await attempt((app) => {
        app.idp.tweaks.claims = (c) => ({ ...c, iss: 'https://evil.example' });
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_issuer' });

    const app = await oauthApp();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.set('iss', 'https://evil.example');

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      ok: false,
      reason: 'response_issuer',
    });
  });

  it('refuses a token replayed from another flow', async () => {
    expect(
      await attempt((app) => {
        app.idp.tweaks.claims = (c) => ({ ...c, nonce: 'f'.repeat(64) });
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_nonce' });
  });

  it('refuses an expired token', async () => {
    expect(
      await attempt((app) => {
        app.idp.tweaks.claims = (c) => ({ ...c, exp: Math.floor(app.clock.now() / 1000) - 1 });
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_expired' });
  });

  it('refuses a token signed with a key the provider does not publish, or with none', async () => {
    const { privateKey } = await rsaKey('rogue');

    expect(
      await attempt((app) => {
        app.idp.tweaks.signWith = privateKey;
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_signature' });

    expect(
      await attempt((app) => {
        app.idp.tweaks.header = (h) => ({ ...h, alg: 'none' });
      }),
    ).toMatchObject({ ok: false, reason: 'id_token_algorithm' });
  });
});
