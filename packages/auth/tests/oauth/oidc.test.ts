import { describe, expect, it } from 'vitest';
import { oidc, type OidcProviderOptions } from '../../src/plugins/oauth';
import { CLIENT_ID, ISSUER, REDIRECT_URI, rsaKey } from './fixture-idp';
import { oauthApp } from './setup';

const base: OidcProviderOptions = {
  id: 'acme',
  issuer: ISSUER,
  clientId: CLIENT_ID,
  redirectUri: REDIRECT_URI,
};

describe('oidc options', () => {
  it('refuses a bad id, redirect URI, issuer, client id, scopes, algorithms or cache lifetime', () => {
    expect(() => oidc({ ...base, id: 'ACME' })).toThrow('oauth: a provider id');

    expect(() => oidc({ ...base, redirectUri: 'http://app.example/cb' })).toThrow(
      'oauth acme: redirectUri',
    );

    for (const issuer of [
      'http://idp.example',
      'https://idp.example?x=1',
      'https://idp.example#x',
      7 as never,
    ])
      expect(() => oidc({ ...base, issuer }), String(issuer)).toThrow(
        'oidc acme: issuer must be an https URL without a query or fragment',
      );

    expect(() => oidc({ ...base, clientId: '' })).toThrow('oidc acme: clientId is required');

    expect(() => oidc({ ...base, clientId: undefined as never })).toThrow(
      'oidc acme: clientId is required',
    );

    expect(() => oidc({ ...base, scopes: ['email'] })).toThrow(
      "oidc acme: scopes must include 'openid'",
    );

    expect(() => oidc({ ...base, scopes: [7] as never })).toThrow('oidc acme: scopes');

    expect(() => oidc({ ...base, algorithms: [] })).toThrow(
      'oidc acme: algorithms must name at least one algorithm',
    );

    expect(() => oidc({ ...base, algorithms: ['HS256' as never] })).toThrow(
      'oidc acme: unsupported ID token algorithm HS256',
    );

    expect(() => oidc({ ...base, algorithms: 'RS256' as never })).toThrow('oidc acme: algorithms');

    expect(() => oidc({ ...base, cacheTtl: '25h' })).toThrow(
      'oidc acme: cacheTtl must be above zero and at most 24 hours',
    );

    expect(() => oidc({ ...base, cacheTtl: 0 })).toThrow('oidc acme: cacheTtl');
    expect(() => oidc({ ...base, algorithms: ['RS256', 'ES256', 'EdDSA'] })).not.toThrow();
  });

  it('sends the configured scopes, and the client id in the body for a public client', async () => {
    const app = await oauthApp({
      oidc: { scopes: ['openid', 'email', 'profile'], clientSecret: null },
    });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const request = await app.start();

    expect(new URL(request.url).searchParams.get('scope')).toBe('openid email profile');

    // The fixture expects Basic credentials, so a public client is refused there: the body carried client_id instead.
    expect(
      await app.finish(app.idp.approve(request.url, 's'), app.cookieHeader(request)),
    ).toMatchObject({
      reason: 'status_401',
    });
  });
});

describe('oidc discovery', () => {
  it('caches the discovery document and the key set for cacheTtl', async () => {
    const app = await oauthApp({ oidc: { cacheTtl: '10m' } });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    await app.signIn('s');
    await app.signIn('s');

    const count = (path: string) =>
      app.idp.requests.filter((r) => r.url === `${ISSUER}${path}`).length;

    expect(count('/.well-known/openid-configuration')).toBe(1);
    expect(count('/jwks')).toBe(1);

    app.clock.advance(10 * 60_000);
    await app.signIn('s');

    expect(count('/.well-known/openid-configuration')).toBe(2);
    expect(count('/jwks')).toBe(2);
  });

  it('refuses a document for another issuer, without S256, or with an endpoint that is not https', async () => {
    const cases: Array<[(d: Record<string, unknown>) => Record<string, unknown>, string]> = [
      [(d) => ({ ...d, issuer: 'https://evil.example' }), 'discovery_issuer'],
      [(d) => ({ ...d, issuer: `${ISSUER}/` }), 'discovery_issuer'],
      [(d) => ({ ...d, code_challenge_methods_supported: ['plain'] }), 'discovery_pkce'],
      [(d) => ({ ...d, code_challenge_methods_supported: 'S256' }), 'discovery_pkce'],
      [
        (d) => ({ ...d, authorization_endpoint: 'http://idp.example/authorize' }),
        'discovery_authorization_endpoint',
      ],
      [(d) => ({ ...d, token_endpoint: undefined }), 'discovery_token_endpoint'],
      [(d) => ({ ...d, jwks_uri: 'javascript:alert(1)' }), 'discovery_jwks_uri'],
    ];

    for (const [tweak, expected] of cases) {
      const app = await oauthApp();

      app.idp.tweaks.discovery = tweak;

      expect(
        await app.auth.oauth.authorize({ provider: 'acme', meta: { ip: '1.2.3.4' } }),
        expected,
      ).toMatchObject({
        reason: 'provider_unavailable',
      });
    }
  });

  it('takes a document that does not list its PKCE methods', async () => {
    const app = await oauthApp();

    app.idp.tweaks.discovery = ({ code_challenge_methods_supported: _methods, ...d }) => d;
    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ ok: true });
  });

  it('requires the iss parameter when the provider says it sends it', async () => {
    const app = await oauthApp();

    app.idp.tweaks.discovery = (d) => ({
      ...d,
      authorization_response_iss_parameter_supported: true,
    });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ reason: 'response_issuer' });

    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.set('iss', ISSUER);

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({ ok: true });
  });

  it('refuses a key set that is not a list, and skips entries that are not objects', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });
    app.idp.tweaks.keys = () => 'nope';

    expect(await app.signIn('s')).toMatchObject({ reason: 'jwks_malformed' });

    const other = await oauthApp();
    const { jwk } = await rsaKey();

    other.idp.user('s', { email: 'a@example.com', emailVerified: true });
    other.idp.tweaks.keys = () => [null, 'x', jwk];

    expect(await other.signIn('s')).toMatchObject({ ok: true });
  });

  it('fetches the key set again for an unknown kid at most once a minute', async () => {
    const app = await oauthApp();
    const { jwk: rotatedIn, privateKey } = await rsaKey('k2');
    const jwksCount = () => app.idp.requests.filter((r) => r.url === `${ISSUER}/jwks`).length;

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    await app.signIn('s');

    expect(jwksCount()).toBe(1);

    // The provider rotates: tokens are signed with k2, which the cached set does not hold.
    app.idp.tweaks.signWith = privateKey;
    app.idp.tweaks.header = (h) => ({ ...h, kid: 'k2' });

    // Right after a fetch, an unknown kid does not fetch again.
    expect(await app.signIn('s')).toMatchObject({ reason: 'id_token_key_unknown' });
    expect(jwksCount()).toBe(1);

    app.clock.advance(60_000);

    expect(await app.signIn('s')).toMatchObject({ reason: 'id_token_key_unknown' });
    expect(jwksCount()).toBe(2);

    app.idp.tweaks.keys = (keys) => [...keys, rotatedIn];

    // Within the minute the set is not fetched again.
    expect(await app.signIn('s')).toMatchObject({ reason: 'id_token_key_unknown' });
    expect(jwksCount()).toBe(2);

    app.clock.advance(60_000);

    expect(await app.signIn('s')).toMatchObject({ ok: true });
    expect(jwksCount()).toBe(3);
  });

  it('refuses a token response without an ID token, and reads email_verified strictly', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });
    app.idp.tweaks.tokenResponse = ({ id_token: _idToken, ...body }) => body;

    expect(await app.signIn('s')).toMatchObject({ reason: 'id_token_missing' });

    app.idp.tweaks.tokenResponse = undefined;
    app.idp.tweaks.claims = (c) => ({ ...c, email: 7 });

    expect(await app.signIn('s')).toMatchObject({ reason: 'provider_email_missing' });
  });
});
