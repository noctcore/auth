// entraId(): the requests it sends, the identity it answers and the options
// it refuses. Who may sign in, and as whom, is attack A219.
import { describe, expect, it } from 'vitest';
import { AuthConfigError } from '../../src';
import { entraId, ENTRA_AUTHORITY, type EntraIdProviderOptions } from '../../src/plugins/oauth';
import { credentials } from './base-url-setup';
import { entraApp, OID, person, provider, published, TENANT } from './entra-setup';
import { redirectUriFor } from './fixture-providers';

describe('entraId', () => {
  // Stored data: accounts are found by these three. A change to any of them
  // locks every person who linked Microsoft out of that link.
  it('stores the account under a provider id, subject and issuer that never change', async () => {
    const app = await entraApp();

    expect(await app.signInWith(person())).toMatchObject({ ok: true, value: { created: true } });

    expect(
      await app.store.find(
        'microsoft',
        '11111111-2222-4333-8444-555555555555:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      ),
    ).toMatchObject({ provider: 'microsoft', issuer: 'https://login.microsoftonline.com' });
  });

  it('finds an account stored before, whatever address and letter case the token has', async () => {
    const app = await entraApp();
    const { userId } = await app.passwordUser('grace@example.com');

    await app.store.link({
      provider: 'microsoft',
      subject: '11111111-2222-4333-8444-555555555555:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      userId,
      issuer: 'https://login.microsoftonline.com',
      createdAt: app.clock.now(),
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    const result = await app.signInWith(
      person(TENANT, { oid: OID.toUpperCase(), email: 'new@example.com', xms_edov: undefined }),
    );

    expect(result).toMatchObject({
      ok: true,
      value: { created: false, session: { session: { userId } } },
    });
  });

  it.each([undefined, 42])('creates no account from a token whose email is %j', async (email) => {
    const app = await entraApp();

    expect(await app.signInWith(person(TENANT, { email }))).toMatchObject({ ok: false });
    expect(await app.store.find('microsoft', `${TENANT}:${OID}`)).toBeNull();
  });

  it('asks the tenant endpoint for a code with PKCE, the nonce and the scopes', async () => {
    const app = await entraApp();
    const request = await app.start({ provider: 'microsoft' });
    const url = new URL(request.url);

    expect(url.origin + url.pathname).toBe(
      'https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize',
    );

    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      response_type: 'code',
      response_mode: 'query',
      redirect_uri: redirectUriFor('microsoft'),
      scope: 'openid email profile',
      state: request.state,
      code_challenge_method: 'S256',
      nonce: expect.stringMatching(/^[0-9a-f]{64}$/u) as string,
    });
  });

  it('calls the token and key endpoints of its tenant, and keeps the keys', async () => {
    const app = await entraApp({ tenant: TENANT });

    await app.signInWith(person());
    await app.signInWith(person());

    const base = `${ENTRA_AUTHORITY}/${TENANT}`;

    expect(app.requested).toEqual([
      `${base}/oauth2/v2.0/token`,
      `${base}/discovery/v2.0/keys`,
      `${base}/oauth2/v2.0/token`,
    ]);
  });

  it('reads the keys again for an unknown key, at most once a minute', async () => {
    const app = await entraApp();
    const reads = () => app.requested.filter((url) => url.endsWith('/keys')).length;

    await app.signInWith(person());
    app.entra.tweaks.header = (header) => ({ ...header, kid: 'rotated' });

    expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_key_unknown' });
    expect(reads()).toBe(1);

    app.clock.advance(60_000);
    app.entra.tweaks.keys = () => [published({ ...app.entra.key.jwk, kid: 'rotated' })];

    expect(await app.signInWith(person())).toMatchObject({ ok: true });
    expect(reads()).toBe(2);
  });

  it('works at another authority, stored as the issuer', async () => {
    const authority = 'http://127.0.0.1:4010/entra';
    const app = await entraApp({ authority });

    expect(await app.signInWith(person(TENANT, {}, authority))).toMatchObject({ ok: true });
    expect((await app.store.find('microsoft', `${TENANT}:${OID}`))?.issuer).toBe(authority);
    expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_issuer' });
  });

  it.each([
    [
      'PS256',
      {
        name: 'RSA-PSS',
        hash: 'SHA-256',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
      } satisfies RsaHashedKeyGenParams,
    ],
    ['ES256', { name: 'ECDSA', namedCurve: 'P-256' } satisfies EcKeyGenParams],
  ])('refuses an ID token signed with %s, by a key it publishes', async (alg, params) => {
    const app = await entraApp();
    const pair = await crypto.subtle.generateKey(params, true, ['sign', 'verify']);
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);

    app.entra.tweaks.keys = () => [
      published({ kty: jwk.kty, crv: jwk.crv, n: jwk.n, e: jwk.e, x: jwk.x, y: jwk.y, kid: 'k1' }),
    ];

    app.entra.tweaks.signWith = pair.privateKey;
    app.entra.tweaks.header = (header) => ({ ...header, alg });

    expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_algorithm' });
  });

  it('refuses a token response without an ID token, or a token without a tenant or object id', async () => {
    const app = await entraApp();

    for (const tid of [undefined, 42, 'contoso.onmicrosoft.com'])
      expect(await app.signInWith(person(TENANT, { tid }))).toMatchObject({
        reason: 'tenant_missing',
      });

    for (const oid of [undefined, 42, 'ada'])
      expect(await app.signInWith(person(TENANT, { oid }))).toMatchObject({
        reason: 'object_id_missing',
      });

    app.entra.tweaks.tokenResponse = ({ id_token: _dropped, ...body }) => body;

    expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_missing' });

    for (const id_token of ['not-a-jwt', 'a.b.c', 'a.W10.c']) {
      app.entra.tweaks.tokenResponse = (body) => ({ ...body, id_token });

      expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_malformed' });
    }
  });

  it('takes an id, scopes and tenants in any letter case', () => {
    const made = provider({
      id: 'work',
      tenant: ` ${TENANT.toUpperCase()} `,
      allowedTenants: [TENANT.toUpperCase()],
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      authority: 'https://login.microsoftonline.us/',
    });

    expect(made).toMatchObject({ id: 'work', issuer: 'https://login.microsoftonline.us' });
  });

  it.each<[string, Partial<Record<keyof EntraIdProviderOptions, unknown>>]>([
    ['tenant must be', { tenant: undefined }],
    ['tenant must be', { tenant: 'consumers' }],
    ['tenant must be', { tenant: 'contoso.onmicrosoft.com' }],
    ['allowedTenants must name', { allowedTenants: [] }],
    ['allowedTenants must name', { allowedTenants: [TENANT, 'contoso'] }],
    ['allowedTenants', { allowedTenants: TENANT }],
    ['allowedTenants must name', { allowedTenants: undefined }],
    ['allowedTenants must name', { allowedTenants: null }],
    ['clientId is required', { clientId: '' }],
    ['clientSecret is required', { clientSecret: undefined }],
    ["scopes must include 'openid' and 'profile'", { scopes: ['openid', 'email'] }],
    ["scopes must include 'openid' and 'profile'", { scopes: ['profile'] }],
    ['authority must be an https URL', { authority: 'http://login.example' }],
    ['provider id', { id: 'Microsoft' }],
    ['redirectUri', { redirectUri: 'http://app.example/callback' }],
  ])('refuses at startup: %s %j', (message, options) => {
    const make = () =>
      entraId({
        ...credentials('microsoft'),
        tenant: TENANT,
        ...options,
      } as EntraIdProviderOptions);

    expect(make).toThrow(AuthConfigError);
    expect(make).toThrow(message);
  });
});
